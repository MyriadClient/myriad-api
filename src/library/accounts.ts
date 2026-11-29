/*
 * Players' accounts and invite-only addons.
 *
 * Linking: a player proves they own a Minecraft account the way joining a server does. The game asks for a one-time
 * nonce, tells Mojang it's joining "server" sha1("myriad-link:" + nonce) with its own access token (which goes only to
 * Mojang, never here), and this API asks Mojang whether that account just joined that server. If it did, the player gets
 * a session: an opaque token, kept here only as its hash, good for 30 days of use and revocable.
 *
 * Invites: the developer's tool makes each code, signs a request with a developer key the listing names, and sends only
 * the code's hash. A player with a session redeems the code for a grant on that listing. Only an account with a grant
 * can fetch an invite-only listing's jars (uploaded by the maintainer with each signed version), and only sealed for
 * that player, with a lease that opens them for a week at a time (delivery.ts).
 */
import { createHash, randomBytes } from "node:crypto";
import type { Context, Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import type { DatabaseSync } from "node:sqlite";
import { RateLimit } from "../rateLimit.ts";
import { issueLease, type LeaseSigner, newContentKey, sealJar } from "./delivery.ts";
import { detailsText, listingLive, shown, sigs } from "./rules.ts";
import { inviteBytes, InvalidStatement, type InviteAction, type InviteRequest, NONCE, type Showable, signer, UUID } from "./statements.ts";
import type { LibraryStore, ListingRow } from "./store.ts";
import { contentKeyAad, jarAad, type Vault } from "./vault.ts";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const NONCE_LIFE = 2 * MINUTE;
const SESSION_LIFE = 30 * DAY;
/** However much it's used, a session ends this long after it was made: signing in again proves the account afresh. */
const SESSION_MAX = 90 * DAY;
/** A developer's signed request counts only this close to the API's clock, and only once. */
const REQUEST_WINDOW = 5 * MINUTE;
const SESSION = /^Bearer (myr_s_[A-Za-z0-9_-]{43})$/;
const NAME = /^[A-Za-z0-9_]{1,16}$/;
/** A code as typed, made canonical: base32 letters only, 26 random and one checksum. */
const CODE = /^[A-Z2-7]{27}$/;

const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");
const b64url = (b: Buffer) => b.toString("base64url");

/** Mojang's side of the handshake: whether `name` just joined `serverId`, and which account that is. */
export interface Mojang {
	hasJoined(name: string, serverId: string): Promise<{ id: string; name: string } | undefined>;
}

export const realMojang: Mojang = {
	async hasJoined(name, serverId) {
		const url = `https://sessionserver.mojang.com/session/minecraft/hasJoined?username=${encodeURIComponent(name)}&serverId=${encodeURIComponent(serverId)}`;
		const res = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(10_000), headers: { "User-Agent": "myriad-api" } });
		if (res.status === 204) return undefined;
		if (!res.ok) throw new Error(`Mojang: HTTP ${res.status}`);
		const p = await res.json() as { id?: unknown; name?: unknown };
		return typeof p.id === "string" && UUID.test(p.id) && typeof p.name === "string" && NAME.test(p.name) ? { id: p.id, name: p.name } : undefined;
	},
};

/** The "server" a link joins: Java's `new BigInteger(sha1(...)).toString(16)`, as Minecraft spells server hashes. */
export function serverIdFor(nonce: string): string {
	const digest = createHash("sha1").update(`myriad-link:${nonce}`, "utf8").digest();
	let n = BigInt("0x" + digest.toString("hex"));
	if (digest[0]! & 0x80) n -= 1n << 160n;
	return n < 0n ? "-" + (-n).toString(16) : n.toString(16);
}

/** A code as players type it (`myr-ABCD-…`, any case, with or without dashes), made canonical, or undefined. */
export function canonicalCode(v: unknown): string | undefined {
	if (typeof v !== "string" || v.length > 64) return undefined;
	const c = v.trim().toUpperCase().replace(/^MYR-?/, "").replace(/[\s-]/g, "");
	return CODE.test(c) ? c : undefined;
}

type Row = Record<string, unknown>;

export interface Session {
	id: number;
	uuid: string;
	name: string;
}

/** The accounts' tables (migration 5). Tokens and codes are kept only as hashes. */
export class AccountStore {
	private readonly db: DatabaseSync;

	constructor(db: DatabaseSync) {
		this.db = db;
	}

	addNonce(hash: string, now: number): void {
		this.db.prepare("INSERT INTO auth_nonces (nonce_hash, created) VALUES (?, ?)").run(hash, now);
	}

	/** Uses a nonce up: true only once, and only while it's fresh. */
	takeNonce(hash: string, now: number): boolean {
		const r = this.db.prepare("DELETE FROM auth_nonces WHERE nonce_hash = ? RETURNING created").get(hash) as Row | undefined;
		return r !== undefined && now - Number(r.created) <= NONCE_LIFE;
	}

	addSession(tokenHash: string, uuid: string, name: string, label: string, now: number): number {
		const r = this.db.prepare("INSERT INTO auth_sessions (token_hash, uuid, name, label, created, last_used, expires) VALUES (?, ?, ?, ?, ?, ?, ?)")
			.run(tokenHash, uuid, name, label, now, now, now + SESSION_LIFE);
		return Number(r.lastInsertRowid);
	}

	/** The session a token is, if it's live; each use keeps it alive for another 30 days (written at most hourly). */
	session(tokenHash: string, now: number): Session | undefined {
		const r = this.db.prepare("SELECT id, uuid, name, created, last_used, expires FROM auth_sessions WHERE token_hash = ?").get(tokenHash) as Row | undefined;
		if (!r || Number(r.expires) <= now) return undefined;
		if (now - Number(r.last_used) > HOUR) {
			const expires = Math.min(now + SESSION_LIFE, Number(r.created) + SESSION_MAX);
			this.db.prepare("UPDATE auth_sessions SET last_used = ?, expires = ? WHERE id = ?").run(now, expires, r.id as number);
		}
		return { id: Number(r.id), uuid: String(r.uuid), name: String(r.name) };
	}

	sessionsOf(uuid: string, now: number): { id: number; label: string; created: number; lastUsed: number }[] {
		return (this.db.prepare("SELECT id, label, created, last_used FROM auth_sessions WHERE uuid = ? AND expires > ? ORDER BY last_used DESC").all(uuid, now) as Row[])
			.map(r => ({ id: Number(r.id), label: String(r.label), created: Number(r.created), lastUsed: Number(r.last_used) }));
	}

	endSession(id: number, uuid: string): boolean {
		return Number(this.db.prepare("DELETE FROM auth_sessions WHERE id = ? AND uuid = ?").run(id, uuid).changes) === 1;
	}

	/** A developer request's nonce, seen once; false the second time. */
	seeRequest(nonce: string, now: number): boolean {
		return Number(this.db.prepare("INSERT OR IGNORE INTO library_requests (nonce, seen) VALUES (?, ?)").run(nonce, now).changes) === 1;
	}

	addInvite(listingId: string, codeHash: string, uses: number, expires: number, label: string, now: number): number | undefined {
		const r = this.db.prepare("INSERT OR IGNORE INTO library_invites (listing_id, code_hash, max_uses, uses_left, expires, label, created) VALUES (?, ?, ?, ?, ?, ?, ?)")
			.run(listingId, codeHash, uses, uses, expires, label, now);
		return Number(r.changes) === 1 ? Number(r.lastInsertRowid) : undefined;
	}

	invites(listingId: string) {
		return (this.db.prepare("SELECT id, label, max_uses, uses_left, expires, created, revoked FROM library_invites WHERE listing_id = ? ORDER BY id").all(listingId) as Row[])
			.map(r => ({ id: Number(r.id), label: String(r.label), maxUses: Number(r.max_uses), usesLeft: Number(r.uses_left), expires: Number(r.expires),
				created: Number(r.created), revoked: Number(r.revoked) === 1 }));
	}

	/** Records a change to a listing's invites or access, and who made it. */
	logAction(listingId: string, actor: string, action: string, detail: string, now: number): void {
		this.db.prepare("INSERT INTO library_actions (listing_id, actor, action, detail, at) VALUES (?, ?, ?, ?, ?)").run(listingId, actor, action, detail.slice(0, 300), now);
	}

	/** The latest changes to a listing's invites and access, newest first. */
	actions(listingId: string, limit: number): { actor: string; action: string; detail: string; at: number }[] {
		return (this.db.prepare("SELECT actor, action, detail, at FROM library_actions WHERE listing_id = ? ORDER BY at DESC, id DESC LIMIT ?").all(listingId, limit) as Row[])
			.map(r => ({ actor: String(r.actor), action: String(r.action), detail: String(r.detail), at: Number(r.at) }));
	}

	/** The content key of a player's sealed copy of a release (as stored: under the storage key), made the first time it's asked for. */
	deliveryKey(listingId: string, version: string, uuid: string, fresh: () => Buffer, now: number): Buffer {
		this.db.prepare("INSERT OR IGNORE INTO library_delivery_keys (listing_id, version, uuid, key, created) VALUES (?, ?, ?, ?, ?)").run(listingId, version, uuid, fresh(), now);
		return this.heldDeliveryKey(listingId, version, uuid)!;
	}

	/** The same, only if the player has downloaded that release. */
	heldDeliveryKey(listingId: string, version: string, uuid: string): Buffer | undefined {
		const r = this.db.prepare("SELECT key FROM library_delivery_keys WHERE listing_id = ? AND version = ? AND uuid = ?").get(listingId, version, uuid) as Row | undefined;
		return r ? Buffer.from(r.key as Uint8Array) : undefined;
	}

	revokeInvite(listingId: string, id: number): boolean {
		return Number(this.db.prepare("UPDATE library_invites SET revoked = 1 WHERE id = ? AND listing_id = ?").run(id, listingId).changes) === 1;
	}

	/** Revokes a code and every grant it made (a leaked code, cleaned up in one go); answers how many grants, or undefined. */
	revokeInviteAndGrants(listingId: string, id: number): number | undefined {
		this.db.exec("BEGIN IMMEDIATE");
		try {
			if (!this.revokeInvite(listingId, id)) {
				this.db.exec("ROLLBACK");
				return undefined;
			}
			const n = Number(this.db.prepare("UPDATE library_grants SET revoked = 1 WHERE listing_id = ? AND invite_id = ? AND revoked = 0").run(listingId, id).changes);
			this.db.exec("COMMIT");
			return n;
		} catch (e) {
			this.db.exec("ROLLBACK");
			throw e;
		}
	}

	/**
	 * Redeems a code for `uuid`: a grant on its listing, one use taken (none when the account already holds a grant).
	 * Returns the listing, or undefined when the code doesn't work. One transaction, so a code's last use goes once.
	 */
	redeem(codeHash: string, uuid: string, name: string, live: (listingId: string) => boolean, now: number): string | undefined {
		this.db.exec("BEGIN IMMEDIATE");
		try {
			const inv = this.db.prepare("SELECT id, listing_id, uses_left, expires, revoked FROM library_invites WHERE code_hash = ?").get(codeHash) as Row | undefined;
			if (!inv || Number(inv.revoked) === 1 || Number(inv.expires) <= now || Number(inv.uses_left) <= 0 || !live(String(inv.listing_id))) {
				this.db.exec("ROLLBACK");
				return undefined;
			}
			const listingId = String(inv.listing_id);
			const held = this.db.prepare("SELECT revoked FROM library_grants WHERE listing_id = ? AND uuid = ?").get(listingId, uuid) as Row | undefined;
			// A revoked grant stays revoked: no code brings it back, only the developer (restore-grant).
			if (held && Number(held.revoked) === 1) {
				this.db.exec("ROLLBACK");
				return undefined;
			}
			if (!held) {
				this.db.prepare("UPDATE library_invites SET uses_left = uses_left - 1 WHERE id = ?").run(inv.id as number);
				this.db.prepare("INSERT INTO library_grants (listing_id, uuid, name, invite_id, created, revoked) VALUES (?, ?, ?, ?, ?, 0)")
					.run(listingId, uuid, name, inv.id as number, now);
			}
			this.db.exec("COMMIT");
			return listingId;
		} catch (e) {
			this.db.exec("ROLLBACK");
			throw e;
		}
	}

	hasGrant(listingId: string, uuid: string): boolean {
		return this.db.prepare("SELECT 1 FROM library_grants WHERE listing_id = ? AND uuid = ? AND revoked = 0").get(listingId, uuid) !== undefined;
	}

	grantsOf(uuid: string): string[] {
		return (this.db.prepare("SELECT listing_id FROM library_grants WHERE uuid = ? AND revoked = 0 ORDER BY listing_id").all(uuid) as Row[]).map(r => String(r.listing_id));
	}

	grants(listingId: string) {
		return (this.db.prepare("SELECT uuid, name, invite_id, created, revoked FROM library_grants WHERE listing_id = ? ORDER BY created").all(listingId) as Row[])
			.map(r => ({ uuid: String(r.uuid), name: String(r.name), invite: r.invite_id === null ? null : Number(r.invite_id), created: Number(r.created), revoked: Number(r.revoked) === 1 }));
	}

	/**
	 * Ends a grant. The content keys of the player's copies stay (encrypted, and only ever handed out inside a lease,
	 * which a revoked player never gets), so a restored grant opens the copy they already have at their next start.
	 */
	revokeGrant(listingId: string, uuid: string): boolean {
		return Number(this.db.prepare("UPDATE library_grants SET revoked = 1 WHERE listing_id = ? AND uuid = ?").run(listingId, uuid).changes) === 1;
	}

	restoreGrant(listingId: string, uuid: string): boolean {
		return Number(this.db.prepare("UPDATE library_grants SET revoked = 0 WHERE listing_id = ? AND uuid = ?").run(listingId, uuid).changes) === 1;
	}

	downloadsSince(listingId: string, uuid: string, version: string, since: number): number {
		return Number((this.db.prepare("SELECT COUNT(*) AS n FROM library_downloads WHERE listing_id = ? AND uuid = ? AND version = ? AND at >= ?")
			.get(listingId, uuid, version, since) as Row).n);
	}

	/** Counts a download, in the same breath as the cap is checked (nothing awaits between), so a burst can't slip past it. */
	noteDownload(listingId: string, uuid: string, version: string, now: number): void {
		this.db.prepare("INSERT INTO library_downloads (listing_id, uuid, version, at) VALUES (?, ?, ?, ?)").run(listingId, uuid, version, now);
	}

	forgetOld(now: number): void {
		this.db.prepare("DELETE FROM auth_nonces WHERE created < ?").run(now - NONCE_LIFE);
		this.db.prepare("DELETE FROM auth_sessions WHERE expires <= ?").run(now);
		this.db.prepare("DELETE FROM library_requests WHERE seen < ?").run(now - 2 * REQUEST_WINDOW);
		this.db.prepare("DELETE FROM library_downloads WHERE at < ?").run(now - 30 * DAY);
		this.db.prepare("DELETE FROM library_delivery_keys WHERE NOT EXISTS (SELECT 1 FROM library_versions v WHERE v.listing_id = library_delivery_keys.listing_id AND v.version = library_delivery_keys.version)").run();
	}
}

/** What the account routes give the rest of the Library: their sweep, and the one place invite actions are done. */
export interface AccountRoutes {
	sweep: () => void;
	act: (listing: ListingRow, req: InviteRequest, actor: string) => { status: 200 | 400 | 404 | 409; body: unknown };
}

export interface AccountDeps {
	app: Hono;
	db: DatabaseSync;
	lib: LibraryStore;
	mojang: Mojang;
	now: () => number;
	who: (c: Context) => string;
	/** Rebuilds the index (after a listing's shown details change). */
	changed: () => void;
	/** This API's own origin: developer requests signed for any other are refused. */
	apiOrigin: string;
	/** The lease key and its certificate; without them no invite-only jar is handed out. */
	lease?: LeaseSigner;
	/** The storage key that invite-only jars and content keys are kept under; without it nothing is handed out. */
	vault?: Vault;
	/** Whether a root key has revoked `key` (the lease key, once revoked, signs no more leases). */
	revoked?: (key: string) => boolean;
	/** A player's private index of `listings`, signed with the index key; without an index key, none. */
	privateIndex?: (uuid: string, listings: ListingRow[]) => string;
}

/** The accounts' routes, on the Library's app; returns the hourly housekeeping. */
export function accountRoutes({ app, db, lib, mojang, now, who, changed, apiOrigin, lease, vault, revoked = () => false, privateIndex }: AccountDeps): AccountRoutes {
	const store = new AccountStore(db);
	const linking = new RateLimit(10, MINUTE);
	const reads = new RateLimit(120, MINUTE);
	const writes = new RateLimit(30, MINUTE);
	const redeemsBySession = new RateLimit(10, HOUR);
	const redeemsByAddress = new RateLimit(30, HOUR);
	const downloads = new RateLimit(30, HOUR);
	const leases = new RateLimit(60, HOUR);
	/** Every request with a session, per address, before the session is even looked up: a flood of made-up tokens stops here. */
	const sessionTries = new RateLimit(120, MINUTE);
	const small = bodyLimit({ maxSize: 16 * 1024, onError: c => c.json({ error: "Too big" }, 413) });

	const tooMany = (c: Context) => {
		c.header("Retry-After", "60");
		return c.json({ error: "Too many requests; slow down" }, 429);
	};
	const body = async (c: Context): Promise<Record<string, unknown> | undefined> => {
		if (!c.req.header("content-type")?.toLowerCase().startsWith("application/json")) return undefined;
		try {
			const v = JSON.parse(await c.req.text());
			return v && typeof v === "object" && !Array.isArray(v) ? v : undefined;
		} catch {
			return undefined;
		}
	};
	/** The session the request's bearer token is, or undefined. */
	const tokenOf = (c: Context): string | undefined => SESSION.exec(c.req.header("authorization") ?? "")?.[1];
	const sessionOf = (c: Context): Session | undefined => {
		const token = tokenOf(c);
		return token ? store.session(sha256(token), now()) : undefined;
	};
	const inviteListing = (id: string) => {
		const l = lib.listing(id);
		return l && l.access === "invite" && listingLive(lib, l) ? l : undefined;
	};
	/**
	 * An invite-only listing its developer may manage, live or paused: revoking someone must work while the listing is
	 * paused, so they're out before it's back. (Redeeming and downloading still need it live.)
	 */
	const managedListing = (id: string) => {
		const l = lib.listing(id);
		return l && l.access === "invite" ? l : undefined;
	};

	// ---- linking a Minecraft account -------------------------------------------------------------------------------

	app.post("/v1/auth/minecraft/start", c => {
		if (!linking.tryHit(who(c), now())) return tooMany(c);
		const nonce = b64url(randomBytes(32));
		store.addNonce(sha256(nonce), now());
		c.header("Cache-Control", "no-store");
		return c.json({ nonce });
	});

	app.post("/v1/auth/minecraft/finish", small, async c => {
		if (!linking.tryHit(who(c), now())) return tooMany(c);
		const b = await body(c);
		const nonce = typeof b?.nonce === "string" && NONCE.test(b.nonce) ? b.nonce : undefined;
		const name = typeof b?.name === "string" && NAME.test(b.name) ? b.name : undefined;
		if (!nonce || !name) return c.json({ error: "Not a link request" }, 400);
		if (!store.takeNonce(sha256(nonce), now())) return c.json({ error: "That link request is used or too old; start again" }, 401);
		let profile: { id: string; name: string } | undefined;
		try {
			profile = await mojang.hasJoined(name, serverIdFor(nonce));
		} catch {
			return c.json({ error: "Mojang couldn't be asked; try again in a moment" }, 503);
		}
		if (!profile) return c.json({ error: "Mojang doesn't know of that sign-in" }, 401);
		const token = "myr_s_" + b64url(randomBytes(32));
		const label = shown(b?.label, 40) || "Minecraft";
		store.addSession(sha256(token), profile.id, profile.name, label, now());
		c.header("Cache-Control", "no-store");
		return c.json({ token, uuid: profile.id, name: profile.name });
	});

	app.get("/v1/auth/session", c => {
		if (!reads.tryHit(who(c), now())) return tooMany(c);
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Not signed in" }, 401);
		c.header("Cache-Control", "no-store");
		return c.json({ uuid: s.uuid, name: s.name, grants: store.grantsOf(s.uuid).filter(id => inviteListing(id)) });
	});

	app.delete("/v1/auth/session", c => {
		if (!writes.tryHit(who(c), now())) return tooMany(c);
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Not signed in" }, 401);
		store.endSession(s.id, s.uuid);
		return c.json({ ok: true });
	});

	app.get("/v1/auth/sessions", c => {
		if (!reads.tryHit(who(c), now())) return tooMany(c);
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Not signed in" }, 401);
		c.header("Cache-Control", "no-store");
		return c.json(store.sessionsOf(s.uuid, now()).map(x => ({ ...x, current: x.id === s.id, created: new Date(x.created).toISOString(), lastUsed: new Date(x.lastUsed).toISOString() })));
	});

	app.delete("/v1/auth/sessions/:id", c => {
		if (!writes.tryHit(who(c), now())) return tooMany(c);
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Not signed in" }, 401);
		return store.endSession(Number(c.req.param("id")), s.uuid) ? c.json({ ok: true }) : c.json({ error: "No such session" }, 404);
	});

	// ---- the developer's invites -----------------------------------------------------------------------------------

	app.post("/v1/library/invites", small, async c => {
		if (!writes.tryHit(who(c), now())) return tooMany(c);
		const b = await body(c);
		const q = b?.request && typeof b.request === "object" ? b.request as Record<string, unknown> : undefined;
		if (!q) return c.json({ error: "Not an invite request" }, 400);
		const req: InviteRequest = {
			id: String(q.id ?? ""), action: String(q.action ?? "") as InviteAction, api: String(q.api ?? ""), issued: Number(q.issued), nonce: String(q.nonce ?? ""),
			...(q.codeSha256 !== undefined ? { codeSha256: String(q.codeSha256) } : {}), ...(q.uses !== undefined ? { uses: Number(q.uses) } : {}),
			...(q.notAfter !== undefined ? { notAfter: Number(q.notAfter) } : {}), ...(q.label !== undefined ? { label: String(q.label) } : {}),
			...(q.invite !== undefined ? { invite: Number(q.invite) } : {}), ...(q.uuid !== undefined ? { uuid: String(q.uuid) } : {}),
			...(q.show !== undefined ? { show: Array.isArray(q.show) ? q.show.slice(0, 8).map(String) as Showable[] : [] } : {}),
			...(typeof q.listed === "boolean" ? { listed: q.listed } : {}),
			...(typeof q.dashboard === "boolean" ? { dashboard: q.dashboard } : {}),
		};
		let bytes: Buffer;
		try {
			bytes = inviteBytes(req);
		} catch (e) {
			return c.json({ error: e instanceof InvalidStatement ? e.message : "Not an invite request" }, 400);
		}
		const listing = managedListing(req.id);
		let signed;
		try {
			signed = listing ? signer(bytes, sigs(b?.signatures), listing.keys) : undefined;
		} catch {
			signed = undefined;
		}
		// One answer for "no such listing" and "not its developer's signature": nobody learns an unlisted addon exists
		// without its developer's key.
		if (!listing || !signed) return c.json({ error: "Not signed by a developer key of an invite-only listing with that id" }, 403);
		if (req.api !== apiOrigin) return c.json({ error: `That request was made for ${req.api}, not this API` }, 400);
		if (Math.abs(req.issued * 1000 - now()) > REQUEST_WINDOW) return c.json({ error: "The request's time is off; check your clock" }, 400);
		if (!store.seeRequest(req.nonce, now())) return c.json({ error: "That request was already made" }, 409);
		c.header("Cache-Control", "no-store");
		const r = act(listing, req, `key:${keyLabel(signed)}`);
		return c.json(r.body as object, r.status);
	});

	/** A short, stable label for the key that signed a request (its first characters), for the activity log. */
	function keyLabel(signed: unknown): string {
		const k = typeof signed === "string" ? signed : "";
		return k.replace(/^ed25519:/, "").slice(0, 12) || "unknown";
	}

	/**
	 * One invite action on a listing, whoever asks (a request signed with a developer key, or the dashboard): done and
	 * logged the same way. `req` has passed `inviteBytes`, so its fields are well formed.
	 */
	function act(listing: ListingRow, req: InviteRequest, actor: string): { status: 200 | 400 | 404 | 409; body: unknown } {
		const log = (detail: string) => store.logAction(listing.id, actor, req.action, detail, now());
		switch (req.action) {
			case "create": {
				if (req.notAfter! * 1000 <= now()) return { status: 400, body: { error: "That invite would already have expired" } };
				if (req.notAfter! * 1000 > now() + 5 * 365 * 24 * 60 * 60 * 1000) return { status: 400, body: { error: "An invite can last five years at most" } };
				const id = store.addInvite(listing.id, req.codeSha256!, req.uses!, req.notAfter! * 1000, req.label ?? "", now());
				if (id === undefined) return { status: 409, body: { error: "That code already exists; make another" } };
				log(`invite ${id}: ${req.uses} use${req.uses === 1 ? "" : "s"}, until ${new Date(req.notAfter! * 1000).toISOString().slice(0, 10)}${req.label ? ` (${req.label})` : ""}`);
				return { status: 200, body: { invite: id } };
			}
			case "list":
				return { status: 200, body: store.invites(listing.id).map(i => ({ ...i, expires: new Date(i.expires).toISOString(), created: new Date(i.created).toISOString() })) };
			case "revoke":
				if (!store.revokeInvite(listing.id, req.invite!)) return { status: 404, body: { error: "No such invite" } };
				log(`invite ${req.invite}`);
				return { status: 200, body: { ok: true } };
			case "revoke-all": {
				const n = store.revokeInviteAndGrants(listing.id, req.invite!);
				if (n === undefined) return { status: 404, body: { error: "No such invite" } };
				log(`invite ${req.invite} and the ${n} player${n === 1 ? "" : "s"} it let in`);
				return { status: 200, body: { ok: true, grantsRevoked: n } };
			}
			case "show":
				lib.setShows(listing.id, req.show ?? []);
				changed();
				log((req.show ?? []).length ? `shows ${(req.show ?? []).join(", ")}` : "shows nothing beyond the modules");
				return { status: 200, body: { ok: true, show: req.show ?? [] } };
			case "listed":
				lib.setListed(listing.id, req.listed!);
				changed();
				log(req.listed ? "listed" : "unlisted");
				return { status: 200, body: { ok: true, listed: req.listed } };
			case "dashboard":
				lib.setDashboard(listing.id, req.dashboard!);
				log(req.dashboard ? "dashboard on" : "dashboard off");
				return { status: 200, body: { ok: true, dashboard: req.dashboard } };
			case "grants":
				return { status: 200, body: store.grants(listing.id).map(g => ({ ...g, created: new Date(g.created).toISOString() })) };
			case "revoke-grant":
				if (!store.revokeGrant(listing.id, req.uuid!)) return { status: 404, body: { error: "No such grant" } };
				log(`player ${req.uuid}`);
				return { status: 200, body: { ok: true } };
			case "restore-grant":
				if (!store.restoreGrant(listing.id, req.uuid!)) return { status: 404, body: { error: "No such grant" } };
				log(`player ${req.uuid}`);
				return { status: 200, body: { ok: true } };
			case "log":
				return { status: 200, body: store.actions(listing.id, 200).map(a => ({ ...a, at: new Date(a.at).toISOString() })) };
		}
	}

	// ---- players: redeeming, grants, downloads ---------------------------------------------------------------------

	app.post("/v1/library/redeem", small, async c => {
		if (!sessionTries.tryHit(who(c), now())) return tooMany(c);
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Sign in with Minecraft first" }, 401);
		if (!redeemsBySession.tryHit(String(s.id), now()) || !redeemsByAddress.tryHit(who(c), now())) return tooMany(c);
		const b = await body(c);
		const code = canonicalCode(b?.code);
		// One answer for every failure: nothing says whether a code exists, expired or ran out.
		const listingId = code ? store.redeem(sha256(code), s.uuid, s.name, id => inviteListing(id) !== undefined, now()) : undefined;
		if (!listingId) return c.json({ error: "That code doesn't work" }, 404);
		return c.json({ listing: listingId, name: lib.listing(listingId)?.name ?? listingId });
	});

	app.get("/v1/library/grants", c => {
		if (!reads.tryHit(who(c), now())) return tooMany(c);
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Not signed in" }, 401);
		c.header("Cache-Control", "no-store");
		return c.json(store.grantsOf(s.uuid).filter(id => inviteListing(id)));
	});

	/**
	 * The player's private index: the unlisted invite-only addons they hold a grant on, signed for them alone. Their game
	 * reads it beside the public index, which never lists those addons.
	 */
	app.get("/v1/library/private/index.json", c => {
		if (!reads.tryHit(who(c), now())) return tooMany(c);
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Not signed in" }, 401);
		if (!privateIndex) return c.json({ error: "The Library's index isn't available right now" }, 503);
		const listings = store.grantsOf(s.uuid).map(id => inviteListing(id)).filter((l): l is ListingRow => l !== undefined && !l.listed);
		return c.body(privateIndex(s.uuid, listings), 200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "private, no-store" });
	});

	/** An invite-only listing's icon, for a player with a grant (an unlisted one has no public icon). */
	app.get("/v1/library/private/:id/icon.png", c => {
		if (!sessionTries.tryHit(who(c), now())) return tooMany(c);
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Not signed in" }, 401);
		const listing = inviteListing(c.req.param("id"));
		if (!listing || !store.hasGrant(listing.id, s.uuid)) return c.json({ error: "No access to that addon" }, 403);
		const png = lib.icon(listing.id);
		if (!png) return c.json({ error: "No icon" }, 404);
		return c.body(new Uint8Array(png), 200, { "Content-Type": "image/png", "Cache-Control": "private, no-store" });
	});

	/** An invite-only listing's details as its players see them (with the changelog, whatever everyone else is shown). */
	app.get("/v1/library/private/:id/details.json", c => {
		if (!sessionTries.tryHit(who(c), now())) return tooMany(c);
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Not signed in" }, 401);
		const listing = inviteListing(c.req.param("id"));
		if (!listing || !store.hasGrant(listing.id, s.uuid)) return c.json({ error: "No access to that addon" }, 403);
		const text = detailsText(lib, listing, true);
		if (!text) return c.json({ error: "No details" }, 404);
		return c.body(text, 200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "private, no-store" });
	});

	/** The lease key, while its certificate has at least an hour left; otherwise nothing is handed out. */
	const leaseKey = (): LeaseSigner | undefined => (lease && lease.cert.notAfter - now() / 1000 > 3600 && !revoked(lease.cert.key) ? lease : undefined);
	const noDelivery = (c: Context) => c.json({ error: "Invite-only addons can't be handed out right now; try again later" }, 503);
	/** A stored value opened with the storage key, or undefined when it doesn't open (moved, damaged, another key). */
	const unstore = (sealed: Buffer, aad: string): Buffer | undefined => {
		try {
			return vault!.open(sealed, aad);
		} catch {
			return undefined;
		}
	};
	/** The release a request's path names, if this player may have it: the listing live, a grant held, the version current. */
	const releaseFor = (c: Context, s: Session) => {
		const listing = inviteListing(c.req.param("id") ?? "");
		if (!listing) {
			// Paused (an App removed, a repository moved): not a revoke, so a player with a grant is told to wait, and
			// their game keeps its lease in date meanwhile rather than dropping it.
			const paused = managedListing(c.req.param("id") ?? "");
			if (paused && store.hasGrant(paused.id, s.uuid)) return c.json({ error: "That addon isn't available right now; try again later" }, 503);
			return c.json({ error: "No access to that addon" }, 403);
		}
		if (!store.hasGrant(listing.id, s.uuid)) return c.json({ error: "No access to that addon" }, 403);
		const v = lib.version(listing.id, c.req.param("version") ?? "");
		const yanked = v && lib.yanks(listing.id).some(y => y.version === v.version && y.sha256 === v.sha256);
		if (!v || yanked) return c.json({ error: "No such release" }, 404);
		return { listing, v, delivery: { id: listing.id, version: v.version, sha256: v.sha256, uuid: s.uuid } };
	};

	/** The plain jar was served here until leases; nothing is now, so a jar is never one request away. */
	app.get("/v1/library/private/:id/:version", c => {
		if (!sessionTries.tryHit(who(c), now())) return tooMany(c);
		return c.json({ error: "Update Myriad to install this addon" }, 410);
	});

	/** A release's jar, sealed for the player asking. It opens only with a lease (below). */
	app.get("/v1/library/private/:id/:version/sealed", c => {
		// Hono answers HEAD with the GET route: that would count a download and seal the jar for nothing.
		if (c.req.method !== "GET") return c.json({ error: "Not found" }, 404);
		if (!sessionTries.tryHit(who(c), now())) return tooMany(c);
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Not signed in" }, 401);
		// Per player, not per session: signing in again doesn't buy more.
		if (!downloads.tryHit(s.uuid, now())) return tooMany(c);
		if (!leaseKey() || !vault) return noDelivery(c);
		const r = releaseFor(c, s);
		if (r instanceof Response) return r;
		const { listing, v } = r;
		if (store.downloadsSince(listing.id, s.uuid, v.version, now() - DAY) >= 10) return tooMany(c);
		// The maintainer uploads it with the signed version; until then there's nothing to hand out.
		const stored = lib.jar(listing.id, v.version);
		if (!stored) return c.json({ error: "That release isn't ready yet; try again later" }, 503);
		const jar = unstore(stored.data, jarAad(listing.id, v.version, v.sha256));
		if (!jar) return noDelivery(c);
		// Exactly the jar the listing key signed, or nothing (the game checks it again once it's open).
		if (jar.length !== v.size || stored.sha256 !== v.sha256 || sha256(jar) !== v.sha256) return c.json({ error: "Its release isn't the jar the Library lists" }, 502);
		const aad = contentKeyAad(listing.id, v.version, s.uuid);
		const fresh = () => vault.seal(newContentKey(), aad);
		let contentKey = unstore(store.deliveryKey(listing.id, v.version, s.uuid, fresh, now()), aad);
		if (!contentKey) {
			// A key that no longer opens (lost with an old storage key): the player has access, so they get a new one.
			lib.dropContentKey(listing.id, v.version, s.uuid);
			contentKey = unstore(store.deliveryKey(listing.id, v.version, s.uuid, fresh, now()), aad);
			if (!contentKey) return noDelivery(c);
		}
		const sealed = sealJar(jar, contentKey, r.delivery);
		store.noteDownload(listing.id, s.uuid, v.version, now());
		return c.body(new Uint8Array(sealed), 200, { "Content-Type": "application/octet-stream", "Cache-Control": "no-store", "Content-Length": String(sealed.length) });
	});

	/**
	 * A lease on a release the player has downloaded: a week in which its sealed jar opens, with the session asking.
	 * Asked for again whenever the game starts; refused from the moment the grant is gone.
	 */
	app.post("/v1/library/private/:id/:version/lease", c => {
		if (!sessionTries.tryHit(who(c), now())) return tooMany(c);
		const token = tokenOf(c);
		const s = sessionOf(c);
		if (!token || !s) return c.json({ error: "Not signed in" }, 401);
		if (!leases.tryHit(s.uuid, now())) return tooMany(c);
		const by = leaseKey();
		if (!by || !vault) return noDelivery(c);
		const r = releaseFor(c, s);
		if (r instanceof Response) return r;
		const held = store.heldDeliveryKey(r.listing.id, r.v.version, s.uuid);
		if (!held) return c.json({ error: "Download that release first" }, 409);
		const contentKey = unstore(held, contentKeyAad(r.listing.id, r.v.version, s.uuid));
		if (!contentKey) {
			// Lost with an old storage key: the copy the player holds can't be opened again, so they download afresh.
			lib.dropContentKey(r.listing.id, r.v.version, s.uuid);
			return c.json({ error: "Download that release first" }, 409);
		}
		c.header("Cache-Control", "no-store");
		return c.json(issueLease(by, r.delivery, r.v.size, contentKey, token, Math.floor(now() / 1000)));
	});

	return {
		sweep: () => {
			for (const r of [linking, reads, writes, redeemsBySession, redeemsByAddress, downloads, leases, sessionTries]) r.sweep(now());
			store.forgetOld(now());
		},
		act,
	};
}
