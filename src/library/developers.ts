/*
 * The developer dashboard's side of the API: developers sign in with GitHub (an OAuth app with no repository access)
 * and manage their invite-only listings' codes, players and visibility from the website, the same actions as the signed
 * `libraryInvite` requests, done by the same code and logged the same way.
 *
 * Rules (each one fails closed):
 * - GitHub two-factor authentication on: GitHub says so in the signed-in user's own profile, or nobody signs in.
 * - A listing is managed by the GitHub account that owns its repository, or an admin of the organisation that does
 *   (checked against GitHub at most ten minutes ago), and only while its developer leaves the dashboard on: a signed
 *   `dashboard` request with their key turns it off, and only the key turns it back on.
 * - Making codes needs a sign-in in the last hour.
 * - The session is an httpOnly, Secure, SameSite=Lax `__Host-` cookie, hashed at rest, good for 12 hours. Every change
 *   also needs the session's CSRF token in a header and the dashboard's own Origin; credentialed CORS answers that
 *   origin alone.
 * - The GitHub token (for the organisation check) is kept only under the storage key; without one, nobody signs in.
 * - Codes are made in the browser, as the developer's tool makes them: only their hash ever reaches the API.
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { Context, Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { DatabaseSync } from "node:sqlite";
import { RateLimit } from "../rateLimit.ts";
import type { AccountRoutes } from "./accounts.ts";
import { InvalidStatement, type InviteAction, type InviteRequest, inviteBytes, type Showable } from "./statements.ts";
import type { LibraryStore, ListingRow } from "./store.ts";
import type { Vault } from "./vault.ts";

const MINUTE = 60_000, HOUR = 60 * MINUTE;
/** A dashboard session lasts this long, however it's used. */
const SESSION_LIFE = 12 * HOUR;
/** Making codes needs a sign-in this recent. */
const RECENT = HOUR;
/** A sign-in's state lasts this long, for the trip to GitHub and back. */
const STATE_LIFE = 10 * MINUTE;
/** How long an organisation role from GitHub counts before it's asked again. */
const ORGS_LIFE = 10 * MINUTE;
const SESSION_COOKIE = "__Host-myr_dev", STATE_COOKIE = "__Host-myr_dev_state";
const TOKEN = /^myr_d_[A-Za-z0-9_-]{43}$/;
const LOGIN = /^[A-Za-z0-9-]{1,39}$/;
/** What the dashboard may do: everything a signed request may, except switching the dashboard itself. */
const DASHBOARD_ACTIONS: InviteAction[] = ["create", "list", "revoke", "revoke-all", "grants", "revoke-grant", "restore-grant", "show", "listed", "log"];

const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");
const b64url = (b: Buffer) => b.toString("base64url");

/** GitHub's side of a sign-in. */
export interface GitHubOAuth {
	/** Where to send the developer to sign in, coming back to `callback` with `state`. */
	authorizeUrl(state: string, callback: string): string;
	/** The access token for a code GitHub gave back, or undefined. */
	exchange(code: string, callback: string): Promise<string | undefined>;
	/** Who the token is: id, login, and whether two-factor authentication is on (undefined when GitHub doesn't say). */
	user(token: string): Promise<{ id: number; login: string; twoFactor: boolean | undefined } | undefined>;
	/** The ids of the organisations the token's user is an active admin of. */
	adminOrgs(token: string): Promise<number[]>;
}

export function realGitHubOAuth(clientId: string, clientSecret: string): GitHubOAuth {
	const api = async (token: string, path: string) => {
		const res = await fetch(`https://api.github.com${path}`, {
			redirect: "error", signal: AbortSignal.timeout(10_000),
			headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "User-Agent": "myriad-api", "X-GitHub-Api-Version": "2022-11-28" },
		});
		if (!res.ok) throw new Error(`GitHub: HTTP ${res.status}`);
		return res.json() as Promise<unknown>;
	};
	return {
		authorizeUrl(state, callback) {
			const q = new URLSearchParams({ client_id: clientId, redirect_uri: callback, scope: "read:user read:org", state, allow_signup: "false" });
			return `https://github.com/login/oauth/authorize?${q}`;
		},
		async exchange(code, callback) {
			const res = await fetch("https://github.com/login/oauth/access_token", {
				method: "POST", redirect: "error", signal: AbortSignal.timeout(10_000),
				headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": "myriad-api" },
				body: JSON.stringify({ client_id: clientId, client_secret: clientSecret, code, redirect_uri: callback }),
			});
			if (!res.ok) return undefined;
			const t = (await res.json() as { access_token?: unknown }).access_token;
			return typeof t === "string" && t.length > 10 && t.length < 512 ? t : undefined;
		},
		async user(token) {
			const u = await api(token, "/user") as { id?: unknown; login?: unknown; two_factor_authentication?: unknown };
			if (!Number.isSafeInteger(u.id) || typeof u.login !== "string") return undefined;
			return { id: u.id as number, login: u.login, twoFactor: typeof u.two_factor_authentication === "boolean" ? u.two_factor_authentication : undefined };
		},
		async adminOrgs(token) {
			const list = await api(token, "/user/memberships/orgs?state=active&per_page=100");
			if (!Array.isArray(list)) return [];
			return list.filter((m: any) => m?.role === "admin" && m?.state === "active" && Number.isSafeInteger(m?.organization?.id)).map((m: any) => m.organization.id as number);
		},
	};
}

interface DevSession {
	id: number;
	githubId: number;
	login: string;
	csrf: string;
	signedIn: number;
	expires: number;
	orgs: number[];
	orgsChecked: number;
	githubToken: Buffer;
	tokenHash: string;
}

class DevStore {
	private readonly db: DatabaseSync;

	constructor(db: DatabaseSync) {
		this.db = db;
	}

	addState(stateHash: string, now: number): void {
		this.db.prepare("INSERT INTO dev_oauth_states (state_hash, created) VALUES (?, ?)").run(stateHash, now);
	}

	/** Uses a state up: true once, if it was made and is still fresh. */
	takeState(stateHash: string, now: number): boolean {
		const r = this.db.prepare("DELETE FROM dev_oauth_states WHERE state_hash = ? RETURNING created").get(stateHash) as { created: number } | undefined;
		return r !== undefined && now - Number(r.created) < STATE_LIFE;
	}

	addSession(s: Omit<DevSession, "id">): void {
		this.db.prepare(`INSERT INTO dev_sessions (token_hash, github_id, login, github_token, csrf, signed_in, expires, orgs, orgs_checked)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(s.tokenHash, s.githubId, s.login, s.githubToken, s.csrf, s.signedIn, s.expires, JSON.stringify(s.orgs), s.orgsChecked);
	}

	session(tokenHash: string, now: number): DevSession | undefined {
		const r = this.db.prepare("SELECT * FROM dev_sessions WHERE token_hash = ? AND expires > ?").get(tokenHash, now) as Record<string, unknown> | undefined;
		if (!r) return undefined;
		let orgs: number[] = [];
		try {
			const o = JSON.parse(String(r.orgs));
			if (Array.isArray(o)) orgs = o.filter(Number.isSafeInteger);
		} catch {
			// No roles, then.
		}
		return {
			id: Number(r.id), githubId: Number(r.github_id), login: String(r.login), csrf: String(r.csrf), signedIn: Number(r.signed_in),
			expires: Number(r.expires), orgs, orgsChecked: Number(r.orgs_checked), githubToken: Buffer.from(r.github_token as Uint8Array), tokenHash: String(r.token_hash),
		};
	}

	setOrgs(id: number, orgs: number[], now: number): void {
		this.db.prepare("UPDATE dev_sessions SET orgs = ?, orgs_checked = ? WHERE id = ?").run(JSON.stringify(orgs), now, id);
	}

	endSession(id: number): void {
		this.db.prepare("DELETE FROM dev_sessions WHERE id = ?").run(id);
	}

	sweep(now: number): void {
		this.db.prepare("DELETE FROM dev_sessions WHERE expires <= ?").run(now);
		this.db.prepare("DELETE FROM dev_oauth_states WHERE created <= ?").run(now - STATE_LIFE);
	}

	counts(listingId: string): { invites: number; grants: number } {
		const i = this.db.prepare("SELECT COUNT(*) AS n FROM library_invites WHERE listing_id = ? AND revoked = 0").get(listingId) as { n: number };
		const g = this.db.prepare("SELECT COUNT(*) AS n FROM library_grants WHERE listing_id = ? AND revoked = 0").get(listingId) as { n: number };
		return { invites: Number(i.n), grants: Number(g.n) };
	}
}

export interface DeveloperDeps {
	app: Hono;
	db: DatabaseSync;
	lib: LibraryStore;
	now: () => number;
	who: (c: Context) => string;
	/** This API's origin, for GitHub's callback. */
	apiOrigin: string;
	/** The website the dashboard is on: the only origin that may use these routes with the session. */
	dashboardOrigin: string;
	oauth?: GitHubOAuth;
	vault?: Vault;
	accounts: AccountRoutes;
}

export function developerRoutes({ app, db, lib, now, who, apiOrigin, dashboardOrigin, oauth, vault, accounts }: DeveloperDeps): { sweep: () => void } {
	const store = new DevStore(db);
	const starts = new RateLimit(20, 10 * MINUTE);
	const reads = new RateLimit(120, MINUTE);
	const writes = new RateLimit(30, MINUTE);
	const callback = `${apiOrigin}/v1/dev/auth/github/callback`;
	const dashboard = (error?: string) => `${dashboardOrigin}/dashboard/${error ? `?error=${encodeURIComponent(error)}` : ""}`;
	const tokenAad = (tokenHash: string) => `myriad-library-storage:1\ndev-github-token\n${tokenHash}\n`;
	const small = bodyLimit({ maxSize: 8 * 1024, onError: c => c.json({ error: "Too big" }, 413) });
	const cookie = { httpOnly: true, secure: true, sameSite: "Lax", path: "/" } as const;

	const sessionOf = (c: Context): DevSession | undefined => {
		const t = getCookie(c, SESSION_COOKIE);
		return t && TOKEN.test(t) ? store.session(sha256(t), now()) : undefined;
	};

	/** A change from the dashboard: its own origin, and the session's CSRF token. */
	const allowedChange = (c: Context, s: DevSession): boolean => {
		if (c.req.header("origin") !== dashboardOrigin) return false;
		const given = Buffer.from(c.req.header("x-myriad-csrf") ?? "", "utf8"), want = Buffer.from(s.csrf, "utf8");
		return given.length === want.length && timingSafeEqual(given, want);
	};

	/** The organisations the developer is an admin of, asked of GitHub again when the answer is ten minutes old. */
	const orgsOf = async (s: DevSession): Promise<number[]> => {
		if (now() - s.orgsChecked < ORGS_LIFE) return s.orgs;
		let orgs: number[] = [];
		try {
			const token = vault!.open(s.githubToken, tokenAad(s.tokenHash)).toString("utf8");
			orgs = await oauth!.adminOrgs(token);
		} catch {
			orgs = []; // GitHub unreachable, or the token gone: no organisation counts until it can be asked
		}
		store.setOrgs(s.id, orgs, now());
		// This request's copy too: otherwise every listing it checks asks GitHub again.
		s.orgs = orgs;
		s.orgsChecked = now();
		return orgs;
	};

	/** Whether the developer may manage `l`: its repository's owner (still owning it), or an admin of that organisation. */
	const mayManage = async (s: DevSession, l: ListingRow): Promise<boolean> => {
		if (l.access !== "invite") return false;
		const repo = lib.repo(l.repoId);
		if (!repo || repo.removed || repo.ownerId !== l.ownerId) return false; // moved: the maintainer checks it first
		return l.ownerId === s.githubId || (await orgsOf(s)).includes(l.ownerId);
	};

	app.get("/v1/dev/auth/github", c => {
		if (!starts.tryHit(who(c), now())) return c.redirect(dashboard("busy"), 302);
		if (!oauth || !vault) return c.redirect(dashboard("unavailable"), 302);
		const state = b64url(randomBytes(32));
		store.addState(sha256(state), now());
		setCookie(c, STATE_COOKIE, state, { ...cookie, maxAge: STATE_LIFE / 1000 });
		return c.redirect(oauth.authorizeUrl(state, callback), 302);
	});

	app.get("/v1/dev/auth/github/callback", async c => {
		if (!starts.tryHit(who(c), now())) return c.redirect(dashboard("busy"), 302);
		if (!oauth || !vault) return c.redirect(dashboard("unavailable"), 302);
		const state = c.req.query("state") ?? "", code = c.req.query("code") ?? "";
		const mine = getCookie(c, STATE_COOKIE) ?? "";
		deleteCookie(c, STATE_COOKIE, { path: "/", secure: true });
		// The state must be this browser's (its cookie) and one this API made, once: no one else's sign-in lands here.
		// Only the shape this API makes (43 base64url characters), so the byte lengths match before the constant-time compare.
		const STATE = /^[A-Za-z0-9_-]{43}$/;
		const sameBrowser = STATE.test(state) && STATE.test(mine) && timingSafeEqual(Buffer.from(state), Buffer.from(mine));
		if (!sameBrowser || !store.takeState(sha256(state), now()) || !/^[A-Za-z0-9_-]{1,100}$/.test(code)) return c.redirect(dashboard("expired"), 302);
		let token: string | undefined, user: Awaited<ReturnType<GitHubOAuth["user"]>>;
		try {
			token = await oauth.exchange(code, callback);
			user = token ? await oauth.user(token) : undefined;
		} catch {
			return c.redirect(dashboard("github"), 302);
		}
		if (!token || !user || !LOGIN.test(user.login)) return c.redirect(dashboard("github"), 302);
		if (user.twoFactor !== true) return c.redirect(dashboard("2fa"), 302);
		let orgs: number[] = [];
		try {
			orgs = await oauth.adminOrgs(token);
		} catch {
			// None until GitHub can be asked again.
		}
		const session = `myr_d_${b64url(randomBytes(32))}`, tokenHash = sha256(session);
		store.addSession({
			tokenHash, githubId: user.id, login: user.login, githubToken: vault.seal(Buffer.from(token, "utf8"), tokenAad(tokenHash)),
			csrf: b64url(randomBytes(24)), signedIn: now(), expires: now() + SESSION_LIFE, orgs, orgsChecked: now(),
		});
		setCookie(c, SESSION_COOKIE, session, { ...cookie, maxAge: SESSION_LIFE / 1000 });
		return c.redirect(dashboard(), 302);
	});

	app.get("/v1/dev/session", c => {
		if (!reads.tryHit(who(c), now())) return c.json({ error: "Too many requests; try again later" }, 429);
		const s = sessionOf(c);
		c.header("Cache-Control", "no-store");
		if (!s) return c.json({ error: "Not signed in" }, 401);
		return c.json({ login: s.login, csrf: s.csrf, recent: now() - s.signedIn < RECENT, expires: new Date(s.expires).toISOString() });
	});

	app.post("/v1/dev/signout", c => {
		const s = sessionOf(c);
		if (s && allowedChange(c, s)) store.endSession(s.id);
		else if (s) return c.json({ error: "Not from the dashboard" }, 403);
		deleteCookie(c, SESSION_COOKIE, { path: "/", secure: true });
		return c.json({ ok: true });
	});

	/** The invite-only listings the developer may manage, with what the dashboard shows of each. */
	app.get("/v1/dev/listings", async c => {
		if (!reads.tryHit(who(c), now())) return c.json({ error: "Too many requests; try again later" }, 429);
		const s = sessionOf(c);
		c.header("Cache-Control", "no-store");
		if (!s) return c.json({ error: "Not signed in" }, 401);
		const out = [];
		for (const l of lib.listings()) {
			if (!(await mayManage(s, l))) continue;
			const latest = lib.versions(l.id, 1)[0];
			out.push({
				id: l.id, name: l.name, listed: l.listed, show: l.shows, dashboard: l.dashboard, paused: l.paused,
				latest: latest ? latest.version : null, ...store.counts(l.id),
			});
		}
		return c.json(out);
	});

	/** One action on a listing, as `libraryInvite` would do it with the developer's key. */
	app.post("/v1/dev/listings/:id/actions", small, async c => {
		const s = sessionOf(c);
		if (!s) return c.json({ error: "Not signed in" }, 401);
		if (!writes.tryHit(String(s.id), now())) return c.json({ error: "Too many requests; try again later" }, 429);
		if (!allowedChange(c, s)) return c.json({ error: "Not from the dashboard" }, 403);
		c.header("Cache-Control", "no-store");
		const listing = lib.listing(c.req.param("id"));
		if (!listing || !(await mayManage(s, listing))) return c.json({ error: "No invite-only listing of yours with that id" }, 404);
		if (!listing.dashboard) return c.json({ error: "This addon's developer turned the dashboard off for it; use the signing key (libraryInvite)" }, 403);
		let b: Record<string, unknown>;
		try {
			b = await c.req.json();
		} catch {
			return c.json({ error: "Send JSON" }, 400);
		}
		const action = String(b?.action ?? "") as InviteAction;
		if (!DASHBOARD_ACTIONS.includes(action)) return c.json({ error: "Not something the dashboard does" }, 400);
		const req: InviteRequest = {
			id: listing.id, action, api: apiOrigin, issued: Math.floor(now() / 1000), nonce: b64url(randomBytes(18)),
			...(b.codeSha256 !== undefined ? { codeSha256: String(b.codeSha256) } : {}), ...(b.uses !== undefined ? { uses: Number(b.uses) } : {}),
			...(b.notAfter !== undefined ? { notAfter: Number(b.notAfter) } : {}), ...(b.label !== undefined ? { label: String(b.label) } : {}),
			...(b.invite !== undefined ? { invite: Number(b.invite) } : {}), ...(b.uuid !== undefined ? { uuid: String(b.uuid) } : {}),
			...(b.show !== undefined ? { show: Array.isArray(b.show) ? b.show.slice(0, 8).map(String) as Showable[] : [] } : {}),
			...(typeof b.listed === "boolean" ? { listed: b.listed } : {}),
		};
		try {
			inviteBytes(req); // the same checks as a signed request's fields
		} catch (e) {
			return c.json({ error: e instanceof InvalidStatement ? e.message : "Not a valid request" }, 400);
		}
		if (action === "create" && now() - s.signedIn >= RECENT) return c.json({ error: "Sign in with GitHub again to make codes", reauth: true }, 403);
		const r = accounts.act(listing, req, `github:${s.login}`);
		return c.json(r.body as object, r.status);
	});

	return {
		sweep: () => {
			for (const r of [starts, reads, writes]) r.sweep(now());
			store.sweep(now());
		},
	};
}
