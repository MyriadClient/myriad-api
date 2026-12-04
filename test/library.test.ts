import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { createApp } from "../src/app.ts";
import type { Config } from "../src/config.ts";
import { Store } from "../src/db.ts";
import type { LibraryConfig } from "../src/library/config.ts";
import type { CheckRun, GitHub } from "../src/library/github.ts";
import { createLibrary } from "../src/library/library.ts";
import { canonicalCode, type Mojang, serverIdFor } from "../src/library/accounts.ts";
import {
	acceptedBytes, inviteBytes, type InviteRequest, keyCertBytes, type Lease, leaseBytes, leaseCertBytes, listingBytes, privateKey, privateSnapshotBytes, releaseBytes, revocationsBytes, sha256Hex, type Sig, signer, signWith, snapshotBytes,
	verify, versionBytes, yankBytes, type Listing,
} from "../src/library/statements.ts";
import { LEASE_LIFE, openSealed, unwrapLease } from "../src/library/delivery.ts";
import type { GitHubOAuth } from "../src/library/developers.ts";
import { hashKey } from "../src/codes.ts";
import { jarAad, vaultFrom } from "../src/library/vault.ts";
import { migrate, SCHEMA_VERSION } from "../src/migrate.ts";

const key = (n: number) => privateKey(`ed25519-private:${Buffer.alloc(32, n).toString("base64url")}`);
const ROOT = key(1), LISTING = key(2), VERSION = key(3), INDEX = key(4), DEV = key(5), OTHER = key(7), LEASE = key(8);
const LEASE_KEY = `ed25519-private:${Buffer.alloc(32, 8).toString("base64url")}`;
/** The lease key's certificate, as the API is configured with it. */
const STORAGE = "5a".repeat(32), STORAGE_2 = "c3".repeat(32);
const leaseCert = (notAfter = 1_900_000_000, by = ROOT) => JSON.stringify({ notAfter, signatures: [signWith(by, leaseCertBytes(LEASE.publicText, notAfter))] });
const ADMIN = "admin-token-aaaaaaaaaaaaaaaaaaaa", OPEN = "open-builder-token-aaaaaaaaaaaaa", CLOSED = "closed-builder-token-aaaaaaaaaaa";
const SECRET = "webhook-secret";
const MYRIAD_OWNER = 999;
const COMMIT = "c".repeat(40), BUILD = "b".repeat(64);

const base: Config = {
	port: 0, dbPath: ":memory:", siteUrl: "https://myriadclient.dev", maxShareBytes: 65536, uploadsPerHour: 100, uploadsPerDay: 100,
	globalUploadsPerHour: 1000, readsPerMinute: 1000, missesPerMinute: 1000, deletesPerHour: 100, trustedProxies: 1,
};

class FakeGitHub implements GitHub {
	/** Builds started, by builder repository and submission. */
	dispatched: { repo: string; submission: number }[] = [];
	/** Runs of the private builder's checks workflow started. */
	checkRuns = 0;
	async dispatch(repo: string, workflow: string, inputs: Record<string, string>) {
		if (workflow === "build.yml") this.dispatched.push({ repo, submission: Number(inputs.submission) });
		else if (workflow === "checks.yml" && repo === "MyriadClient/myriad-builder-private") this.checkRuns++;
		else throw new Error(`unexpected dispatch ${repo} ${workflow}`);
	}
}

/** Mojang, as tests want it: who has "joined" which server id. */
class FakeMojang implements Mojang {
	joined = new Map<string, { id: string; name: string }>();
	down = false;
	async hasJoined(name: string, serverId: string) {
		if (this.down) throw new Error("down");
		const p = this.joined.get(serverId);
		return p && p.name.toLowerCase() === name.toLowerCase() ? p : undefined;
	}
}

/** GitHub, as tests want it: who each code signs in, and which organisations they're an admin of. */
class FakeOAuth implements GitHubOAuth {
	users = new Map<string, { id: number; login: string; twoFactor: boolean | undefined; orgs: number[] }>();
	authorizeUrl(state: string, callback: string) {
		return `https://github.example/authorize?state=${state}&cb=${encodeURIComponent(callback)}`;
	}
	async exchange(code: string) {
		return this.users.has(code) ? `gho_token_for_${code}` : undefined;
	}
	async user(token: string) {
		const u = this.users.get(token.replace("gho_token_for_", ""));
		return u && { id: u.id, login: u.login, twoFactor: u.twoFactor };
	}
	async adminOrgs(token: string) {
		return this.users.get(token.replace("gho_token_for_", ""))?.orgs ?? [];
	}
}

function setup(over: Partial<LibraryConfig> = {}, store = new Store(":memory:")) {
	let clock = 1_800_000_000_000;
	const now = () => clock;
	const github = new FakeGitHub();
	const config: LibraryConfig = {
		indexKey: `ed25519-private:${Buffer.alloc(32, 4).toString("base64url")}`, leaseKey: LEASE_KEY, leaseCert: leaseCert(), storageKey: STORAGE,
		adminTokenSha256: hashKey(ADMIN), builderOpenTokenSha256: hashKey(OPEN), builderClosedTokenSha256: hashKey(CLOSED),
		webhookSecret: SECRET, builderOpenRepo: "MyriadClient/myriad-builder", builderClosedRepo: "MyriadClient/myriad-builder-private",
		myriadOwnerId: MYRIAD_OWNER, deployHook: undefined, rootKeys: [ROOT.publicText], submissionsPerDay: 20, ...over,
	};
	const mojang = new FakeMojang();
	const oauth = new FakeOAuth();
	const library = createLibrary(store.db, config, github, 1, now, mojang, oauth);
	const app = behindProxy(createApp(store, base, now, library));
	return { app, library: Object.assign(library, { config }), github, store, mojang, oauth, advance: (ms: number) => { clock += ms; }, now };
}

type App = ReturnType<typeof setup>["app"];
let ip = 0;
const req = (app: App, method: string, path: string, body?: unknown, token?: string, headers: Record<string, string> = {}) =>
	app.request(path, {
		method,
		headers: { "x-forwarded-for": `10.0.${Math.floor(ip / 250)}.${(ip++ % 250) + 1}`, ...(body !== undefined ? { "content-type": "application/json" } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
		body: body === undefined ? undefined : JSON.stringify(body),
	});

function cert(k: ReturnType<typeof key>, role: "listing" | "version" | "index", signer_ = ROOT) {
	const c = { key: k.publicText, role, notAfter: role === "index" ? 1_900_000_000 : 0 };
	return { kind: "cert", doc: { ...c, signatures: [signWith(signer_, keyCertBytes(c))] } };
}

function listingDoc(l: Partial<Listing> = {}, by = LISTING) {
	const full: Listing = { id: "good-addon", revision: 1, repoId: 100, ownerId: 200, source: "open", downloadRepoId: 0, build: BUILD, provides: [], keys: [DEV.publicText], ...l };
	return { kind: "listing", doc: { ...full, signatures: [signWith(by, listingBytes(full))], info: { name: "Good\u0000 Addon‮", description: "Nice.", author: "dev", repo: "dev/good-addon" } } };
}

function versionDoc(version: string, sha = sha256Hex(version), by = VERSION, dev = DEV, id = "good-addon") {
	const v = { id, version, size: 1000, sha256: sha, commit: COMMIT };
	return {
		...v, url: `https://github.com/dev/${id}/releases/download/v${version}/${id}-${version}.jar`, minecraft: "~26.3",
		signatures: [signWith(by, versionBytes(v))], developer: [signWith(dev, releaseBytes(v))],
	};
}

async function ready(app: App) {
	// The listed repository, known from the App's installation, owned by the listing's owner.
	const repos = [{ id: 100, full_name: "dev/good-addon" }, { id: 101, full_name: "dev/closed-addon", private: true }, { id: 102, full_name: "dev/closed-addon-releases" }];
	assert.equal((await hook(app, "installation", installation(repos))).status, 202);
	for (const c of [cert(LISTING, "listing"), cert(VERSION, "version"), cert(INDEX, "index")]) assert.equal((await req(app, "POST", "/v1/library/approvals", c, ADMIN)).status, 200);
}

function hook(app: App, event: string, payload: unknown, guid = crypto.randomUUID(), secret = SECRET) {
	const body = JSON.stringify(payload);
	return app.request("/v1/github/webhook", {
		method: "POST",
		headers: {
			"content-type": "application/json", "x-github-event": event, "x-github-delivery": guid,
			"x-hub-signature-256": `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`,
		},
		body,
	});
}

/** The check runs waiting for the private builder to post. */
async function pendingChecks(app: App) {
	const res = await req(app, "GET", "/v1/library/checks", undefined, CLOSED);
	assert.equal(res.status, 200);
	return await res.json() as { submission: number; seq: number; repo: { id: number; fullName: string }; tag: string; checkRunId: number | null; run: { status: string; output: { title: string } } }[];
}

/** The maintainer's review tool uploading an invite-only release's jar. */
const putJar = (app: App, id: string, version: string, jar: Buffer, token = ADMIN) =>
	app.request(`/v1/library/jars/${id}/${version}`, { method: "PUT", headers: { authorization: `Bearer ${token}`, "content-type": "application/octet-stream", "x-forwarded-for": "10.9.0.1" }, body: jar });

const installation = (repos: { id: number; full_name: string; private?: boolean }[], owner = 200) => ({
	action: "created", installation: { id: 5, account: { id: owner, login: "dev" } }, repositories: repos,
});
const released = (repoId: number, full: string, tag: string, priv = false) => ({
	action: "published", installation: { id: 5 }, repository: { id: repoId, full_name: full, private: priv, owner: { id: 200 } },
	release: { tag_name: tag, draft: false, prerelease: false, assets: [{ browser_download_url: `https://github.com/${full}/releases/download/${tag}/x-1.0.0.jar` }] },
});

async function index(app: App) {
	const res = await req(app, "GET", "/v1/index.json");
	assert.equal(res.status, 200);
	const w = await res.json() as { body: string; signatures: { key: string; sig: string }[] };
	const body = JSON.parse(w.body);
	// The snapshot verifies with the index key, over exactly this body.
	assert.ok(signer(snapshotBytes({ issued: body.issued, expires: body.expires, bodySha256: sha256Hex(Buffer.from(w.body, "utf8")) }), w.signatures, [INDEX.publicText]));
	return { body, etag: res.headers.get("etag")! };
}

test("a database from before migrations keeps its shares", () => {
	const db = new DatabaseSync(":memory:");
	db.exec("CREATE TABLE shares (code TEXT PRIMARY KEY, document TEXT NOT NULL, delete_hash TEXT NOT NULL, created_at INTEGER NOT NULL, views INTEGER NOT NULL DEFAULT 0)");
	db.exec("INSERT INTO shares (code, document, delete_hash, created_at) VALUES ('myriad_abcdef', '{}', 'x', 1)");
	migrate(db);
	assert.equal((db.prepare("SELECT COUNT(*) AS n FROM shares").get() as { n: number }).n, 1);
	assert.equal((db.prepare("PRAGMA user_version").get() as { user_version: number }).user_version, SCHEMA_VERSION);
	migrate(db); // again: nothing to do
	db.exec("PRAGMA user_version = 99");
	assert.throws(() => migrate(db));
});

test("the index is signed, cached with an ETag, and answers 304", async () => {
	const { app } = setup();
	await ready(app);
	assert.equal((await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN)).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/approvals", { kind: "version", doc: versionDoc("1.0.0", undefined, LISTING) }, ADMIN)).status, 200);
	const { body, etag } = await index(app);
	assert.equal(body.addons.length, 1);
	assert.equal(body.addons[0].info.name, "Good Addon");
	assert.equal(body.addons[0].versions[0].version, "1.0.0");
	assert.equal((await req(app, "GET", "/v1/index.json", undefined, undefined, { "if-none-match": etag })).status, 304);
	assert.equal((await req(app, "GET", "/v1/index.json", undefined, undefined, { "if-none-match": `W/${etag}` })).status, 304);
	const list = await (await req(app, "GET", "/v1/library/addons")).json() as { id: string; badge: string }[];
	assert.deepEqual(list.map(a => [a.id, a.badge]), [["good-addon", "verified"]]);
});

test("index issue times always move forward", async () => {
	const { app } = setup();
	await ready(app);
	const a = (await index(app)).body.issued;
	assert.equal((await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN)).status, 200);
	assert.ok((await index(app)).body.issued > a);
});

test("a storm of changes can't push the index ahead of the clock", async () => {
	const { app, now } = setup();
	await ready(app);
	await hook(app, "installation", installation([{ id: 300, full_name: "dev/x" }]));
	for (let i = 0; i < 150; i++) {
		const r = { id: 100, full_name: `dev/good-addon-${i}`, owner: { id: 200 } };
		await hook(app, "repository", { action: "renamed", installation: { id: 5 }, repository: r });
	}
	assert.equal((await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN)).status, 200);
	for (let i = 0; i < 150; i++) {
		await hook(app, "repository", { action: "renamed", installation: { id: 5 }, repository: { id: 100, full_name: `dev/good-addon-${i}`, owner: { id: 200 } } });
	}
	assert.ok((await index(app)).body.issued <= Math.floor(now() / 1000) + 60);
});

test("no index before the Library is set up", async () => {
	const { app } = setup({ indexKey: undefined });
	assert.equal((await req(app, "GET", "/v1/index.json")).status, 503);
	assert.equal((await req(app, "GET", "/v1/library/addons")).status, 404, "the website reads this as not open yet");
});

test("approvals need the admin token and the right signatures", async () => {
	const { app } = setup();
	assert.equal((await req(app, "POST", "/v1/library/approvals", cert(LISTING, "listing"))).status, 403);
	assert.equal((await req(app, "POST", "/v1/library/approvals", cert(LISTING, "listing"), OPEN)).status, 403);
	assert.equal((await req(app, "POST", "/v1/library/approvals", cert(LISTING, "listing", OTHER), ADMIN)).status, 422);
	await ready(app);
	assert.equal((await req(app, "POST", "/v1/library/approvals", listingDoc({}, VERSION), ADMIN)).status, 422, "a version key can't list");
	assert.equal((await req(app, "POST", "/v1/library/approvals", listingDoc({}, INDEX), ADMIN)).status, 422, "nor can the index key");
	assert.equal((await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN)).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN)).status, 422, "not a newer revision");
	assert.equal((await req(app, "POST", "/v1/library/approvals", listingDoc({ id: "myriad-evil" }), ADMIN)).status, 422, "reserved id");
	assert.equal((await req(app, "POST", "/v1/library/approvals", { kind: "nonsense", doc: {} }, ADMIN)).status, 422);
});

test("versions need the right Library key, the developer, a GitHub download and one jar per version", async () => {
	const { app } = setup();
	await ready(app);
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	await req(app, "POST", "/v1/library/approvals", listingDoc({ id: "closed-addon", repoId: 101, source: "closed", downloadRepoId: 102 }), ADMIN);
	const post = (doc: unknown) => req(app, "POST", "/v1/library/approvals", { kind: "version", doc }, ADMIN);
	assert.equal((await post(versionDoc("1.0.0", undefined, OTHER))).status, 422, "unknown key");
	assert.equal((await post(versionDoc("1.0.0", undefined, INDEX))).status, 422, "index key can't sign versions");
	assert.equal((await post(versionDoc("1.0.0", undefined, VERSION, OTHER))).status, 422, "not the developer");
	assert.equal((await post({ ...versionDoc("1.0.0"), url: "https://evil.example/x.jar" })).status, 422, "not GitHub");
	assert.equal((await post(versionDoc("1.0.0", undefined, VERSION, DEV, "closed-addon"))).status, 422, "version key on a closed listing");
	assert.equal((await post(versionDoc("1.0.0", undefined, LISTING, DEV, "closed-addon"))).status, 200, "listing key on a closed listing");
	assert.equal((await post(versionDoc("1.0.0"))).status, 200);
	assert.equal((await post(versionDoc("1.0.0"))).status, 200, "the same jar again is fine");
	assert.equal((await post(versionDoc("1.0.0", sha256Hex("other")))).status, 422, "another jar as the same version");
});

test("webhooks need GitHub's signature and each delivery counts once", async () => {
	const { app, library } = setup();
	assert.equal((await hook(app, "installation", installation([]), undefined, "wrong")).status, 401);
	const missing = await app.request("/v1/github/webhook", { method: "POST", headers: { "content-type": "application/json", "x-github-delivery": crypto.randomUUID() }, body: "{}" });
	assert.equal(missing.status, 401);
	const huge = await app.request("/v1/github/webhook", { method: "POST", headers: { "content-type": "application/json", "content-length": String(2 * 1024 * 1024) }, body: "x".repeat(2 * 1024 * 1024) });
	assert.equal(huge.status, 413);
	const guid = crypto.randomUUID();
	assert.equal((await hook(app, "installation", installation([{ id: 100, full_name: "dev/good-addon" }]), guid)).status, 202);
	assert.equal(library.store.repo(100)?.fullName, "dev/good-addon");
	const again = await hook(app, "installation", installation([{ id: 100, full_name: "dev/renamed" }]), guid);
	assert.equal((await again.json() as { seen?: boolean }).seen, true);
	assert.equal(library.store.repo(100)?.fullName, "dev/good-addon", "a replay changed nothing");
});

test("a release becomes a build; the open builder signs it in; the developer sees check runs", async () => {
	const { app, library, github } = setup();
	await ready(app);
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	await hook(app, "installation", installation([{ id: 100, full_name: "dev/good-addon" }]));
	assert.equal((await hook(app, "release", released(100, "dev/good-addon", "v1.1.0"))).status, 202);
	assert.equal((await hook(app, "release", released(100, "dev/good-addon", "v1.1.0"))).status, 202);
	await library.tick();
	assert.deepEqual(github.dispatched, [{ repo: "MyriadClient/myriad-builder", submission: 1 }], "one build for one release");
	assert.equal(github.checkRuns, 1, "the private builder is asked to post the check run");
	const [queued] = await pendingChecks(app);
	assert.match(queued!.run.output.title, /^Queued/);
	assert.deepEqual([queued!.repo.fullName, queued!.tag, queued!.checkRunId], ["dev/good-addon", "v1.1.0", null]);

	assert.equal((await req(app, "GET", "/v1/library/builds/1")).status, 403);
	assert.equal((await req(app, "GET", "/v1/library/builds/1", undefined, CLOSED)).status, 404, "the closed builder can't see an open build");
	const spec = await (await req(app, "GET", "/v1/library/builds/1", undefined, OPEN)).json() as { tag: string; listing: { id: string } };
	assert.equal(spec.tag, "v1.1.0");
	assert.equal(spec.listing.id, "good-addon");
	assert.equal((await req(app, "POST", "/v1/library/builds/1/started", undefined, OPEN)).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/builds/1/source-token", undefined, OPEN)).status, 404, "the API hands out no tokens any more");

	const forged = await req(app, "POST", "/v1/library/builds/1/result", { outcome: "signed", version: versionDoc("1.1.0", undefined, OTHER) }, OPEN);
	assert.equal(forged.status, 422);
	assert.equal(library.store.submission(1)?.status, "failed");
});

test("a signed result lists the version and rebuilds the index", async () => {
	const { app, library } = setup();
	await ready(app);
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	await hook(app, "installation", installation([{ id: 100, full_name: "dev/good-addon" }]));
	await hook(app, "release", released(100, "dev/good-addon", "v1.1.0"));
	await library.tick();
	const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(20)]);
	const asset = "https://github.com/dev/good-addon/releases/download/v1.1.0/x-1.0.0.jar";
	const res = await req(app, "POST", "/v1/library/builds/1/result", { outcome: "signed", version: { ...versionDoc("1.1.0"), url: asset }, icon: png.toString("base64") }, OPEN);
	assert.equal(res.status, 200);
	assert.equal(library.store.submission(1)?.status, "signed");
	assert.equal((await index(app)).body.addons[0].versions[0].version, "1.1.0");
	assert.equal((await req(app, "GET", "/v1/library/addons/good-addon/icon.png")).headers.get("content-type"), "image/png");
	assert.equal((await req(app, "POST", "/v1/library/builds/1/result", { outcome: "failed" }, OPEN)).status, 404, "a finished build takes no more results");
});

test("a version's modules, changelog and icon reach the index as display info, cleaned", async () => {
	const { app, library } = setup();
	await ready(app);
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	await hook(app, "installation", installation([{ id: 100, full_name: "dev/good-addon" }]));
	await hook(app, "release", released(100, "dev/good-addon", "v1.1.0"));
	await library.tick();
	const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(20)]);
	const asset = "https://github.com/dev/good-addon/releases/download/v1.1.0/x-1.0.0.jar";
	const report = {
		modules: [{ name: "Kill Aura\uf00c", description: "Attacks targets.", tag: "Combat" }, "junk", { description: "nameless" }],
		changelog: "- Faster\r\n\n\n\n- Fixed\u0000 it",
	};
	const res = await req(app, "POST", "/v1/library/builds/1/result", { outcome: "signed", version: { ...versionDoc("1.1.0"), url: asset }, icon: png.toString("base64"), report }, OPEN);
	assert.equal(res.status, 200);
	const info = (await index(app)).body.addons[0].info;
	assert.equal(info.modules, undefined, "the details stay out of the signed index");
	assert.equal(info.moduleCount, 1);
	assert.equal(info.icon, createHash("sha256").update(png).digest("hex"));
	const details = await req(app, "GET", "/v1/library/addons/good-addon/details.json");
	const text = await details.text();
	assert.equal(info.details, createHash("sha256").update(text).digest("hex"), "the index names the details by their hash");
	const d = JSON.parse(text);
	assert.deepEqual(d.modules, [{ name: "Kill Aura", description: "Attacks targets.", tag: "Combat" }]);
	assert.equal(d.changelog, "- Faster\n\n- Fixed it");
	assert.equal(d.version, "1.1.0");
	const site = await (await req(app, "GET", "/v1/library/addons/good-addon")).json();
	assert.equal(site.modules.length, 1);
	assert.equal(site.changelog.version, "1.1.0");
});

test("a builder's result counts only for its own release", async () => {
	const { app, library } = setup();
	await ready(app);
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	await req(app, "POST", "/v1/library/approvals", listingDoc({ id: "other-addon", repoId: 102, ownerId: 200 }), ADMIN);
	await hook(app, "release", released(100, "dev/good-addon", "v1.1.0"));
	await hook(app, "release", released(100, "dev/good-addon", "v1.2.0"));
	await library.tick();
	const at = (tag: string) => `https://github.com/dev/good-addon/releases/download/${tag}/x-1.0.0.jar`;
	const other = { ...versionDoc("1.1.0", undefined, VERSION, DEV, "other-addon"), url: at("v1.1.0") };
	assert.equal((await req(app, "POST", "/v1/library/builds/1/result", { outcome: "signed", version: other }, OPEN)).status, 422, "another listing's id");
	const elsewhere = { ...versionDoc("1.2.0"), url: at("v1.1.0") };
	assert.equal((await req(app, "POST", "/v1/library/builds/2/result", { outcome: "signed", version: elsewhere }, OPEN)).status, 422, "another release's jar");
	assert.equal(library.store.version("good-addon", "1.2.0"), undefined);
});

test("a repository that changes owner is paused, even when GitHub never said it was transferred", async () => {
	const { app, library } = setup();
	await ready(app);
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	assert.equal((await index(app)).body.addons.length, 1);
	// The new owner installs the App: the repository is now theirs.
	await hook(app, "installation", { action: "created", installation: { id: 6, account: { id: 333, login: "new" } }, repositories: [{ id: 100, full_name: "new/good-addon" }] });
	assert.equal(library.store.listing("good-addon")?.paused, true);
	assert.equal((await index(app)).body.addons.length, 0);
	await hook(app, "release", { ...released(100, "new/good-addon", "v2.0.0"), installation: { id: 6 } });
	await library.tick();
	assert.equal(library.store.submission(1), undefined, "nothing is built for it");
});

test("the closed builder only reviews; the API hands out no repository tokens", async () => {
	const { app, library, github } = setup();
	await ready(app);
	await hook(app, "installation", installation([{ id: 101, full_name: "dev/secret", private: true }]));
	await hook(app, "release", released(101, "dev/secret", "v1.0.0", true));
	await library.tick();
	assert.equal(github.dispatched.length, 0, "a new private addon waits for the maintainer");
	assert.equal(library.store.submission(1)?.status, "waiting");
	assert.equal((await req(app, "POST", "/v1/library/submissions/1/accept", undefined, OPEN)).status, 403);
	assert.equal((await req(app, "POST", "/v1/library/submissions/1/accept", undefined, ADMIN)).status, 200);
	await library.tick();
	assert.deepEqual(github.dispatched, [{ repo: "MyriadClient/myriad-builder-private", submission: 1 }]);
	assert.equal((await req(app, "POST", "/v1/library/builds/1/source-token", undefined, CLOSED)).status, 404, "no token route");
	assert.equal((await req(app, "POST", "/v1/library/builds/1/result", { outcome: "signed", version: versionDoc("1.0.0") }, CLOSED)).status, 403, "the closed builder never signs");
	assert.equal((await req(app, "POST", "/v1/library/builds/1/result", { outcome: "review", reason: "new addon" }, CLOSED)).status, 200);
	assert.equal(library.store.submission(1)?.status, "review");
});

test("check runs wait for the private builder, which posts them and reports back; newer changes win", async () => {
	const { app, library } = setup();
	await ready(app);
	await hook(app, "installation", installation([{ id: 101, full_name: "dev/secret", private: true }]));
	await hook(app, "release", released(101, "dev/secret", "v1.0.0", true));
	assert.equal((await req(app, "GET", "/v1/library/checks", undefined, OPEN)).status, 403, "only the private builder");
	assert.equal((await req(app, "GET", "/v1/library/checks")).status, 403);
	const [first] = await pendingChecks(app);
	assert.equal(first!.submission, 1);
	// The maintainer accepts while the builder is posting the first: the newer change stays pending.
	await req(app, "POST", "/v1/library/submissions/1/accept", undefined, ADMIN);
	const head = "a".repeat(40);
	assert.equal((await req(app, "POST", "/v1/library/checks/1", { seq: first!.seq, checkRunId: 77, headSha: head }, OPEN)).status, 403);
	assert.equal((await req(app, "POST", "/v1/library/checks/1", { seq: first!.seq, checkRunId: 77, headSha: "nope" }, CLOSED)).status, 400);
	assert.equal((await req(app, "POST", "/v1/library/checks/1", { seq: first!.seq, checkRunId: 77, headSha: head }, CLOSED)).status, 200);
	const [next] = await pendingChecks(app);
	assert.equal(next!.checkRunId, 77, "the next change updates the same run");
	assert.ok(next!.seq > first!.seq);
	assert.equal((await req(app, "POST", "/v1/library/checks/1", { seq: next!.seq, checkRunId: 78, headSha: head }, CLOSED)).status, 404, "a run can't be swapped for another");
	assert.equal((await req(app, "POST", "/v1/library/checks/1", { seq: next!.seq, checkRunId: 77, headSha: head }, CLOSED)).status, 200);
	assert.deepEqual(await pendingChecks(app), []);
	assert.equal(library.store.submission(1)?.headSha, head);
});

test("the maintainer can see the job queue, nobody else", async () => {
	const { app } = setup();
	await ready(app);
	await hook(app, "installation", installation([{ id: 101, full_name: "dev/secret", private: true }]));
	await hook(app, "release", released(101, "dev/secret", "v1.0.0", true));
	assert.equal((await req(app, "GET", "/v1/library/jobs")).status, 403);
	assert.equal((await req(app, "GET", "/v1/library/jobs", undefined, CLOSED)).status, 403);
	const res = await req(app, "GET", "/v1/library/jobs", undefined, ADMIN);
	assert.equal(res.status, 200);
	const jobs = await res.json() as { kind: string; state: string; attempts: number; error: string | null }[];
	assert.ok(jobs.length > 0 && jobs.every(j => ["done", "waiting", "gave up"].includes(j.state)), JSON.stringify(jobs));
});

test("the maintainer's pending list names the listing held for a release's repository, with its revision and build", async () => {
	const { app } = setup();
	await ready(app);
	await hook(app, "installation", installation([{ id: 101, full_name: "dev/secret", private: true }]));
	// Invite-only, so not in the public index the review tool could read a revision from.
	const l = listingDoc({ id: "secret-addon", revision: 3, repoId: 101, source: "closed", downloadRepoId: 101 });
	assert.equal((await req(app, "POST", "/v1/library/approvals", { ...l, doc: { ...l.doc, access: "invite" } }, ADMIN)).status, 200);
	await hook(app, "release", released(101, "dev/secret", "v1.1.0", true));
	assert.equal((await req(app, "GET", "/v1/library/pending")).status, 403);
	const pending = await (await req(app, "GET", "/v1/library/pending", undefined, ADMIN)).json() as
		{ listing: string | null; listingRevision: number | null; listingBuild: string | null; listingAccepted: string[] }[];
	assert.deepEqual(pending.map(p => [p.listing, p.listingRevision, p.listingBuild, p.listingAccepted]), [["secret-addon", 3, BUILD, []]]);
	const re = listingDoc({ id: "secret-addon", revision: 3, repoId: 101, source: "closed", downloadRepoId: 101 });
	assert.equal((await req(app, "POST", "/v1/library/approvals", { ...re, doc: { ...re.doc, access: "invite" } }, ADMIN)).status, 422, "the same revision again");
});

test("check runs that can't be posted never crowd out the rest: a removed repository's are skipped, week-old ones dropped", async () => {
	const { app, advance } = setup();
	await ready(app);
	await hook(app, "installation", installation([{ id: 101, full_name: "dev/secret", private: true }, { id: 103, full_name: "dev/other", private: true }]));
	await hook(app, "release", released(101, "dev/secret", "v1.0.0", true));
	await hook(app, "release", released(103, "dev/other", "v1.0.0", true));
	assert.equal((await pendingChecks(app)).length, 2);
	// The repository is deleted (or the App taken off it): its run can't be posted, so it isn't handed out.
	await hook(app, "installation_repositories", { action: "removed", installation: { id: 5, account: { id: 200 } }, repositories_removed: [{ id: 101 }] });
	assert.deepEqual((await pendingChecks(app)).map(p => p.repo.fullName), ["dev/other"]);
	// A run nobody could post for a week is given up on.
	advance(8 * 24 * 60 * 60 * 1000);
	assert.deepEqual(await pendingChecks(app), []);
});

test("check runs queued the old way are handed to the private builder", async () => {
	const { app, library, github } = setup();
	await ready(app);
	await hook(app, "installation", installation([{ id: 101, full_name: "dev/secret", private: true }]));
	await hook(app, "release", released(101, "dev/secret", "v1.0.0", true));
	library.store.db.prepare("UPDATE library_submissions SET check_pending = NULL").run();
	library.store.addJob("check-run", { submission: 1, run: { status: "queued", title: "Old", summary: "old" } }, 0);
	await library.tick();
	await library.tick();
	assert.equal((await pendingChecks(app))[0]?.run.output.title, "Old");
	assert.ok(github.checkRuns >= 1);
});

test("a transferred repository pauses its listing and drops it from the index", async () => {
	const { app } = setup();
	await ready(app);
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	await hook(app, "installation", installation([{ id: 100, full_name: "dev/good-addon" }]));
	assert.equal((await index(app)).body.addons.length, 1);
	await hook(app, "repository", { action: "transferred", installation: { id: 5 }, repository: { id: 100, full_name: "other/good-addon", owner: { id: 300 } } });
	assert.equal((await index(app)).body.addons.length, 0);
	assert.equal((await req(app, "GET", "/v1/library/addons/good-addon")).status, 404);
});

test("yanks need the listing key or the developer's; the online keys can't make one", async () => {
	const { app } = setup();
	await ready(app);
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	await req(app, "POST", "/v1/library/approvals", { kind: "version", doc: versionDoc("1.0.0") }, ADMIN);
	const y = { id: "good-addon", version: "1.0.0", sha256: sha256Hex("1.0.0") };
	const post = (by: ReturnType<typeof key>, token = ADMIN) => req(app, "POST", "/v1/library/approvals", { kind: "yank", doc: { ...y, signatures: [signWith(by, yankBytes(y))] } }, token);
	assert.equal((await post(LISTING, OPEN)).status, 403, "the maintainer's route");
	assert.equal((await post(INDEX)).status, 422, "not the index key");
	assert.equal((await post(VERSION)).status, 422, "nor the version key");
	assert.equal((await post(OTHER)).status, 422);
	assert.equal((await post(LISTING)).status, 200);
	assert.ok(signer(yankBytes(y), (await index(app)).body.addons[0].yanks[0].signatures, [LISTING.publicText]));
	assert.equal((await post(DEV)).status, 200, "a developer may yank their own release");
	assert.equal((await req(app, "POST", "/v1/library/yank", { id: "good-addon", version: "1.0.0" }, ADMIN)).status, 404, "no index-key yanks");
});

test("accepted findings need the listing key's signature, for that listing and revision", async () => {
	const { app, library } = setup();
	await ready(app);
	const doc = listingDoc();
	const found = ["process", "host:example.com"];
	assert.equal((await req(app, "POST", "/v1/library/approvals", { ...doc, doc: { ...doc.doc, accepted: found } }, ADMIN)).status, 422, "unsigned");
	const other = [signWith(LISTING, acceptedBytes("good-addon", 2, found))];
	assert.equal((await req(app, "POST", "/v1/library/approvals", { ...doc, doc: { ...doc.doc, accepted: found, acceptedSignatures: other } }, ADMIN)).status, 422, "another revision's");
	const good = [signWith(LISTING, acceptedBytes("good-addon", 1, found))];
	assert.equal((await req(app, "POST", "/v1/library/approvals", { ...doc, doc: { ...doc.doc, accepted: found, acceptedSignatures: good } }, ADMIN)).status, 200);
	assert.deepEqual(library.store.listing("good-addon")?.acceptedSigs, good);
	// The review tool keeps them on the next revision: the pending list names them for a release of that repository.
	await hook(app, "installation", installation([{ id: 100, full_name: "dev/good-addon", private: false }]));
	await hook(app, "release", released(100, "dev/good-addon", "v1.1.0", false));
	const pending = await (await req(app, "GET", "/v1/library/pending", undefined, ADMIN)).json() as { listing: string | null; listingAccepted: string[] }[];
	assert.deepEqual(pending.map(p => [p.listing, [...p.listingAccepted].sort()]), [["good-addon", [...found].sort()]]);
});

test("Myriad's reserved ids are only for Myriad's own repositories", async () => {
	const { app, library } = setup();
	await ready(app);
	library.store.putRepo({ id: 500, installationId: 9, ownerId: MYRIAD_OWNER, fullName: "MyriadClient/myriad-essentials", private: false }, 1);
	assert.equal((await req(app, "POST", "/v1/library/approvals", listingDoc({ id: "myriad-essentials", repoId: 500, ownerId: MYRIAD_OWNER }), ADMIN)).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/approvals", listingDoc({ id: "fabric-evil", repoId: 100 }), ADMIN)).status, 422);
});

test("too many releases from one installation are dropped", async () => {
	const { app, library } = setup({ submissionsPerDay: 2 });
	await hook(app, "installation", installation([{ id: 100, full_name: "dev/good-addon" }]));
	for (const tag of ["v1", "v2", "v3"]) await hook(app, "release", released(100, "dev/good-addon", tag));
	assert.equal(library.store.submissions(["queued"]).length, 2);
});

test("deploys are debounced", async () => {
	const { app, library } = setup({ deployHook: "https://example.invalid/hook" });
	await ready(app);
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	assert.equal(library.store.dueJobs(Number.MAX_SAFE_INTEGER).filter(j => j.kind === "deploy").length, 1);
});

test("a website deploy Coolify skipped (a build of the same commit already running) is tried again", async () => {
	const { app, library, advance } = setup({ deployHook: "https://example.invalid/hook?uuid=x&force=false" });
	await ready(app);
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	const asked: string[] = [];
	let answer = { deployments: [{ message: "Deployment already queued for this commit.", deployment_uuid: "old" }] };
	const real = globalThis.fetch;
	globalThis.fetch = (async (url: string | URL) => {
		asked.push(String(url));
		return new Response(JSON.stringify(answer), { status: 200 });
	}) as typeof fetch;
	try {
		const deploy = () => library.store.recentJobs(50).find(j => j.kind === "deploy")!;
		advance(11 * 60 * 1000);
		await library.tick();
		assert.equal(asked.length, 1);
		assert.ok(new URL(asked[0]!).searchParams.get("force") === "true", "always a forced build");
		assert.equal(deploy().done, 0, "skipped: still waiting");
		assert.match(deploy().error ?? "", /already queued/);
		answer = { deployments: [{ message: "Application deployment queued.", deployment_uuid: "new" }] };
		advance(2 * 60 * 1000);
		await library.tick();
		assert.equal(asked.length, 2);
		assert.equal(deploy().done, 1);
	} finally {
		globalThis.fetch = real;
	}
});

test("a build whose report is too big fails at once and frees its builder", async () => {
	const { app, library, github, advance } = setup();
	await ready(app);
	for (const tag of ["v1.0.0", "v1.0.1", "v1.0.2"]) await hook(app, "release", released(100, "dev/good-addon", tag));
	await library.tick();
	assert.equal(github.dispatched.length, 2);
	const huge = { outcome: "failed", reason: "x", report: { description: "a".repeat(300 * 1024) } };
	assert.equal((await req(app, "POST", "/v1/library/builds/1/result", huge, OPEN)).status, 413);
	assert.equal(library.store.submission(1)?.status, "failed", "not left building for hours");
	advance(61_000);
	await library.tick();
	assert.equal(github.dispatched.length, 3, "its slot went to the next build");
});

test("one installation can't hold more than two builders at once", async () => {
	const { app, library, github, advance } = setup();
	await ready(app);
	for (const tag of ["v1.0.0", "v1.0.1", "v1.0.2"]) await hook(app, "release", released(100, "dev/good-addon", tag));
	await library.tick();
	assert.equal(github.dispatched.length, 2);
	await req(app, "POST", "/v1/library/builds/1/result", { outcome: "failed", reason: "x" }, OPEN);
	advance(61_000); // a waiting build is asked about again a minute later
	await library.tick();
	assert.equal(github.dispatched.length, 3, "the third goes once one finishes");
});

// ---- accounts and invite-only addons -------------------------------------------------------------------------------

const PLAYER = { id: "0123456789abcdef0123456789abcdef", name: "Steve" };

/** Links PLAYER (Mojang says they joined) and returns the session token. */
async function signIn(app: App, mojang: FakeMojang, who = PLAYER) {
	const { nonce } = await (await req(app, "POST", "/v1/auth/minecraft/start")).json() as { nonce: string };
	mojang.joined.set(serverIdFor(nonce), who);
	const res = await req(app, "POST", "/v1/auth/minecraft/finish", { nonce, name: who.name, label: "Laptop" });
	assert.equal(res.status, 200);
	return (await res.json() as { token: string }).token;
}

/** An invite-only listing (closed source, private releases repository 103) with version 1.0.0 as `jar`. */
async function inviteOnly(app: App, library: ReturnType<typeof setup>["library"], jar: Buffer) {
	await ready(app);
	await hook(app, "installation", installation([{ id: 101, full_name: "dev/closed-addon", private: true }, { id: 103, full_name: "dev/secret-releases", private: true }]));
	const l = listingDoc({ id: "closed-addon", repoId: 101, source: "closed", downloadRepoId: 103 });
	assert.equal((await req(app, "POST", "/v1/library/approvals", { ...l, doc: { ...l.doc, access: "invite" } }, ADMIN)).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/approvals", { kind: "version", doc: versionDoc("1.0.0", sha256Hex(jar), LISTING, DEV, "closed-addon") }, ADMIN)).status, 200);
	library.store.setVersionAsset("closed-addon", "1.0.0", 555);
	assert.equal((await putJar(app, "closed-addon", "1.0.0", jar)).status, 200);
}

const SEALED = "/v1/library/private/closed-addon/1.0.0/sealed", LEASE_PATH = "/v1/library/private/closed-addon/1.0.0/lease";
type LeaseAnswer = { lease: Lease; signatures: Sig[]; cert: { key: string; role: string; notAfter: number; signatures: Sig[] } };

/** Gives `token`'s player a grant on closed-addon with a fresh single-use code. */
async function grant(app: App, now: () => number, token: string) {
	const code = `myr-${Array.from({ length: 27 }, () => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[Math.floor(Math.random() * 32)]).join("")}`;
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(code)!), uses: 1, notAfter: Math.floor(now() / 1000) + 3600 }, now()))).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code }, token)).status, 200);
}

async function sealedOf(app: App, token: string) {
	const res = await req(app, "GET", SEALED, undefined, token);
	assert.equal(res.status, 200);
	return Buffer.from(await res.arrayBuffer());
}

async function leaseOf(app: App, token: string) {
	const res = await req(app, "POST", LEASE_PATH, undefined, token);
	assert.equal(res.status, 200);
	assert.equal(res.headers.get("cache-control"), "no-store");
	return await res.json() as LeaseAnswer;
}

const leaseStatus = async (app: App, token?: string) => (await req(app, "POST", LEASE_PATH, undefined, token)).status;

let nonces = 0;
function invite(r: Partial<InviteRequest> & { action: InviteRequest["action"] }, at: number, by = DEV) {
	const request: InviteRequest = { id: "closed-addon", api: "https://api.myriadclient.dev", issued: Math.floor(at / 1000), nonce: `nonce-${String(nonces++).padStart(20, "0")}`, ...r };
	return { request, signatures: [signWith(by, inviteBytes(request))] };
}

test("the server id is Java's signed hex of the link hash, as Minecraft spells it", () => {
	// Minecraft's own examples of BigInteger(sha1(x)).toString(16).
	const javaHex = (x: string) => {
		const d = createHash("sha1").update(x).digest();
		let n = BigInt("0x" + d.toString("hex"));
		if (d[0]! & 0x80) n -= 1n << 160n;
		return n < 0n ? "-" + (-n).toString(16) : n.toString(16);
	};
	assert.equal(javaHex("Notch"), "4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48");
	assert.equal(javaHex("jeb_"), "-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1");
	assert.equal(serverIdFor("abc"), javaHex("myriad-link:abc"));
	// The same ids Myriad's core works out (its LibraryAccountTest pins them too).
	assert.equal(serverIdFor("abc"), "375f420c445c6c3ef27ef2e2d1867e64ffbf384e");
	assert.equal(serverIdFor("nonce-xyz"), "-6aebae44fe50d5f3f22011d471415ba00be48134");
});

test("linking needs Mojang to say the account joined, and each nonce works once", async () => {
	const { app, mojang, advance } = setup();
	const token = await signIn(app, mojang);
	const me = await req(app, "GET", "/v1/auth/session", undefined, token);
	assert.equal(me.status, 200);
	assert.equal((await me.json() as { name: string }).name, "Steve");

	const { nonce } = await (await req(app, "POST", "/v1/auth/minecraft/start")).json() as { nonce: string };
	assert.equal((await req(app, "POST", "/v1/auth/minecraft/finish", { nonce, name: "Steve" })).status, 401, "Mojang never heard of it");
	assert.equal((await req(app, "POST", "/v1/auth/minecraft/finish", { nonce, name: "Steve" })).status, 401, "a nonce works once, even after a failure");
	const late = await (await req(app, "POST", "/v1/auth/minecraft/start")).json() as { nonce: string };
	mojang.joined.set(serverIdFor(late.nonce), PLAYER);
	advance(3 * 60_000);
	assert.equal((await req(app, "POST", "/v1/auth/minecraft/finish", { nonce: late.nonce, name: "Steve" })).status, 401, "a stale nonce");
	const other = await (await req(app, "POST", "/v1/auth/minecraft/start")).json() as { nonce: string };
	mojang.joined.set(serverIdFor(other.nonce), PLAYER);
	assert.equal((await req(app, "POST", "/v1/auth/minecraft/finish", { nonce: other.nonce, name: "Alex" })).status, 401, "another name");
	mojang.down = true;
	const down = await (await req(app, "POST", "/v1/auth/minecraft/start")).json() as { nonce: string };
	assert.equal((await req(app, "POST", "/v1/auth/minecraft/finish", { nonce: down.nonce, name: "Steve" })).status, 503);

	assert.equal((await req(app, "DELETE", "/v1/auth/session", undefined, token)).status, 200);
	assert.equal((await req(app, "GET", "/v1/auth/session", undefined, token)).status, 401, "signed out");
	assert.equal((await req(app, "GET", "/v1/auth/session", undefined, "myr_s_" + "a".repeat(43))).status, 401, "a made-up token");
});

test("sessions expire unused and can be listed and ended from another", async () => {
	const { app, mojang, advance } = setup();
	const a = await signIn(app, mojang), b = await signIn(app, mojang);
	const list = await (await req(app, "GET", "/v1/auth/sessions", undefined, a)).json() as { id: number; current: boolean }[];
	assert.equal(list.length, 2);
	const theOther = list.find(x => !x.current)!;
	assert.equal((await req(app, "DELETE", `/v1/auth/sessions/${theOther.id}`, undefined, a)).status, 200);
	assert.equal((await req(app, "GET", "/v1/auth/session", undefined, b)).status, 401);
	advance(31 * 24 * 3600_000);
	assert.equal((await req(app, "GET", "/v1/auth/session", undefined, a)).status, 401, "30 days unused");
});

test("an invite-only listing's index entry has no download address", async () => {
	const { app, library } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const entry = (await index(app)).body.addons.find((a: { listing: { id: string } }) => a.listing.id === "closed-addon");
	assert.equal(entry.info.access, "invite");
	assert.equal(entry.versions[0].url, undefined);
	const detail = await (await req(app, "GET", "/v1/library/addons/closed-addon")).json() as { versions: { url?: string }[]; access: string };
	assert.equal(detail.access, "invite");
	assert.equal(detail.versions[0]!.url, undefined);
	const open = listingDoc();
	assert.equal((await req(app, "POST", "/v1/library/approvals", { ...open, doc: { ...open.doc, access: "invite" } }, ADMIN)).status, 422, "only closed listings");
});

test("an invite can't be made to last for ever (or past what a date holds)", async () => {
	const { app, library, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const code = (n: number) => sha256Hex(canonicalCode(`MYR-ABCDE-FGHIJ-KLMNO-PQRST-UVWXY-${"234"[n]}${"567"[n]}`)!);
	const at = (seconds: number, n: number) => req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: code(n), uses: 1, notAfter: seconds }, now()));
	const ok = invite({ action: "create", codeSha256: code(0), uses: 1, notAfter: Math.floor(now() / 1000) + 3600 }, now()) as { request: Record<string, unknown> };
	const huge = { ...ok, request: { ...ok.request, notAfter: 9_000_000_000_000 } };
	assert.equal((await req(app, "POST", "/v1/library/invites", huge)).status, 400, "far past what a Date holds: refused before anything else");
	assert.equal((await at(Math.floor(now() / 1000) + 6 * 365 * 86400, 1)).status, 400, "more than five years");
	assert.equal((await at(Math.floor(now() / 1000) + 365 * 86400, 2)).status, 200, "a year is fine");
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "list" }, now()))).status, 200, "the list still reads");
});

test("developers manage invites with signed requests; codes are only ever hashes", async () => {
	const { app, library, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const code = "MYR-ABCDE-FGHIJ-KLMNO-PQRST-UVWXY-Z2";
	const hash = sha256Hex(canonicalCode(code)!);
	const create = invite({ action: "create", codeSha256: hash, uses: 2, notAfter: Math.floor(now() / 1000) + 3600, label: "friends" }, now());
	const made = await req(app, "POST", "/v1/library/invites", create);
	assert.equal(made.status, 200);
	assert.equal((await req(app, "POST", "/v1/library/invites", create)).status, 409, "a request counts once");
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "list" }, now(), OTHER))).status, 403, "a stranger's key");
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "list" }, now() - 10 * 60_000))).status, 400, "a stale request");
	const tampered = invite({ action: "list" }, now());
	assert.equal((await req(app, "POST", "/v1/library/invites", { ...tampered, request: { ...tampered.request, id: "good-addon" } })).status, 403);
	const list = await (await req(app, "POST", "/v1/library/invites", invite({ action: "list" }, now()))).json() as { id: number; usesLeft: number; label: string }[];
	assert.deepEqual(list.map(i => [i.usesLeft, i.label]), [[2, "friends"]]);
	assert.ok(!JSON.stringify(library.store.db.prepare("SELECT * FROM library_invites").all()).includes("ABCDE"), "the code isn't stored");
});

test("redeeming grants access once per code use, and only the right account downloads the exact jar", async () => {
	const { app, library, mojang, github, now } = setup();
	const jar = Buffer.alloc(1000, 7);
	await inviteOnly(app, library, jar);
	const token = await signIn(app, mojang);
	assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 403, "no grant yet");

	const code = "myr-abcde-fghij-klmno-pqrst-uvwxy-z2";
	const one = invite({ action: "create", codeSha256: sha256Hex(canonicalCode(code)!), uses: 1, notAfter: Math.floor(now() / 1000) + 3600 }, now());
	assert.equal((await req(app, "POST", "/v1/library/invites", one)).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: "myr-wrong-code" }, token)).status, 404);
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code })).status, 401, "needs a session");
	const ok = await req(app, "POST", "/v1/library/redeem", { code: code.toUpperCase().replaceAll("-", " ") }, token);
	assert.equal(ok.status, 200, "case and separators don't matter");
	assert.deepEqual(await (await req(app, "GET", "/v1/library/grants", undefined, token)).json(), ["closed-addon"]);

	const alex = await signIn(app, mojang, { id: "fedcba9876543210fedcba9876543210", name: "Alex" });
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code }, alex)).status, 404, "a single-use code is spent");

	const got = await req(app, "GET", SEALED, undefined, token);
	assert.equal(got.status, 200);
	assert.equal(got.headers.get("cache-control"), "no-store");
	const sealed = Buffer.from(await got.arrayBuffer());
	assert.ok(!sealed.includes(jar.subarray(0, 64)), "never the plain jar");
	const { lease } = await leaseOf(app, token);
	assert.deepEqual(openSealed(sealed, unwrapLease(lease, token), lease), jar, "and exactly the jar once it's open");
	assert.equal((await req(app, "GET", SEALED, undefined, alex)).status, 403, "another account");

	assert.equal((await putJar(app, "closed-addon", "1.0.0", Buffer.alloc(1000, 8))).status, 422, "only the listed jar is kept");

	const revoke = invite({ action: "revoke-grant", uuid: PLAYER.id }, now());
	assert.equal((await req(app, "POST", "/v1/library/invites", revoke)).status, 200);
	assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 403, "a revoked grant");

	// A revoke sticks: another live code doesn't bring the player back, only the developer does.
	const many = "myr-" + "E".repeat(27);
	await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(many)!), uses: 20, notAfter: Math.floor(now() / 1000) + 3600 }, now()));
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: many }, token)).status, 404, "a revoked player can't redeem back in");
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "restore-grant", uuid: PLAYER.id }, now()))).status, 200);
	assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 200, "restored by the developer");

	// A request signed for another server never counts here.
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "list", api: "https://staging.example" }, now()))).status, 400);
});

test("redeeming is rate-limited per session", async () => {
	const { app, library, mojang } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const token = await signIn(app, mojang);
	for (let i = 0; i < 10; i++) assert.equal((await req(app, "POST", "/v1/library/redeem", { code: `myr-${"A".repeat(26)}${i % 8 + 2}` }, token)).status, 404);
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: `myr-${"B".repeat(27)}` }, token)).status, 429);
});

test("an expired or revoked invite doesn't work", async () => {
	const { app, library, mojang, now, advance } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const token = await signIn(app, mojang);
	const a = `myr-${"C".repeat(27)}`, b = `myr-${"D".repeat(27)}`;
	await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(a)!), uses: 5, notAfter: Math.floor(now() / 1000) + 60 }, now()));
	const made = await (await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(b)!), uses: 5, notAfter: Math.floor(now() / 1000) + 3600 }, now()))).json() as { invite: number };
	await req(app, "POST", "/v1/library/invites", invite({ action: "revoke", invite: made.invite }, now()));
	advance(2 * 60_000);
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: a }, token)).status, 404, "expired");
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: b }, token)).status, 404, "revoked");
});

test("downloads are capped per player per version per day, however many at once, and signing in again buys no more", async () => {
	const { app, library, mojang, now } = setup();
	const jar = Buffer.alloc(1000, 7);
	await inviteOnly(app, library, jar);
	const token = await signIn(app, mojang);
	const code = `myr-${"F".repeat(27)}`;
	await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(code)!), uses: 1, notAfter: Math.floor(now() / 1000) + 3600 }, now()));
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code }, token)).status, 200);
	const burst = await Promise.all(Array.from({ length: 15 }, () => req(app, "GET", SEALED, undefined, token)));
	const codes = burst.map(r => r.status);
	assert.equal(codes.filter(c => c === 200).length, 10, codes.join(","));
	assert.equal(codes.filter(c => c === 429).length, 5);
	const again = await signIn(app, mojang);
	assert.equal((await req(app, "GET", SEALED, undefined, again)).status, 429, "a new session is the same player");
	assert.equal((library.store.db.prepare("SELECT COUNT(*) AS n FROM library_downloads").get() as { n: number }).n, 10, "only what reached the player");
});

test("a private release isn't handed out until the maintainer uploads its jar", async () => {
	const { app, library, mojang, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	library.store.db.prepare("DELETE FROM library_jars").run();
	const token = await signIn(app, mojang);
	const code = `myr-${"M".repeat(27)}`;
	await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(code)!), uses: 1, notAfter: Math.floor(now() / 1000) + 3600 }, now()));
	await req(app, "POST", "/v1/library/redeem", { code }, token);
	assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 503);
	assert.equal((library.store.db.prepare("SELECT COUNT(*) AS n FROM library_downloads").get() as { n: number }).n, 0, "not counted");
});

test("a private releases repository made public pauses its listing", async () => {
	const { app, library } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	assert.equal((await req(app, "GET", "/v1/library/addons/closed-addon")).status, 200);
	await hook(app, "repository", { action: "publicized", installation: { id: 5 }, repository: { id: 103, full_name: "dev/secret-releases", private: false, owner: { id: 200 } } });
	assert.equal((await req(app, "GET", "/v1/library/addons/closed-addon")).status, 404);
});

test("developers can still revoke while their listing is paused", async () => {
	const { app, library, mojang, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const token = await signIn(app, mojang);
	const code = `myr-${"G".repeat(27)}`;
	await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(code)!), uses: 1, notAfter: Math.floor(now() / 1000) + 3600 }, now()));
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code }, token)).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/listings/closed-addon/pause", undefined, ADMIN)).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "revoke-grant", uuid: PLAYER.id }, now()))).status, 200);
	assert.equal(library.store.db.prepare("SELECT revoked FROM library_grants").get()!.revoked, 1);
});

test("an invite-only listing shows its modules but keeps its changelog and repository for its players, unless its developer opts in", async () => {
	const { app, library, mojang, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	library.store.setVersionInfo("closed-addon", "1.0.0", [{ name: "Secret Module", description: "Does things", tag: "misc" }], "- the secret change");
	await req(app, "POST", "/v1/library/listings/closed-addon/pause", undefined, ADMIN);
	const l = listingDoc({ id: "closed-addon", repoId: 101, source: "closed", downloadRepoId: 103, revision: 2 });
	assert.equal((await req(app, "POST", "/v1/library/approvals", { ...l, doc: { ...l.doc, info: { repo: "dev/closed-addon" } } }, ADMIN)).status, 200);

	const everyone = async () => {
		const entry = (await index(app)).body.addons.find((a: { listing: { id: string } }) => a.listing.id === "closed-addon");
		const summary = await (await req(app, "GET", "/v1/library/addons/closed-addon")).json() as { repo: string | null; changelog: unknown; modules: unknown[] };
		const details = await (await req(app, "GET", "/v1/library/addons/closed-addon/details.json")).json() as { changelog: string | null; modules: unknown[] };
		return { entry, summary, details };
	};
	let seen = await everyone();
	assert.equal(seen.entry.info.repo, undefined, "no repository in the index");
	assert.equal(seen.summary.repo, null);
	assert.equal(seen.summary.changelog, null);
	assert.equal(seen.details.changelog, null, "no changelog for everyone");
	assert.equal(seen.details.modules.length, 1, "the modules always show");
	assert.equal(seen.summary.modules.length, 1);
	assert.ok(!JSON.stringify(seen).includes("secret change") && !JSON.stringify(seen).includes("dev/closed-addon"));

	// Its players see the changelog; nobody else gets the private details.
	const token = await signIn(app, mojang);
	assert.equal((await req(app, "GET", "/v1/library/private/closed-addon/details.json", undefined, token)).status, 403, "no grant");
	assert.equal((await req(app, "GET", "/v1/library/private/closed-addon/details.json")).status, 401, "no session");
	const code = `myr-${"H".repeat(27)}`;
	await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(code)!), uses: 1, notAfter: Math.floor(now() / 1000) + 3600 }, now()));
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code }, token)).status, 200);
	const mine = await req(app, "GET", "/v1/library/private/closed-addon/details.json", undefined, token);
	assert.equal(mine.status, 200);
	assert.equal(mine.headers.get("cache-control"), "private, no-store");
	assert.equal((await mine.json() as { changelog: string }).changelog, "- the secret change");

	// Opting in takes the developer's signature, and only known things in a fixed order.
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "show", show: ["changelog", "repo"] }, now(), OTHER))).status, 403);
	for (const bad of [["repo", "changelog"], ["source"], ["repo", "repo"]]) {
		const signed = invite({ action: "show", show: ["changelog", "repo"] }, now());
		assert.equal((await req(app, "POST", "/v1/library/invites", { ...signed, request: { ...signed.request, show: bad } })).status, 400, bad.join());
	}
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "show", show: ["changelog", "repo"] }, now()))).status, 200);
	seen = await everyone();
	assert.equal(seen.entry.info.repo, "dev/closed-addon");
	assert.equal(seen.details.changelog, "- the secret change");
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "show", show: [] }, now()))).status, 200);
	assert.equal((await everyone()).details.changelog, null, "and back off");
});

test("revoking a leaked code can take every grant it made, and only those", async () => {
	const { app, library, mojang, github, now } = setup();
	const jar = Buffer.alloc(1000, 7);
	await inviteOnly(app, library, jar);
	const leaked = `myr-${"J".repeat(27)}`, kept = `myr-${"K".repeat(27)}`;
	for (const c of [leaked, kept]) await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(c)!), uses: 10, notAfter: Math.floor(now() / 1000) + 3600 }, now()));
	const steve = await signIn(app, mojang);
	const alex = await signIn(app, mojang, { id: "fedcba9876543210fedcba9876543210", name: "Alex" });
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: leaked }, steve)).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: kept }, alex)).status, 200);
	const list = await (await req(app, "POST", "/v1/library/invites", invite({ action: "list" }, now()))).json() as { id: number }[];
	const res = await req(app, "POST", "/v1/library/invites", invite({ action: "revoke-all", invite: list[0]!.id }, now()));
	assert.deepEqual(await res.json(), { ok: true, grantsRevoked: 1 });
	assert.equal((await req(app, "GET", SEALED, undefined, steve)).status, 403, "the leaked code's player is out");
	assert.equal((await req(app, "GET", SEALED, undefined, alex)).status, 200, "another code's player isn't");
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: leaked }, alex)).status, 404, "the code is dead");
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "revoke-all", invite: 9999 }, now()))).status, 404);
});

test("an invite-only listing needs its releases repository private, by state as well as by GitHub's events", async () => {
	const { app, library, mojang, github, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const token = await signIn(app, mojang);
	const code = `myr-${"L".repeat(27)}`;
	await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(code)!), uses: 1, notAfter: Math.floor(now() / 1000) + 3600 }, now()));
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code }, token)).status, 200);
	// GitHub's "publicized" event was missed, but a later event carried the repository's state.
	library.store.putRepo({ id: 103, installationId: 5, ownerId: 200, fullName: "dev/secret-releases", private: false }, 1);
	assert.equal((await req(app, "GET", "/v1/library/addons/closed-addon")).status, 404);
	assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 503, "nothing served as invite-only (a player with a grant is told to wait)");
	assert.equal((await req(app, "GET", SEALED, undefined, await signIn(app, mojang, ALEX))).status, 403, "and anyone else has no access");
	// And approving it as invite-only is refused while its releases are public.
	const l = listingDoc({ id: "closed-addon", repoId: 101, source: "closed", downloadRepoId: 103, revision: 2 });
	assert.equal((await req(app, "POST", "/v1/library/approvals", { ...l, doc: { ...l.doc, access: "invite" } }, ADMIN)).status, 422);
});

test("only the maintainer uploads a private jar, and only the one a signed invite-only version names", async () => {
	const { app, library } = setup();
	const jar = Buffer.alloc(1000, 7);
	await inviteOnly(app, library, jar);
	assert.equal((await putJar(app, "closed-addon", "1.0.0", jar, CLOSED)).status, 403, "not the builder");
	assert.equal((await putJar(app, "closed-addon", "1.0.0", jar, "x".repeat(32))).status, 403);
	assert.equal((await putJar(app, "closed-addon", "9.9.9", jar)).status, 404, "an unsigned version");
	assert.equal((await putJar(app, "closed-addon", "1.0.0", Buffer.alloc(999, 7))).status, 422, "another size");
	assert.equal((await putJar(app, "closed-addon", "1.0.0", Buffer.alloc(1000, 9))).status, 422, "another jar");
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	assert.equal((await putJar(app, "good-addon", "1.0.0", jar)).status, 404, "public listings' jars stay on GitHub");
	assert.equal((await putJar(app, "closed-addon", "1.0.0", jar)).status, 200, "the same jar again is fine");
	assert.deepEqual(vaultFrom(STORAGE)!.open(library.store.jar("closed-addon", "1.0.0")!.data, jarAad("closed-addon", "1.0.0", sha256Hex(jar))), jar, "kept under the storage key");
});

test("made-up session tokens from one address are cut off before they're looked up", async () => {
	const { app } = setup();
	const from = { "x-forwarded-for": "7.7.7.7" };
	let last = 0;
	for (let i = 0; i < 125; i++) last = (await req(app, "GET", SEALED, undefined, `myr_s_${"a".repeat(43)}`, from)).status;
	assert.equal(last, 429);
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: "x" }, `myr_s_${"a".repeat(43)}`, from)).status, 429, "redeem shares the limit");
});

test("a session ends 90 days after it was made, however much it's used", async () => {
	const { app, mojang, advance } = setup();
	const token = await signIn(app, mojang);
	for (let day = 0; day < 87; day += 2) {
		advance(2 * 24 * 3600_000);
		assert.equal((await req(app, "GET", "/v1/auth/session", undefined, token)).status, 200, `day ${day + 2}`);
	}
	advance(3 * 24 * 3600_000);
	assert.equal((await req(app, "GET", "/v1/auth/session", undefined, token)).status, 401);
});

// ---- invite-only delivery: sealed jars and leases -----------------------------------------------------------------

const ALEX = { id: "fedcba9876543210fedcba9876543210", name: "Alex" };

test("the plain jar is never served: the old route is gone, even for a player with a grant", async () => {
	const { app, library, mojang, now } = setup();
	const jar = Buffer.alloc(1000, 7);
	await inviteOnly(app, library, jar);
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	const res = await req(app, "GET", "/v1/library/private/closed-addon/1.0.0", undefined, token);
	assert.equal(res.status, 410);
	assert.ok(!Buffer.from(await res.arrayBuffer()).includes(jar.subarray(0, 64)));
});

test("a sealed jar opens only with a lease for that player, release and session", async () => {
	const { app, library, mojang, now } = setup();
	const jar = Buffer.from(Array.from({ length: 1000 }, (_, i) => i % 251));
	await inviteOnly(app, library, jar);
	const steve = await signIn(app, mojang), alex = await signIn(app, mojang, ALEX);
	await grant(app, now, steve);
	await grant(app, now, alex);
	const sealed = await sealedOf(app, steve);
	assert.equal(sealed.subarray(0, 5).toString("ascii"), "MYRS1");
	const { lease } = await leaseOf(app, steve);
	const contentKey = unwrapLease(lease, steve);
	assert.deepEqual(openSealed(sealed, contentKey, lease), jar);

	// Another player's copy and lease are their own: neither opens the other's.
	const theirs = await sealedOf(app, alex), theirLease = (await leaseOf(app, alex)).lease;
	assert.equal(theirLease.uuid, ALEX.id);
	assert.throws(() => openSealed(theirs, contentKey, theirLease), "Steve's key on Alex's copy");
	assert.throws(() => openSealed(sealed, unwrapLease(theirLease, alex), lease), "Alex's key on Steve's copy");
	assert.throws(() => unwrapLease(lease, alex), "Steve's lease with Alex's session");

	// The same player signed in elsewhere has another session: the first lease doesn't open with it, a lease of its own does.
	const laptop = await signIn(app, mojang);
	assert.throws(() => unwrapLease(lease, laptop), "another session's token");
	assert.deepEqual(openSealed(sealed, unwrapLease((await leaseOf(app, laptop)).lease, laptop), lease), jar, "one copy, a lease per session");

	// Nothing about a sealed jar or a lease can be changed or moved.
	const flipped = Buffer.from(sealed);
	flipped[200] ^= 1;
	assert.throws(() => openSealed(flipped, contentKey, lease), "a flipped byte");
	assert.throws(() => openSealed(sealed.subarray(0, sealed.length - 1), contentKey, lease), "cut short");
	assert.throws(() => openSealed(sealed, contentKey, { ...lease, version: "1.0.1" }), "passed off as another version");
	assert.throws(() => openSealed(sealed, contentKey, { ...lease, id: "other-addon" }), "passed off as another addon");
	assert.throws(() => openSealed(sealed, contentKey, { ...lease, uuid: ALEX.id }), "passed off as another player's");
	assert.throws(() => unwrapLease({ ...lease, uuid: ALEX.id }, steve), "a lease's key moved to another player");
	assert.throws(() => unwrapLease({ ...lease, salt: "A".repeat(22) }, steve), "another salt");
});

test("a lease is signed by a lease key a root key certified, names the release, and lasts a week", async () => {
	const { app, library, mojang, now } = setup();
	const jar = Buffer.alloc(1000, 7);
	await inviteOnly(app, library, jar);
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	await sealedOf(app, token);
	const { lease, signatures, cert } = await leaseOf(app, token);
	assert.deepEqual({ id: lease.id, version: lease.version, size: lease.size, sha256: lease.sha256, uuid: lease.uuid }, { id: "closed-addon", version: "1.0.0", size: 1000, sha256: sha256Hex(jar), uuid: PLAYER.id });
	assert.equal(lease.issued, Math.floor(now() / 1000));
	assert.equal(lease.expires - lease.issued, LEASE_LIFE);
	assert.equal(LEASE_LIFE, 7 * 24 * 3600);
	assert.equal(cert.key, LEASE.publicText);
	assert.equal(cert.role, "lease");
	assert.ok(signer(leaseCertBytes(cert.key, cert.notAfter), cert.signatures, [ROOT.publicText]), "the certificate is a root key's");
	assert.ok(verify(leaseBytes(lease), signatures[0]!.sig, cert.key), "the lease is the lease key's");
	// Its dates and its key are what's signed: a later expiry, another player or a swapped key isn't this lease.
	assert.ok(!verify(leaseBytes({ ...lease, expires: lease.expires + 1 }), signatures[0]!.sig, cert.key));
	assert.ok(!verify(leaseBytes({ ...lease, uuid: ALEX.id }), signatures[0]!.sig, cert.key));
	assert.ok(!verify(leaseBytes({ ...lease, key: "A".repeat(80) }), signatures[0]!.sig, cert.key));
	// No other key the API holds signs leases, and the lease key signs nothing else.
	assert.ok(!verify(leaseBytes(lease), signatures[0]!.sig, INDEX.publicText));
	assert.ok(!JSON.stringify((await index(app)).body).includes(LEASE.publicText), "the lease key isn't in the index");
	// Nothing secret is kept beyond the content key: no token, no plain lease.
	const rows = JSON.stringify(library.store.db.prepare("SELECT listing_id, version, uuid, created FROM library_delivery_keys").all());
	assert.equal(rows, JSON.stringify([{ listing_id: "closed-addon", version: "1.0.0", uuid: PLAYER.id, created: now() }]));
});

test("a lease needs a session, a grant and a download, and a renewal is a new week", async () => {
	const { app, library, mojang, now, advance } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	assert.equal(await leaseStatus(app), 401, "no session");
	assert.equal(await leaseStatus(app, `myr_s_${"a".repeat(43)}`), 401, "a made-up session");
	const token = await signIn(app, mojang);
	assert.equal(await leaseStatus(app, token), 403, "no grant");
	await grant(app, now, token);
	assert.equal(await leaseStatus(app, token), 409, "nothing downloaded yet");
	assert.equal((await req(app, "POST", "/v1/library/private/closed-addon/9.9.9/lease", undefined, token)).status, 404, "no such version");
	assert.equal((await req(app, "POST", "/v1/library/private/good-addon/1.0.0/lease", undefined, token)).status, 403, "not an invite-only listing");
	assert.equal((await req(app, "GET", LEASE_PATH, undefined, token)).status, 404, "only asked for with POST");
	const sealed = await sealedOf(app, token);
	const first = (await leaseOf(app, token)).lease;
	advance(3 * 24 * 3600_000);
	const second = (await leaseOf(app, token)).lease;
	assert.equal(second.expires, first.expires + 3 * 24 * 3600, "counted from the renewal");
	assert.deepEqual(openSealed(sealed, unwrapLease(second, token), second), Buffer.alloc(1000, 7), "the copy already downloaded still opens");
	assert.equal((library.store.db.prepare("SELECT COUNT(*) AS n FROM library_downloads").get() as { n: number }).n, 1, "a lease isn't a download");
	// A session that ended gets no more leases.
	assert.equal((await req(app, "DELETE", "/v1/auth/session", undefined, token)).status, 200);
	assert.equal(await leaseStatus(app, token), 401, "signed out");
});

test("a revoked grant gets no lease and no jar, and a restored one opens the copy already held", async () => {
	const { app, library, mojang, now } = setup();
	const jar = Buffer.alloc(1000, 7);
	await inviteOnly(app, library, jar);
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	const old = await sealedOf(app, token);
	const oldKey = unwrapLease((await leaseOf(app, token)).lease, token);
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "revoke-grant", uuid: PLAYER.id }, now()))).status, 200);
	assert.equal(await leaseStatus(app, token), 403, "no renewal once revoked");
	assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 403);
	assert.equal(await leaseStatus(app, await signIn(app, mojang)), 403, "signing in again doesn't help");

	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "restore-grant", uuid: PLAYER.id }, now()))).status, 200);
	const { lease } = await leaseOf(app, token);
	assert.deepEqual(unwrapLease(lease, token), oldKey, "restored: a lease on the same key, so no download is needed");
	assert.deepEqual(openSealed(old, oldKey, lease), jar, "the copy the player already holds opens again");
});

test("revoking a leaked code ends the leases of exactly the players it let in", async () => {
	const { app, library, mojang, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const leaked = `myr-${"J".repeat(27)}`, kept = `myr-${"K".repeat(27)}`;
	for (const c of [leaked, kept]) await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(c)!), uses: 10, notAfter: Math.floor(now() / 1000) + 3600 }, now()));
	const steve = await signIn(app, mojang), alex = await signIn(app, mojang, ALEX);
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: leaked }, steve)).status, 200);
	assert.equal((await req(app, "POST", "/v1/library/redeem", { code: kept }, alex)).status, 200);
	await sealedOf(app, steve);
	await sealedOf(app, alex);
	const list = await (await req(app, "POST", "/v1/library/invites", invite({ action: "list" }, now()))).json() as { id: number }[];
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "revoke-all", invite: list[0]!.id }, now()))).status, 200);
	assert.equal(await leaseStatus(app, steve), 403);
	assert.equal(await leaseStatus(app, alex), 200, "another code's player keeps theirs");
	assert.equal(await leaseStatus(app, await signIn(app, mojang)), 403, "nor after signing in again");
});

test("a paused listing, public releases or a yanked version get no lease, whatever the player holds", async () => {
	const { app, library, mojang, now } = setup();
	const jar = Buffer.alloc(1000, 7);
	await inviteOnly(app, library, jar);
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	await sealedOf(app, token);
	assert.equal(await leaseStatus(app, token), 200);

	library.store.putRepo({ id: 103, installationId: 5, ownerId: 200, fullName: "dev/secret-releases", private: false }, 1);
	assert.equal(await leaseStatus(app, token), 503, "its releases went public: no lease, but not a revoke either");
	library.store.putRepo({ id: 103, installationId: 5, ownerId: 200, fullName: "dev/secret-releases", private: true }, 1);
	assert.equal(await leaseStatus(app, token), 200);

	const y = { id: "closed-addon", version: "1.0.0", sha256: sha256Hex(jar) };
	assert.equal((await req(app, "POST", "/v1/library/approvals", { kind: "yank", doc: { ...y, signatures: [signWith(LISTING, yankBytes(y))] } }, ADMIN)).status, 200);
	assert.equal(await leaseStatus(app, token), 404, "a yanked release isn't renewed");
	assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 404);

	assert.equal((await req(app, "POST", "/v1/library/listings/closed-addon/pause", undefined, ADMIN)).status, 200);
	assert.equal(await leaseStatus(app, token), 503, "paused: the player waits, keeping the lease they hold");
	assert.equal(await leaseStatus(app, await signIn(app, mojang, ALEX)), 403, "while someone without a grant has no access");
});

test("without a lease key and a root key's certificate for it, nothing is handed out", async () => {
	const tries: [string, Partial<LibraryConfig>][] = [
		["no key", { leaseKey: undefined }],
		["no certificate", { leaseCert: undefined }],
		["a certificate no root key signed", { leaseCert: leaseCert(1_900_000_000, OTHER) }],
		["a certificate for other dates than were signed", { leaseCert: JSON.stringify({ ...JSON.parse(leaseCert()), notAfter: 1_950_000_000 }) }],
		["a certificate for another key", { leaseKey: `ed25519-private:${Buffer.alloc(32, 9).toString("base64url")}` }],
		["not a certificate", { leaseCert: "{" }],
		["an expired certificate", { leaseCert: leaseCert(1_700_000_000) }],
	];
	for (const [what, over] of tries) {
		const { app, library, mojang, now } = setup(over);
		await inviteOnly(app, library, Buffer.alloc(1000, 7));
		const token = await signIn(app, mojang);
		await grant(app, now, token);
		assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 503, what);
		assert.equal(await leaseStatus(app, token), 503, what);
		assert.equal((await req(app, "GET", "/v1/library/private/closed-addon/1.0.0", undefined, token)).status, 410, "and no plain jar instead");
	}
});

test("no lease outlives the lease key's certificate, and none is issued in its last hour", async () => {
	const start = 1_800_000_000;
	const { app, library, mojang, now, advance } = setup({ leaseCert: leaseCert(start + 3 * 24 * 3600) });
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	await sealedOf(app, token);
	const { lease, cert } = await leaseOf(app, token);
	assert.equal(lease.expires, cert.notAfter, "three days, not seven");
	advance(3 * 24 * 3600_000 - 30 * 60_000);
	assert.equal(await leaseStatus(app, token), 503);
	assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 503);
});

test("leases are rate-limited per player, not per session", async () => {
	const { app, library, mojang, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	await sealedOf(app, token);
	for (let i = 0; i < 60; i++) assert.equal(await leaseStatus(app, token), 200);
	assert.equal(await leaseStatus(app, token), 429);
	assert.equal(await leaseStatus(app, await signIn(app, mojang)), 429, "a new session is the same player");
});

// ---- the storage key -----------------------------------------------------------------------------------------------

const storedJar = (store: Store) => Buffer.from((store.db.prepare("SELECT data FROM library_jars").get() as { data: Uint8Array }).data);
const storedKeys = (store: Store) => (store.db.prepare("SELECT uuid, key FROM library_delivery_keys ORDER BY uuid").all() as { uuid: string; key: Uint8Array }[])
	.map(r => ({ uuid: r.uuid, key: Buffer.from(r.key) }));

test("the database holds no plain invite-only jar and no plain content key", async () => {
	const { app, library, mojang, now, store } = setup();
	const jar = Buffer.concat([Buffer.from("PK\u0003\u0004"), Buffer.alloc(996, 7)]);
	await inviteOnly(app, library, jar);
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	const sealed = await sealedOf(app, token);
	const { lease } = await leaseOf(app, token);
	const contentKey = unwrapLease(lease, token);
	assert.deepEqual(openSealed(sealed, contentKey, lease), jar, "players still get the jar");

	const kept = storedJar(store);
	assert.ok(!kept.includes(jar.subarray(0, 64)), "the jar is stored encrypted");
	assert.ok(!kept.subarray(0, 4).equals(Buffer.from("PK\u0003\u0004")), "not as a zip");
	const keys = storedKeys(store);
	assert.equal(keys.length, 1);
	assert.ok(!keys[0]!.key.includes(contentKey), "the content key is stored encrypted");
	// Nor is the storage key itself anywhere in the database.
	const everything = JSON.stringify(store.db.prepare("SELECT * FROM library_jars").all()) + JSON.stringify(store.db.prepare("SELECT * FROM library_delivery_keys").all());
	assert.ok(!everything.includes(STORAGE) && !kept.includes(Buffer.from(STORAGE, "hex")));
});

test("without a usable storage key no invite-only jar is kept or handed out", async () => {
	for (const [what, storageKey] of [["no key", undefined], ["too short", "ab".repeat(31)], ["not hex", "zz".repeat(32)]] as const) {
		const { app, library, mojang, now } = setup({ storageKey });
		await ready(app);
		await hook(app, "installation", installation([{ id: 101, full_name: "dev/closed-addon", private: true }, { id: 103, full_name: "dev/secret-releases", private: true }]));
		const l = listingDoc({ id: "closed-addon", repoId: 101, source: "closed", downloadRepoId: 103 });
		await req(app, "POST", "/v1/library/approvals", { ...l, doc: { ...l.doc, access: "invite" } }, ADMIN);
		const jar = Buffer.alloc(1000, 7);
		await req(app, "POST", "/v1/library/approvals", { kind: "version", doc: versionDoc("1.0.0", sha256Hex(jar), LISTING, DEV, "closed-addon") }, ADMIN);
		assert.equal((await putJar(app, "closed-addon", "1.0.0", jar)).status, 503, `${what}: not kept`);
		const token = await signIn(app, mojang);
		await grant(app, now, token);
		assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 503, `${what}: not handed out`);
		assert.equal(await leaseStatus(app, token), 503, what);
	}
});

test("an API started with another storage key hands out nothing it kept, rather than garbage", async () => {
	const { app, library, mojang, now, store } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	await sealedOf(app, token);
	const other = setup({ storageKey: STORAGE_2 }, store);
	assert.equal((await req(other.app, "GET", SEALED, undefined, token)).status, 503, "the jar doesn't open");
	assert.equal(await leaseStatus(other.app, token), 409, "nor the content key: it's forgotten, and the player downloads afresh");
	assert.equal(storedKeys(store).length, 0);
	assert.equal((await req(other.app, "GET", SEALED, undefined, token)).status, 503, "which still needs the jar to open");
});

test("a stored value moved to another row doesn't open there", async () => {
	const { app, library, mojang, now, store } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const steve = await signIn(app, mojang);
	const alex = await signIn(app, mojang, ALEX);
	for (const t of [steve, alex]) {
		await grant(app, now, t);
		await sealedOf(app, t);
		await leaseOf(app, t);
	}
	// Steve's stored key copied over Alex's: it would open Steve's copy, so it opens nothing.
	const [a, b] = storedKeys(store);
	const steveKey = (a!.uuid === PLAYER.id ? a : b)!.key;
	store.db.prepare("UPDATE library_delivery_keys SET key = ? WHERE uuid = ?").run(steveKey, ALEX.id);
	assert.equal(await leaseStatus(app, alex), 409, "a key moved to another player opens nothing: it's forgotten");
	assert.equal(await leaseStatus(app, steve), 200, "Steve's own still works");
	const fresh = await sealedOf(app, alex);
	const { lease } = await leaseOf(app, alex);
	assert.deepEqual(openSealed(fresh, unwrapLease(lease, alex), lease), Buffer.alloc(1000, 7), "Alex downloads afresh with a key of their own");
	assert.ok(!storedKeys(store).find(k => k.uuid === ALEX.id)!.key.equals(steveKey));

	// A jar's stored bytes passed off as another release's.
	assert.equal((await req(app, "POST", "/v1/library/approvals", { kind: "version", doc: versionDoc("1.0.1", sha256Hex(Buffer.alloc(1000, 7)), LISTING, DEV, "closed-addon") }, ADMIN)).status, 200);
	store.db.prepare("INSERT INTO library_jars (listing_id, version, sha256, data, added) SELECT listing_id, '1.0.1', sha256, data, added FROM library_jars WHERE version = '1.0.0'").run();
	assert.equal((await req(app, "GET", "/v1/library/private/closed-addon/1.0.1/sealed", undefined, steve)).status, 503);
});

test("plain jars from before the storage key, and values under an old key, are sealed again at start", async () => {
	const { app, library, mojang, now, store } = setup();
	const jar = Buffer.alloc(1000, 7);
	await inviteOnly(app, library, jar);
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	const before = await sealedOf(app, token);
	const contentKey = unwrapLease((await leaseOf(app, token)).lease, token);

	// A key change: the old key still opens what it sealed, and the start seals it under the new one.
	const moved = setup({ storageKey: STORAGE_2, storageKeyOld: STORAGE }, store);
	const afterJar = storedJar(store), afterKey = storedKeys(store)[0]!.key;
	assert.ok(setup({ storageKey: STORAGE_2 }, store), "the old key is no longer needed");
	const { lease } = await leaseOf(moved.app, token);
	assert.deepEqual(unwrapLease(lease, token), contentKey, "the same content key, so copies already downloaded still open");
	assert.deepEqual(openSealed(before, contentKey, lease), jar);
	const later = setup({ storageKey: STORAGE_2 }, store);
	assert.equal((await req(later.app, "GET", SEALED, undefined, token)).status, 200, "served with the new key alone");
	assert.ok(storedJar(store).equals(afterJar) && storedKeys(store)[0]!.key.equals(afterKey), "nothing sealed twice");

	// A plain jar (kept by an API before the storage key) is sealed at the next start, and only if it is its row's jar.
	store.db.prepare("UPDATE library_jars SET data = ?").run(jar);
	setup({ storageKey: STORAGE_2 }, store);
	assert.ok(!storedJar(store).equals(jar), "sealed");
	assert.equal((await req(later.app, "GET", SEALED, undefined, token)).status, 200);
	store.db.prepare("UPDATE library_jars SET data = ?").run(Buffer.alloc(1000, 8));
	setup({ storageKey: STORAGE_2 }, store);
	assert.ok(storedJar(store).equals(Buffer.alloc(1000, 8)), "a jar that isn't its row's is left alone");
	assert.equal((await req(later.app, "GET", SEALED, undefined, token)).status, 503, "and isn't handed out");
});

test("a HEAD request for a sealed jar isn't a download", async () => {
	const { app, library, mojang, now, store } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	assert.equal((await req(app, "HEAD", SEALED, undefined, token)).status, 404);
	assert.equal((store.db.prepare("SELECT COUNT(*) AS n FROM library_downloads").get() as { n: number }).n, 0);
	assert.equal(storedKeys(store).length, 0, "and no key was made for it");
});

test("once a root key revokes the lease key, no lease is signed with it", async () => {
	const { app, library, mojang, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	await sealedOf(app, token);
	assert.equal(await leaseStatus(app, token), 200);
	const r = { seq: 1, keys: [LEASE.publicText] };
	assert.equal((await req(app, "POST", "/v1/library/approvals", { kind: "revocations", doc: { ...r, signatures: [signWith(ROOT, revocationsBytes(r))] } }, ADMIN)).status, 200);
	assert.equal(await leaseStatus(app, token), 503);
	assert.equal((await req(app, "GET", SEALED, undefined, token)).status, 503);
});

// ---- unlisted invite-only addons ---------------------------------------------------------------------------------

async function privateIndexOf(app: App, token: string) {
	const res = await req(app, "GET", "/v1/library/private/index.json", undefined, token);
	assert.equal(res.status, 200);
	assert.equal(res.headers.get("cache-control"), "private, no-store");
	const w = await res.json() as { body: string; signatures: Sig[] };
	return { w, body: JSON.parse(w.body) as { uuid: string; issued: number; expires: number; addons: { listing: { id: string }; info: Record<string, unknown> }[] } };
}

const unlist = (app: App, now: () => number, listed = false, by = DEV) => req(app, "POST", "/v1/library/invites", invite({ action: "listed", listed }, now(), by));

test("an unlisted addon is in no public list, page, index, icon or details", async () => {
	const { app, library, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	library.store.putIcon("closed-addon", Buffer.from("png"));
	assert.ok((await index(app)).body.addons.some((a: any) => a.listing.id === "closed-addon"), "listed to begin with");
	assert.equal((await unlist(app, now)).status, 200);
	assert.ok(!(await index(app)).body.addons.some((a: any) => a.listing.id === "closed-addon"), "not in the signed index");
	assert.ok(!JSON.stringify((await index(app)).body).includes("closed-addon"), "not even its id");
	const all = await (await req(app, "GET", "/v1/library/addons")).json() as { id: string }[];
	assert.ok(!all.some(a => a.id === "closed-addon"), "not in the list the website is built from");
	for (const path of ["/v1/library/addons/closed-addon", "/v1/library/addons/closed-addon/details.json", "/v1/library/addons/closed-addon/icon.png"]) {
		assert.equal((await req(app, "GET", path)).status, 404, path);
	}
	assert.equal((await unlist(app, now, true)).status, 200);
	assert.ok((await index(app)).body.addons.some((a: any) => a.listing.id === "closed-addon"), "listed again");
});

test("only the listing's developer can unlist it, and only an invite-only listing", async () => {
	const { app, library, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	assert.equal((await unlist(app, now, false, OTHER)).status, 403, "another key");
	const unsigned = await req(app, "POST", "/v1/library/invites", { request: { ...invite({ action: "listed", listed: false }, now()).request, listed: "no" }, signatures: [] });
	assert.equal(unsigned.status, 400, "listed must be true or false");
	await req(app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ id: "good-addon", action: "listed", listed: false }, now()))).status, 403, "a public listing can't be hidden (and isn't told apart from none)");
});

test("a player's private index has exactly the unlisted addons they were let into, signed for them", async () => {
	const { app, library, mojang, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	await unlist(app, now);
	const steve = await signIn(app, mojang), alex = await signIn(app, mojang, ALEX);
	assert.equal((await req(app, "GET", "/v1/library/private/index.json")).status, 401, "signed in only");
	assert.deepEqual((await privateIndexOf(app, alex)).body.addons, [], "nothing for a player without a code");

	await grant(app, now, steve);
	const { w, body } = await privateIndexOf(app, steve);
	assert.deepEqual(body.addons.map(a => a.listing.id), ["closed-addon"]);
	assert.equal(body.uuid, PLAYER.id);
	assert.ok(typeof body.addons[0]!.info.name === "string" && (body.addons[0]!.info.name as string).length > 0, "with its name, for the player");
	const statement = { uuid: PLAYER.id, issued: body.issued, expires: body.expires, bodySha256: sha256Hex(Buffer.from(w.body, "utf8")) };
	assert.ok(signer(privateSnapshotBytes(statement), w.signatures, [INDEX.publicText]), "signed by the index key over a statement naming the player");
	assert.ok(!signer(snapshotBytes(statement), w.signatures, [INDEX.publicText]), "so it can't pass for the public index");
	assert.ok(!signer(privateSnapshotBytes({ ...statement, uuid: ALEX.id }), w.signatures, [INDEX.publicText]), "nor for another player's");
	assert.equal(body.expires - body.issued, 24 * 3600);

	// The code installs it as for any invite-only addon, and its icon and details come with the grant.
	await sealedOf(app, steve);
	await leaseOf(app, steve);
	assert.equal((await req(app, "GET", "/v1/library/private/closed-addon/icon.png", undefined, alex)).status, 403);

	// A revoked player's private index loses it; a listed invite-only addon is in the public index, not this one.
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "revoke-grant", uuid: PLAYER.id }, now()))).status, 200);
	assert.deepEqual((await privateIndexOf(app, steve)).body.addons, []);
	assert.equal((await req(app, "POST", "/v1/library/invites", invite({ action: "restore-grant", uuid: PLAYER.id }, now()))).status, 200);
	await unlist(app, now, true);
	assert.deepEqual((await privateIndexOf(app, steve)).body.addons, []);
});

test("a redeemed code names the unlisted addon it let the player into", async () => {
	const { app, library, mojang, now } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	await unlist(app, now);
	const token = await signIn(app, mojang);
	const code = `myr-${"Q".repeat(27)}`;
	await req(app, "POST", "/v1/library/invites", invite({ action: "create", codeSha256: sha256Hex(canonicalCode(code)!), uses: 1, notAfter: Math.floor(now() / 1000) + 3600 }, now()));
	const res = await req(app, "POST", "/v1/library/redeem", { code }, token);
	assert.equal(res.status, 200);
	assert.equal((await res.json() as { listing: string }).listing, "closed-addon");
});

// ---- the developer dashboard -------------------------------------------------------------------------------------

const DASH = "https://myriadclient.dev";
type Setup = ReturnType<typeof setup>;

/** The cookies a response sets, by name, with their attributes. */
function cookies(res: Response) {
	const out = new Map<string, { value: string; attrs: string }>();
	for (const line of res.headers.getSetCookie()) {
		const [pair, ...rest] = line.split(";");
		const i = pair!.indexOf("=");
		out.set(pair!.slice(0, i).trim(), { value: pair!.slice(i + 1), attrs: rest.join(";").toLowerCase() });
	}
	return out;
}

/** Signs `code`'s GitHub user in to the dashboard; answers the session cookie (or the redirect, when refused). */
async function dashSignIn(t: Setup, code: string) {
	const start = await req(t.app, "GET", "/v1/dev/auth/github");
	assert.equal(start.status, 302);
	const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
	const stateCookie = cookies(start).get("__Host-myr_dev_state")!;
	assert.ok(stateCookie.attrs.includes("httponly") && stateCookie.attrs.includes("secure") && stateCookie.attrs.includes("samesite=lax"));
	const back = await req(t.app, "GET", `/v1/dev/auth/github/callback?state=${state}&code=${code}`, undefined, undefined, { cookie: `__Host-myr_dev_state=${stateCookie.value}` });
	assert.equal(back.status, 302);
	const session = cookies(back).get("__Host-myr_dev");
	return { location: back.headers.get("location")!, cookie: session ? `__Host-myr_dev=${session.value}` : undefined, attrs: session?.attrs };
}

const dashGet = (t: Setup, path: string, cookie?: string) => req(t.app, "GET", path, undefined, undefined, { ...(cookie ? { cookie } : {}), origin: DASH });

async function dashCsrf(t: Setup, cookie: string) {
	return (await (await dashGet(t, "/v1/dev/session", cookie)).json() as { csrf: string }).csrf;
}

const dashAct = (t: Setup, cookie: string, csrf: string, body: Record<string, unknown>, id = "closed-addon", origin = DASH) =>
	req(t.app, "POST", `/v1/dev/listings/${id}/actions`, body, undefined, { cookie, origin, "x-myriad-csrf": csrf });

function owner(t: Setup, twoFactor: boolean | undefined = true) {
	t.oauth.users.set("owner", { id: 200, login: "dev", twoFactor, orgs: [] });
}

test("signing in to the dashboard needs GitHub two-factor authentication", async () => {
	const t = setup();
	owner(t);
	const ok = await dashSignIn(t, "owner");
	assert.equal(ok.location, `${DASH}/dashboard/`);
	assert.ok(ok.cookie && ok.attrs!.includes("httponly") && ok.attrs!.includes("secure") && ok.attrs!.includes("samesite=lax") && ok.attrs!.includes("path=/"));
	const me = await (await dashGet(t, "/v1/dev/session", ok.cookie)).json() as { login: string; recent: boolean };
	assert.equal(me.login, "dev");
	assert.equal(me.recent, true);

	for (const [what, tf] of [["2FA off", false], ["GitHub doesn't say", undefined]] as const) {
		t.oauth.users.set("no2fa", { id: 200, login: "dev", twoFactor: tf, orgs: [] });
		const r = await dashSignIn(t, "no2fa");
		assert.equal(r.location, `${DASH}/dashboard/?error=2fa`, what);
		assert.equal(r.cookie, undefined, what);
	}
	assert.equal((await dashGet(t, "/v1/dev/session")).status, 401);
});

test("a sign-in's state is this browser's and works once", async () => {
	const t = setup();
	owner(t);
	const start = await req(t.app, "GET", "/v1/dev/auth/github");
	const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
	const mine = cookies(start).get("__Host-myr_dev_state")!.value;
	const back = (s: string, c: string) => req(t.app, "GET", `/v1/dev/auth/github/callback?state=${s}&code=owner`, undefined, undefined, { cookie: `__Host-myr_dev_state=${c}` });
	assert.equal((await back(state, "someone-elses")).headers.get("location"), `${DASH}/dashboard/?error=expired`, "another browser's state");
	const start2 = await req(t.app, "GET", "/v1/dev/auth/github");
	const s2 = new URL(start2.headers.get("location")!).searchParams.get("state")!, c2 = cookies(start2).get("__Host-myr_dev_state")!.value;
	assert.equal((await back(s2, c2)).headers.get("location"), `${DASH}/dashboard/`);
	assert.equal((await back(s2, c2)).headers.get("location"), `${DASH}/dashboard/?error=expired`, "used once");
	t.advance(11 * 60_000);
	assert.equal((await back(state, mine)).headers.get("location"), `${DASH}/dashboard/?error=expired`, "too old");
});

test("without the OAuth app or the storage key nobody signs in to the dashboard", async () => {
	const noKey = setup({ storageKey: undefined });
	assert.equal((await req(noKey.app, "GET", "/v1/dev/auth/github")).headers.get("location"), `${DASH}/dashboard/?error=unavailable`, "no storage key");
	// No OAuth app configured: the library made without one.
	const t = setup();
	const bare = createLibrary(t.store.db, { ...t.library.config, githubOAuth: undefined } as LibraryConfig, undefined, 1, t.now, t.mojang, undefined);
	const app = behindProxy(createApp(t.store, base, t.now, bare));
	assert.equal((await req(app, "GET", "/v1/dev/auth/github")).headers.get("location"), `${DASH}/dashboard/?error=unavailable`, "no OAuth app");
});

test("the GitHub token is kept only under the storage key", async () => {
	const t = setup();
	owner(t);
	await dashSignIn(t, "owner");
	const rows = JSON.stringify(t.store.db.prepare("SELECT * FROM dev_sessions").all(), (_k, v) => (v instanceof Uint8Array ? Buffer.from(v).toString("latin1") : v));
	assert.ok(!rows.includes("gho_token_for_owner"));
});

test("the dashboard shows a developer exactly the invite-only listings their GitHub account or organisation owns", async () => {
	const t = setup();
	await inviteOnly(t.app, t.library, Buffer.alloc(1000, 7));
	owner(t);
	t.oauth.users.set("stranger", { id: 999, login: "stranger", twoFactor: true, orgs: [] });
	t.oauth.users.set("orgadmin", { id: 555, login: "orgadmin", twoFactor: true, orgs: [200] });
	const ids = async (code: string) => (await (await dashGet(t, "/v1/dev/listings", (await dashSignIn(t, code)).cookie)).json() as { id: string }[]).map(l => l.id);
	assert.deepEqual(await ids("owner"), ["closed-addon"]);
	assert.deepEqual(await ids("stranger"), []);
	assert.deepEqual(await ids("orgadmin"), ["closed-addon"], "an admin of the owning organisation");
	await req(t.app, "POST", "/v1/library/approvals", listingDoc(), ADMIN);
	assert.ok(!(await ids("owner")).includes("good-addon"), "a public listing has nothing to manage here");

	// An organisation role is asked of GitHub again after ten minutes: a removed admin loses it then.
	const admin = (await dashSignIn(t, "orgadmin")).cookie!;
	t.oauth.users.get("orgadmin")!.orgs = [];
	assert.equal((await (await dashGet(t, "/v1/dev/listings", admin)).json() as unknown[]).length, 1, "still within ten minutes");
	t.advance(11 * 60_000);
	assert.equal((await (await dashGet(t, "/v1/dev/listings", admin)).json() as unknown[]).length, 0);

	// A repository moved to another owner isn't its old owner's to manage (the maintainer checks it first).
	t.library.store.putRepo({ id: 101, installationId: 5, ownerId: 777, fullName: "someone/closed-addon", private: true }, 1);
	assert.deepEqual(await ids("owner"), []);
});

test("dashboard changes need the dashboard's origin and the session's CSRF token, and are logged", async () => {
	const t = setup();
	await inviteOnly(t.app, t.library, Buffer.alloc(1000, 7));
	owner(t);
	const { cookie } = await dashSignIn(t, "owner");
	const csrf = await dashCsrf(t, cookie!);
	const create = { action: "create", codeSha256: "c".repeat(64), uses: 3, notAfter: Math.floor(t.now() / 1000) + 3600, label: "web" };
	assert.equal((await dashAct(t, cookie!, csrf, create, "closed-addon", "https://evil.example")).status, 403, "another origin");
	assert.equal((await dashAct(t, cookie!, "x".repeat(csrf.length), create)).status, 403, "a wrong token");
	assert.equal((await req(t.app, "POST", "/v1/dev/listings/closed-addon/actions", create, undefined, { cookie: cookie!, origin: DASH })).status, 403, "no token");
	assert.equal((await req(t.app, "POST", "/v1/dev/listings/closed-addon/actions", create, undefined, { origin: DASH, "x-myriad-csrf": csrf })).status, 401, "no session");
	const made = await dashAct(t, cookie!, csrf, create);
	assert.equal(made.status, 200);
	const list = await (await dashAct(t, cookie!, csrf, { action: "list" })).json() as { label: string; usesLeft: number }[];
	assert.deepEqual(list.map(i => [i.label, i.usesLeft]), [["web", 3]]);
	assert.equal((await dashAct(t, cookie!, csrf, { action: "listed", listed: false })).status, 200);
	assert.equal(t.library.store.listing("closed-addon")!.listed, false);
	assert.equal((await dashAct(t, cookie!, csrf, { action: "create", codeSha256: "nope" })).status, 400, "the same checks as a signed request");
	assert.equal((await dashAct(t, cookie!, csrf, { action: "dashboard", dashboard: true })).status, 400, "the dashboard can't switch itself");
	assert.equal((await dashAct(t, cookie!, csrf, create, "good-addon")).status, 404);

	const log = await (await dashAct(t, cookie!, csrf, { action: "log" })).json() as { actor: string; action: string; detail: string }[];
	assert.deepEqual(log.map(l => [l.actor, l.action]), [["github:dev", "listed"], ["github:dev", "create"]]);
	assert.match(log[1]!.detail, /3 uses/);
});

test("making codes from the dashboard needs a sign-in in the last hour", async () => {
	const t = setup();
	await inviteOnly(t.app, t.library, Buffer.alloc(1000, 7));
	owner(t);
	const { cookie } = await dashSignIn(t, "owner");
	const csrf = await dashCsrf(t, cookie!);
	t.advance(61 * 60_000);
	const r = await dashAct(t, cookie!, csrf, { action: "create", codeSha256: "d".repeat(64), uses: 1, notAfter: Math.floor(t.now() / 1000) + 3600, label: "" });
	assert.equal(r.status, 403);
	assert.equal((await r.json() as { reauth?: boolean }).reauth, true);
	assert.equal((await dashAct(t, cookie!, csrf, { action: "list" })).status, 200, "anything else still works");
	t.advance(11 * 60 * 60_000);
	assert.equal((await dashGet(t, "/v1/dev/session", cookie)).status, 401, "a session lasts 12 hours");
});

test("a developer turns the dashboard off with their signing key, and only the key turns it on", async () => {
	const t = setup();
	await inviteOnly(t.app, t.library, Buffer.alloc(1000, 7));
	owner(t);
	const { cookie } = await dashSignIn(t, "owner");
	const csrf = await dashCsrf(t, cookie!);
	assert.equal((await req(t.app, "POST", "/v1/library/invites", invite({ action: "dashboard", dashboard: false }, t.now()))).status, 200);
	const r = await dashAct(t, cookie!, csrf, { action: "list" });
	assert.equal(r.status, 403);
	assert.match((await r.json() as { error: string }).error, /signing key/);
	assert.equal((await req(t.app, "POST", "/v1/library/invites", invite({ action: "dashboard", dashboard: true }, t.now(), OTHER))).status, 403, "not another key");
	assert.equal((await req(t.app, "POST", "/v1/library/invites", invite({ action: "dashboard", dashboard: true }, t.now()))).status, 200);
	assert.equal((await dashAct(t, cookie!, csrf, { action: "list" })).status, 200);
	// The signed requests are in the log too, under the key that made them.
	const log = await (await req(t.app, "POST", "/v1/library/invites", invite({ action: "log" }, t.now()))).json() as { actor: string; action: string }[];
	assert.deepEqual(log.map(l => l.action), ["dashboard", "dashboard"]);
	assert.ok(log.every(l => l.actor.startsWith("key:")));
});

test("only the dashboard's origin gets credentialed CORS, and only on its routes", async () => {
	const t = setup();
	const pre = (path: string, origin: string) => t.app.request(path, { method: "OPTIONS", headers: { origin, "access-control-request-method": "POST", "access-control-request-headers": "content-type,x-myriad-csrf" } });
	const ok = await pre("/v1/dev/listings/x/actions", DASH);
	assert.equal(ok.headers.get("access-control-allow-origin"), DASH);
	assert.equal(ok.headers.get("access-control-allow-credentials"), "true");
	const evil = await pre("/v1/dev/listings/x/actions", "https://evil.example");
	assert.ok(evil.headers.get("access-control-allow-origin") !== "https://evil.example" && evil.headers.get("access-control-allow-origin") !== "*");
	const open = await t.app.request("/v1/index.json", { headers: { origin: "https://anyone.example" } });
	assert.equal(open.headers.get("access-control-allow-origin"), "*");
	assert.equal(open.headers.get("access-control-allow-credentials"), null);
});

test("signing out of the dashboard ends the session, and needs the CSRF token", async () => {
	const t = setup();
	owner(t);
	const { cookie } = await dashSignIn(t, "owner");
	const csrf = await dashCsrf(t, cookie!);
	assert.equal((await req(t.app, "POST", "/v1/dev/signout", undefined, undefined, { cookie: cookie!, origin: DASH })).status, 403);
	assert.equal((await req(t.app, "POST", "/v1/dev/signout", undefined, undefined, { cookie: cookie!, origin: DASH, "x-myriad-csrf": csrf })).status, 200);
	assert.equal((await dashGet(t, "/v1/dev/session", cookie)).status, 401);
});

test("deleting a listing removes everything kept for it, and only a paused one", async () => {
	const { app, library, mojang, now, store } = setup();
	await inviteOnly(app, library, Buffer.alloc(1000, 7));
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	await sealedOf(app, token);
	await leaseOf(app, token);
	const del = (token_ = ADMIN) => app.request("/v1/library/listings/closed-addon", { method: "DELETE", headers: { authorization: `Bearer ${token_}`, "x-forwarded-for": "10.9.0.2" } });
	assert.equal((await del(CLOSED)).status, 403, "the maintainer only");
	assert.equal((await del()).status, 409, "not while it's live");
	assert.equal((await req(app, "POST", "/v1/library/listings/closed-addon/pause", undefined, ADMIN)).status, 200);
	assert.equal((await del()).status, 200);
	assert.equal(library.store.listing("closed-addon"), undefined);
	for (const table of ["library_versions", "library_jars", "library_delivery_keys", "library_invites", "library_grants", "library_downloads", "library_actions"]) {
		assert.equal((store.db.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE listing_id = 'closed-addon'`).get() as { n: number }).n, 0, table);
	}
	assert.equal((await del()).status, 404, "gone");
	assert.equal(await leaseStatus(app, token), 403, "and nothing is handed out for it");
});

/**
 * Writes what a player's game receives (a sealed jar, its lease, the session it was issued to) for core's tests, which
 * must read exactly what this API makes: `LEASE_FIXTURE=<file> npm test`.
 */
test("the game's fixture is made by this API's own code", { skip: !process.env.LEASE_FIXTURE }, async () => {
	const { app, library, mojang, now } = setup();
	const jar = Buffer.from(process.env.LEASE_FIXTURE_JAR ? (await import("node:fs")).readFileSync(process.env.LEASE_FIXTURE_JAR) : Buffer.alloc(1000, 7));
	await inviteOnly(app, library, jar);
	const token = await signIn(app, mojang);
	await grant(app, now, token);
	const sealed = await sealedOf(app, token);
	const answer = await leaseOf(app, token);
	(await import("node:fs")).writeFileSync(process.env.LEASE_FIXTURE!, JSON.stringify({ root: ROOT.publicText, token, now: Math.floor(now() / 1000), jar: jar.toString("base64"), sealed: sealed.toString("base64"), answer }, null, "\t") + "\n");
});

/** Requests as the front proxy (on our own network) hands them on; tests without it reached the API directly. */
function behindProxy<T extends { request: (...a: any[]) => any }>(app: T): T {
	const request = app.request.bind(app);
	app.request = ((input: any, init?: any, env?: any, ctx?: any) => request(input, init, env ?? { incoming: { socket: { remoteAddress: "172.18.0.2" } } }, ctx)) as T["request"];
	return app;
}
