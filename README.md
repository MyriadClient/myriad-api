# Myriad API

The web API behind [Myriad](https://myriadclient.dev/): shared configs and the Myriad Library. A small TypeScript
service (Hono on Node 24, SQLite through Node's built-in `node:sqlite`), deployed on Coolify at
`https://api.myriadclient.dev`.

## Endpoints (v1)

| | |
|---|---|
| `POST /v1/configs` | Publish a shared config (the JSON a Myriad client builds, `ConfigShare` format 1). `201 {code, url, deleteKey}`. Anonymous, limited per address (10 an hour, 50 a day by default), 256 KiB at most. |
| `GET /v1/configs/:code` | The shared config with that code (`myriad_` and six letters or digits). Open to any origin, so the website can show it. |
| `DELETE /v1/configs/:code` | With `Authorization: Bearer <deleteKey>`: deletes it. Only the publisher has the key (the client keeps it); the server stores its hash. |
| `GET /health` | `{ok: true}` |

The server rebuilds every share from a whitelist (unknown fields dropped, types checked, lengths capped, colours hex
only) and never stores a value for a setting the client marked protected. See [SECURITY.md](SECURITY.md) for how the
API protects players, and how to report a problem.

## Running

```bash
npm install
npm run dev        # http://localhost:3000, database in data/myriad.db
npm test
```

A Myriad dev client talks to it with `-Dmyriad.api=http://localhost:3000` (and `-Dmyriad.site=http://localhost:3001`
for links to a local website).

## Deploying (Coolify)

A Dockerfile application from this repository, with a persistent volume at `/data`, the domain
`api.myriadclient.dev`, and port 3000. Environment (all optional):

| | |
|---|---|
| `SITE_URL` | the website, for share links (`https://myriadclient.dev`) |
| `UPLOADS_PER_HOUR`, `UPLOADS_PER_DAY` | publishing limits per client (10, 50) |
| `GLOBAL_UPLOADS_PER_HOUR` | publishing ceiling for everyone together (2000) |
| `READS_PER_MINUTE`, `MISSES_PER_MINUTE` | fetches per client, and how many may be codes that don't exist (120, 20) |
| `DELETES_PER_HOUR` | delete attempts per client (30) |
| `MAX_SHARE_BYTES` | largest share (262144) |
| `TRUSTED_PROXIES` | proxies in front that append to `X-Forwarded-For` (1 for Coolify's Traefik; 0 when nothing is in front) |

`TRUSTED_PROXIES` must match the deployment: too high and clients can forge their address past the limits, too low
and every client shares the proxy's. **Behind Cloudflare's proxy (orange cloud) and Coolify's Traefik, set it to 2.**
Then also allow only Cloudflare's addresses to reach the server directly (a firewall rule, or a Cloudflare Tunnel):
a request that skips Cloudflare could otherwise put an address of its choosing in the second-to-last place.

The API keeps a daily copy of its database in `/data/backups` (the last seven). That guards against bad writes, not
against losing the server: copy `/data/backups` off the server too.

## The Myriad Library

The Library (`src/library/`) lists addons Myriad has checked, for the client's Browse button and the website. The API
never signs a listing or a version: the maintainer's listing key and the public builder's version key do, and the API
accepts them only when the right key, certified by Myriad's root keys, signed them. It signs only the index (which
listings and versions are current) with the index key, every hour and on each change.

| | |
|---|---|
| `GET /v1/index.json` | the signed index (ETag, `max-age=300`) |
| `GET /v1/library/addons[/:id[/icon.png]]` | listings for the website |
| `POST /v1/github/webhook` | the Myriad Library GitHub App's events (HMAC checked, each delivery once) |
| `/v1/library/builds/:id[/started\|/result]`, `/v1/library/checks[/:id]` | the builders, each with its own token |
| `/v1/library/pending`, `/submissions/:id/accept\|reject`, `/approvals`, `/listings/:id/pause`, `PUT /v1/library/jars/:id/:version` | the maintainer (admin token; approvals carry their own signatures) |
| `POST /v1/auth/minecraft/start\|finish`, `/v1/auth/session[s]` | signing in from the game with a Minecraft account |
| `POST /v1/library/invites` | a developer's invites and grants (each request signed with a key the listing names) |
| `POST /v1/library/redeem`, `GET /v1/library/grants`, `GET /v1/library/private/:id/details.json` | a signed-in player's codes and invite-only addons |
| `GET /v1/library/private/:id/:version/sealed` | an invite-only release, encrypted for the player asking |
| `POST /v1/library/private/:id/:version/lease` | a week's lease that opens it, signed with the lease key; refused once the grant is gone |
| `GET /v1/library/private/index.json` | the signed-in player's private index: the unlisted invite-only addons a code let them into, signed with the index key over a statement naming the player |
| `GET /v1/library/private/:id/icon.png` | an invite-only addon's icon, for a player with a grant (an unlisted one has no public icon) |
| `GET /v1/dev/auth/github` → GitHub → `/v1/dev/auth/github/callback` | the developer dashboard's sign-in (a separate OAuth app, `read:user read:org`, two-factor required) |
| `GET /v1/dev/session`, `POST /v1/dev/signout` | the dashboard session (an httpOnly `__Host-` cookie) and its CSRF token |
| `GET /v1/dev/listings`, `POST /v1/dev/listings/:id/actions` | the invite-only listings the developer owns (or admins the organisation of), and the same actions as `libraryInvite`, logged |

Invite-only jars are never served plain. A player's copy is sealed with a key of its own, and the lease that opens it
is tied to their session and expires; the game asks for one at every online start, so a revoked grant stops the addon
loading at the next online start, and within a week offline. Stored jars and copies' keys are encrypted with the
storage key. That is a licensing
measure, not copy protection: the game has to open the jar to run it, so a determined player can still copy it.

Each part is off until its settings are set (tokens are given as SHA-256 hex hashes, so the server never holds them):

| | |
|---|---|
| `LIBRARY_INDEX_KEY` | `ed25519-private:...`, the index key (its certificate is posted to `/approvals`) |
| `LIBRARY_LEASE_KEY`, `LIBRARY_LEASE_CERT` | `ed25519-private:...`, the key that signs leases and nothing else, and its certificate from a root key as JSON (`{"notAfter": <unix seconds>, "signatures": [...]}`, over `myriad-library-key:1` with `role=lease`). Without both, invite-only addons aren't handed out. Renew the certificate before it lapses: the API stops issuing leases an hour before, and every invite-only addon stops loading within a week of that |
| `LIBRARY_STORAGE_KEY`, `LIBRARY_STORAGE_KEY_OLD` | 64 hex digits (`openssl rand -hex 32`): encrypts stored invite-only jars and players' copy keys. Without it, invite-only jars aren't kept or handed out. While changing it, give the previous one as `_OLD`: everything is sealed again under the new key at start, then `_OLD` can go |
| `GITHUB_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_SECRET` | the developer dashboard's GitHub OAuth app (its own app, with no repository access; callback `https://api.myriadclient.dev/v1/dev/auth/github/callback`). Without them (or the storage key, which keeps the GitHub tokens), nobody signs in to the dashboard |
| `LIBRARY_DASHBOARD_ORIGIN` | where the dashboard is (`https://myriadclient.dev`): the only origin its credentialed routes answer |
| `LIBRARY_ADMIN_TOKEN_SHA256` | the maintainer's token, hashed |
| `LIBRARY_BUILDER_OPEN_TOKEN_SHA256`, `LIBRARY_BUILDER_CLOSED_TOKEN_SHA256` | the two builders' tokens, hashed |
| `GITHUB_WEBHOOK_SECRET` | the Library App's webhook secret |
| (none for the Library App) | its key lives only in the private builder; the API keeps no key to developers' repositories |
| `GITHUB_DISPATCH_APP_ID`, `GITHUB_DISPATCH_PRIVATE_KEY`, `GITHUB_DISPATCH_INSTALLATION_ID` | the private App that starts builder runs |
| `LIBRARY_BUILDER_OPEN_REPO`, `LIBRARY_BUILDER_CLOSED_REPO` | `MyriadClient/myriad-builder`, `MyriadClient/myriad-builder-private` |
| `MYRIAD_OWNER_ID` | GitHub's number for the MyriadClient organisation (its repositories may use Myriad's reserved ids) |
| `WEBSITE_DEPLOY_HOOK`, `WEBSITE_DEPLOY_TOKEN` | optional, and not needed by Myriad's website, which reads the Library live: rebuild a statically built site when listings change (at most every ten minutes) |
| `LIBRARY_SUBMISSIONS_PER_DAY` | releases one installation may submit a day (20) |
