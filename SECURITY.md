# Security

## Reporting a vulnerability

Please don't open a public issue. Report it privately through GitHub's
[security advisories](https://github.com/MyriadClient/myriad-api/security/advisories/new) for this repository. We'll
answer within a few days and credit you in the fix unless you'd rather we didn't.

## How the API protects players

- **No cookies, and accounts only for invite-only addons.** A share is public to anyone with its code; only its
  publisher can delete it. Signing in (optional, from the game) proves a Minecraft account through Mojang's
  `hasJoined` check, so no password or Mojang token ever reaches the API. A session is a 256-bit token kept only as its
  SHA-256 hash, sent as a bearer token by the game (never a cookie), ended after 30 days unused, 90 days after
  sign-in, or on sign-out.
- **Invite codes are made by the developer's tool and never sent**: the API keeps only their hash. Developer requests
  are signed with a key the listing names, valid for five minutes and only once. Redeeming is rate-limited and every
  failure answers the same.
- **Invite-only jars have no public address, and the API holds no key to developers' repositories.** The maintainer
  uploads each jar with its signed version; the API keeps it only if it is exactly the jar the listing key signed.
- **Invite-only jars are handed out sealed, never plain.** Each player's copy is encrypted (AES-256-GCM) with a key
  of its own, bound to the release and the player. It opens only with a lease: a statement signed with a lease key
  that a root key certified, good for a week, carrying the copy's key wrapped for the session that asked. A lease is
  issued only while the player holds a grant, and the game asks for one at every start it can reach the API, so a
  revoke takes effect at the player's next online start and within a week offline. The copy's key is kept (only a
  lease ever carries it), so a restored grant works again at the player's next start. The lease key signs nothing else, and no other key signs leases.
- **Stored jars and copies' keys are encrypted at rest** (AES-256-GCM) with a storage key that lives only in the
  API's environment (`LIBRARY_STORAGE_KEY`), each bound to what it is, so the database or a backup on its own holds
  nothing usable and a value moved to another row doesn't open. Whoever controls the running API can still read
  them: it has to seal jars for players. Backups taken before the storage key was set still hold plain jars and
  should be deleted; the live database is vacuumed after values are sealed again.
- **The lease key can be revoked** like any Library key: once the root-signed revocations list it, the API signs no
  more leases with it, and leases already issued end within their week. Its certificate is short-lived too; when it
  lapses (or the API stops issuing an hour before), every invite-only addon stops loading within a week.
- **The developer dashboard** signs developers in with a separate GitHub OAuth app that asks only `read:user` and
  `read:org` (no repository access), and only when GitHub says two-factor authentication is on. A listing is managed
  by its repository's owner or an admin of the owning organisation (checked against GitHub at most ten minutes ago),
  and only while its developer leaves the dashboard on: a request signed with their key turns it off, and only the key
  turns it on. Sessions are httpOnly, Secure, SameSite=Lax `__Host-` cookies, hashed at rest, 12 hours long; every
  change also needs the session's CSRF token and the dashboard's Origin, and only that origin gets credentialed CORS.
  Making codes needs a sign-in in the last hour; codes are made in the browser, so only their hash arrives. The GitHub
  token is kept only under the storage key. Every change, from the dashboard or a signed request, is logged.
- **What that doesn't do.** The game must open the jar to run it, so a player with a grant can still get at it with
  enough effort. Sealing keeps the plain file out of the mods folder and makes grants count; it is not copy
  protection, and nothing here tries to stop debugging or memory inspection.
- **Delete keys** are 192 random bits, given to the publisher once. The server stores only their SHA-256 hash and
  compares in constant time.
- **No addresses stored.** Client addresses are used, in memory only, for rate limits, and forgotten.
- **Private settings never reach the server**: Myriad leaves out every setting an addon marks `protect()` before
  uploading. The server also drops any value sent for a setting marked protected.
- **Strict input.** A share is rebuilt from a whitelist: unknown fields are dropped, every field is type-checked and
  capped in length, nesting is limited, and colours (which the website uses in styles) must be hex, so a share can't
  make a viewer's browser load anything.
- **Limits** per client on publishing (and on publish attempts), reading, guessing codes, and deleting, plus a ceiling
  on publishing for everyone together. Behind the proxy, the client's address is the one the proxy appended to
  X-Forwarded-For; anything the client wrote there is ignored. IPv6 clients are limited per /64.
- **Hardening.** Security headers on every response (`default-src 'none'`, `nosniff`, no framing), generic errors
  (no stack traces), 10-second request timeouts, prepared SQL statements, and a container that runs as an
  unprivileged user that can write only the database volume.
