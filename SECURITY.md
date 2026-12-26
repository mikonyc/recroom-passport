# Security and data

## Reporting a vulnerability

Report vulnerabilities **privately** through GitHub's **"Report a vulnerability"** button on the
repository's Security tab (private vulnerability reporting). Do not open a public issue, and do not
include real user data, credentials, tokens, private keys or other secrets in a report.

Please include the affected version or commit, a minimal reproduction, the impact you believe is
possible, and any suggested mitigation. Never test against an instance you do not own or have
explicit permission to test. This is a volunteer-run project with **no bug bounty** and no
guaranteed response time; reports are handled on a best-effort basis.

## Supported versions

This is a pre-1.0 project. Security fixes are made on the default branch; there are no backports to
older releases. Only the latest release is supported.

## What is stored

- A random passport ID, the chosen handle, the sign-in type (`discord` or `keypair`), a keyed hash
  of the Discord user ID or Ed25519 public key, and the 13+ attestation time.
- Linked game-server aliases: server ID, local user ID and local username.
- Short-lived sign-in artifacts, stored as hashes or inside the database with an expiry: sessions,
  auth codes, device codes, challenges, Discord OAuth state, and used link-ticket IDs.

These are **pseudonymous personal data**, not anonymous data. Discord returns profile fields that
are discarded; only the keyed Discord ID hash is stored. No email addresses or IP addresses are
written to the application database by the app. Hosts must check their own reverse-proxy, platform
and optional access logs; the app's rate limiter keeps client addresses in memory only, and the
documented run command disables Uvicorn access logging (`--no-access-log`).

A server can recognise a player who deleted and re-registered with the same sign-in method (ban
handling), because the pairwise `sub` is derived deterministically. Hosts should tell users this,
handle reports of under-13 users (`python -m passport delete-user <handle>`), and check the privacy
and age rules where they operate.

## Security controls

- **Pairwise subjects:** `sub` is an HMAC over the instance secret, server/client ID and provider
  hash, so different game servers cannot correlate a player. Changing `PASSPORT_SECRET` changes
  every `sub`, breaks existing accounts/logins and invalidates sessions/CSRF tokens; back it up.
- **One-time values:** auth codes, device codes, challenges, user codes, sessions and link-ticket
  IDs are single-use and expiring; stored values are hashed except where the database row is the
  short-lived lookup record/protocol state.
- **PKCE and redirects:** `S256` PKCE is required; `redirect_uri` must exactly match a URI
  registered for the client. Link tickets must be RS256-signed by a registered game server, with
  `aud` equal to this issuer and a lifetime of at most 10 minutes.
- **CSRF and origin checks:** HTML form posts use a session-bound CSRF token; JSON/DELETE API
  calls and keypair login check the `Origin` header when present.
- **Headers:** HTML pages send a restrictive CSP (`default-src 'none'`, inline style only, same-
  origin form actions and base URI restrictions, no framing). Application responses (pages, JSON
  APIs, redirects and handled errors) get `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: same-origin`.
- **Filesystem permissions:** data/key directories are `0700`; `passport.db` and PEM private keys
  are `0600` (best-effort chmod on POSIX). Keys are created exclusively with mode `0600`.
- **Rate limiting:** in-memory sliding window of 30 requests per minute per client IP on `/auth/*`,
  `/oauth/device*`, `/oauth/token` and `/api/v1/aliases*`, returning `429` with `Retry-After`.
  This is per process, resets on restart and is not shared between workers.
- **No external clients at runtime:** the only outbound HTTP calls are to Discord during Discord
  sign-in.

## Deploying safely

- Serve over HTTPS; set `PASSPORT_ISSUER` to the public HTTPS origin and use a strong
  `PASSPORT_SECRET` (32+ random characters, stored in environment variables, never committed).
- Run Uvicorn with `--no-access-log` unless your privacy policy covers access logs. Put a TLS
  reverse proxy in front and configure trusted proxy handling (`--forwarded-allow-ips` or
  `--proxy-headers`) so rate limits see real client addresses; otherwise every visitor shares the
  proxy's IP limit. Do not expose the app directly to the public internet without TLS.
- Keep the data directory outside web roots and out of Git/archives. Back up the data directory and
  `PASSPORT_SECRET` securely; restrict access to the host.
- Enable GitHub private vulnerability reporting on the repository (Settings → Security) so the
  reporting path in this file works.
- Before exposing a real instance, read the limits below and decide whether they are acceptable for
  your community.

## Key rotation

Run operator CLI commands with the same environment variables as the service (`PASSPORT_ISSUER`,
`PASSPORT_SECRET`, `PASSPORT_DATA`); for example, `set -a; . ./.env; set +a` first.

- **Signing key:** `python -m passport rotate-key`, then delete the old file in `data/keys` after
  about an hour once game servers have refreshed JWKS (or later, if your servers cache longer).
- **Leaked key:** if a signing key leaks, remove that key file immediately and tell game servers to
  drop cached keys; if `PASSPORT_SECRET` leaks, treat all data and credentials as compromised and
  rotate it, which invalidates existing sessions/accounts as described above.

## Known limitations

- No independent security or privacy audit has been completed.
- The age gate is a self-declared 13+ checkbox, not age assurance. Do not describe it as
  verification.
- Keypair accounts can be recreated freely; servers that care can reject them via the `provider`
  claim.
- ID tokens are valid for one hour with no revocation list. Game servers should fall back to local
  login when Passport is unavailable and must not accept expired tokens.
- Deleting a Passport cannot delete copies or links a game server already stored.
- The service stores all data unencrypted in a local SQLite file; filesystem and host security are
  the host's responsibility.
- Rate limits are in-memory and per process; they are not a substitute for a reverse-proxy or
  network-level abuse defence.
- This is a single-node SQLite service; there is no built-in HA, backup automation or admin UI.
