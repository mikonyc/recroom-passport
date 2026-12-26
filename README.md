# Rec Room Passport

Self-hosted, OIDC-style sign-in for community-run game servers. **Unofficial; not affiliated with or endorsed by Rec Room, Discord, or any game server.**

The authors run no service, hold no keys and receive no data. Whoever hosts a copy is responsible for it.

> **Status: 0.1.0 pre-release.** This is a small, auditable implementation for self-hosters and
> revival-server maintainers. It has **no independent security audit**, has not been tested at
> scale, and its API may change before 1.0. Treat it as a starting point, not as a turnkey
> production identity provider. It is provided **as-is, without warranty**; see [`LICENSE`](LICENSE).

## Overview

Rec Room Passport lets server maintainers run their own identity provider for community game
servers. Players sign in once with Discord or a launcher-held Ed25519 keypair; each game server
receives a stable, server-specific pseudonymous ID instead of the player's provider identity.

An identity works across the game servers that trust the **same instance**. Someone has to host
that instance; separate instances do not share accounts.

This project implements OIDC-*style* flows for game-server login. It is **not** certified OpenID
Connect and does not implement every OIDC feature (for example `at_hash`, ID-token encryption or a
UserInfo endpoint).

### How players use it

1. **Sign in:** a player signs in through Discord OAuth (`identify` scope only; email discarded)
   or through a keypair-capable launcher using an Ed25519 keypair.
2. **Authorize a game server:** when connecting to a server, the player approves the sign-in
   request on Passport. Headsets and other input-limited devices can instead use the device
   authorization flow and enter a one-time code.
3. **Stay private across servers:** Passport sends each game server a different, stable `sub`, so
   servers cannot correlate a player's accounts across servers.
4. **Link existing accounts:** a game server signs a short-lived link ticket for a player already
   authenticated there; the player pastes it into their Passport page or submits it to
   `POST /api/v1/aliases/link`.

## What it does

- **Authorization Code flow with PKCE** (`S256`) and RS256 ID tokens signed by keys published at
  `/.well-known/jwks.json`, with discovery at `/.well-known/openid-configuration`.
- **Device Authorization Grant** (RFC 8628) for headsets and limited-input devices, with one-time
  user codes, polling intervals/back-off (including `slow_down`) and an explicit approval warning.
- **Two sign-in methods:** Discord OAuth (`identify` scope only, email discarded) or an Ed25519
  keypair for launchers.
- **Server-proven account linking:** a game server signs a short-lived link ticket for a player
  already authenticated on that server.
- **Pairwise user IDs:** every game server sees a different stable `sub`, derived with the
  instance secret and the provider identity. Game servers cannot correlate users across servers.
- **Instant account deletion:** `DELETE /api/v1/me` (or the account page) removes the user, aliases,
  sessions and one-time values by cascade.
- **Small dependency surface:** FastAPI, Uvicorn, PyJWT, cryptography, httpx, python-multipart and
  SQLite. No trackers, CDNs, front-end build step or external runtime services.

## Requirements

- Python **3.11+**
- SQLite **3.35+** (the startup check requires it; Python's bundled SQLite on current supported
  platforms satisfies this)
- A domain with HTTPS for any non-local deployment

## Host an instance

### Quick start

```bash
python -m venv .venv
. .venv/bin/activate
pip install .

cp .env.example .env          # edit values, then export them
set -a; . ./.env; set +a

# Register a game server's public key and redirect URI(s)
python -m passport add-server my-server "My Server" server-public.pem \
  --redirect https://my-server.example/cb

# 127.0.0.1 keeps local testing off the network; put a TLS reverse proxy in front for real use
uvicorn --factory passport.app:create_app --host 127.0.0.1 --port 8000 --no-access-log
```

For local-only development you may set `PASSPORT_ISSUER=http://localhost:8000`; plain `http://` is
accepted **only** for `localhost`, `127.0.0.1` or `[::1]`. All other deployments require `https://`.

### Production deployment notes

- **HTTPS and reverse proxies:** put the service behind HTTPS. Behind a reverse proxy on another
  host, start Uvicorn with `--forwarded-allow-ips` set to the proxy address (or configure
  `--proxy-headers` appropriately); otherwise all visitors look like the proxy IP and share one
  rate limit.
- **Backups:** back up the data folder and `PASSPORT_SECRET`. Losing or changing the secret changes
  every pairwise user ID and locks users out of existing accounts.
- **Discord redirect:** in the Discord developer portal, add the redirect
  `<issuer>/auth/discord/callback`.

### Configuration

| Variable | Required | Purpose |
| --- | --- | --- |
| `PASSPORT_ISSUER` | Yes | Public origin used in tokens, discovery, redirects and the Discord callback. Must be `https://` (or loopback `http://` for local development), with no path, query, fragment or credentials. |
| `PASSPORT_SECRET` | Yes | At least 32 characters. Keys pairwise IDs, CSRF tokens, provider hashes and one-time values. Keep it secret and back it up. |
| `PASSPORT_DATA` | No | Data directory (default `data`). Contains `passport.db` and `keys/*.pem`; created/forced to owner-only permissions (`0700` dirs, `0600` DB and keys). |
| `DISCORD_CLIENT_ID` | No | Discord OAuth client ID. Set both Discord values to enable Discord sign-in. |
| `DISCORD_CLIENT_SECRET` | No | Discord OAuth client secret. Set both Discord values to enable Discord sign-in. |

The app reads environment variables directly; it does not load `.env` files itself. Operator CLI
commands (`add-server`, `delete-user`, `rotate-key`) construct the same configuration and read the
same environment variables, so export them first.

### Discord setup

1. Create an application in the Discord developer portal and add the redirect URI
   `<issuer>/auth/discord/callback`.
2. Set `DISCORD_CLIENT_ID` and `DISCORD_CLIENT_SECRET` in the environment.
3. The service requests only the `identify` scope, uses the returned Discord ID to compute a keyed
   hash, and discards the rest of the profile response (including email). Only the hash is stored.

### Keypair setup

Launchers without a browser sign-in page call the keypair endpoints directly:

1. Call `POST /auth/keypair/challenge` with `{"public_key": "<base64url Ed25519 public key>"}`.
2. Sign the returned `sign` string with the Ed25519 private key.
3. Call `POST /auth/keypair/verify` with `public_key`, `challenge`, `signature`, `handle` (new
   accounts only) and `age_attested: true`.

Keypair accounts are free to recreate, so servers that want to reject them can check the `provider`
claim in the ID token.

## Add it to a game server

### Authorization code flow

1. Generate an RSA key pair and give the Passport host the **public** key (PEM) with
   `python -m passport add-server <client_id> "<Display Name>" public.pem --redirect <callback-url>`.
2. Redirect players to `/authorize` with `client_id`, `redirect_uri`, `response_type=code`,
   `code_challenge`, `code_challenge_method=S256`, `state` and (optionally) `nonce`. Exchange the
   returned code at `POST /oauth/token` with the `code_verifier`.
3. Verify ID tokens with [`examples/server_verify.py`](examples/server_verify.py): check the issuer
   against your own allowlist, fetch/cache JWKS, require `exp`, `iat` and `sub`, and verify `aud`
   and `nonce`.
4. Store links by `(issuer, sub)`. Use the `alias` claim only for display.
5. To link a player already logged in on your server, sign a short-lived link ticket
   (`link_ticket(...)` in the example) and give it to the player to paste into their Passport page
   or submit to `POST /api/v1/aliases/link`.
6. If Passport is unavailable, fall back to your normal local login. Never accept an expired token,
   never verify only by decoding the token, and never treat a missing Passport as proof of anything.

### Device flow

1. Call `POST /oauth/device/code` with `client_id`.
2. Show the `user_code` and `verification_uri` to the player.
3. Poll `POST /oauth/token` (`grant_type=urn:ietf:params:oauth:grant-type:device_code`) at the
   returned `interval`, honouring `authorization_pending`, `slow_down`, `access_denied` and
   `expired_token`.
4. Only approve a code you started yourself on your own device.

## HTTP surface

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/.well-known/openid-configuration` | Minimal discovery document |
| `GET` | `/.well-known/jwks.json` | Public signing keys (RS256) |
| `GET`, `POST` | `/authorize` | Consent page and decision (session + CSRF) |
| `POST` | `/oauth/token` | `authorization_code` (PKCE) and device-code grants |
| `POST` | `/oauth/device/code` | Start device flow (registered `client_id`) |
| `GET` | `/oauth/device` | Enter/approve a user code (session required) |
| `POST` | `/oauth/device/approve` | Approve or deny (session + CSRF) |
| `POST` | `/auth/discord/start`, `GET /auth/discord/callback` | Discord OAuth sign-in |
| `POST` | `/auth/keypair/challenge`, `/auth/keypair/verify` | Ed25519 keypair sign-in |
| `GET`, `DELETE` | `/api/v1/me` | Session-cookie account API |
| `POST` | `/api/v1/aliases/link` | Link with a server-signed ticket |
| `DELETE` | `/api/v1/aliases/{alias_id}` | Unlink an alias owned by the current user |

`/api/v1/*` authenticates with the session cookie and an `Origin` check (plus CSRF on HTML forms).
The OAuth `access_token` is an opaque random string and grants no access to this API; ID tokens are
the artifact game servers verify. Application responses (pages, JSON APIs, redirects and handled
errors) send `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`
and `Referrer-Policy: same-origin`; HTML pages also send a restrictive CSP.

## Security and privacy

- **Stored data:** random passport ID, handle, sign-in type, keyed hash of the Discord ID or
  Ed25519 public key, 13+ attestation time, linked server aliases (server user ID and name), and
  short-lived sign-in codes, challenges, device codes, sessions and used link-ticket IDs (stored
  hashed). These are pseudonymous personal data, not anonymous data.
- **Not stored:** email addresses, IP addresses in the app database, real names, birthdates,
  passwords, chat content or Discord profile fields beyond the hashed ID. Hosts may still have
  proxy/platform logs and in-memory rate-limit buckets; see [`SECURITY.md`](SECURITY.md).
- **Age gate:** the 13+ checkbox is a self-declaration, not verification. Hosts must handle reports
  of under-13 users (`python -m passport delete-user <handle>`).
- **Ban handling:** a server can recognise a player who deleted and re-registered with the same
  sign-in method because `sub` is derived deterministically. Hosts should tell users this.
- **Filesystem:** data and key directories are created/chmodded `0700`; the SQLite database and
  private key files are `0600`. Protect backups accordingly.
- **Rate limits:** in-memory sliding window, 30 requests per minute per client IP on `/auth/*`,
  `/oauth/device*`, `/oauth/token` and `/api/v1/aliases*`. It is per process and resets on restart.
- **Key rotation:** `python -m passport rotate-key`, then remove the old file in `data/keys` after
  about an hour once servers have refreshed JWKS. If a key leaks, delete it immediately and tell
  servers to restart/drop cached keys.

Read [`SECURITY.md`](SECURITY.md) before exposing an instance to the internet.

## Limits and non-goals

- No browser sign-in page for keypair users; a launcher must drive `/auth/keypair/*`.
- Keypair accounts can be recreated freely (see `provider` claim above).
- The age checkbox is an attestation, not age assurance.
- Deleting a Passport does not delete records a game server has already stored.
- Single-node SQLite only; no built-in high availability, backup automation, admin UI, email
  recovery or account merge flow. Multiple workers do not share in-memory rate limits.
- ID tokens live for one hour and there is no revocation list; game servers should fall back to
  local login if Passport is unavailable.
- Changing `PASSPORT_SECRET` changes every derived user ID and makes existing accounts unreachable.
- No independent security audit; no bug bounty. This is community software, not a commercial IdP.

## Development

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"
python -m pytest -q
python -m compileall -q passport examples tests
```

To check packaging locally, use `python -m pip install build && python -m build` and install the
wheel in a fresh virtual environment. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full workflow.

### Project layout

```
passport/            service package (app.py, core.py, CLI)
examples/            game-server verification and link-ticket example
tests/               pytest suite (happy paths and failure paths)
.github/             CI matrix, Dependabot, issue/PR templates
CHANGELOG.md         release history
CONTRIBUTING.md      development and review workflow
CODE_OF_CONDUCT.md   community expectations
SECURITY.md          security model, deployment checklist, vulnerability reporting
SUPPORT.md           where to get help
TRADEMARKS.md        naming and trademark notice
LICENSE              GNU Affero General Public License v3.0 only
```

## Contributing, support and license

Contributions are welcome; read [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). For help, see [`SUPPORT.md`](SUPPORT.md). Report
vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md), not in a public issue.

The code is licensed under **AGPL-3.0-only** (see [`LICENSE`](LICENSE)). The license does not grant
rights to use the project's name or logo: **modified, self-hosted, or unaffiliated forks may not use
the name "Rec Room Passport" or its official logo**, and must not imply that a modified copy is the
original. See [`TRADEMARKS.md`](TRADEMARKS.md). "Rec Room" and "Discord" are names/marks of their
respective owners; this project is unofficial and not affiliated with or endorsed by them.
