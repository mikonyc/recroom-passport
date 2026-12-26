# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows semantic versioning
for releases (`0.y.z` while pre-1.0).

## [0.1.0] - 2026-12-25

First public release (pre-release, no independent security audit).

### Added

- Self-hosted FastAPI service with OIDC-style discovery and JWKS (`RS256`).
- Authorization Code flow with `S256` PKCE, single-use codes and `iss` response parameter.
- RFC 8628 device authorization flow with one-time user codes, polling interval/back-off and an
  explicit approval warning.
- Discord OAuth sign-in (`identify` only; profile fields discarded) and Ed25519 keypair sign-in.
- Server-signed link tickets, per-server pairwise `sub`, aliases and immediate account deletion
  (`GET`/`DELETE /api/v1/me`, `/account/*` forms).
- `examples/server_verify.py` with ID-token verification and link-ticket helpers.
- CLI commands: `python -m passport add-server|delete-user|rotate-key`.
- Documentation: expanded README, CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, SUPPORT, TRADEMARKS and
  this changelog.
- GitHub workflow running tests on Python 3.11, 3.12 and 3.13, plus package build/install smoke;
  Dependabot, issue templates and pull-request template.

### Security

- Data and key directories are restricted to `0700`; SQLite database and PEM private keys to
  `0600`.
- Strict issuer validation (HTTPS, or loopback HTTP for local development only).
- Startup check for SQLite 3.35+ (required for atomic `DELETE ... RETURNING` one-time consumption).
- `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and
  `Referrer-Policy: same-origin` on application responses (pages, APIs, redirects and handled
  errors); CSP now includes `form-action 'self'` and `base-uri 'none'`; issuer URLs containing
  paths are rejected.
- Rate limiting also covers `/oauth/token` and returns `Retry-After` on `429`; when the in-memory
  table grows past 10,000 client buckets, expired buckets are pruned instead of clearing active
  rate-limit counters.
- Signing-key filenames use semantic nanosecond timestamps, so the newest key is selected
  deterministically even when keys are rotated within the same second.
- Post-login `next` targets are validated; device-flow sign-in preserves the user code; the
  Discord OAuth state cookie is cleared after a successful callback.
- Discord sign-in requires both client credentials and returns a controlled `502` (with normal
  security headers) on outbound failures or malformed responses.
- Defensive HTML escaping, missing-server guard on the device page, and empty link-ticket field
  validation.
- Expanded regression tests for permissions, header/CSP coverage, rate limiting and bucket
  pruning, device-flow sign-in continuation, ticket rejection paths, alias ownership, Discord
  state rejection, token endpoint rejections, verifier algorithm enforcement and same-second key
  rotation.
