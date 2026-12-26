# Contributing to Rec Room Passport

Thanks for helping improve the project. This is a small, safety-conscious, zero-PII sign-in service
for community-run game servers; focused fixes and tests are more useful than large rewrites.

## Ground rules

- **No real user data or secrets** in issues, pull requests, tests, fixtures, screenshots or commit
  messages. Use obviously fictional values. Report security problems privately (see
  [`SECURITY.md`](SECURITY.md)), never in a public issue.
- **Keep it zero-PII:** do not add email, IP, birthdate, real-name, chat, tracking or analytics
  fields or SDKs. The app deliberately stores only what [`README.md`](README.md) lists.
- **Keep the runtime small:** no new runtime dependency without a concrete reason and discussion
  in an issue first. Frontend code, where it exists, must stay self-contained with no CDNs, remote
  fonts, trackers or external requests.
- **Preserve compatibility:** support Python 3.11+ and SQLite 3.35+, and keep existing public
  endpoints and response shapes stable unless a change is explicitly proposed.
- **Keep it honest:** do not describe this project as audited, official, or production-hardened
  beyond what the code and tests show.

## Development setup

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"
python -m pytest -q
python -m compileall -q passport examples tests
```

Optional packaging smoke:

```bash
python -m pip install build
python -m build
```

Then install the built wheel into a fresh virtual environment and check that it imports and that
its data directory/permissions behave as documented.

## Making a change

1. Open an issue first for anything larger than a bug fix or documentation correction, especially
   changes to auth flows, storage, cookies, headers, rate limits or dependencies.
2. Add or update tests for the behaviour you change, including failure paths where relevant
   (invalid input, expired/one-time values, wrong owner, missing session, unsafe redirects).
3. Keep changes focused; avoid unrelated refactors or reformatting.
4. Update [`README.md`](README.md), [`SECURITY.md`](SECURITY.md) and [`CHANGELOG.md`](CHANGELOG.md)
   when behaviour, configuration, security posture or release notes change.
5. Run the checks above and include the commands and results in your pull request. If a check could
   not run, say so explicitly.

Pull requests should be small enough to review. Squash or rebase only your own work; do not rewrite
history that other people are building on.

## Code style

- Follow the existing compact style in `passport/`; standard library imports first, no lint tooling
  is imposed yet.
- Prefer explicit, simple code over clever abstractions. Keep validation at trust boundaries.
- Comments should explain intent or constraints, not restate the next line.

## Reporting bugs and requesting features

Use the issue templates. Include the version or commit, Python/SQLite versions, steps to reproduce,
expected and actual results, and redacted logs/output. For installation or hosting questions, read
[`SUPPORT.md`](SUPPORT.md) first.

## Licensing of contributions

By submitting a contribution you confirm that you wrote it or have the right to submit it, and you
agree that it is licensed under **AGPL-3.0-only**, the same license as the rest of this project. Do
not submit code you cannot license under those terms.

## Community expectations

All participation is covered by [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
