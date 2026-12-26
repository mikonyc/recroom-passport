"""HTTP app. Run: uvicorn --factory passport.app:create_app --no-access-log"""
import base64, hashlib, hmac, html, json, re, secrets, time, uuid
from collections import defaultdict
from urllib.parse import urlencode

import httpx, jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

from .core import Core

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
ATTEST = "I confirm I am 13 or older (or the minimum digital age in my country)."
HANDLE = re.compile(r"^[a-z0-9_]{3,20}$")
NEXT_AUTHORIZE = re.compile(r"^/authorize\?[^\r\n]*$")
NEXT_DEVICE = re.compile(r"^/oauth/device(?:\?[^\r\n]*)?$")
LIMITED_PREFIXES = ("/auth/", "/oauth/device", "/oauth/token", "/api/v1/aliases")

class Challenge(BaseModel):
    public_key: str

class Proof(BaseModel):
    public_key: str
    challenge: str
    signature: str
    handle: str | None = None
    age_attested: bool = False

class Ticket(BaseModel):
    ticket: str

def b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

def safe_next(value: str | None) -> str:
    """Keep only in-app post-login destinations (never an open redirect)."""
    value = value or "/"
    if NEXT_AUTHORIZE.match(value) or NEXT_DEVICE.match(value):
        return value
    return "/"

def page(title, body):
    title = html.escape(title)
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width">
<title>{title}</title><style>body{{font:16px system-ui;max-width:30rem;margin:2rem auto;padding:0 1rem}}
input,button{{font:inherit;padding:.5rem;margin:.25rem 0}}</style><h1>{title}</h1>{body}
<p><small>Unofficial community software. Not affiliated with Rec Room. Not for children under 13.</small></p>""",
        headers={"X-Frame-Options": "DENY", "Referrer-Policy": "same-origin", "Cache-Control": "no-store",
                 "X-Content-Type-Options": "nosniff",
                 "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                                            "base-uri 'none'; frame-ancestors 'none'"})

def oauth_error(code, status=400):
    return JSONResponse({"error": code}, status, headers={"Cache-Control": "no-store"})

def _prune_hits(hits, now, window=60):
    """Drop expired client buckets without resetting active rate-limit counters."""
    for key in [k for k, stamps in hits.items() if not stamps or stamps[-1] <= now - window]:
        hits.pop(key, None)

def create_app(core: Core | None = None, http: httpx.Client | None = None) -> FastAPI:
    core = core or Core()
    http = http or httpx.Client(timeout=10)
    app = FastAPI(title="Passport", docs_url=None, redoc_url=None, openapi_url=None)
    secure = core.issuer.startswith("https://")
    hits = defaultdict(list)  # memory only; client addresses are never written to disk

    @app.middleware("http")
    async def limit(request: Request, call_next):
        path = request.url.path
        limited = False
        if path.startswith(LIMITED_PREFIXES):
            now, key = time.time(), (request.client.host if request.client else "?")
            if len(hits) > 10000:
                _prune_hits(hits, now)
            hits[key] = [t for t in hits[key] if t > now - 60] + [now]
            limited = len(hits[key]) > 30
        response = oauth_error("rate_limited", 429) if limited else await call_next(request)
        if limited:
            response.headers["Retry-After"] = "60"
        # Auth pages, JSON APIs and redirects must never be cached; deny framing/MIME sniffing
        # everywhere, and avoid leaking paths to other origins. CSP is added by page().
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    def server(db, client_id):
        return db.execute("SELECT * FROM servers WHERE id=?", (client_id,)).fetchone()

    def session(request: Request, db):
        row = core.get(db, "session", request.cookies.get("session", ""))
        return db.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone() if row else None

    def require(request, db):
        user = session(request, db)
        if not user:
            raise HTTPException(401, "sign in first")
        return user

    def same_origin(request: Request):
        origin = request.headers.get("origin")
        if origin and origin != core.issuer:
            raise HTTPException(403, "bad origin")

    def csrf(request):
        return core.mac("csrf:" + request.cookies.get("session", ""))

    def check_csrf(request, token):
        same_origin(request)
        if not hmac.compare_digest(token.encode(), csrf(request).encode()):
            raise HTTPException(403, "bad csrf token")

    def login(db, response, user_id):
        sid = secrets.token_urlsafe(32)
        core.put(db, "session", sid, "", 3600, user_id)
        response.set_cookie("session", sid, max_age=3600, httponly=True, secure=secure, samesite="lax")
        return response

    def find_or_create(db, kind, phash, handle, attested):
        user = db.execute("SELECT * FROM users WHERE provider_hash=?", (phash,)).fetchone()
        if user:
            return user["id"]
        if not attested:
            raise HTTPException(400, "13+ attestation required")
        if not handle or not HANDLE.match(handle):
            raise HTTPException(400, "handle must be 3-20 characters: a-z, 0-9, _")
        uid = str(uuid.uuid4())
        if db.execute("SELECT 1 FROM users WHERE handle=?", (handle,)).fetchone():
            raise HTTPException(409, "handle taken")
        db.execute("INSERT INTO users VALUES(?,?,?,?,?)", (uid, handle, kind, phash, int(time.time())))
        return uid

    # ---------- discovery ----------
    @app.get("/.well-known/jwks.json")
    def jwks():
        return core.jwks()

    @app.get("/.well-known/openid-configuration")
    def discovery():
        i = core.issuer
        return {"issuer": i, "authorization_endpoint": f"{i}/authorize", "token_endpoint": f"{i}/oauth/token",
                "authorization_response_iss_parameter_supported": True,
                "jwks_uri": f"{i}/.well-known/jwks.json", "device_authorization_endpoint": f"{i}/oauth/device/code",
                "response_types_supported": ["code"], "subject_types_supported": ["pairwise"],
                "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"],
                "grant_types_supported": ["authorization_code", DEVICE_GRANT],
                "token_endpoint_auth_methods_supported": ["none"], "scopes_supported": ["openid"]}

    # ---------- sign in ----------
    @app.get("/")
    def home(request: Request, next: str = "/"):
        nxt = safe_next(next)
        with core.db() as db:
            user = session(request, db)
            if user:
                rows = db.execute("SELECT a.id, s.name, a.local_username FROM aliases a JOIN servers s "
                                  "ON s.id=a.server_id WHERE a.user_id=?", (user["id"],)).fetchall()
                items = "".join(f"<li>{html.escape(r['name'])}: {html.escape(r['local_username'])}"
                    f"<form method=post action=/account/unlink><input type=hidden name=csrf value={csrf(request)}>"
                    f"<input type=hidden name=alias value={html.escape(r['id'])}><button>Unlink</button></form></li>" for r in rows)
                return page("Your Passport", f"""<p>Signed in as <b>{html.escape(user['handle'])}</b></p><ul>{items}</ul>
<form method=post action=/account/link><input type=hidden name=csrf value={csrf(request)}>
<input name=ticket placeholder="Link code from a game server" required><button>Link server</button></form>
<form method=post action=/account/delete><input type=hidden name=csrf value={csrf(request)}>
<label><input type=checkbox required> Permanently delete my Passport</label><button>Delete</button></form>""")
        if not (core.discord_id and core.discord_secret):
            return page("Sign in", "<p>Discord sign-in is not configured. Use a keypair launcher.</p>")
        return page("Sign in", f"""<form method=post action=/auth/discord/start>
<input type=hidden name=next value="{html.escape(nxt)}">
<input name=handle placeholder="Handle (new accounts)" pattern="[a-z0-9_]{{3,20}}">
<p><label><input type=checkbox name=age value=yes required> {ATTEST}</label></p>
<button>Continue with Discord</button></form>""")

    @app.post("/auth/discord/start")
    def discord_start(request: Request, age: str = Form(""), handle: str = Form(""), next: str = Form("/")):
        same_origin(request)
        if age != "yes":
            raise HTTPException(400, "13+ attestation required")
        state = secrets.token_urlsafe(24)
        nxt = safe_next(next)
        with core.db() as db:
            core.put(db, "discord", state, json.dumps({"handle": handle, "next": nxt}), 600)
        query = urlencode({"client_id": core.discord_id, "response_type": "code", "scope": "identify",
                           "redirect_uri": f"{core.issuer}/auth/discord/callback", "state": state})
        response = RedirectResponse(f"https://discord.com/oauth2/authorize?{query}", 303)
        response.set_cookie("discord_state", state, max_age=600, httponly=True, secure=secure, samesite="lax")
        return response

    @app.get("/auth/discord/callback")
    def discord_callback(request: Request, state: str = "", code: str = ""):
        if not state or not hmac.compare_digest(state.encode(), request.cookies.get("discord_state", "").encode()):
            raise HTTPException(400, "bad state")
        with core.db() as db:
            pending = core.take(db, "discord", state)
        if not pending or not code:
            raise HTTPException(400, "sign-in expired or cancelled")
        try:
            token = http.post("https://discord.com/api/oauth2/token", data={
                "grant_type": "authorization_code", "code": code, "client_id": core.discord_id,
                "client_secret": core.discord_secret, "redirect_uri": f"{core.issuer}/auth/discord/callback"})
            access_token = token.json()["access_token"] if token.status_code == 200 else None
            me = (http.get("https://discord.com/api/users/@me",
                           headers={"Authorization": f"Bearer {access_token}"})
                  if access_token else None)
            discord_id = me.json()["id"] if me is not None and me.status_code == 200 else None
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            raise HTTPException(502, "Discord sign-in failed") from None
        if not isinstance(discord_id, str) or not discord_id:
            raise HTTPException(502, "Discord sign-in failed")
        data = json.loads(pending["data"])
        with core.db() as db:  # only the keyed hash of the Discord ID is kept
            uid = find_or_create(db, "discord", core.mac("discord:" + discord_id), data["handle"], True)
            response = login(db, RedirectResponse(data["next"], 303), uid)
            response.delete_cookie("discord_state", secure=secure, httponly=True, samesite="lax")
            return response

    @app.post("/auth/keypair/challenge")
    def challenge(body: Challenge):
        nonce = secrets.token_urlsafe(32)
        with core.db() as db:
            core.put(db, "challenge", nonce, body.public_key, 120)
        return {"challenge": nonce, "sign": f"passport-login:{core.issuer}:{nonce}"}

    @app.post("/auth/keypair/verify")
    def verify(body: Proof, request: Request):
        same_origin(request)
        with core.db() as db:
            row = core.take(db, "challenge", body.challenge)
        if not row or row["data"] != body.public_key:
            raise HTTPException(400, "bad challenge")
        try:
            raw = b64d(body.public_key)
            Ed25519PublicKey.from_public_bytes(raw).verify(
                b64d(body.signature), f"passport-login:{core.issuer}:{body.challenge}".encode())
        except (ValueError, InvalidSignature):
            raise HTTPException(400, "bad signature")
        with core.db() as db:
            uid = find_or_create(db, "keypair", core.mac("keypair:" + raw.hex()), body.handle, body.age_attested)
            return login(db, JSONResponse({"ok": True}), uid)

    # ---------- authorization code + PKCE ----------
    def check_authorize(db, q):
        srv = server(db, q.get("client_id", ""))
        if not srv or q.get("redirect_uri") not in json.loads(srv["redirect_uris"]):
            raise HTTPException(400, "unknown client or redirect_uri")
        if (q.get("response_type") != "code" or q.get("code_challenge_method") != "S256"
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", q.get("code_challenge", ""))):
            raise HTTPException(400, "response_type=code with PKCE S256 is required")
        return srv

    @app.get("/authorize")
    def authorize(request: Request):
        q = dict(request.query_params)
        with core.db() as db:
            srv = check_authorize(db, q)
            if not session(request, db):
                return RedirectResponse("/?" + urlencode({"next": f"/authorize?{request.url.query}"}), 303)
        return page("Allow sign-in?", f"""<p><b>{html.escape(srv['name'])}</b> wants to sign you in.</p>
<form method=post action=/authorize><input type=hidden name=csrf value={csrf(request)}>
<input type=hidden name=query value="{html.escape(urlencode(q))}">
<button name=decision value=allow>Allow</button> <button name=decision value=deny>Deny</button></form>""")

    @app.post("/authorize")
    def authorize_decide(request: Request, csrf: str = Form(), query: str = Form(), decision: str = Form()):
        from urllib.parse import parse_qsl
        check_csrf(request, csrf)
        q = dict(parse_qsl(query))
        with core.db() as db:
            user = require(request, db)
            check_authorize(db, q)
            out = {"error": "access_denied"}
            if decision == "allow":
                code = secrets.token_urlsafe(32)
                core.put(db, "code", code, json.dumps(q), 60, user["id"])
                out = {"code": code}
        out["iss"] = core.issuer
        if "state" in q:
            out["state"] = q["state"]
        sep = "&" if "?" in q["redirect_uri"] else "?"
        return RedirectResponse(q["redirect_uri"] + sep + urlencode(out), 303)

    def tokens(db, user_id, client_id, nonce=None):
        user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        claims = {"sub": core.pairwise_sub(client_id, user["provider_hash"]), "aud": client_id,
                  "provider": user["provider_type"]}
        alias = db.execute("SELECT local_user_id, local_username FROM aliases WHERE user_id=? AND server_id=?",
                           (user_id, client_id)).fetchone()
        if alias:
            claims["alias"] = dict(alias)
        if nonce:
            claims["nonce"] = nonce
        # The access token grants nothing on this API: game servers must not read or delete accounts.
        return JSONResponse({"id_token": core.sign(claims, 3600), "access_token": secrets.token_urlsafe(32),
                             "token_type": "Bearer", "expires_in": 3600}, headers={"Cache-Control": "no-store"})

    @app.post("/oauth/token")
    def token(grant_type: str = Form(), client_id: str = Form(), code: str = Form(""),
              code_verifier: str = Form(""), redirect_uri: str = Form(""), device_code: str = Form("")):
        if grant_type == "authorization_code":
            with core.db() as db:
                row = core.take(db, "code", code)
            if not row:
                return oauth_error("invalid_grant")
            q = json.loads(row["data"])
            digest = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).rstrip(b"=").decode()
            if (q["client_id"] != client_id or q["redirect_uri"] != redirect_uri
                    or len(code_verifier) < 43 or digest != q["code_challenge"]):
                return oauth_error("invalid_grant")
            with core.db() as db:
                return tokens(db, row["user_id"], client_id, q.get("nonce"))
        if grant_type == DEVICE_GRANT:
            with core.db() as db:
                db.execute("BEGIN IMMEDIATE")
                row = core.get(db, "device", device_code)
                if not row:
                    return oauth_error("expired_token")
                d = json.loads(row["data"])
                if d["client_id"] != client_id:
                    return oauth_error("invalid_grant")
                now, early = time.time(), time.time() - d["last"] < d["interval"]
                d["last"] = now
                if early:
                    d["interval"] += 5
                if not early and d["status"] != "pending":
                    core.take(db, "device", device_code)
                    return (tokens(db, row["user_id"], client_id) if d["status"] == "approved"
                            else oauth_error("access_denied"))
                db.execute("UPDATE temp SET data=? WHERE kind='device' AND key=?", (json.dumps(d), row["key"]))
                return oauth_error("slow_down" if early else "authorization_pending")
        return oauth_error("unsupported_grant_type")

    # ---------- device flow (VR / Quest) ----------
    @app.post("/oauth/device/code")
    def device_code(client_id: str = Form()):
        dc = secrets.token_urlsafe(32)
        uc = "-".join("".join(secrets.choice("BCDFGHJKLMNPQRSTVWXZ") for _ in range(4)) for _ in range(2))
        with core.db() as db:
            if not server(db, client_id):
                return oauth_error("invalid_client", 401)
            core.put(db, "device", dc, json.dumps(
                {"client_id": client_id, "status": "pending", "interval": 5, "last": 0}), 600)
            core.put(db, "usercode", uc, dc, 600)
        return {"device_code": dc, "user_code": uc, "verification_uri": f"{core.issuer}/oauth/device",
                "expires_in": 600, "interval": 5}

    @app.get("/oauth/device")
    def device_page(request: Request, user_code: str = ""):
        with core.db() as db:
            if not session(request, db):
                # Preserve the code through sign-in so the user does not have to type it again.
                target = "/oauth/device" + ("?" + urlencode({"user_code": user_code}) if user_code else "")
                return RedirectResponse("/?" + urlencode({"next": target}), 303)
            row = core.get(db, "usercode", user_code.upper().strip())
            device = core.get(db, "device", row["data"]) if row else None
            if not device:
                return page("Connect a headset", """<form><input name=user_code placeholder=XXXX-XXXX required>
<button>Next</button></form>""")
            srv = server(db, json.loads(device["data"]).get("client_id", ""))
            if not srv:
                raise HTTPException(400, "unknown client")
            srv_name = srv["name"]
        return page("Approve this device?", f"""<p><b>{html.escape(srv_name)}</b> wants to sign you in.</p>
<p><b>Only approve if you started this yourself, on your own headset, just now.</b>
Never enter a code somebody sent you.</p>
<form method=post action=/oauth/device/approve><input type=hidden name=csrf value={csrf(request)}>
<input type=hidden name=user_code value="{html.escape(user_code.upper().strip())}">
<button name=decision value=approved>Approve</button> <button name=decision value=denied>Deny</button></form>""")

    @app.post("/oauth/device/approve")
    def device_approve(request: Request, csrf: str = Form(), user_code: str = Form(), decision: str = Form()):
        check_csrf(request, csrf)
        if decision not in ("approved", "denied"):
            raise HTTPException(400, "bad decision")
        with core.db() as db:
            user = require(request, db)
            row = core.take(db, "usercode", user_code)
            device = core.get(db, "device", row["data"]) if row else None
            if not device:
                raise HTTPException(400, "code expired or already used")
            d = {**json.loads(device["data"]), "status": decision}
            db.execute("UPDATE temp SET data=?, user_id=? WHERE kind='device' AND key=?",
                       (json.dumps(d), user["id"], device["key"]))
        return page("Done", "<p>You can return to your headset.</p>")

    # ---------- account API (browser or keypair session only) ----------
    def link(db, user, ticket):
        try:
            client_id = jwt.decode(ticket, options={"verify_signature": False})["iss"]
            srv = server(db, client_id)
            c = jwt.decode(ticket, srv["public_key"], algorithms=["RS256"], audience=core.issuer, issuer=client_id,
                           options={"require": ["exp", "iat", "jti", "iss", "aud"]})
            if c["exp"] - c["iat"] > 600 or c["exp"] > time.time() + 660:
                raise ValueError
            local_id, name = str(c["local_user_id"])[:64], str(c["local_username"])[:32]
            if not local_id.strip() or not name.strip():
                raise ValueError
            core.put(db, "ticket", f"{client_id}:{c['jti']}", "", 660)
            db.execute("INSERT INTO aliases VALUES(?,?,?,?,?)",
                       (str(uuid.uuid4()), user["id"], client_id, local_id, name))
        except Exception:
            raise HTTPException(400, "invalid, used or already linked ticket")

    def delete_user(db, uid):
        db.execute("DELETE FROM users WHERE id=?", (uid,))  # cascades to aliases, sessions and codes

    @app.get("/api/v1/me")
    def me(request: Request):
        with core.db() as db:
            user = require(request, db)
            aliases = db.execute("SELECT id, server_id, local_user_id, local_username FROM aliases "
                                 "WHERE user_id=?", (user["id"],)).fetchall()
        return {"passport_id": user["id"], "handle": user["handle"], "aliases": [dict(a) for a in aliases]}

    @app.delete("/api/v1/me", status_code=204)
    def delete_me(request: Request):
        same_origin(request)
        with core.db() as db:
            delete_user(db, require(request, db)["id"])

    @app.post("/api/v1/aliases/link", status_code=201)
    def link_api(body: Ticket, request: Request):
        same_origin(request)
        with core.db() as db:
            link(db, require(request, db), body.ticket)
        return {"ok": True}

    @app.delete("/api/v1/aliases/{alias_id}", status_code=204)
    def unlink_api(alias_id: str, request: Request):
        same_origin(request)
        with core.db() as db:
            user = require(request, db)
            if not db.execute("DELETE FROM aliases WHERE id=? AND user_id=?", (alias_id, user["id"])).rowcount:
                raise HTTPException(404)

    @app.post("/account/link")
    def link_form(request: Request, csrf: str = Form(), ticket: str = Form()):
        check_csrf(request, csrf)
        with core.db() as db:
            link(db, require(request, db), ticket.strip())
        return RedirectResponse("/", 303)

    @app.post("/account/unlink")
    def unlink_form(request: Request, csrf: str = Form(), alias: str = Form()):
        check_csrf(request, csrf)
        with core.db() as db:
            db.execute("DELETE FROM aliases WHERE id=? AND user_id=?", (alias, require(request, db)["id"]))
        return RedirectResponse("/", 303)

    @app.post("/account/delete")
    def delete_form(request: Request, csrf: str = Form()):
        check_csrf(request, csrf)
        with core.db() as db:
            delete_user(db, require(request, db)["id"])
        return page("Deleted", "<p>Your Passport has been deleted.</p>")

    return app
