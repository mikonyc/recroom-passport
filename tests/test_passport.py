import base64, hashlib, hmac, json, os, re, secrets, stat, time
import httpx, jwt, pytest
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from fastapi.testclient import TestClient
from examples import server_verify as sv
from passport.app import create_app, DEVICE_GRANT, _prune_hits
from passport.core import Core

ISS = "http://localhost:8000"
CB = "http://localhost:9999/cb"
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def rsa_pair():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return (k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode(),
            k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo).decode())

@pytest.fixture
def env(tmp_path):
    core = Core(ISS, tmp_path, "x" * 40, "cid", "csecret")
    priv, pub = rsa_pair()
    with core.db() as db:
        for sid in ("my-server", "other"):
            db.execute("INSERT INTO servers VALUES(?,?,?,?)", (sid, sid, json.dumps([CB]), pub))
    def discord(req):
        return httpx.Response(200, json={"access_token": "t"} if req.url.path.endswith("token")
                              else {"id": "1234", "email": "secret@example.com"})
    app = create_app(core, httpx.Client(transport=httpx.MockTransport(discord)))
    return core, TestClient(app, base_url=ISS, follow_redirects=False), priv

def sign_in(c, handle="alex", key=None, attest=True):
    key = key or ed25519.Ed25519PrivateKey.generate()
    pub = b64(key.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw))
    ch = c.post("/auth/keypair/challenge", json={"public_key": pub}).json()
    return c.post("/auth/keypair/verify", json={"public_key": pub, "challenge": ch["challenge"],
        "signature": b64(key.sign(ch["sign"].encode())), "handle": handle, "age_attested": attest})

def csrf(text):
    return re.search(r"name=csrf value=(\w+)", text).group(1)

def code_flow(c, client="my-server", verifier="v" * 50):
    q = {"client_id": client, "redirect_uri": CB, "response_type": "code", "state": "s", "nonce": "n",
         "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"}
    form = c.get("/authorize", params=q)
    r = c.post("/authorize", data={"csrf": csrf(form.text), "decision": "allow", "query": str(httpx.QueryParams(q))})
    code = httpx.URL(r.headers["location"]).params["code"]
    return {"grant_type": "authorization_code", "client_id": client, "redirect_uri": CB,
            "code": code, "code_verifier": verifier}

def claims(core, r, aud="my-server"):
    key = jwt.PyJWK(core.jwks()["keys"][-1]).key
    return jwt.decode(r.json()["id_token"], key, algorithms=["RS256"], audience=aud, issuer=ISS)

def test_age_gate(env):
    assert sign_in(env[1], attest=False).status_code == 400

def test_code_flow_pairwise_and_single_use(env):
    core, c, _ = env
    sign_in(c)
    data = code_flow(c)
    first = c.post("/oauth/token", data=data)
    a = claims(core, first)
    assert a["nonce"] == "n" and "handle" not in a
    assert c.post("/oauth/token", data=data).json()["error"] == "invalid_grant"
    b = claims(core, c.post("/oauth/token", data=code_flow(c, "other")), "other")
    assert a["sub"] != b["sub"]

def test_wrong_verifier(env):
    c = env[1]; sign_in(c)
    data = {**code_flow(c), "code_verifier": "w" * 50}
    assert c.post("/oauth/token", data=data).json()["error"] == "invalid_grant"

def test_bad_redirect(env):
    assert env[1].get("/authorize", params={"client_id": "my-server", "redirect_uri": CB + "x"}).status_code == 400

def test_delete_and_return_keeps_sub(env):
    core, c, _ = env
    key = ed25519.Ed25519PrivateKey.generate()
    sign_in(c, key=key)
    a = claims(core, c.post("/oauth/token", data=code_flow(c)))
    assert c.delete("/api/v1/me").status_code == 204
    assert c.get("/api/v1/me").status_code == 401
    sign_in(c, "again", key)
    assert claims(core, c.post("/oauth/token", data=code_flow(c)))["sub"] == a["sub"]

def test_linking_needs_server_proof(env):
    core, c, priv = env
    sign_in(c)
    forged = sv.link_ticket(rsa_pair()[0], ISS, "7", "Alex")
    assert c.post("/api/v1/aliases/link", json={"ticket": forged}).status_code == 400
    good = sv.link_ticket(priv, ISS, "7", "Alex")
    assert c.post("/api/v1/aliases/link", json={"ticket": good}).status_code == 201
    assert c.post("/api/v1/aliases/link", json={"ticket": good}).status_code == 400
    assert claims(core, c.post("/oauth/token", data=code_flow(c)))["alias"]["local_user_id"] == "7"
    assert "alias" not in claims(core, c.post("/oauth/token", data=code_flow(c, "other")), "other")
    alias = c.get("/api/v1/me").json()["aliases"][0]["id"]
    assert c.delete(f"/api/v1/aliases/{alias}").status_code == 204

def test_device_flow(env, monkeypatch):
    core, c, _ = env
    clock = [1_000_000_000.0]
    monkeypatch.setattr("time.time", lambda: clock[0])
    sign_in(c)
    d = c.post("/oauth/device/code", data={"client_id": "my-server"}).json()
    poll = lambda: c.post("/oauth/token", data={"grant_type": DEVICE_GRANT, "client_id": "my-server",
                                                "device_code": d["device_code"]})
    assert poll().json()["error"] == "authorization_pending"
    assert poll().json()["error"] == "slow_down"
    form = c.get("/oauth/device", params={"user_code": d["user_code"]})
    c.post("/oauth/device/approve", data={"csrf": csrf(form.text), "user_code": d["user_code"],
                                          "decision": "approved"})
    clock[0] += 30
    assert "id_token" in poll().json()
    assert poll().json()["error"] == "expired_token"

def test_csrf_and_origin(env):
    c = env[1]; sign_in(c)
    assert c.post("/account/delete", data={"csrf": "bad"}).status_code == 403
    assert c.delete("/api/v1/me", headers={"Origin": "https://evil.example"}).status_code == 403

def test_discord_keeps_no_pii(env):
    core, c, _ = env
    r = c.post("/auth/discord/start", data={"age": "yes", "handle": "dana"})
    state = httpx.URL(r.headers["location"]).params["state"]
    assert c.get("/auth/discord/callback", params={"state": state, "code": "z"}).status_code == 303
    with core.db() as db:
        dump = "\n".join(db.iterdump())
    assert "secret@example.com" not in dump and "'1234'" not in dump

def test_verifier_rejects(env, monkeypatch):
    core = env[0]
    monkeypatch.setattr(sv, "TRUSTED_ISSUERS", {ISS})
    key = jwt.PyJWK(core.jwks()["keys"][-1])
    monkeypatch.setattr(jwt.PyJWKClient, "get_signing_key_from_jwt", lambda self, t: key)
    ok = core.sign({"sub": "a", "aud": "my-server"}, 60)
    assert sv.verify(ok)["sub"] == "a"
    for bad in (core.sign({"sub": "a", "aud": "my-server"}, -60), core.sign({"sub": "a", "aud": "other"}, 60),
                ok[:-6] + ("AAAAAA" if ok[-6:] != "AAAAAA" else "BBBBBB")):
        with pytest.raises(jwt.InvalidTokenError):
            sv.verify(bad)
    now = int(time.time())
    claims = {"iss": ISS, "sub": "a", "aud": "my-server", "iat": now, "exp": now + 60}
    # The verifier must enforce RS256: no symmetric-key confusion and no unsigned tokens.
    header = lambda alg: b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    payload = b64(json.dumps(claims).encode())
    hs_input = f"{header('HS256')}.{payload}"
    forged_hs = hs_input + "." + b64(hmac.new(rsa_pair()[1].encode(), hs_input.encode(), hashlib.sha256).digest())
    forged_none = f"{header('none')}.{payload}."
    for bad_alg in (forged_hs, forged_none):
        with pytest.raises(jwt.InvalidAlgorithmError):
            sv.verify(bad_alg)
    monkeypatch.setattr(sv, "TRUSTED_ISSUERS", set())
    with pytest.raises(jwt.InvalidIssuerError):
        sv.verify(ok)

# ---------- release hardening regression tests ----------

def _ticket(priv, **overrides):
    now = int(time.time())
    payload = {"iss": "my-server", "aud": ISS, "iat": now, "exp": now + 300, "jti": secrets.token_urlsafe(12),
               "local_user_id": "7", "local_username": "Alex"}
    payload.update(overrides)
    return jwt.encode(payload, priv, algorithm="RS256")

def _authorize_params(**extra):
    q = {"client_id": "my-server", "redirect_uri": CB, "response_type": "code", "state": "s",
         "code_challenge": b64(hashlib.sha256(b"v" * 50).digest()), "code_challenge_method": "S256"}
    q.update(extra)
    return q

def test_private_data_and_key_permissions(tmp_path):
    data = tmp_path / "data"
    data.mkdir(mode=0o755)
    os.chmod(data, 0o755)
    core = Core(ISS, data, "x" * 40, "cid", "csecret")
    mode = lambda p: stat.S_IMODE(os.stat(p).st_mode)
    assert mode(core.dir) == 0o700
    assert mode(core.keys_dir) == 0o700
    assert mode(core.db_path) == 0o600
    assert all(mode(p) == 0o600 for p in core.keys_dir.glob("*.pem"))

def test_issuer_validation(tmp_path):
    for bad in ("", "http://example.com", "http://localhost.evil.example", "https://", "ftp://example.com",
                "https://user:pass@example.com", "https://example.com/?x=1", "https://example.com/#frag",
                "https://example.com/subpath"):
        with pytest.raises(ValueError):
            Core(bad, tmp_path / "bad", "x" * 40)
    for ok, expected in (("https://passport.example.org/", "https://passport.example.org"),
                         ("http://localhost:8000", "http://localhost:8000"),
                         ("http://127.0.0.1:8000", "http://127.0.0.1:8000")):
        assert Core(ok, tmp_path / expected.replace(":", "_").replace("/", "_"), "x" * 40).issuer == expected
    with pytest.raises(ValueError):
        Core(ISS, tmp_path / "short", "short")

def test_rejects_old_sqlite(tmp_path, monkeypatch):
    import sqlite3
    monkeypatch.setattr(sqlite3, "sqlite_version_info", (3, 34, 0))
    with pytest.raises(RuntimeError, match="SQLite 3.35"):
        Core(ISS, tmp_path, "x" * 40)

def test_security_headers_on_pages_api_and_errors(env):
    core, c, _ = env
    sign_in(c)
    page_res = c.get("/")
    assert page_res.status_code == 200
    api_res = c.get("/api/v1/me")
    discovery_res = c.get("/.well-known/openid-configuration")
    token_err = c.post("/oauth/token", data={"grant_type": "bogus", "client_id": "my-server"})
    redirect_res = c.get("/authorize", params=_authorize_params())
    for res in (page_res, api_res, discovery_res, token_err, redirect_res):
        assert res.headers["cache-control"] == "no-store"
        assert res.headers["x-content-type-options"] == "nosniff"
        assert res.headers["x-frame-options"] == "DENY"
        assert res.headers["referrer-policy"] == "same-origin"
    csp = page_res.headers["content-security-policy"]
    for part in ("default-src 'none'", "style-src 'unsafe-inline'", "form-action 'self'",
                 "base-uri 'none'", "frame-ancestors 'none'"):
        assert part in csp

def test_rate_limit_covers_token_endpoint(env):
    c = env[1]
    for _ in range(30):
        assert c.post("/oauth/token", data={"grant_type": "bogus", "client_id": "my-server"}).status_code == 400
    limited = c.post("/oauth/token", data={"grant_type": "bogus", "client_id": "my-server"})
    assert limited.status_code == 429
    assert limited.json() == {"error": "rate_limited"}
    assert limited.headers["retry-after"] == "60"
    assert limited.headers["cache-control"] == "no-store"
    assert limited.headers["x-content-type-options"] == "nosniff"

def test_rate_limit_overflow_prunes_expired_buckets():
    now = 1_000_000.0
    hits = {f"ip-{i}": [now - 120] for i in range(10_000)}
    hits["active-a"] = [now - 60, now]
    hits["active-b"] = [now - 30]
    hits["at-cutoff"] = [now - 60]
    _prune_hits(hits, now)
    assert set(hits) == {"active-a", "active-b"}

def test_device_sign_in_preserves_user_code_and_safe_next(env):
    core, c, _ = env
    r = c.get("/oauth/device", params={"user_code": "ABCD-EFGH"})
    assert r.status_code == 303
    nxt = httpx.URL(r.headers["location"]).params["next"]
    assert nxt == "/oauth/device?user_code=ABCD-EFGH"
    page_res = c.get("/", params={"next": nxt})
    assert 'value="/oauth/device?user_code=ABCD-EFGH"' in page_res.text
    start = c.post("/auth/discord/start", data={"age": "yes", "handle": "devuser", "next": nxt})
    assert start.status_code == 303
    state = httpx.URL(start.headers["location"]).params["state"]
    cb = c.get("/auth/discord/callback", params={"state": state, "code": "z"})
    assert cb.status_code == 303 and cb.headers["location"] == nxt
    assert 'discord_state=""' in cb.headers.get("set-cookie", "")
    # External or malformed next values fall back to the local home page.
    for bad in ("https://evil.example/", "//evil.example", "/oauth/deviceevil", "/authorize?x=\r\nSet-Cookie: a=b"):
        start = c.post("/auth/discord/start", data={"age": "yes", "next": bad})
        state = httpx.URL(start.headers["location"]).params["state"]
        cb = c.get("/auth/discord/callback", params={"state": state, "code": "z"})
        assert cb.headers["location"] == "/"

def test_discord_start_and_state_rejections(env):
    core, c, _ = env
    assert c.post("/auth/discord/start", data={"handle": "dana"}).status_code == 400
    assert c.get("/auth/discord/callback", params={"state": "x", "code": "z"}).status_code == 400
    start = c.post("/auth/discord/start", data={"age": "yes", "handle": "dana"})
    state = httpx.URL(start.headers["location"]).params["state"]
    assert c.get("/auth/discord/callback", params={"state": state + "x", "code": "z"}).status_code == 400
    assert c.get("/auth/discord/callback", params={"state": state, "code": ""}).status_code == 400

def test_discord_requires_both_credentials_and_handles_outbound_failure(tmp_path):
    unconfigured = Core(ISS, tmp_path / "missing-secret", "x" * 40, "cid", "")
    c = TestClient(create_app(unconfigured), base_url=ISS, follow_redirects=False)
    home = c.get("/")
    assert home.status_code == 200 and "Discord sign-in is not configured" in home.text

    core = Core(ISS, tmp_path / "offline", "x" * 40, "cid", "csecret")
    def offline(request):
        raise httpx.ConnectError("offline", request=request)
    app = create_app(core, httpx.Client(transport=httpx.MockTransport(offline)))
    c = TestClient(app, base_url=ISS, follow_redirects=False)
    start = c.post("/auth/discord/start", data={"age": "yes", "handle": "dana"})
    state = httpx.URL(start.headers["location"]).params["state"]
    res = c.get("/auth/discord/callback", params={"state": state, "code": "z"})
    assert res.status_code == 502
    assert res.headers["cache-control"] == "no-store"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["x-content-type-options"] == "nosniff"

def test_token_endpoint_rejections(env):
    core, c, _ = env
    sign_in(c)
    assert c.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": "my-server"}).json()["error"] == "unsupported_grant_type"
    assert c.post("/oauth/token", data={"grant_type": "authorization_code", "client_id": "my-server"}).json()["error"] == "invalid_grant"
    for mutate in ({"client_id": "other"}, {"redirect_uri": CB + "x"}, {"code_verifier": "w" * 50},
                   {"code_verifier": "short"}):
        data = {**code_flow(c), **mutate}
        assert c.post("/oauth/token", data=data).json()["error"] == "invalid_grant"
    data = code_flow(c)
    assert c.post("/oauth/token", data={**data, "client_id": "other"}).json()["error"] == "invalid_grant"
    # The one-time code is consumed even by the failed exchange above.
    assert c.post("/oauth/token", data=data).json()["error"] == "invalid_grant"
    assert c.post("/oauth/token", data={"grant_type": DEVICE_GRANT, "client_id": "my-server",
                                        "device_code": "nope"}).json()["error"] == "expired_token"
    d = c.post("/oauth/device/code", data={"client_id": "my-server"}).json()
    wrong = c.post("/oauth/token", data={"grant_type": DEVICE_GRANT, "client_id": "other",
                                         "device_code": d["device_code"]})
    assert wrong.json()["error"] == "invalid_grant"
    assert c.post("/oauth/token", data={"grant_type": DEVICE_GRANT, "client_id": "my-server",
                                        "device_code": d["device_code"]}).json()["error"] == "authorization_pending"

def test_link_ticket_failure_paths(env):
    core, c, priv = env
    sign_in(c)
    now = int(time.time())
    bad_tickets = [
        _ticket(priv, exp=now - 10),                         # expired
        _ticket(priv, iat=now, exp=now + 900),               # too long-lived (and future exp)
        _ticket(priv, aud="https://wrong.example"),          # wrong audience
        _ticket(priv, iss="unknown-server"),                 # unknown issuer
        _ticket(priv, local_user_id=""),                     # empty local id
        _ticket(priv, local_username=""),                    # empty local username
        _ticket(priv, local_user_id="   "),                  # whitespace local id
        _ticket(rsa_pair()[0]),                              # wrong signing key
    ]
    for ticket in bad_tickets:
        assert c.post("/api/v1/aliases/link", json={"ticket": ticket}).status_code == 400
    assert c.post("/api/v1/aliases/link", json={"ticket": "not-a-jwt"}).status_code == 400
    good = _ticket(priv)
    assert c.post("/api/v1/aliases/link", json={"ticket": good}).status_code == 201
    assert c.post("/api/v1/aliases/link", json={"ticket": good}).status_code == 400
    # Same server cannot claim a second alias for one passport (unique per server).
    assert c.post("/api/v1/aliases/link", json={"ticket": _ticket(priv, jti="new-jti")}).status_code == 400

def test_alias_ownership_and_unauthenticated_api(env):
    core, c, priv = env
    fresh = env[1]
    assert fresh.get("/api/v1/me").status_code == 401
    assert fresh.delete("/api/v1/me").status_code == 401
    assert fresh.post("/api/v1/aliases/link", json={"ticket": "x"}).status_code == 401
    assert fresh.delete("/api/v1/aliases/nope").status_code == 401
    key = ed25519.Ed25519PrivateKey.generate()
    sign_in(c, handle="alex", key=key)
    assert c.post("/api/v1/aliases/link", json={"ticket": _ticket(priv)}).status_code == 201
    alias_id = c.get("/api/v1/me").json()["aliases"][0]["id"]
    sign_in(c, handle="other")
    assert c.delete(f"/api/v1/aliases/{alias_id}").status_code == 404
    assert c.get("/api/v1/me").json()["aliases"] == []
    sign_in(c, handle="alex", key=key)
    assert [a["id"] for a in c.get("/api/v1/me").json()["aliases"]] == [alias_id]
    assert c.delete(f"/api/v1/aliases/{alias_id}").status_code == 204
    assert c.get("/api/v1/me").json()["aliases"] == []

def test_handle_validation_and_duplicate(env):
    c = env[1]
    assert sign_in(c, handle="Bad!").status_code == 400
    assert sign_in(c, handle="ab").status_code == 400
    assert sign_in(c, handle="alex").status_code == 200
    key = ed25519.Ed25519PrivateKey.generate()
    assert sign_in(env[1], handle="alex", key=key).status_code == 409
    assert sign_in(env[1], handle="alexes", key=key).status_code == 200

def test_server_name_is_html_escaped_on_authorize_page(env):
    core, c, _ = env
    sign_in(c)
    with core.db() as db:
        db.execute("UPDATE servers SET name=? WHERE id='my-server'", ("<script>alert(1)</script>",))
    res = c.get("/authorize", params=_authorize_params())
    assert res.status_code == 200
    assert "<script>alert(1)</script>" not in res.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in res.text

def test_device_page_rejects_removed_server(env):
    core, c, _ = env
    sign_in(c)
    d = c.post("/oauth/device/code", data={"client_id": "my-server"}).json()
    with core.db() as db:
        db.execute("DELETE FROM servers WHERE id='my-server'")
    assert c.get("/oauth/device", params={"user_code": d["user_code"]}).status_code == 400

def test_key_rotation_publishes_and_signs_with_newest(env):
    core = env[0]
    old_kids = [k["kid"] for k in core.jwks()["keys"]]
    old = core.sign({"sub": "a", "aud": "my-server"}, 60)
    # No sleep: two rotations within the same second must still order deterministically.
    core.new_key()
    first_new = list(core.keys())[-1][0]
    core.new_key()
    second_new = list(core.keys())[-1][0]
    assert first_new != second_new and first_new not in old_kids
    keys = core.jwks()["keys"]
    assert len(keys) == len(old_kids) + 2
    new = core.sign({"sub": "a", "aud": "my-server"}, 60)
    assert jwt.get_unverified_header(new)["kid"] == second_new
    assert jwt.get_unverified_header(old)["kid"] == old_kids[-1]
    for token in (old, new):
        kid = jwt.get_unverified_header(token)["kid"]
        key = [jwt.PyJWK(k) for k in keys if k["kid"] == kid][0].key
        assert jwt.decode(token, key, algorithms=["RS256"], audience="my-server", issuer=ISS)["sub"] == "a"
