"""What a game server needs. pip install 'pyjwt[crypto]'"""
import secrets, time
import jwt

TRUSTED_ISSUERS = {"https://passport.example.org"}  # only instances you chose to trust
CLIENT_ID = "my-server"
_clients: dict[str, jwt.PyJWKClient] = {}

def verify(id_token: str, nonce: str | None = None) -> dict:
    """Return claims or raise. On any failure use your normal local login.
    Never accept an expired token. Link accounts on (issuer, sub)."""
    issuer = jwt.decode(id_token, options={"verify_signature": False}).get("iss")
    if issuer not in TRUSTED_ISSUERS:
        raise jwt.InvalidIssuerError("untrusted issuer")
    client = _clients.setdefault(issuer, jwt.PyJWKClient(f"{issuer}/.well-known/jwks.json", lifespan=21600))
    key = client.get_signing_key_from_jwt(id_token).key
    claims = jwt.decode(id_token, key, algorithms=["RS256"], audience=CLIENT_ID, issuer=issuer,
                        options={"require": ["exp", "iat", "sub"]})
    if nonce is not None and claims.get("nonce") != nonce:
        raise jwt.InvalidTokenError("bad nonce")
    return claims

def link_ticket(private_key_pem: str, issuer: str, local_user_id: str, local_username: str) -> str:
    """Give this to a player already logged in on YOUR server; they paste it into their Passport page."""
    now = int(time.time())
    return jwt.encode({"iss": CLIENT_ID, "aud": issuer, "iat": now, "exp": now + 600,
                       "jti": secrets.token_urlsafe(16), "local_user_id": local_user_id,
                       "local_username": local_username}, private_key_pem, algorithm="RS256")
