"""Settings, storage, keys and small helpers."""
import hashlib, hmac, os, secrets, sqlite3, time
from pathlib import Path
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, handle TEXT UNIQUE NOT NULL,
  provider_type TEXT NOT NULL, provider_hash TEXT UNIQUE NOT NULL, age_attested_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS servers(id TEXT PRIMARY KEY, name TEXT NOT NULL,
  redirect_uris TEXT NOT NULL, public_key TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS aliases(id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE, local_user_id TEXT NOT NULL,
  local_username TEXT NOT NULL, UNIQUE(server_id, local_user_id), UNIQUE(server_id, user_id));
-- short-lived one-time values: sessions, auth codes, device codes, challenges, used link tickets
CREATE TABLE IF NOT EXISTS temp(kind TEXT, key TEXT, user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  data TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(kind, key));
"""

# take() uses DELETE ... RETURNING, added in SQLite 3.35.0.
MIN_SQLITE = (3, 35, 0)

def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()

def validate_issuer(value: str) -> str:
    """Accept an https origin (or a loopback http origin for local development)."""
    issuer = (value or "").strip().rstrip("/")
    if not issuer or any(ch in issuer for ch in "\r\n\t "):
        raise ValueError("PASSPORT_ISSUER must be an https URL (or http://localhost for local development)")
    url = urlsplit(issuer)
    local = url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}
    if not ((url.scheme == "https" and url.netloc) or (local and url.netloc)):
        raise ValueError("PASSPORT_ISSUER must be an https URL (or http://localhost for local development)")
    if url.username or url.password or url.query or url.fragment:
        raise ValueError("PASSPORT_ISSUER must not include credentials, a query or a fragment")
    if url.path:
        raise ValueError("PASSPORT_ISSUER must be an origin without a path")
    return issuer

class Core:
    def __init__(self, issuer=None, data_dir=None, secret=None, discord_id=None, discord_secret=None):
        self.issuer = validate_issuer(issuer or os.environ.get("PASSPORT_ISSUER", ""))
        self.secret = (secret or os.environ.get("PASSPORT_SECRET", "")).encode()
        if len(self.secret) < 32:
            raise ValueError("PASSPORT_SECRET must be at least 32 characters")
        if sqlite3.sqlite_version_info < MIN_SQLITE:
            raise RuntimeError("SQLite 3.35 or newer is required")
        self.discord_id = discord_id or os.getenv("DISCORD_CLIENT_ID", "")
        self.discord_secret = discord_secret or os.getenv("DISCORD_CLIENT_SECRET", "")
        self.dir = Path(data_dir or os.getenv("PASSPORT_DATA", "data"))
        self.keys_dir = self.dir / "keys"
        self.keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        for path in (self.dir, self.keys_dir):
            try:
                path.chmod(0o700)
            except OSError:
                pass  # best effort on non-POSIX filesystems
        self.db_path = self.dir / "passport.db"
        with self.db() as db:
            db.executescript(SCHEMA)
        try:
            self.db_path.chmod(0o600)
        except OSError:
            pass
        if not list((self.dir / "keys").glob("*.pem")):
            self.new_key()

    def db(self):
        con = sqlite3.connect(self.db_path, timeout=10, factory=_Closing)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        return con

    def mac(self, value: str) -> str:
        return hmac.new(self.secret, value.encode(), hashlib.sha256).hexdigest()

    def pairwise_sub(self, server_id: str, provider_hash: str) -> str:
        # Derived from the provider identity, so delete + re-register keeps the same sub.
        return self.mac(f"sub:{server_id}:{provider_hash}")

    # signing keys: newest file signs, every file is published (rotation = add, later remove)
    def new_key(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        # Nanosecond prefix keeps lexicographic filename order chronological even for
        # multiple keys created within one second.
        path = self.dir / "keys" / f"{time.time_ns()}-{secrets.token_hex(4)}.pem"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)

    def keys(self):
        for path in sorted((self.dir / "keys").glob("*.pem")):
            yield path.stem, serialization.load_pem_private_key(path.read_bytes(), None)

    def jwks(self):
        out = []
        for kid, key in self.keys():
            jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
            out.append({**jwk, "kid": kid, "alg": "RS256", "use": "sig"})
        return {"keys": out}

    def sign(self, claims: dict, ttl: int, typ="JWT") -> str:
        kid, key = list(self.keys())[-1]
        now = int(time.time())
        return jwt.encode({**claims, "iss": self.issuer, "iat": now, "exp": now + ttl}, key,
                          algorithm="RS256", headers={"kid": kid, "typ": typ})

    # one-time / expiring values, stored by hash
    def put(self, db, kind, key, data, ttl, user_id=None):
        """Insert a fresh one-time value. A duplicate key raises IntegrityError.

        The plain INSERT is intentional: link tickets rely on it to reject a replayed jti.
        """
        db.execute("DELETE FROM temp WHERE expires < ?", (int(time.time()),))
        db.execute("INSERT INTO temp VALUES(?,?,?,?,?)", (kind, sha(key), user_id, data, int(time.time()) + ttl))

    def get(self, db, kind, key):
        return db.execute("SELECT * FROM temp WHERE kind=? AND key=? AND expires>=?",
                          (kind, sha(key), int(time.time()))).fetchone()

    def take(self, db, kind, key):
        """Atomically consume a one-time value (requires SQLite >= 3.35)."""
        return db.execute("DELETE FROM temp WHERE kind=? AND key=? AND expires>=? RETURNING *",
                          (kind, sha(key), int(time.time()))).fetchone()

class _Closing(sqlite3.Connection):
    def __exit__(self, *exc):
        try:
            return super().__exit__(*exc)
        finally:
            self.close()
