import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import get_settings

_ph = PasswordHasher()


def _derive(info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"openmfa", info=info).derive(
        get_settings().secret_key.encode()
    )


_fernet = Fernet(base64.urlsafe_b64encode(_derive(b"secrets-at-rest")))
_hmac_key = _derive(b"lookup-hmac")
_jwt_key = _derive(b"sessions")


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(pw: str, hashed: str) -> bool:
    if not hashed:
        return False
    try:
        return _ph.verify(hashed, pw)
    except (VerificationError, InvalidHashError):
        return False


def encrypt(value: str) -> str:
    return _fernet.encrypt(value.encode()).decode() if value else ""


def decrypt(value: str) -> str:
    if not value:
        return ""
    try:
        return _fernet.decrypt(value.encode()).decode()
    except InvalidToken:
        return ""


def lookup_hash(value: str) -> str:
    """Deterministic keyed hash for tokens/API keys that must be looked up by value."""
    return hmac.new(_hmac_key, value.encode(), hashlib.sha256).hexdigest()


def numeric_code(n: int = 6) -> str:
    return "".join(secrets.choice("0123456789") for _ in range(n))


def serial(prefix: str) -> str:
    return f"{prefix}{secrets.randbelow(10**8):08d}"


def random_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def make_session(sub: str, aud: str, extra: dict | None = None, minutes: int | None = None) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": sub,
        "aud": aud,
        "iat": now,
        "exp": now + timedelta(minutes=minutes or get_settings().session_minutes),
        **(extra or {}),
    }
    return jwt.encode(payload, _jwt_key, algorithm="HS256")


def read_session(token: str, aud: str) -> dict | None:
    try:
        return jwt.decode(token, _jwt_key, algorithms=["HS256"], audience=aud)
    except jwt.PyJWTError:
        return None


def ct_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
