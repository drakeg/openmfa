"""OpenID Connect identity provider: signing keys and token minting."""
import base64
import hashlib
import time

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..security import decrypt, encrypt, random_token

ACCESS_TTL = 3600
CODE_TTL = 60
FRESH_SECONDS = 600  # a portal sign-in must be this recent to complete an app sign-in
SCOPES = ["openid", "profile", "email", "groups"]

_cache: dict = {}


def issuer() -> str:
    return get_settings().public_url.rstrip("/")


def _b64u(n: int) -> str:
    return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).decode().rstrip("=")


def signing_key(db: Session) -> tuple[rsa.RSAPrivateKey, str]:
    row = db.get(m.Setting, "oidc_key")
    if not row or not row.value.get("private_pem"):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        value = {"private_pem": encrypt(pem), "kid": random_token(8)}
        if row:
            row.value = value
        else:
            row = m.Setting(key="oidc_key", value=value)
            db.add(row)
        db.flush()
    kid = row.value["kid"]
    if _cache.get("kid") != kid:
        _cache.update(kid=kid, key=serialization.load_pem_private_key(decrypt(row.value["private_pem"]).encode(), None))
    return _cache["key"], kid


def jwks(db: Session) -> dict:
    key, kid = signing_key(db)
    n = key.public_key().public_numbers()
    return {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": _b64u(n.n), "e": _b64u(n.e)}]}


def sign(db: Session, claims: dict) -> str:
    key, kid = signing_key(db)
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})


def verify_access(db: Session, token: str) -> dict | None:
    key, _ = signing_key(db)
    try:
        c = jwt.decode(token, key.public_key(), algorithms=["RS256"], audience=issuer() + "/api/oidc/userinfo", issuer=issuer())
    except jwt.PyJWTError:
        return None
    return c if c.get("token_use") == "access" else None


def pkce_ok(verifier: str, challenge: str) -> bool:
    digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return bool(verifier) and digest == challenge


def user_claims(user: m.User, scope: str) -> dict:
    scopes = scope.split()
    out: dict = {"sub": str(user.id)}
    if "profile" in scopes:
        out.update(preferred_username=user.username, name=user.display_name or user.username)
    if "email" in scopes and user.email:
        out.update(email=user.email, email_verified=user.source == "directory")
    if "groups" in scopes:
        out["groups"] = [user.group.name] if user.group else []
    return out


def tokens(db: Session, client: m.OidcClient, user: m.User, code: m.OidcCode) -> dict:
    now = int(time.time())
    access = sign(db, {"iss": issuer(), "aud": issuer() + "/api/oidc/userinfo", "sub": str(user.id), "client_id": client.client_id,
                       "scope": code.scope, "iat": now, "exp": now + ACCESS_TTL, "token_use": "access", "jti": random_token(12)})
    at_hash = base64.urlsafe_b64encode(hashlib.sha256(access.encode()).digest()[:16]).decode().rstrip("=")
    id_claims = {"iss": issuer(), "aud": client.client_id, "iat": now, "exp": now + ACCESS_TTL, "auth_time": code.auth_time,
                 "amr": ["pwd", "mfa"], "at_hash": at_hash, **user_claims(user, code.scope)}
    if code.nonce:
        id_claims["nonce"] = code.nonce
    return {"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL, "id_token": sign(db, id_claims), "scope": code.scope}
