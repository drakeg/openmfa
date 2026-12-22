"""OpenID Connect identity provider: signing keys and token minting."""
import base64
import hashlib
import time
from datetime import timedelta

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..security import decrypt, encrypt, lookup_hash, random_token

ACCESS_TTL = 3600
CODE_TTL = 60
FRESH_SECONDS = 600  # a portal sign-in must be this recent to complete an app sign-in
SCOPES = ["openid", "profile", "email", "groups", "offline_access"]
SCOPE_TEXT = {"profile": "Your name and username", "email": "Your email address", "groups": "Your group",
              "offline_access": "Stay signed in (keep access when you are away)"}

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


def sign(db: Session, claims: dict, typ: str = "") -> str:
    key, kid = signing_key(db)
    headers = {"kid": kid, **({"typ": typ} if typ else {})}
    return jwt.encode(claims, key, algorithm="RS256", headers=headers)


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


def verify_id_token(db: Session, token: str) -> dict | None:
    """Validate an id_token we issued (expiry ignored, as allowed for logout hints)."""
    key, _ = signing_key(db)
    try:
        return jwt.decode(token, key.public_key(), algorithms=["RS256"], issuer=issuer(), options={"verify_aud": False, "verify_exp": False})
    except jwt.PyJWTError:
        return None


def issue_refresh(db: Session, client: m.OidcClient, user: m.User, scope: str, auth_time: int, family: str = "",
                  sid: str = "") -> str:
    tok = random_token(32)
    db.add(m.OidcRefreshToken(token_hash=lookup_hash(tok), family=family or random_token(16), client_id=client.client_id, user_id=user.id,
                              scope=scope, auth_time=auth_time, sid=sid, expires_at=m.utcnow() + timedelta(days=max(1, client.refresh_days or 30))))
    return tok


def revoke_family(db: Session, family: str) -> None:
    db.execute(update(m.OidcRefreshToken).where(m.OidcRefreshToken.family == family).values(revoked=True))


def revoke_user(db: Session, user_id: int, client_id: str | None = None) -> int:
    q = update(m.OidcRefreshToken).where(m.OidcRefreshToken.user_id == user_id, m.OidcRefreshToken.revoked.is_(False))
    if client_id:
        q = q.where(m.OidcRefreshToken.client_id == client_id)
    return db.execute(q.values(revoked=True)).rowcount


def has_consent(db: Session, user_id: int, client_id: str, scope: str) -> bool:
    row = db.scalar(select(m.OidcConsent).where(m.OidcConsent.user_id == user_id, m.OidcConsent.client_id == client_id))
    return bool(row) and set(scope.split()) <= set(row.scopes)


def grant_consent(db: Session, user_id: int, client_id: str, scope: str) -> None:
    row = db.scalar(select(m.OidcConsent).where(m.OidcConsent.user_id == user_id, m.OidcConsent.client_id == client_id))
    if row:
        row.scopes, row.granted_at = sorted(set(row.scopes) | set(scope.split())), m.utcnow()
    else:
        db.add(m.OidcConsent(user_id=user_id, client_id=client_id, scopes=sorted(set(scope.split()))))


def tokens(db: Session, client: m.OidcClient, user: m.User, scope: str, auth_time: int, nonce: str = "", family: str = "",
           sid: str = "") -> dict:
    now = int(time.time())
    access = sign(db, {"iss": issuer(), "aud": issuer() + "/api/oidc/userinfo", "sub": str(user.id), "client_id": client.client_id,
                       "scope": scope, "iat": now, "exp": now + ACCESS_TTL, "token_use": "access", "jti": random_token(12)})
    at_hash = base64.urlsafe_b64encode(hashlib.sha256(access.encode()).digest()[:16]).decode().rstrip("=")
    id_claims = {"iss": issuer(), "aud": client.client_id, "iat": now, "exp": now + ACCESS_TTL, "auth_time": auth_time,
                 "amr": ["pwd", "mfa"], "at_hash": at_hash, **user_claims(user, scope)}
    if nonce:
        id_claims["nonce"] = nonce
    if sid:
        id_claims["sid"] = sid
    out = {"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL, "id_token": sign(db, id_claims), "scope": scope}
    if client.allow_refresh and "offline_access" in scope.split():
        out["refresh_token"] = issue_refresh(db, client, user, scope, auth_time, family, sid)
    return out
