"""OpenID Connect identity provider endpoints (authorization code flow with PKCE)."""
import base64
import time
from datetime import timedelta
from urllib.parse import unquote, urlencode

from fastapi import APIRouter, Depends, Form, Header, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models as m
from ..db import get_db
from ..deps import _bearer, client_ip
from ..security import ct_equal, lookup_hash, make_session, random_token, read_session
from ..services import audit, authflow
from ..services import oidc as svc

router = APIRouter(tags=["sso"])


@router.get("/.well-known/openid-configuration")
def discovery():
    iss = svc.issuer()
    return {
        "issuer": iss,
        "authorization_endpoint": f"{iss}/api/oidc/authorize",
        "token_endpoint": f"{iss}/api/oidc/token",
        "userinfo_endpoint": f"{iss}/api/oidc/userinfo",
        "jwks_uri": f"{iss}/api/oidc/jwks",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": svc.SCOPES,
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "name", "preferred_username", "email", "email_verified", "groups", "auth_time", "amr", "nonce"],
    }


@router.get("/api/oidc/jwks")
def jwks(db: Session = Depends(get_db)):
    out = svc.jwks(db)
    db.commit()
    return out


def _client(db: Session, client_id: str) -> m.OidcClient | None:
    c = db.scalar(select(m.OidcClient).where(m.OidcClient.client_id == client_id))
    return c if c and c.enabled else None


def _back(uri: str, **params) -> RedirectResponse:
    return RedirectResponse(uri + ("&" if "?" in uri else "?") + urlencode({k: v for k, v in params.items() if v}), 302)


@router.get("/api/oidc/authorize")
def authorize(client_id: str = "", redirect_uri: str = "", response_type: str = "", scope: str = "", state: str = "",
              nonce: str = "", code_challenge: str = "", code_challenge_method: str = "", prompt: str = "",
              db: Session = Depends(get_db)):
    c = _client(db, client_id)
    if not c or redirect_uri not in c.redirect_uris:
        raise HTTPException(400, "Unknown application or redirect address. Check the app's single sign-on settings.")
    if response_type != "code":
        return _back(redirect_uri, error="unsupported_response_type", state=state)
    if "openid" not in scope.split():
        return _back(redirect_uri, error="invalid_scope", error_description="openid scope required", state=state)
    if code_challenge and code_challenge_method != "S256":
        return _back(redirect_uri, error="invalid_request", error_description="only S256 PKCE is supported", state=state)
    if c.public and not code_challenge:
        return _back(redirect_uri, error="invalid_request", error_description="PKCE required", state=state)
    if prompt == "none":
        return _back(redirect_uri, error="login_required", state=state)
    scope = " ".join(s for s in scope.split() if s in svc.SCOPES)
    req = make_session(client_id, "oidc-req", {"r": redirect_uri, "s": scope, "st": state, "n": nonce, "cc": code_challenge}, minutes=15)
    return RedirectResponse("/sso?" + urlencode({"req": req}), 302)


def _req(token: str) -> dict:
    claims = read_session(token, "oidc-req")
    if not claims:
        raise HTTPException(400, "This sign-in link expired. Go back to the application and try again.")
    return claims


@router.get("/api/oidc/request")
def request_info(req: str, db: Session = Depends(get_db)):
    claims = _req(req)
    c = _client(db, claims["sub"])
    if not c:
        raise HTTPException(400, "This application is no longer enabled.")
    return {"app": c.name}


class CompleteIn(BaseModel):
    req: str


@router.post("/api/oidc/authorize/complete")
def complete(body: CompleteIn, request: Request, authorization: str = Header(default=""), db: Session = Depends(get_db)):
    claims = _req(body.req)
    sess = read_session(_bearer(authorization), "user")
    if not sess:
        raise HTTPException(401, "Not signed in")
    if sess.get("scope") != "full":
        raise HTTPException(403, "Set up a sign-in method in the self-service portal before signing in to apps.")
    if time.time() - int(sess["iat"]) > svc.FRESH_SECONDS:
        raise HTTPException(401, "Please sign in again.")
    user = db.get(m.User, int(sess["sub"]))
    c = _client(db, claims["sub"])
    if not user or user.status != "active" or authflow.is_locked(user):
        raise HTTPException(403, "Your account is locked or disabled. Contact the help desk.")
    if not c:
        raise HTTPException(400, "This application is no longer enabled.")
    ip = client_ip(request)
    if c.group_ids and user.group_id not in c.group_ids:
        audit.record(db, "auth", "sso_login", result="failure", actor_type="user", actor=user.username, username=user.username,
                     source_ip=ip, client=c.name, detail="not in an allowed group")
        db.commit()
        raise HTTPException(403, f"You don't have access to {c.name}. Contact the help desk if you need it.")
    code = random_token(32)
    db.add(m.OidcCode(code_hash=lookup_hash(code), client_id=c.client_id, user_id=user.id, redirect_uri=claims["r"], scope=claims["s"],
                      nonce=claims["n"], code_challenge=claims["cc"], auth_time=int(sess["iat"]),
                      expires_at=m.utcnow() + timedelta(seconds=svc.CODE_TTL)))
    c.last_used_at = m.utcnow()
    audit.record(db, "auth", "sso_login", actor_type="user", actor=user.username, username=user.username, source_ip=ip, client=c.name, method="oidc")
    db.commit()
    q = urlencode({k: v for k, v in {"code": code, "state": claims["st"]}.items() if v})
    return {"redirect": claims["r"] + ("&" if "?" in claims["r"] else "?") + q}


def _err(error: str, desc: str = "", status: int = 400) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": desc}, status, headers={"Cache-Control": "no-store"})


@router.post("/api/oidc/token")
def token(request: Request, grant_type: str = Form(""), code: str = Form(""), redirect_uri: str = Form(""),
          client_id: str = Form(""), client_secret: str = Form(""), code_verifier: str = Form(""),
          authorization: str = Header(default=""), db: Session = Depends(get_db)):
    if authorization.lower().startswith("basic "):
        try:
            cid, _, sec = base64.b64decode(authorization[6:]).decode().partition(":")
            client_id, client_secret = unquote(cid), unquote(sec)
        except (ValueError, UnicodeDecodeError):
            return _err("invalid_client", status=401)
    c = _client(db, client_id)
    if not c or (not c.public and not (client_secret and ct_equal(lookup_hash(client_secret), c.secret_hash))):
        audit.record(db, "auth", "sso_token", result="failure", actor_type="api", actor=client_id, source_ip=client_ip(request), detail="client authentication failed")
        db.commit()
        return _err("invalid_client", status=401)
    if grant_type != "authorization_code":
        return _err("unsupported_grant_type")
    row = db.scalar(select(m.OidcCode).where(m.OidcCode.code_hash == lookup_hash(code)))
    if not row or row.client_id != c.client_id or row.expires_at < m.utcnow() or row.redirect_uri != redirect_uri:
        return _err("invalid_grant")
    if row.used:  # replay: burn it and refuse
        db.delete(row)
        db.commit()
        return _err("invalid_grant")
    if row.code_challenge and not svc.pkce_ok(code_verifier, row.code_challenge):
        return _err("invalid_grant", "PKCE verification failed")
    user = db.get(m.User, row.user_id)
    if not user or user.status != "active":
        return _err("invalid_grant")
    row.used = True
    out = svc.tokens(db, c, user, row)
    audit.record(db, "auth", "sso_token", actor_type="api", actor=c.name, username=user.username, client=c.name, method="oidc")
    db.commit()
    return JSONResponse(out, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


@router.api_route("/api/oidc/userinfo", methods=["GET", "POST"])
def userinfo(authorization: str = Header(default=""), db: Session = Depends(get_db)):
    claims = svc.verify_access(db, _bearer(authorization))
    user = db.get(m.User, int(claims["sub"])) if claims else None
    if not user or user.status != "active":
        return JSONResponse({"error": "invalid_token"}, 401, headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
    return svc.user_claims(user, claims["scope"])
