"""SAML 2.0 identity provider endpoints (SP-initiated via HTTP-Redirect/HTTP-POST, and IdP-initiated)."""
import html
import time
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models as m
from ..db import get_db
from ..deps import _bearer, client_ip
from ..security import make_session, read_session
from ..services import audit, authflow
from ..services import oidc as oidc_svc
from ..services import saml as svc

router = APIRouter(tags=["sso"])
MAX_RELAY = 1024


@router.get("/api/saml/metadata")
def metadata(db: Session = Depends(get_db)):
    xml = svc.metadata(db)
    db.commit()
    return Response(xml, media_type="application/samlmetadata+xml")


def _app_by_entity(db: Session, entity: str) -> m.SamlApp | None:
    a = db.scalar(select(m.SamlApp).where(m.SamlApp.entity_id == entity))
    return a if a and a.enabled else None


def autopost(acs: str, saml_response: str, relay_state: str) -> HTMLResponse:
    e = html.escape
    rs = f'<input type="hidden" name="RelayState" value="{e(relay_state)}">' if relay_state else ""
    body = (f'<!doctype html><html><body onload="document.forms[0].submit()"><form method="post" action="{e(acs)}">'
            f'<input type="hidden" name="SAMLResponse" value="{e(saml_response)}">{rs}'
            '<noscript><button type="submit">Continue</button></noscript></form></body></html>')
    return HTMLResponse(body, headers={"Cache-Control": "no-store"})


def _start(db: Session, saml_request: str, relay_state: str, deflated: bool):
    if not saml_request:
        raise HTTPException(400, "Missing SAMLRequest. Start the sign-in from the application.")
    try:
        req = svc.decode_request(saml_request, deflated)
    except svc.SamlError as e:
        raise HTTPException(400, str(e)) from e
    app = _app_by_entity(db, req["issuer"])
    if not app:
        raise HTTPException(400, "Unknown application. Check the app's single sign-on settings (entity ID).")
    if req["acs"] and req["acs"] != app.acs_url:
        raise HTTPException(400, "The application asked to return to an address that isn't registered for it (ACS URL).")
    relay_state = relay_state[:MAX_RELAY]
    if req["passive"]:  # we always ask for a fresh sign-in with MFA, so a passive request can't succeed
        return autopost(app.acs_url, svc.error_response(app.acs_url, req["id"], "NoPassive"), relay_state)
    token = make_session(str(app.id), "saml-req", {"rid": req["id"], "rs": relay_state}, minutes=15)
    return RedirectResponse("/sso?" + urlencode({"saml": token}), 302)


@router.get("/api/saml/sso")
def sso_redirect(SAMLRequest: str = "", RelayState: str = "", db: Session = Depends(get_db)):  # noqa: N803 - SAML parameter names
    return _start(db, SAMLRequest, RelayState, deflated=True)


@router.post("/api/saml/sso")
def sso_post(SAMLRequest: str = Form(""), RelayState: str = Form(""), db: Session = Depends(get_db)):  # noqa: N803
    return _start(db, SAMLRequest, RelayState, deflated=False)


@router.get("/api/saml/idp/{app_id}")
def idp_initiated(app_id: int, RelayState: str = "", db: Session = Depends(get_db)):  # noqa: N803
    """Start a sign-in from OpenMFA (no request from the app), e.g. a bookmark or an app tile."""
    app = db.get(m.SamlApp, app_id)
    if not app or not app.enabled:
        raise HTTPException(404, "Unknown application")
    token = make_session(str(app.id), "saml-req", {"rid": "", "rs": RelayState[:MAX_RELAY]}, minutes=15)
    return RedirectResponse("/sso?" + urlencode({"saml": token}), 302)


def _req(token: str) -> dict:
    claims = read_session(token, "saml-req")
    if not claims:
        raise HTTPException(400, "This sign-in link expired. Go back to the application and try again.")
    return claims


@router.get("/api/saml/request")
def request_info(req: str, db: Session = Depends(get_db)):
    app = db.get(m.SamlApp, int(_req(req)["sub"]))
    if not app or not app.enabled:
        raise HTTPException(400, "This application is no longer enabled.")
    return {"app": app.name}


class CompleteIn(BaseModel):
    req: str


@router.post("/api/saml/complete")
def complete(body: CompleteIn, request: Request, authorization: str = Header(default=""), db: Session = Depends(get_db)):
    claims = _req(body.req)
    sess = read_session(_bearer(authorization), "user")
    if not sess:
        raise HTTPException(401, "Not signed in")
    if sess.get("scope") != "full":
        raise HTTPException(403, "Set up a sign-in method in the self-service portal before signing in to apps.")
    if time.time() - int(sess["iat"]) > oidc_svc.FRESH_SECONDS:
        raise HTTPException(401, "Please sign in again.")
    user = db.get(m.User, int(sess["sub"]))
    app = db.get(m.SamlApp, int(claims["sub"]))
    if not user or user.status != "active" or authflow.is_locked(user):
        raise HTTPException(403, "Your account is locked or disabled. Contact the help desk.")
    if not app or not app.enabled:
        raise HTTPException(400, "This application is no longer enabled.")
    ip = client_ip(request)
    if app.group_ids and user.group_id not in app.group_ids:
        audit.record(db, "auth", "sso_login", result="failure", actor_type="user", actor=user.username, username=user.username,
                     source_ip=ip, client=app.name, method="saml", detail="not in an allowed group")
        db.commit()
        raise HTTPException(403, f"You don't have access to {app.name}. Contact the help desk if you need it.")
    if app.nameid_format == "email" and not user.email:
        audit.record(db, "auth", "sso_login", result="failure", actor_type="user", actor=user.username, username=user.username,
                     source_ip=ip, client=app.name, method="saml", detail="no email address for NameID")
        db.commit()
        raise HTTPException(403, f"{app.name} needs your email address, but your account doesn't have one. Contact the help desk.")
    out = svc.response(db, app, user, app.acs_url, claims.get("rid", ""), int(sess["iat"]))
    app.last_used_at = m.utcnow()
    audit.record(db, "auth", "sso_login", actor_type="user", actor=user.username, username=user.username, source_ip=ip, client=app.name, method="saml")
    db.commit()
    return {"acs": app.acs_url, "saml_response": out, "relay_state": claims.get("rs", "")}
