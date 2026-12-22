"""SAML 2.0 identity provider endpoints (SP-initiated via HTTP-Redirect/HTTP-POST, and IdP-initiated)."""
import time
from datetime import datetime, timedelta, timezone
from typing import Literal
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models as m
from ..db import get_db
from ..deps import _bearer, client_ip, portal_user
from ..security import lookup_hash, make_session, read_session
from ..services import audit, authflow, backchannel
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
    return svc.autopost_form(acs, {"SAMLResponse": saml_response, "RelayState": relay_state})


def _sign_fail_audit(db: Session, request: Request, app: m.SamlApp, action: str, reason: str, detail_prefix: str) -> None:
    audit.record(db, "auth", action, result="failure", actor_type="api", actor=app.name, client=app.name, method="saml",
                 source_ip=client_ip(request), detail=f"{detail_prefix}: {reason}")
    db.commit()


def _start(db: Session, request: Request, saml_request: str, relay_state: str, binding: Literal["redirect", "post"]):
    if not saml_request:
        raise HTTPException(400, "Missing SAMLRequest. Start the sign-in from the application.")
    try:
        req = svc.decode_request(saml_request, deflated=(binding == "redirect"))
    except svc.SamlError as e:
        raise HTTPException(400, str(e)) from e
    app = _app_by_entity(db, req["issuer"])
    if not app:
        raise HTTPException(400, "Unknown application. Check the app's single sign-on settings (entity ID).")
    signed = False
    try:
        verified = svc.check_signature(app, binding, request.url.query, req["raw"], "SAMLRequest", req["has_signature"],
                                       app.require_signed_requests)
        signed = bool(app.sp_cert) and (("Signature" in svc.raw_query_params(request.url.query)) if binding == "redirect"
                                        else req["has_signature"])
    except svc.UnsignedError as e:
        _sign_fail_audit(db, request, app, "sso_login", str(e), "sign-in request signature")
        raise HTTPException(400, f"{app.name} must sign its sign-in requests, but this one isn't signed.") from e
    except svc.SamlError as e:
        _sign_fail_audit(db, request, app, "sso_login", str(e), "sign-in request signature")
        raise HTTPException(400, f"The sign-in request from {app.name} isn't signed correctly. Check the app's certificate in OpenMFA.") from e
    if verified is not None:
        req = {**req, **svc.authn_fields(verified)}
        if req["issuer"] != app.entity_id:
            raise HTTPException(400, "Unknown application. Check the app's single sign-on settings (entity ID).")
    if signed and req["destination"] and req["destination"] != svc.sso_url():
        raise HTTPException(400, "The sign-in request was sent to the wrong address.")
    if req["acs"] and req["acs"] != app.acs_url:
        raise HTTPException(400, "The application asked to return to an address that isn't registered for it (ACS URL).")
    relay_state = relay_state[:MAX_RELAY]
    if req["passive"]:  # we always ask for a fresh sign-in with MFA, so a passive request can't succeed
        return autopost(app.acs_url, svc.error_response(app.acs_url, req["id"], "NoPassive"), relay_state)
    token = make_session(str(app.id), "saml-req", {"rid": req["id"], "rs": relay_state}, minutes=15)
    return RedirectResponse("/sso?" + urlencode({"saml": token}), 302)


@router.get("/api/saml/sso")
def sso_redirect(request: Request, SAMLRequest: str = "", RelayState: str = "", db: Session = Depends(get_db)):  # noqa: N803 - SAML parameter names
    return _start(db, request, SAMLRequest, RelayState, "redirect")


@router.post("/api/saml/sso")
def sso_post(request: Request, SAMLRequest: str = Form(""), RelayState: str = Form(""), db: Session = Depends(get_db)):  # noqa: N803
    return _start(db, request, SAMLRequest, RelayState, "post")


# ---------------- single logout ----------------

def _bad_sig(app_name: str, e: svc.SamlError, what: str) -> HTTPException:
    return HTTPException(400, f"The {what} from {app_name} isn't signed correctly.")


def _slo(db: Session, request: Request, saml_request: str, saml_response: str, relay_state: str,
         binding: Literal["redirect", "post"]) -> Response:
    if bool(saml_request) == bool(saml_response):
        raise HTTPException(400, "Missing SAMLRequest or SAMLResponse.")
    deflated = binding == "redirect"
    try:
        raw = svc.decode_message(saml_request or saml_response, deflated)
        msg = svc.parse_logout(raw)
    except svc.SamlError as e:
        raise HTTPException(400, str(e)) from e
    if saml_request:
        if msg["kind"] != "request":
            raise HTTPException(400, "Expected a sign-out request.")
        return _slo_request(db, request, raw, msg, relay_state, binding)
    if msg["kind"] != "response":
        raise HTTPException(400, "Expected a sign-out response.")
    return _slo_response(db, request, raw, msg, binding)


def _slo_request(db: Session, request: Request, raw: bytes, msg: dict, relay_state: str, binding: str) -> Response:
    app = _app_by_entity(db, msg["issuer"])
    if not app:
        raise HTTPException(400, "Unknown application. Check the app's single sign-on settings (entity ID).")
    if not app.slo_url:
        raise HTTPException(400, f"Single logout isn't set up for {app.name} in OpenMFA.")
    try:
        verified = svc.check_signature(app, binding, request.url.query, raw, "SAMLRequest", msg["has_signature"], True)
    except svc.SamlError as e:
        _sign_fail_audit(db, request, app, "sso_logout", str(e), "sign-out request signature")
        raise _bad_sig(app.name, e, "sign-out request") from e
    if verified is not None:
        msg = svc.parse_logout(verified)
        if msg["kind"] != "request" or msg["issuer"] != app.entity_id:
            raise HTTPException(400, "The sign-out request could not be read.")
    if msg["destination"] and msg["destination"] != svc.slo_url():
        raise HTTPException(400, "The sign-out request was sent to the wrong address.")
    now_utc = datetime.now(timezone.utc)
    noa, issued = msg["not_on_or_after"], msg["issue_instant"]
    if noa and now_utc > noa + timedelta(seconds=svc.SKEW):
        raise HTTPException(400, "This sign-out request has expired.")
    # Freshness is mandatory so a captured request cannot be replayed later.
    if not issued or issued > now_utc + timedelta(seconds=svc.SKEW) or now_utc > issued + timedelta(seconds=svc.VALID_SECONDS + svc.SKEW):
        raise HTTPException(400, "This sign-out request is too old or has no valid time. Check the app's clock.")
    if msg["id"] and db.scalar(select(m.SamlLogoutFlow.id).where(
            m.SamlLogoutFlow.origin_app_id == app.id, m.SamlLogoutFlow.origin_request_id == msg["id"])):
        raise HTTPException(400, "This sign-out request was already processed.")
    if not msg["name_id"]:
        raise HTTPException(400, "The sign-out request doesn't say who is signing out.")
    relay_state = relay_state[:MAX_RELAY]
    q = select(m.SamlSession).where(m.SamlSession.app_id == app.id, m.SamlSession.name_id == msg["name_id"],
                                    m.SamlSession.ended_at.is_(None))
    if msg["session_indexes"]:
        q = q.where(m.SamlSession.session_index.in_(msg["session_indexes"]))
    sessions = list(db.scalars(q.order_by(m.SamlSession.id)))
    if not sessions:
        audit.record(db, "auth", "sso_logout", actor_type="api", actor=app.name, client=app.name, method="saml",
                     source_ip=client_ip(request), detail="no active session")
        db.commit()
        return svc.outgoing(db, app, svc.logout_response(app, msg["id"], partial=False), "SAMLResponse", relay_state)
    if len({x.user_id for x in sessions}) > 1:
        # The NameID maps to more than one user: refuse rather than sign out the wrong person.
        audit.record(db, "auth", "sso_logout", result="failure", actor_type="api", actor=app.name, client=app.name, method="saml",
                     source_ip=client_ip(request), detail="NameID matches more than one user; refused")
        db.commit()
        raise HTTPException(400, f"The sign-out request from {app.name} matches more than one user, so it was not processed.")
    user = db.get(m.User, sessions[0].user_id)
    flow, _ = svc.start_logout(db, sessions[0].user_id, origin=app, origin_request_id=msg["id"], origin_relay_state=relay_state)
    backchannel.end_sessions(db, user_id=sessions[0].user_id, reason="saml_slo")
    name = user.username if user else ""
    audit.record(db, "auth", "sso_logout", actor_type="user", actor=name, username=name, client=app.name, method="saml",
                 source_ip=client_ip(request), detail=f"{len(flow.pending)} other app(s) to notify")
    resp = svc.advance(db, flow)
    db.commit()
    return resp


def _slo_response(db: Session, request: Request, raw: bytes, msg: dict, binding: str) -> Response:
    now = m.utcnow()
    rid = msg["in_response_to"]
    flow = db.scalar(select(m.SamlLogoutFlow).where(
        m.SamlLogoutFlow.current_request_id == rid, m.SamlLogoutFlow.done.is_(False), m.SamlLogoutFlow.expires_at > now)) if rid else None
    if not flow:
        return RedirectResponse("/signed-out?partial=1", 302)
    app = db.get(m.SamlApp, flow.current_app_id) if flow.current_app_id else None
    name = app.name if app else f"app #{flow.current_app_id}"
    reason = ""
    if not app:
        reason = "the app no longer exists"
    elif msg["issuer"] != app.entity_id:
        reason = "unexpected sender"
    elif msg["destination"] and msg["destination"] != svc.slo_url():
        reason = "sent to the wrong address"
    else:
        try:
            verified = svc.check_signature(app, binding, request.url.query, raw, "SAMLResponse", msg["has_signature"], True)
            if verified is not None:
                msg = svc.parse_logout(verified)
                if (msg["kind"] != "response" or msg["issuer"] != app.entity_id or msg["in_response_to"] != rid
                        or (msg["destination"] and msg["destination"] != svc.slo_url())):
                    raise svc.SamlError("the signed message does not match")
            if msg["status"] != svc.ST + "Success":
                reason = "the app reported a problem"
        except svc.SamlError as e:
            reason = f"signature: {e}"
    if reason:
        flow.failed = [*flow.failed, name]
        flow.partial = True
        audit.record(db, "auth", "sso_logout", result="failure", actor_type="api", actor=name, client=name, method="saml",
                     source_ip=client_ip(request), detail=f"{name} did not confirm sign-out: {reason}")
    else:
        flow.notified = [*flow.notified, name]
    flow.current_request_id = ""
    resp = svc.advance(db, flow)
    db.commit()
    return resp


@router.get("/api/saml/slo")
def slo_redirect(request: Request, SAMLRequest: str = "", SAMLResponse: str = "", RelayState: str = "",  # noqa: N803
                 db: Session = Depends(get_db)):
    return _slo(db, request, SAMLRequest, SAMLResponse, RelayState, "redirect")


@router.post("/api/saml/slo")
def slo_post(request: Request, SAMLRequest: str = Form(""), SAMLResponse: str = Form(""), RelayState: str = Form(""),  # noqa: N803
             db: Session = Depends(get_db)):
    return _slo(db, request, SAMLRequest, SAMLResponse, RelayState, "post")


@router.get("/api/saml/slo/next")
def slo_next(flow: str = "", db: Session = Depends(get_db)) -> Response:
    """Start IdP-initiated propagation. A flow link works once."""
    row = db.scalar(select(m.SamlLogoutFlow).where(m.SamlLogoutFlow.token_hash == lookup_hash(flow))) if flow else None
    if (not row or row.done or row.expires_at <= m.utcnow() or row.current_request_id or row.current_app_id is not None
            or row.origin_app_id is not None):
        return RedirectResponse("/signed-out?partial=1", 302)
    resp = svc.advance(db, row)
    db.commit()
    return resp


@router.post("/api/saml/logout")
def portal_logout(request: Request, user: m.User = Depends(portal_user), db: Session = Depends(get_db)) -> dict:
    """Sign the user out of every app they signed in to with SAML."""
    flow, token = svc.start_logout(db, user.id, origin=None)
    k = backchannel.end_sessions(db, user_id=user.id, reason="portal_logout")
    audit.record(db, "portal", "sso_logout", actor_type="user", actor=user.username, username=user.username,
                 source_ip=client_ip(request),
                 detail=f"sign out of all apps ({len(flow.pending)} to notify), {k} OpenID Connect notice(s) queued")
    if not flow.pending:
        flow.done = True
        db.commit()
        return {"next": "/signed-out" + ("?partial=1" if flow.partial else "")}
    db.commit()
    return {"next": f"/api/saml/slo/next?flow={token}"}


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
    try:
        out = svc.response(db, app, user, app.acs_url, claims.get("rid", ""), int(sess["iat"]))
    except svc.SamlError as e:  # fail closed: no Response, no session, no plaintext fallback
        audit.record(db, "auth", "sso_login", result="failure", actor_type="user", actor=user.username, username=user.username,
                     source_ip=ip, client=app.name, method="saml", detail=f"assertion encryption: {e}")
        db.commit()
        raise HTTPException(400, f"{app.name} is set up to receive encrypted sign-ins, but its encryption certificate is "
                                 "missing or not valid. Contact your administrator.") from e
    app.last_used_at = m.utcnow()
    audit.record(db, "auth", "sso_login", actor_type="user", actor=user.username, username=user.username, source_ip=ip, client=app.name,
                 method="saml", detail="encrypted assertion" if app.encrypt_assertions else "")
    db.commit()
    return {"acs": app.acs_url, "saml_response": out, "relay_state": claims.get("rs", "")}
