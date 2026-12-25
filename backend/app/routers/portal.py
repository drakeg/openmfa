"""End-user self-service portal API."""

from contextlib import contextmanager
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models as m
from ..db import get_db
from ..deps import busy, client_ip, ip_attempt, portal_user
from ..security import lookup_hash, make_session, random_token, read_session, serial
from ..services import attempts, audit, authflow, backchannel, providers, settings_store, webauthn_svc
from ..services import credentials as cs
from ..services.otp import verify_any

router = APIRouter(prefix="/api/portal", tags=["portal"])


class LoginIn(BaseModel):
    username: str
    password: str
    device_token: str = ""


class TicketIn(BaseModel):
    ticket: str
    code: str = ""
    method: str = ""
    remember: bool = False
    wa_ticket: str = ""
    credential: dict | None = None


def _session(user: m.User, scope: str, remember_days: int = 0) -> dict:
    out = {"token": make_session(str(user.id), "user", {"scope": scope, "sid": random_token(16)}), "user": me_dict(user)}
    if remember_days > 0:
        out["device_token"] = make_session(str(user.id), "user-device", {"u": user.username}, minutes=remember_days * 1440)
    return out


def _remembered(user: m.User, token: str) -> bool:
    if not token:
        return False
    c = read_session(token, "user-device")
    if not c or int(c["sub"]) != user.id:
        return False
    issued = datetime.fromtimestamp(c["iat"], timezone.utc).replace(tzinfo=None)
    return not user.remember_revoked_at or issued > user.remember_revoked_at


def me_dict(u: m.User) -> dict:
    return {"id": u.id, "username": u.username, "display_name": u.display_name or u.username, "email": u.email, "phone": u.phone}


def _ticket_user(db: Session, ticket: str) -> m.User:
    claims = read_session(ticket, "user-mfa")
    if not claims:
        raise HTTPException(401, "Your sign-in session expired. Please start again.")
    u = db.get(m.User, int(claims["sub"]))
    if not u or u.status != "active" or authflow.is_locked(u):
        raise HTTPException(403, "Your account is locked. Contact the help desk.")
    return u


LOCKED = "Your account is locked or disabled. Contact the help desk."


def _login_event(db: Session, username: str, ip: str, result: str = "success", method: str = "", detail: str = "") -> None:
    audit.record(db, "portal", "login", result=result, actor_type="user", actor=username, username=username, source_ip=ip, method=method, detail=detail)
    db.commit()


@contextmanager
def _user_attempt(db: Session, user: m.User, policy: m.Policy, ip: str):
    """Hold an attempt slot for one guess at this account, so parallel guesses cannot pass the lockout threshold."""
    try:
        slot = attempts.enter_user(db, user, policy)
    except attempts.Busy as e:
        _login_event(db, user.username, ip, "info", detail=attempts.BUSY)  # nothing was checked, so it does not count against the address
        raise busy() from e
    with slot:
        if user.status != "active" or authflow.is_locked(user):  # locked by an attempt that finished while this one waited
            _login_event(db, user.username, ip, "failure", detail="locked or disabled")
            raise HTTPException(403, LOCKED)
        yield


def _claim(db: Session, user: m.User, ip: str, method: str, detail: str = "") -> None:
    """Record the sign-in, or refuse it if the account was locked or disabled while the attempt was being checked."""
    if not authflow.claim_success(db, user):
        _login_event(db, user.username, ip, "failure", method, "locked or disabled")
        raise HTTPException(403, LOCKED)
    _login_event(db, user.username, ip, method=method, detail=detail)


def _fail(db: Session, user: m.User, policy: m.Policy, ip: str, detail: str, method: str = "") -> None:
    authflow.register_failure(db, user, policy, source_ip=ip)
    _login_event(db, user.username, ip, "failure", method, detail)


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    with ip_attempt(db, ip, "login"):
        user = authflow.find_user(db, body.username)
        if not user:
            return _login(db, body, ip)
        if user.status != "active" or authflow.is_locked(user):
            _login_event(db, body.username, ip, "failure", detail="locked or disabled")
            raise HTTPException(403, LOCKED)
        with _user_attempt(db, user, authflow.resolve_policy(db, user), ip):
            return _login(db, body, ip)


def _login(db: Session, body: LoginIn, ip: str) -> dict:
    user, ok = authflow.check_first_factor(db, body.username, body.password)
    if not user:
        _login_event(db, body.username, ip, "failure", detail="invalid password")
        raise HTTPException(401, "Incorrect username or password")
    policy = authflow.resolve_policy(db, user)
    if not ok:
        _fail(db, user, policy, ip, "invalid password")
        raise HTTPException(401, "Incorrect username or password")
    creds = authflow.active_creds(user, policy)
    if not creds:
        if not policy.allow_self_enroll or policy.enroll_requires_invite:
            db.commit()
            raise HTTPException(403, "You have no sign-in methods. Use the enrollment link from your help desk, or contact them for one.")
        _claim(db, user, ip, "enroll", "first-factor only (no credentials yet)")
        return {"mfa_required": False, **_session(user, "enroll")}
    if policy.remember_device_days > 0 and _remembered(user, body.device_token):
        _claim(db, user, ip, "remembered_device")
        return {"mfa_required": False, **_session(user, "full")}
    db.commit()
    methods = sorted({c.type for c in creds})
    return {
        "mfa_required": True,
        "ticket": make_session(str(user.id), "user-mfa", minutes=5),
        "methods": methods,
        "display_name": user.display_name or user.username,
        "can_remember": policy.remember_device_days > 0,
        "remember_days": policy.remember_device_days,
    }


@router.post("/login/verify")
def login_verify(body: TicketIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    with ip_attempt(db, ip, "login"):
        user = _ticket_user(db, body.ticket)
        policy = authflow.resolve_policy(db, user)
        with _user_attempt(db, user, policy, ip):
            ok, method, _ = verify_any(db, user, body.code, policy.allowed_methods)
            if not ok:
                _fail(db, user, policy, ip, "invalid code")
                raise HTTPException(401, "That code didn't work. Try again.")
            _claim(db, user, ip, method)
            return _session(user, "full", policy.remember_device_days if body.remember else 0)


@router.post("/login/webauthn/begin")
def login_webauthn_begin(body: TicketIn, db: Session = Depends(get_db)):
    user = _ticket_user(db, body.ticket)
    return webauthn_svc.authentication_options(user)


@router.post("/login/webauthn/finish")
def login_webauthn_finish(body: TicketIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    with ip_attempt(db, ip, "login"):
        user = _ticket_user(db, body.ticket)
        policy = authflow.resolve_policy(db, user)
        with _user_attempt(db, user, policy, ip):
            cred = webauthn_svc.verify_authentication(user, body.wa_ticket, body.credential or {}) if m.CRED_WEBAUTHN in policy.allowed_methods else None
            if not cred:
                _fail(db, user, policy, ip, "passkey verification failed", "webauthn")
                raise HTTPException(401, "That passkey didn't work. Try again or use another method.")
            _claim(db, user, ip, "webauthn")
            return _session(user, "full", policy.remember_device_days if body.remember else 0)


@router.post("/login/send")
def login_send(body: TicketIn, request: Request, db: Session = Depends(get_db)):
    """Send an SMS/voice code, or a push request, during portal sign-in."""
    user = _ticket_user(db, body.ticket)
    policy = authflow.resolve_policy(db, user)
    if body.method not in (m.CRED_PUSH, m.CRED_SMS, m.CRED_VOICE):
        raise HTTPException(400, "That method isn't available")
    creds = authflow.active_creds(user, policy, [body.method])
    if not creds:
        raise HTTPException(400, "No push device enrolled" if body.method == m.CRED_PUSH else "That method isn't available")
    ip = client_ip(request)
    try:
        if body.method == m.CRED_PUSH:
            pr = authflow.create_push(db, user, {"app": "Self-service portal", "ip": ip, "type": "portal"}, 60, number_match=policy.push_number_match)
            db.commit()
            return {"push_id": pr.id, "number": pr.number}
        authflow.send_oob(db, user, creds[0])
    except authflow.TooManyPrompts as e:
        _login_event(db, user.username, ip, "info", body.method, "too many push requests" if body.method == m.CRED_PUSH else "too many codes sent")
        raise HTTPException(429, str(e)) from e
    except providers.DeliveryError as e:
        raise HTTPException(502, "The code could not be sent. Try again or use another method.") from e
    return {"sent": True, "to": cs.mask_phone(creds[0].phone)}


@router.get("/login/push/{push_id}")
def login_push_status(push_id: str, ticket: str, request: Request, remember: bool = False, db: Session = Depends(get_db)):
    user = _ticket_user(db, ticket)
    pr = db.get(m.PushRequest, push_id)
    if not pr or pr.user_id != user.id or pr.context.get("type") != "portal":  # an approval for the VPN must not open the portal
        raise HTTPException(404, "Unknown request")
    if pr.status == "pending" and pr.expires_at < m.utcnow():
        return {"status": "expired"}  # the phone can no longer answer it
    if pr.status == "approved":
        if not authflow.consume_push(db, pr.id):
            db.rollback()
            return {"status": "consumed"}
        _claim(db, user, client_ip(request), "push")
        return {"status": "approved", **_session(user, "full", authflow.resolve_policy(db, user).remember_device_days if remember else 0)}
    return {"status": pr.status}


@router.get("/invite/{token}")
def accept_invite(token: str, db: Session = Depends(get_db)):
    et = db.scalar(select(m.EnrollmentToken).where(m.EnrollmentToken.token_hash == lookup_hash(token), m.EnrollmentToken.purpose == "invite"))
    if not et or et.used or et.expires_at < m.utcnow():
        raise HTTPException(400, "This enrollment link is invalid or has expired. Ask the help desk for a new one.")
    user = db.get(m.User, et.user_id)
    et.used = True
    audit.record(db, "portal", "invite_accepted", actor_type="user", actor=user.username, username=user.username)
    db.commit()
    return _session(user, "enroll")


# ---------------- authenticated self-service ----------------

@router.get("/me")
def me(user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    policy = authflow.resolve_policy(db, user)
    return {
        "user": me_dict(user),
        "credentials": [cs.serialize(c) for c in user.credentials if c.status != "pending"],
        "policy": {"allowed_methods": policy.allowed_methods, "max_credentials": policy.max_credentials, "allow_self_enroll": policy.allow_self_enroll},
    }


@router.get("/activity")
def activity(user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    evs = db.scalars(select(m.AuditEvent).where(m.AuditEvent.username == user.username).order_by(m.AuditEvent.ts.desc()).limit(50)).all()
    return [{"ts": e.ts, "action": e.action, "result": e.result, "method": e.method, "source_ip": e.source_ip, "client": e.client, "category": e.category} for e in evs]


class EnrollIn(BaseModel):
    type: str
    name: str = ""
    phone: str = ""
    serial: str = ""
    code: str = ""


def _log(db, user, request, action, detail=""):
    audit.record(db, "portal", action, actor_type="user", actor=user.username, username=user.username, source_ip=client_ip(request), detail=detail)


@router.post("/credentials")
def enroll(body: EnrollIn, request: Request, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    policy = authflow.resolve_policy(db, user)
    if not policy.allow_self_enroll:
        raise HTTPException(403, "Self-enrollment is disabled. Contact the help desk.")
    if body.type == m.CRED_TOTP:
        res = cs.begin_totp(db, user, body.name)
    elif body.type in (m.CRED_SMS, m.CRED_VOICE):
        res = cs.begin_phone(db, user, body.type, body.phone, body.name)
    elif body.type == m.CRED_PUSH:
        res = cs.begin_push(db, user, body.name)
    elif body.type == m.CRED_HARDWARE:
        c = cs.add_hardware(db, user, body.serial, body.code, body.name)
        _log(db, user, request, "credential_added", f"{c.type} {c.serial}")
        db.commit()
        return {"credential": cs.serialize(c)}
    elif body.type == m.CRED_WEBAUTHN:
        if m.CRED_WEBAUTHN not in policy.allowed_methods:
            raise HTTPException(400, "Passkeys are not allowed by policy")
        res = webauthn_svc.registration_options(user, settings_store.get(db, "branding")["org_name"])
    elif body.type == m.CRED_BACKUP:
        if m.CRED_BACKUP not in policy.allowed_methods:
            raise HTTPException(400, "Backup codes are not allowed by policy")
        res = cs.gen_backup(db, user)
        _log(db, user, request, "backup_codes_generated")
    else:
        raise HTTPException(400, "Unknown credential type")
    db.commit()
    return res


class ConfirmIn(BaseModel):
    code: str


@router.post("/credentials/{cred_id}/confirm")
def confirm(cred_id: int, body: ConfirmIn, request: Request, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    c = cs.owned(db, user, cred_id)
    c = cs.confirm_totp(db, user, cred_id, body.code) if c.type == m.CRED_TOTP else cs.confirm_phone(db, user, cred_id, body.code)
    _log(db, user, request, "credential_added", f"{c.type} {c.serial}")
    db.commit()
    return {"credential": cs.serialize(c)}


class WebauthnFinishIn(BaseModel):
    wa_ticket: str
    credential: dict
    name: str = ""


@router.post("/credentials/webauthn/finish")
def webauthn_finish(body: WebauthnFinishIn, request: Request, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    data = webauthn_svc.verify_registration(user, body.wa_ticket, body.credential)
    c = m.Credential(user_id=user.id, type=m.CRED_WEBAUTHN, serial=serial("OMPK"), name=(body.name or "Passkey")[:100], status="active", data=data)
    db.add(c)
    db.flush()
    _log(db, user, request, "credential_added", f"webauthn {c.serial}")
    db.commit()
    return {"credential": cs.serialize(c)}


@router.post("/forget-devices")
def forget_devices(request: Request, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    user.remember_revoked_at = m.utcnow()
    _log(db, user, request, "remembered_devices_revoked")
    db.commit()
    return {"ok": True}


@router.get("/apps")
def connected_apps(user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    """Apps that can keep the user signed in (active refresh tokens) or that the user has approved."""
    now = m.utcnow()
    live = {r.client_id: r.created_at for r in db.scalars(select(m.OidcRefreshToken).where(
        m.OidcRefreshToken.user_id == user.id, m.OidcRefreshToken.revoked.is_(False), m.OidcRefreshToken.rotated.is_(False),
        m.OidcRefreshToken.expires_at > now))}
    sessions = set(db.scalars(select(m.OidcSession.client_id).where(
        m.OidcSession.user_id == user.id, m.OidcSession.ended_at.is_(None), m.OidcSession.expires_at > now)))
    consents = {r.client_id: r for r in db.scalars(select(m.OidcConsent).where(m.OidcConsent.user_id == user.id))}
    out = []
    for c in db.scalars(select(m.OidcClient).where(m.OidcClient.client_id.in_(set(live) | sessions | set(consents)))):
        out.append({"client_id": c.client_id, "name": c.name, "signed_in": c.client_id in live or c.client_id in sessions,
                    "keeps_signed_in": c.client_id in live,
                    "approved_at": consents[c.client_id].granted_at if c.client_id in consents else None})
    saml: dict[int, dict] = {}
    for r in db.scalars(select(m.SamlSession).where(m.SamlSession.user_id == user.id, m.SamlSession.ended_at.is_(None),
                                                     m.SamlSession.expires_at > now)):
        a = db.get(m.SamlApp, r.app_id)
        if a and a.enabled and (r.app_id not in saml or r.created_at > saml[r.app_id]["signed_in_at"]):
            saml[r.app_id] = {"app_id": a.id, "name": a.name, "signed_in_at": r.created_at}
    return {"apps": sorted(out, key=lambda a: a["name"].lower()),
            "saml": sorted(saml.values(), key=lambda a: a["name"].lower())}


@router.delete("/apps/{client_id}")
def disconnect_app(client_id: str, request: Request, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    k = backchannel.end_sessions(db, user_id=user.id, client_id=client_id, reason="disconnect")
    db.execute(m.OidcConsent.__table__.delete().where(m.OidcConsent.user_id == user.id, m.OidcConsent.client_id == client_id))
    c = db.scalar(select(m.OidcClient).where(m.OidcClient.client_id == client_id))
    _log(db, user, request, "sso_app_disconnected", f"{c.name if c else client_id} ({k} logout notice(s) queued)")
    db.commit()
    return {"ok": True}


@router.get("/push-pair-status")
def push_pair_status(user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    """Portal polls this after showing the pairing QR and compares the id list."""
    db.refresh(user)
    return {"push_ids": [c.id for c in user.credentials if c.type == m.CRED_PUSH and c.status == "active"]}


class RenameIn(BaseModel):
    name: str


@router.patch("/credentials/{cred_id}")
def rename(cred_id: int, body: RenameIn, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    c = cs.owned(db, user, cred_id)
    c.name = body.name.strip()[:100] or c.name
    db.commit()
    return cs.serialize(c)


@router.delete("/credentials/{cred_id}")
def delete(cred_id: int, request: Request, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    c = cs.owned(db, user, cred_id)
    _log(db, user, request, "credential_removed", f"{c.type} {c.serial}")
    cs.remove(db, user, c)
    db.commit()
    return {"ok": True}


@router.post("/credentials/{cred_id}/test")
def test_cred(cred_id: int, body: ConfirmIn, request: Request, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    c = cs.owned(db, user, cred_id)
    ok, method, cred = verify_any(db, user, body.code, [c.type])
    _log(db, user, request, "credential_tested", f"{c.serial} {'ok' if ok else 'failed'}")
    db.commit()
    return {"ok": ok and (cred is None or cred.id == c.id)}


@router.post("/credentials/{cred_id}/send")
def send_test(cred_id: int, request: Request, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    c = cs.owned(db, user, cred_id)
    if c.type in (m.CRED_SMS, m.CRED_VOICE):
        try:
            authflow.send_oob(db, user, c)
        except authflow.TooManyPrompts as e:
            raise HTTPException(429, str(e)) from e
        except providers.DeliveryError as e:
            raise HTTPException(502, "The code could not be sent.") from e
        return {"sent": True}
    if c.type == m.CRED_PUSH:
        pr = authflow.create_push(db, user, {"app": "Test from portal", "ip": client_ip(request), "type": "test"}, 60,
                                  number_match=authflow.resolve_policy(db, user).push_number_match)
        db.commit()
        return {"push_id": pr.id, "number": pr.number}
    raise HTTPException(400, "Nothing to send for this credential")


@router.get("/push/{push_id}")
def push_status(push_id: str, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    pr = db.get(m.PushRequest, push_id)
    if not pr or pr.user_id != user.id:
        raise HTTPException(404)
    if pr.status == "pending" and pr.expires_at < m.utcnow():
        pr.status = "expired"
        db.commit()
    return {"status": pr.status}


@router.post("/report-lost")
def report_lost(request: Request, user: m.User = Depends(portal_user), db: Session = Depends(get_db)):
    """User reports a lost/stolen device: disables all phone-bound credentials."""
    n = 0
    for c in user.credentials:
        if c.type in (m.CRED_TOTP, m.CRED_PUSH) and c.status == "active":
            c.status = "disabled"
            n += 1
    _log(db, user, request, "device_reported_lost", f"disabled {n} credentials")
    db.commit()
    return {"disabled": n}
