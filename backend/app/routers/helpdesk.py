"""Help desk console API: find a user, verify identity, unlock, issue temporary codes, manage credentials."""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..db import get_db
from ..deps import client_ip, staff_user
from ..security import lookup_hash, numeric_code, random_token
from ..services import audit, authflow, providers
from ..services import credentials as cs
from ..services.otp import resync, verify_any

router = APIRouter(prefix="/api/helpdesk", tags=["helpdesk"])
reader = staff_user("helpdesk", allow_auditor_read=True)
writer = staff_user("helpdesk")


def user_summary(u: m.User) -> dict:
    active = [c for c in u.credentials if c.status == "active"]
    return {
        "id": u.id, "username": u.username, "display_name": u.display_name, "email": u.email, "phone": u.phone,
        "status": u.status, "locked": u.locked, "locked_until": u.locked_until, "source": u.source,
        "credential_count": len(active), "credential_types": sorted({c.type for c in active}),
        "last_auth_at": u.last_auth_at, "created_at": u.created_at,
        "group_id": u.group_id, "policy_id": u.policy_id,
    }


def _user(db: Session, uid: int) -> m.User:
    u = db.get(m.User, uid)
    if not u:
        raise HTTPException(404, "User not found")
    return u


def _log(db, s: m.StaffUser, request: Request, action: str, user: m.User | None, detail: str = "", result: str = "success", method: str = ""):
    audit.record(db, "helpdesk", action, result=result, actor_type="staff", actor=s.username, username=user.username if user else "",
                 source_ip=client_ip(request), detail=detail, method=method)


@router.get("/users")
def search(q: str = "", status: str = "", limit: int = 50, db: Session = Depends(get_db), s=Depends(reader)):
    stmt = select(m.User)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(m.User.username.ilike(like), m.User.email.ilike(like), m.User.display_name.ilike(like), m.User.phone.ilike(like)))
    if status == "locked":
        stmt = stmt.where(m.User.locked.is_(True))
    elif status in ("active", "disabled"):
        stmt = stmt.where(m.User.status == status)
    users = db.scalars(stmt.order_by(m.User.username).limit(min(limit, 500))).all()
    for u in users:
        authflow.is_locked(u)
    db.commit()
    return [user_summary(u) for u in users]


@router.get("/users/{uid}")
def detail(uid: int, db: Session = Depends(get_db), s=Depends(reader)):
    u = _user(db, uid)
    authflow.is_locked(u)
    policy = authflow.resolve_policy(db, u)
    events = db.scalars(select(m.AuditEvent).where(m.AuditEvent.username == u.username).order_by(m.AuditEvent.ts.desc()).limit(40)).all()
    temp = db.scalars(select(m.TempCode).where(m.TempCode.user_id == u.id, m.TempCode.expires_at > m.utcnow(), m.TempCode.uses_remaining > 0)).all()
    db.commit()
    return {
        "user": {**user_summary(u), "notes": u.notes, "failed_attempts": u.failed_attempts, "group": u.group.name if u.group else None},
        "policy": {"id": policy.id, "name": policy.name, "allowed_methods": policy.allowed_methods, "temp_code_max_hours": policy.temp_code_max_hours},
        "credentials": [cs.serialize(c) for c in u.credentials if c.status != "pending"],
        "temp_codes": [{"id": t.id, "expires_at": t.expires_at, "uses_remaining": t.uses_remaining, "issued_by": t.issued_by, "reason": t.reason} for t in temp],
        "events": [{"ts": e.ts, "category": e.category, "action": e.action, "result": e.result, "method": e.method, "source_ip": e.source_ip, "client": e.client, "actor": e.actor, "detail": e.detail} for e in events],
    }


@router.post("/users/{uid}/unlock")
def unlock(uid: int, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    u = _user(db, uid)
    u.locked, u.locked_until, u.failed_attempts = False, None, 0
    _log(db, s, request, "user_unlocked", u)
    db.commit()
    return user_summary(u)


class TempCodeIn(BaseModel):
    hours: int = Field(8, ge=1, le=720)
    uses: int = Field(1, ge=1, le=100)
    reason: str = ""


@router.post("/users/{uid}/temp-code")
def temp_code(uid: int, body: TempCodeIn, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    u = _user(db, uid)
    policy = authflow.resolve_policy(db, u)
    if body.hours > policy.temp_code_max_hours:
        raise HTTPException(400, f"Policy '{policy.name}' allows at most {policy.temp_code_max_hours} hours")
    code = numeric_code(8)
    db.add(m.TempCode(user_id=u.id, code_hash=lookup_hash(code), expires_at=m.utcnow() + timedelta(hours=body.hours), uses_remaining=body.uses, issued_by=s.username, reason=body.reason[:300]))
    _log(db, s, request, "temp_code_issued", u, f"{body.hours}h, {body.uses} use(s): {body.reason}")
    db.commit()
    from ..services import notify

    notify.alert("temp_code_issued", f"Temporary code issued for {u.username}", f"{s.username} issued a {body.hours}h / {body.uses}-use temporary code for {u.username}. Reason: {body.reason}")
    return {"code": code, "expires_in_hours": body.hours, "uses": body.uses}


@router.delete("/users/{uid}/temp-codes")
def revoke_temp(uid: int, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    u = _user(db, uid)
    for t in db.scalars(select(m.TempCode).where(m.TempCode.user_id == u.id)):
        db.delete(t)
    _log(db, s, request, "temp_codes_revoked", u)
    db.commit()
    return {"ok": True}


class VerifyIn(BaseModel):
    method: str = "push"
    code: str = ""


@router.post("/users/{uid}/verify-identity")
def verify_identity(uid: int, body: VerifyIn, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    """Prove the caller is the user: push to their device, send them a code, or check a code they read out."""
    u = _user(db, uid)
    policy = authflow.resolve_policy(db, u)
    if body.code:
        ok, method, _ = verify_any(db, u, body.code, policy.allowed_methods)
        _log(db, s, request, "identity_verified" if ok else "identity_verification_failed", u, result="success" if ok else "failure", method=method)
        db.commit()
        return {"verified": ok, "method": method}
    if body.method == m.CRED_PUSH:
        if not authflow.active_creds(u, policy, [m.CRED_PUSH]):
            raise HTTPException(400, "User has no push device")
        pr = authflow.create_push(db, u, {"app": f"Help desk identity check ({s.display_name or s.username})", "type": "helpdesk"}, 90,
                                  number_match=policy.push_number_match)
        _log(db, s, request, "identity_push_sent", u, method="push")
        db.commit()
        return {"push_id": pr.id, "number": pr.number}
    creds = authflow.active_creds(u, policy, [body.method])
    if body.method not in (m.CRED_SMS, m.CRED_VOICE) or not creds:
        raise HTTPException(400, "User has no credential for that method")
    try:
        authflow.send_oob(db, u, creds[0])
    except providers.DeliveryError as e:
        raise HTTPException(502, str(e)) from e
    _log(db, s, request, "identity_code_sent", u, method=body.method)
    db.commit()
    return {"sent": True, "to": cs.mask_phone(creds[0].phone)}


@router.get("/users/{uid}/push/{push_id}")
def push_status(uid: int, push_id: str, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    pr = db.get(m.PushRequest, push_id)
    if not pr or pr.user_id != uid:
        raise HTTPException(404)
    if pr.status == "pending" and pr.expires_at < m.utcnow():
        pr.status = "expired"
    if pr.status == "approved" and pr.context.get("type") == "helpdesk":
        pr.status = "consumed"
        _log(db, s, request, "identity_verified", _user(db, uid), method="push")
        db.commit()
        return {"status": "approved"}
    db.commit()
    return {"status": pr.status}


def _cred(db: Session, cid: int) -> m.Credential:
    c = db.get(m.Credential, cid)
    if not c or not c.user_id:
        raise HTTPException(404, "Credential not found")
    return c


@router.post("/credentials/{cid}/disable")
def disable_cred(cid: int, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    c = _cred(db, cid)
    c.status = "disabled"
    _log(db, s, request, "credential_disabled", c.user, c.serial)
    db.commit()
    return cs.serialize(c)


@router.post("/credentials/{cid}/enable")
def enable_cred(cid: int, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    c = _cred(db, cid)
    c.status = "active"
    _log(db, s, request, "credential_enabled", c.user, c.serial)
    db.commit()
    return cs.serialize(c)


@router.delete("/credentials/{cid}")
def remove_cred(cid: int, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    c = _cred(db, cid)
    u = c.user
    _log(db, s, request, "credential_removed", u, f"{c.type} {c.serial}")
    cs.remove(db, u, c)
    db.commit()
    return {"ok": True}


class ResyncIn(BaseModel):
    code1: str
    code2: str


@router.post("/credentials/{cid}/resync")
def resync_cred(cid: int, body: ResyncIn, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    c = _cred(db, cid)
    if c.type not in (m.CRED_HARDWARE, m.CRED_TOTP):
        raise HTTPException(400, "Only OATH tokens can be synchronized")
    ok = resync(c, body.code1, body.code2)
    _log(db, s, request, "credential_resynced", c.user, c.serial, result="success" if ok else "failure")
    db.commit()
    if not ok:
        raise HTTPException(400, "Could not synchronize. Make sure the two codes are consecutive.")
    return cs.serialize(c)


class HardwareIn(BaseModel):
    serial: str
    code: str = ""
    name: str = ""


@router.post("/users/{uid}/hardware")
def assign_hardware(uid: int, body: HardwareIn, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    u = _user(db, uid)
    c = cs.add_hardware(db, u, body.serial, body.code, body.name, enforce_policy=False, verify=bool(body.code))
    _log(db, s, request, "credential_added", u, f"hardware {c.serial}")
    db.commit()
    return cs.serialize(c)


@router.post("/users/{uid}/backup-codes")
def backup_codes(uid: int, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    u = _user(db, uid)
    res = cs.gen_backup(db, u)
    _log(db, s, request, "backup_codes_generated", u)
    db.commit()
    return res


@router.post("/users/{uid}/invite")
def invite(uid: int, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    u = _user(db, uid)
    res = send_invite(db, u)
    _log(db, s, request, "enrollment_invite_sent", u, "emailed" if res["emailed"] else "link only")
    db.commit()
    return res


def send_invite(db: Session, u: m.User) -> dict:
    """Create an enrollment link for the user and email it when they have an address. Caller logs and commits."""
    from ..services import settings_store

    hours = int(settings_store.get(db, "enrollment").get("invite_hours", 72))
    token = random_token(24)
    db.add(m.EnrollmentToken(user_id=u.id, purpose="invite", token_hash=lookup_hash(token), expires_at=m.utcnow() + timedelta(hours=hours)))
    url = f"{get_settings().public_url}/enroll#{token}"
    org = settings_store.get(db, "branding")["org_name"]
    sent = False
    if u.email:
        try:
            providers.send_email(db, u.email, f"{org}: set up your sign-in verification",
                                 f"Hello {u.display_name or u.username},\n\nSet up two-step verification for your {org} account:\n{url}\n\nThis link expires in {hours} hours.\n")
            sent = True
        except providers.DeliveryError:
            sent = False
    from ..services.credentials import qr

    return {"url": url, "qr": qr(url), "emailed": sent, "expires_in_hours": hours}


@router.post("/users/{uid}/forget-devices")
def forget_devices(uid: int, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    u = _user(db, uid)
    u.remember_revoked_at = m.utcnow()
    _log(db, s, request, "remembered_devices_revoked", u)
    db.commit()
    return {"ok": True}


class NotesIn(BaseModel):
    notes: str


@router.patch("/users/{uid}/notes")
def notes(uid: int, body: NotesIn, request: Request, db: Session = Depends(get_db), s=Depends(writer)):
    u = _user(db, uid)
    u.notes = body.notes[:5000]
    _log(db, s, request, "user_notes_updated", u)
    db.commit()
    return {"ok": True}
