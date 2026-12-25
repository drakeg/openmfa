"""Sign-in for help desk and administrator consoles. Staff MFA (TOTP) is mandatory."""
import time
from contextlib import contextmanager

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..db import get_db
from ..deps import busy, client_ip, ip_attempt, staff_user
from ..security import (
    ct_equal,
    decrypt,
    encrypt,
    hash_password,
    make_session,
    random_token,
    read_session,
    verify_password,
)
from ..services import attempts, audit, notify, settings_store, webauthn_svc
from ..services.credentials import qr

router = APIRouter(prefix="/api/staff", tags=["staff-auth"])


class LoginIn(BaseModel):
    username: str
    password: str


class VerifyIn(BaseModel):
    ticket: str
    code: str


def staff_dict(s: m.StaffUser) -> dict:
    return {"id": s.id, "username": s.username, "display_name": s.display_name or s.username, "role": s.role, "email": s.email, "must_change_password": s.must_change_password}


MAX_FAILURES = 10  # then locked until a super admin sets a new password


def _verify_totp(db: Session, s: m.StaffUser, code: str) -> bool:
    totp = pyotp.TOTP(decrypt(s.totp_secret_enc))
    now = int(time.time() // 30)
    for step in (now - 1, now, now + 1):
        if step > s.totp_last_step and ct_equal(totp.generate_otp(step), code.strip()):
            # conditional, so the same code cannot be used by two parallel requests
            return db.execute(update(m.StaffUser).where(m.StaffUser.id == s.id, m.StaffUser.totp_last_step < step).values(totp_last_step=step)
                              .execution_options(synchronize_session=False)).rowcount == 1
    return False


@contextmanager
def _staff_attempt(db: Session, s: m.StaffUser, ip: str):
    """Hold an attempt slot for one guess at this account. Yields False if it is locked or disabled: check nothing and refuse."""
    def failures() -> int:
        db.refresh(s)
        return s.failed_attempts

    try:
        slot = attempts.enter(db, f"staff:{s.id}", failures, MAX_FAILURES)
    except attempts.LimitReached:
        slot = None
    except attempts.Busy as e:
        _event(db, s.username, ip, "info", detail=attempts.BUSY)
        db.commit()
        raise busy() from e
    if slot is None:
        yield False
        return
    with slot:
        yield s.active


def _event(db: Session, username: str, ip: str, result: str = "success", method: str = "", detail: str = "") -> None:
    audit.record(db, "admin", "staff_login", result=result, actor_type="staff", actor=username, source_ip=ip, method=method, detail=detail)


def _failed(db: Session, s: m.StaffUser | None, username: str, ip: str, detail: str, method: str = "") -> None:
    if s:  # counted in the database: parallel failures must each add one
        db.execute(update(m.StaffUser).where(m.StaffUser.id == s.id).values(failed_attempts=m.StaffUser.failed_attempts + 1)
                   .execution_options(synchronize_session=False))
    _event(db, username, ip, "failure", method, detail)
    db.commit()


def _enroll_step(db: Session, s: m.StaffUser) -> dict:
    """The authenticator app to scan before the first sign-in can finish."""
    if not s.totp_secret_enc:
        s.totp_secret_enc = encrypt(pyotp.random_base32(32))
        db.commit()
    secret = decrypt(s.totp_secret_enc)
    uri = pyotp.TOTP(secret).provisioning_uri(name=s.username, issuer_name=f"{get_settings().issuer} Admin")
    return {"enroll_required": True, "ticket": make_session(str(s.id), "staff-mfa", minutes=5), "secret": secret, "qr": qr(uri)}


# ---------------- first-run setup ----------------

SETUP_LOCK = "staff_setup_lock"  # m.Setting row that only exists inside the setup transaction


class SetupIn(BaseModel):
    username: str
    password: str
    email: str = ""


def _setup_needed(db: Session) -> bool:
    return db.scalar(select(m.StaffUser.id).limit(1)) is None


@router.get("/setup")
def setup_status(db: Session = Depends(get_db)):
    return {"needed": _setup_needed(db)}


@router.post("/setup")
def setup(body: SetupIn, request: Request, db: Session = Depends(get_db)):
    """Create the first administrator. Open to anyone who can reach the server, but only while there is no staff account at all."""
    done = HTTPException(409, "An administrator already exists. Sign in instead.")
    if not _setup_needed(db):
        raise done
    username, email = body.username.strip(), body.email.strip()
    if not 1 <= len(username) <= 150:
        raise HTTPException(400, "Choose a username")
    if len(body.password) < 12:
        raise HTTPException(400, "Use at least 12 characters")
    if len(email) > 255 or (email and "@" not in email):
        raise HTTPException(400, "Enter a valid email address")
    pw = hash_password(body.password)
    # Parallel requests wait for each other on this row, so the check below sees an administrator another one has just created.
    db.rollback()
    try:
        db.add(m.Setting(key=SETUP_LOCK, value={}))
        db.flush()
        if not _setup_needed(db):
            db.rollback()
            raise done
        s = m.StaffUser(username=username, display_name=username, email=email, role="superadmin", password_hash=pw,
                        totp_secret_enc=encrypt(pyotp.random_base32(32)))
        db.add(s)
        audit.record(db, "admin", "staff_setup", actor_type="staff", actor=username, source_ip=client_ip(request), detail="first administrator created")
        db.flush()
        db.execute(delete(m.Setting).where(m.Setting.key == SETUP_LOCK))
        db.commit()
    except IntegrityError as e:
        db.rollback()
        raise done from e
    return _enroll_step(db, s)


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)

    def refuse(s: m.StaffUser | None) -> HTTPException:
        _failed(db, s, body.username, ip, "bad password or locked")
        notify.alert("staff_login_failed", "Failed staff sign-in", f"Failed sign-in to the OpenMFA consoles as '{body.username}' from {ip}.")
        return HTTPException(401, "Incorrect username or password")

    with ip_attempt(db, ip, "staff_login"):
        s = db.scalar(select(m.StaffUser).where(m.StaffUser.username == body.username.strip()))
        if not s:
            raise refuse(None)
        with _staff_attempt(db, s, ip) as allowed:
            if not allowed or not verify_password(body.password, s.password_hash):
                raise refuse(s)
        if not s.mfa_enrolled:
            return _enroll_step(db, s)
        return {"mfa_required": True, "ticket": make_session(str(s.id), "staff-mfa", minutes=5), "passkey": bool(s.passkeys)}


@router.post("/login/verify")
def verify(body: VerifyIn, request: Request, db: Session = Depends(get_db)):
    claims = read_session(body.ticket, "staff-mfa")
    if not claims:
        raise HTTPException(401, "Sign-in expired, start again")
    ip = client_ip(request)
    with ip_attempt(db, ip, "staff_login"):
        s = db.get(m.StaffUser, int(claims["sub"]))
        if not s:
            _failed(db, None, "", ip, "bad MFA code")
            raise HTTPException(401, "Invalid code")
        with _staff_attempt(db, s, ip) as allowed:
            if not allowed or not _verify_totp(db, s, body.code):
                _failed(db, s, s.username, ip, "bad MFA code")
                raise HTTPException(401, "Invalid code")
            return _signed_in(db, s, ip, "totp", mfa_enrolled=True)


def _signed_in(db: Session, s: m.StaffUser, ip: str, method: str, **values) -> dict:
    """Refuses if the account was locked or disabled while the attempt was being checked."""
    db.flush()
    done = db.execute(update(m.StaffUser).where(m.StaffUser.id == s.id, m.StaffUser.active.is_(True), m.StaffUser.failed_attempts < MAX_FAILURES)
                      .values(failed_attempts=0, last_login_at=m.utcnow(), **values).execution_options(synchronize_session=False))
    if done.rowcount != 1:
        _event(db, s.username, ip, "failure", method, "locked or disabled")
        db.commit()
        raise HTTPException(401, "Sign-in expired, start again")
    _event(db, s.username, ip, method=method)
    db.commit()
    db.refresh(s)
    return {"token": make_session(str(s.id), "staff", {"role": s.role}), "staff": staff_dict(s)}


class TicketIn(BaseModel):
    ticket: str
    wa_ticket: str = ""
    credential: dict | None = None


def _ticket_staff(db: Session, ticket: str) -> m.StaffUser:
    claims = read_session(ticket, "staff-mfa")
    s = db.get(m.StaffUser, int(claims["sub"])) if claims else None
    if not s or not s.active or not s.mfa_enrolled:
        raise HTTPException(401, "Sign-in expired, start again")
    return s


@router.post("/login/webauthn/begin")
def login_webauthn_begin(body: TicketIn, db: Session = Depends(get_db)):
    return webauthn_svc.staff_authentication_options(_ticket_staff(db, body.ticket))


@router.post("/login/webauthn/finish")
def login_webauthn_finish(body: TicketIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    with ip_attempt(db, ip, "staff_login"):
        s = _ticket_staff(db, body.ticket)
        with _staff_attempt(db, s, ip) as allowed:
            if not allowed or not webauthn_svc.staff_verify_authentication(s, body.wa_ticket, body.credential or {}):
                _failed(db, s, s.username, ip, "passkey verification failed", "webauthn")
                raise HTTPException(401, "That passkey didn't work. Try again or use your authenticator code.")
            return _signed_in(db, s, ip, "webauthn")


@router.get("/me")
def me(s: m.StaffUser = Depends(staff_user())):
    return staff_dict(s)


class PwIn(BaseModel):
    current_password: str
    new_password: str


@router.post("/password")
def change_password(body: PwIn, request: Request, s: m.StaffUser = Depends(staff_user()), db: Session = Depends(get_db)):
    if not verify_password(body.current_password, s.password_hash):
        raise HTTPException(400, "Current password is incorrect")
    if len(body.new_password) < 12:
        raise HTTPException(400, "Use at least 12 characters")
    s.password_hash = hash_password(body.new_password)
    s.must_change_password = False
    audit.record(db, "admin", "staff_password_changed", actor_type="staff", actor=s.username, source_ip=client_ip(request))
    db.commit()
    return {"ok": True}


# ---------------- staff passkeys ----------------

def _pk_public(d: dict) -> dict:
    return {k: d.get(k) for k in ("id", "name", "created_at", "last_used_at")}


@router.get("/passkeys")
def list_passkeys(s: m.StaffUser = Depends(staff_user())):
    return [_pk_public(d) for d in s.passkeys or []]


@router.post("/passkeys/begin")
def passkey_begin(s: m.StaffUser = Depends(staff_user()), db: Session = Depends(get_db)):
    if len(s.passkeys or []) >= 10:
        raise HTTPException(400, "You can register up to 10 passkeys")
    return webauthn_svc.staff_registration_options(s, settings_store.get(db, "branding")["org_name"])


class PasskeyFinishIn(BaseModel):
    wa_ticket: str
    credential: dict
    name: str = ""


@router.post("/passkeys/finish")
def passkey_finish(body: PasskeyFinishIn, request: Request, s: m.StaffUser = Depends(staff_user()), db: Session = Depends(get_db)):
    data = webauthn_svc.staff_verify_registration(s, body.wa_ticket, body.credential)
    rec = {"id": random_token(6), "name": body.name.strip()[:60] or "Passkey", "created_at": m.utcnow().isoformat(), "last_used_at": None, **data}
    s.passkeys = [*(s.passkeys or []), rec]
    audit.record(db, "admin", "staff_passkey_added", actor_type="staff", actor=s.username, source_ip=client_ip(request), detail=rec["name"])
    db.commit()
    return _pk_public(rec)


@router.delete("/passkeys/{pid}")
def passkey_delete(pid: str, request: Request, s: m.StaffUser = Depends(staff_user()), db: Session = Depends(get_db)):
    rec = next((d for d in s.passkeys or [] if d["id"] == pid), None)
    if not rec:
        raise HTTPException(404, "Not found")
    s.passkeys = [d for d in s.passkeys if d["id"] != pid]
    audit.record(db, "admin", "staff_passkey_removed", actor_type="staff", actor=s.username, source_ip=client_ip(request), detail=rec["name"])
    db.commit()
    return {"ok": True}
