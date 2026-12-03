"""Sign-in for help desk and administrator consoles. Staff MFA (TOTP) is mandatory."""
import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..db import get_db
from ..deps import check_ip_rate, client_ip, staff_user
from ..security import (
    ct_equal,
    decrypt,
    encrypt,
    hash_password,
    make_session,
    read_session,
    verify_password,
)
from ..services import audit, notify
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


def _verify_totp(s: m.StaffUser, code: str) -> bool:
    totp = pyotp.TOTP(decrypt(s.totp_secret_enc))
    import time

    now = int(time.time() // 30)
    for step in (now - 1, now, now + 1):
        if step > s.totp_last_step and ct_equal(totp.generate_otp(step), code.strip()):
            s.totp_last_step = step
            return True
    return False


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    check_ip_rate(db, ip, ("staff_login",))
    s = db.scalar(select(m.StaffUser).where(m.StaffUser.username == body.username.strip()))
    if not s or not s.active or s.failed_attempts >= 10 or not verify_password(body.password, s.password_hash):
        if s:
            s.failed_attempts += 1
        audit.record(db, "admin", "staff_login", result="failure", actor_type="staff", actor=body.username, source_ip=ip, detail="bad password or locked")
        db.commit()
        notify.alert("staff_login_failed", "Failed staff sign-in", f"Failed sign-in to the OpenMFA consoles as '{body.username}' from {ip}.")
        raise HTTPException(401, "Incorrect username or password")
    ticket = make_session(str(s.id), "staff-mfa", minutes=5)
    if not s.mfa_enrolled:
        if not s.totp_secret_enc:
            s.totp_secret_enc = encrypt(pyotp.random_base32(32))
            db.commit()
        secret = decrypt(s.totp_secret_enc)
        uri = pyotp.TOTP(secret).provisioning_uri(name=s.username, issuer_name=f"{get_settings().issuer} Admin")
        return {"enroll_required": True, "ticket": ticket, "secret": secret, "qr": qr(uri)}
    return {"mfa_required": True, "ticket": ticket}


@router.post("/login/verify")
def verify(body: VerifyIn, request: Request, db: Session = Depends(get_db)):
    claims = read_session(body.ticket, "staff-mfa")
    if not claims:
        raise HTTPException(401, "Sign-in expired, start again")
    ip = client_ip(request)
    check_ip_rate(db, ip, ("staff_login",))
    s = db.get(m.StaffUser, int(claims["sub"]))
    if not s or not s.active or not _verify_totp(s, body.code):
        if s:
            s.failed_attempts += 1
        audit.record(db, "admin", "staff_login", result="failure", actor_type="staff", actor=s.username if s else "", source_ip=ip, detail="bad MFA code")
        db.commit()
        raise HTTPException(401, "Invalid code")
    s.mfa_enrolled = True
    s.failed_attempts = 0
    s.last_login_at = m.utcnow()
    audit.record(db, "admin", "staff_login", actor_type="staff", actor=s.username, source_ip=ip, method="totp")
    db.commit()
    return {"token": make_session(str(s.id), "staff", {"role": s.role}), "staff": staff_dict(s)}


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
