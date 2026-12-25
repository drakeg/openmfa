"""Credential lifecycle: enrollment, activation, hardware assignment, backup codes."""
import secrets
from datetime import timedelta
from urllib.parse import quote

import pyotp
import segno
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..security import encrypt, lookup_hash, numeric_code, random_token, serial
from . import authflow, providers, settings_store
from .otp import create_oob, lock_user, verify_oath, verify_oob

PREFIX = {m.CRED_WEBAUTHN: "OMPK", m.CRED_TOTP: "OMSW", m.CRED_HARDWARE: "OMHW", m.CRED_SMS: "OMSM", m.CRED_VOICE: "OMVC", m.CRED_PUSH: "OMPU", m.CRED_BACKUP: "OMBK"}
LABEL = {
    m.CRED_TOTP: "Authenticator app",
    m.CRED_HARDWARE: "Hardware token",
    m.CRED_SMS: "Text message",
    m.CRED_VOICE: "Voice call",
    m.CRED_PUSH: "OpenMFA Authenticator (push)",
    m.CRED_BACKUP: "Backup codes",
    m.CRED_WEBAUTHN: "Passkey / security key",
}


def qr(data: str) -> str:
    return segno.make(data, error="m").svg_data_uri(scale=5, border=2, dark="#111827")


def serialize(c: m.Credential) -> dict:
    d = {
        "id": c.id,
        "type": c.type,
        "type_label": LABEL.get(c.type, c.type),
        "serial": c.serial,
        "name": c.name or LABEL.get(c.type, c.type),
        "status": c.status,
        "phone": mask_phone(c.phone) if c.phone else "",
        "created_at": c.created_at,
        "last_used_at": c.last_used_at,
        "period": c.period,
        "digits": c.digits,
    }
    if c.type == m.CRED_BACKUP:
        d["remaining"] = len(c.data.get("codes", []))
    if c.type == m.CRED_PUSH:
        d["device"] = c.data.get("device_name", "")
    return d


def mask_phone(p: str) -> str:
    return ("•" * max(0, len(p) - 4)) + p[-4:] if len(p) > 4 else p


def _check_limits(db: Session, user: m.User, typ: str, enforce_policy: bool) -> None:
    policy = authflow.resolve_policy(db, user)
    if enforce_policy:
        if typ not in policy.allowed_methods:
            raise HTTPException(400, "This sign-in method is not allowed by your organization's policy")
        live = [c for c in user.credentials if c.status != "disabled" and c.type != m.CRED_BACKUP]
        if typ != m.CRED_BACKUP and len(live) >= policy.max_credentials:
            raise HTTPException(400, f"You can have at most {policy.max_credentials} sign-in methods")


def _new(db: Session, user: m.User, typ: str, name: str, status: str = "pending", **kw) -> m.Credential:
    c = m.Credential(user_id=user.id, type=typ, serial=serial(PREFIX[typ]), name=name or LABEL[typ], status=status, **kw)
    db.add(c)
    db.flush()
    user.credentials.append(c) if c not in user.credentials else None
    return c


def purge_pending(db: Session, user: m.User) -> None:
    cutoff = m.utcnow() - timedelta(hours=1)
    for c in list(user.credentials):
        if c.status == "pending" and c.created_at < cutoff:
            db.delete(c)


def begin_totp(db: Session, user: m.User, name: str, enforce_policy: bool = True) -> dict:
    _check_limits(db, user, m.CRED_TOTP, enforce_policy)
    purge_pending(db, user)
    secret = pyotp.random_base32(32)
    c = _new(db, user, m.CRED_TOTP, name, secret_enc=encrypt(secret))
    issuer = settings_store.get(db, "enrollment").get("issuer") or get_settings().issuer
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email or user.username, issuer_name=issuer)
    return {"credential": serialize(c), "secret": secret, "otpauth_uri": uri, "qr": qr(uri)}


def confirm_totp(db: Session, user: m.User, cred_id: int, code: str) -> m.Credential:
    c = _owned(db, user, cred_id)
    if c.type not in (m.CRED_TOTP,) or c.status != "pending":
        raise HTTPException(400, "Nothing to confirm")
    if not verify_oath(c, code):
        raise HTTPException(400, "That code didn't match. Check the time on your phone and try again.")
    c.status = "active"
    return c


def begin_phone(db: Session, user: m.User, typ: str, phone: str, name: str, enforce_policy: bool = True) -> dict:
    _check_limits(db, user, typ, enforce_policy)
    phone = "".join(ch for ch in phone if ch.isdigit() or ch == "+")
    if len(phone) < 8:
        raise HTTPException(400, "Enter a full phone number including country code, e.g. +15551234567")
    if enforce_policy:
        try:
            authflow.check_code_limit(db, user)
        except authflow.TooManyPrompts as e:
            raise HTTPException(429, str(e)) from e
    purge_pending(db, user)
    c = _new(db, user, typ, name or LABEL[typ], phone=phone)
    code = numeric_code(6)
    ch = create_oob(db, user, c, code, minutes=10)
    db.commit()  # nothing stays locked while the provider is contacted
    try:
        (providers.send_voice if typ == m.CRED_VOICE else providers.send_sms)(db, phone, code)
    except providers.DeliveryError as e:
        db.delete(ch)
        user.credentials.remove(c)  # deletes it (delete-orphan)
        db.commit()
        raise HTTPException(502, f"Could not deliver the code: {e}") from e
    return {"credential": serialize(c)}


def confirm_phone(db: Session, user: m.User, cred_id: int, code: str) -> m.Credential:
    c = _owned(db, user, cred_id)
    if c.type not in (m.CRED_SMS, m.CRED_VOICE) or c.status != "pending":
        raise HTTPException(400, "Nothing to confirm")
    lock_user(db, user)
    ch = verify_oob(db, user, code)
    if not ch or ch.credential_id != c.id:
        db.commit()  # keep the attempt count, which limits the guesses per code
        raise HTTPException(400, "That code didn't match")
    c.status = "active"
    if not user.phone:
        user.phone = c.phone
    return c


def begin_push(db: Session, user: m.User, name: str, enforce_policy: bool = True) -> dict:
    _check_limits(db, user, m.CRED_PUSH, enforce_policy)
    token = random_token(24)
    code = numeric_code(8)
    db.add(m.EnrollmentToken(
        user_id=user.id, purpose="push_pair", token_hash=lookup_hash(token),
        data={"name": name or "My phone", "code_hash": lookup_hash(code)},
        expires_at=m.utcnow() + timedelta(minutes=10),
    ))
    url = f"{get_settings().public_url}/authenticator#pair={quote(token)}"
    return {"pair_url": url, "qr": qr(url), "pair_token": token, "expires_in": 600}


def pair_device(db: Session, token: str, public_key: str, device_name: str) -> m.Credential:
    et = db.scalar(select(m.EnrollmentToken).where(m.EnrollmentToken.token_hash == lookup_hash(token), m.EnrollmentToken.purpose == "push_pair"))
    if not et or et.used or et.expires_at < m.utcnow():
        raise HTTPException(400, "This pairing link has expired. Start again from the portal.")
    try:
        authflow.load_public_key(public_key)
    except ValueError as e:
        raise HTTPException(400, "Invalid device key") from e
    user = db.get(m.User, et.user_id)
    et.used = True
    c = _new(db, user, m.CRED_PUSH, et.data.get("name", "My phone"), status="active",
             data={"public_key": public_key, "device_name": device_name[:100]})
    return c


def add_hardware(db: Session, user: m.User, serial_no: str, code: str, name: str = "", enforce_policy: bool = True, verify: bool = True) -> m.Credential:
    _check_limits(db, user, m.CRED_HARDWARE, enforce_policy)
    c = db.scalar(select(m.Credential).where(m.Credential.serial == serial_no.strip().upper(), m.Credential.type == m.CRED_HARDWARE))
    if not c or c.user_id is not None:
        raise HTTPException(400, "Token not found or already assigned. Check the serial number on the back of the token.")
    if verify and not verify_oath(c, code):
        raise HTTPException(400, "The code didn't match this token. Press the button and enter the new code.")
    c.user_id = user.id
    c.status = "active"
    c.name = name or c.name or "Hardware token"
    user.credentials.append(c)
    return c


def gen_backup(db: Session, user: m.User, count: int = 10) -> dict:
    for c in list(user.credentials):
        if c.type == m.CRED_BACKUP:
            user.credentials.remove(c)
            db.delete(c)
    codes = [f"{secrets.randbelow(10**8):08d}" for _ in range(count)]
    c = _new(db, user, m.CRED_BACKUP, "Backup codes", status="active", data={"codes": [lookup_hash(x) for x in codes]})
    return {"credential": serialize(c), "codes": [f"{x[:4]}-{x[4:]}" for x in codes]}


def _owned(db: Session, user: m.User, cred_id: int) -> m.Credential:
    c = db.get(m.Credential, cred_id)
    if not c or c.user_id != user.id:
        raise HTTPException(404, "Credential not found")
    return c


def owned(db: Session, user: m.User, cred_id: int) -> m.Credential:
    return _owned(db, user, cred_id)


def remove(db: Session, user: m.User, c: m.Credential) -> None:
    if c.type == m.CRED_HARDWARE:
        # Return hardware tokens to inventory instead of destroying the seed
        c.user_id, c.status, c.counter = None, "active", c.counter
        if c in user.credentials:
            user.credentials.remove(c)
    else:
        if c in user.credentials:
            user.credentials.remove(c)
        db.delete(c)
