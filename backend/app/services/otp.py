"""One-time-code verification for every credential type."""
import base64
import hashlib
import time
from datetime import timedelta

import pyotp
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import models as m
from ..security import ct_equal, decrypt, lookup_hash

DIGESTS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
HOTP_LOOKAHEAD = 10
TOTP_WINDOW = 1


def lock_user(db: Session, user: m.User) -> None:
    """Hold the user's row until commit, so two requests cannot use the same one-time code. Read what you check after this, not before.
    An UPDATE that changes nothing, because SQLite has no SELECT ... FOR UPDATE."""
    db.flush()
    db.execute(update(m.User).where(m.User.id == user.id).values(failed_attempts=m.User.failed_attempts).execution_options(synchronize_session=False))


def normalize_secret(secret: str, fmt: str = "auto") -> str:
    """Return base32 secret from base32 or hex input (hardware token seed files are usually hex)."""
    s = secret.strip().replace(" ", "")
    if fmt == "hex" or (fmt == "auto" and all(c in "0123456789abcdefABCDEF" for c in s) and len(s) % 2 == 0 and len(s) >= 32):
        return base64.b32encode(bytes.fromhex(s)).decode().rstrip("=")
    s = s.upper().rstrip("=")
    base64.b32decode(s + "=" * (-len(s) % 8))  # validate
    return s


def _totp(cred: m.Credential) -> pyotp.TOTP:
    return pyotp.TOTP(decrypt(cred.secret_enc), digits=cred.digits, digest=DIGESTS[cred.algorithm], interval=cred.period)


def _hotp(cred: m.Credential) -> pyotp.HOTP:
    return pyotp.HOTP(decrypt(cred.secret_enc), digits=cred.digits, digest=DIGESTS[cred.algorithm])


def current_step(cred: m.Credential, now: float | None = None) -> int:
    return int((now or time.time()) // cred.period)


def verify_oath(cred: m.Credential, code: str, commit: bool = True) -> bool:
    """Verify TOTP/HOTP with replay protection. Updates counter on success."""
    code = code.strip()
    if not code.isdigit() or len(code) != cred.digits:
        return False
    if cred.period > 0:
        totp = _totp(cred)
        base = current_step(cred) + cred.drift
        for step in range(base - TOTP_WINDOW, base + TOTP_WINDOW + 1):
            if step <= cred.counter:
                continue  # already used / older
            if ct_equal(totp.generate_otp(step), code):
                if commit:
                    cred.counter = step
                return True
        return False
    hotp = _hotp(cred)
    for c in range(cred.counter, cred.counter + HOTP_LOOKAHEAD):
        if ct_equal(hotp.at(c), code):
            if commit:
                cred.counter = c + 1
            return True
    return False


def already_used(user: m.User, code: str, allowed: list[str]) -> bool:
    """Is this the authenticator code that signed this user in last? It is refused either way; this only tells what to write in the log."""
    code = (code or "").strip()
    return any(ct_equal(_totp(c).generate_otp(c.counter), code) for c in user.credentials
               if c.status == "active" and c.type in allowed and c.type in (m.CRED_TOTP, m.CRED_HARDWARE) and c.period > 0 and c.counter > 0
               and len(code) == c.digits and code.isascii() and code.isdigit() and abs(current_step(c) + c.drift - c.counter) <= 2 * TOTP_WINDOW)


def resync(cred: m.Credential, code1: str, code2: str) -> bool:
    """Synchronize a hardware token with two consecutive codes."""
    if cred.period > 0:
        totp = _totp(cred)
        now = current_step(cred)
        for off in range(-200, 201):
            s = now + off
            if ct_equal(totp.generate_otp(s), code1) and ct_equal(totp.generate_otp(s + 1), code2):
                cred.drift = off + 1
                cred.counter = s + 1
                return True
        return False
    hotp = _hotp(cred)
    for c in range(cred.counter, cred.counter + 1000):
        if ct_equal(hotp.at(c), code1) and ct_equal(hotp.at(c + 1), code2):
            cred.counter = c + 2
            return True
    return False


def verify_backup(cred: m.Credential, code: str) -> bool:
    code = code.strip().replace("-", "").replace(" ", "")
    h = lookup_hash(code)
    codes = list(cred.data.get("codes", []))
    if h in codes:
        codes.remove(h)
        cred.data = {**cred.data, "codes": codes}
        return True
    return False


def verify_temp_code(db: Session, user: m.User, code: str) -> bool:
    h = lookup_hash(code.strip())
    now = m.utcnow()
    tc = db.scalar(
        select(m.TempCode).where(m.TempCode.user_id == user.id, m.TempCode.code_hash == h, m.TempCode.expires_at > now, m.TempCode.uses_remaining > 0)
        .execution_options(populate_existing=True)
    )
    if not tc:
        return False
    tc.uses_remaining -= 1
    return True


def verify_oob(db: Session, user: m.User, code: str) -> m.OtpChallenge | None:
    h = lookup_hash(code.strip())
    now = m.utcnow()
    chs = db.scalars(
        select(m.OtpChallenge).where(m.OtpChallenge.user_id == user.id, m.OtpChallenge.used.is_(False), m.OtpChallenge.expires_at > now)
        .execution_options(populate_existing=True)
    ).all()
    for ch in chs:
        ch.attempts += 1
        if ch.attempts <= 5 and ct_equal(ch.code_hash, h):
            ch.used = True
            return ch
    return None


def create_oob(db: Session, user: m.User, cred: m.Credential | None, code: str, minutes: int = 5) -> m.OtpChallenge:
    ch = m.OtpChallenge(
        user_id=user.id,
        credential_id=cred.id if cred else None,
        code_hash=lookup_hash(code),
        expires_at=m.utcnow() + timedelta(minutes=minutes),
    )
    db.add(ch)
    return ch


def verify_any(db: Session, user: m.User, code: str, allowed: list[str]) -> tuple[bool, str, m.Credential | None]:
    """Try the code against every active credential the policy allows. Returns (ok, method, credential).

    Holds the user's row until the caller commits: each code works once, also when it arrives twice at the same moment."""
    code = (code or "").strip()
    if not code:
        return False, "", None
    lock_user(db, user)
    creds = db.scalars(select(m.Credential).where(m.Credential.user_id == user.id).order_by(m.Credential.id).execution_options(populate_existing=True)).all()
    active = [c for c in creds if c.status == "active" and c.type in allowed]
    for cred in active:
        if cred.type in (m.CRED_TOTP, m.CRED_HARDWARE) and verify_oath(cred, code):
            cred.last_used_at = m.utcnow()
            return True, cred.type, cred
    if any(c.type in (m.CRED_SMS, m.CRED_VOICE) for c in active):
        ch = verify_oob(db, user, code)
        if ch:
            cred = next((c for c in active if c.id == ch.credential_id), None)
            if cred:
                cred.last_used_at = m.utcnow()
            return True, cred.type if cred else "oob", cred
    for cred in active:
        if cred.type == m.CRED_BACKUP and verify_backup(cred, code):
            cred.last_used_at = m.utcnow()
            return True, m.CRED_BACKUP, cred
    if verify_temp_code(db, user, code):
        return True, "temp_code", None
    return False, "", None
