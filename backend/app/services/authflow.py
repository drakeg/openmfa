"""Shared authentication logic: policy resolution, first factor, lockout, push."""
import base64
import secrets
import time
from datetime import timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session, object_session

from .. import models as m
from ..config import get_settings
from ..db import SessionLocal
from ..security import numeric_code, random_token, verify_password
from . import audit, directory, providers
from .otp import create_oob, lock_user

PROMPT_WINDOW = timedelta(minutes=10)
OOB_MINUTES = 5
UNLIMITED_PUSH = ("helpdesk", "test")  # started by staff, or by a user who is already signed in


def default_policy(db: Session) -> m.Policy:
    p = db.scalar(select(m.Policy).where(m.Policy.is_default.is_(True)))
    if not p:
        p = db.scalar(select(m.Policy).order_by(m.Policy.id))
    if not p:
        p = m.Policy(name="Default", is_default=True, description="Applies when no other policy matches")
        db.add(p)
        db.flush()
    return p


def resolve_policy(db: Session, user: m.User | None, client: "m.RadiusClient | m.LdapApp | None" = None) -> m.Policy:
    for pid in (
        user.policy_id if user else None,
        user.group.policy_id if user and user.group else None,
        client.policy_id if client else None,
    ):
        if pid:
            p = db.get(m.Policy, pid)
            if p:
                return p
    return default_policy(db)


def find_user(db: Session, username: str) -> m.User | None:
    return db.scalar(select(m.User).where(m.User.username == username.strip()))


def is_locked(user: m.User) -> bool:
    if not user.locked:
        return False
    now = m.utcnow()
    if not user.locked_until or now < user.locked_until:
        return True
    db = object_session(user)
    if db is None:
        return False
    # Clear the expired lock only if it is still that lock: a parallel attempt may have cleared it already and failed since.
    db.execute(update(m.User).where(m.User.id == user.id, m.User.locked.is_(True), m.User.locked_until <= now)
               .values(locked=False, locked_until=None, failed_attempts=0).execution_options(synchronize_session=False))
    db.refresh(user, ["failed_attempts", "locked", "locked_until"])
    return user.locked


def register_failure(db: Session, user: m.User, policy: m.Policy, **ctx) -> None:
    # Counted in the database, not in Python: parallel failures must each add one. The UPDATE also holds the row until commit, so
    # only one of them can be the attempt that locks the account.
    db.flush()
    db.execute(update(m.User).where(m.User.id == user.id).values(failed_attempts=m.User.failed_attempts + 1)
               .execution_options(synchronize_session=False))
    db.refresh(user, ["failed_attempts", "locked", "locked_until"])
    if policy.lockout_threshold and user.failed_attempts >= policy.lockout_threshold and not user.locked:
        user.locked = True
        user.locked_until = m.utcnow() + timedelta(minutes=policy.lockout_minutes) if policy.lockout_minutes else None
        audit.record(db, "auth", "user_locked", result="info", username=user.username, detail=f"after {user.failed_attempts} failures", **ctx)
        from . import notify

        notify.alert("user_locked", f"User locked: {user.username}", f"{user.username} was locked after {user.failed_attempts} failed attempts (source {ctx.get('source_ip', '') or 'unknown'}).")


def claim_success(db: Session, user: m.User) -> bool:
    """Record a successful sign-in, but only if the account is still active and unlocked at this moment. False means the sign-in must be refused:
    the user was locked or disabled while this attempt was being checked (or while a push was waiting)."""
    db.flush()
    now = m.utcnow()
    done = db.execute(
        update(m.User).where(m.User.id == user.id, m.User.status == "active", or_(m.User.locked.is_(False), m.User.locked_until <= now))
        .values(failed_attempts=0, last_auth_at=now, locked=False, locked_until=None).execution_options(synchronize_session=False))
    db.refresh(user, ["failed_attempts", "last_auth_at", "locked", "locked_until", "status"])
    return done.rowcount == 1


def check_first_factor(db: Session, username: str, password: str, directory_id: int | None = None) -> tuple[m.User | None, bool]:
    """Validate username/password against local store or directory. Auto-provisions directory users.

    directory_id=None: any directory. directory_id set: an existing directory user must belong to that directory (otherwise
    (user, False) without contacting any directory) and auto-provisioning uses only that directory."""
    user = find_user(db, username)
    if user:
        if user.source == "local":
            return user, verify_password(password, user.password_hash)
        if directory_id is not None and user.directory_id != directory_id:
            return user, False
        d = db.get(m.Directory, user.directory_id) if user.directory_id else None
        if not d or not d.enabled:
            return user, False
        info = directory.authenticate(d, username, password)
        if info:
            user.email = info["email"] or user.email
            user.phone = info["phone"] or user.phone
            user.display_name = info["display_name"] or user.display_name
            directory.map_group(db, d, user, info["groups"], info["nested_groups"])
        return user, bool(info)
    q = select(m.Directory).where(m.Directory.enabled.is_(True), m.Directory.auto_provision.is_(True)).order_by(m.Directory.priority)
    if directory_id is not None:
        q = q.where(m.Directory.id == directory_id)
    dirs = db.scalars(q).all()
    for d in dirs:
        info = directory.authenticate(d, username, password)
        if info:
            user = m.User(
                username=info["username"] or username, source="directory", directory_id=d.id,
                email=info["email"], phone=info["phone"], display_name=info["display_name"],
            )
            db.add(user)
            db.flush()
            directory.map_group(db, d, user, info["groups"], info["nested_groups"])
            audit.record(db, "system", "user_provisioned", username=user.username, detail=f"from directory {d.name}")
            return user, True
    return None, False


def active_creds(user: m.User, policy: m.Policy, types: list[str] | None = None) -> list[m.Credential]:
    allowed = types or policy.allowed_methods
    return [c for c in user.credentials if c.status == "active" and c.type in allowed and c.type in policy.allowed_methods]


def has_usable_credential(user: m.User, policy: m.Policy, radius: bool = False) -> bool:
    return bool([c for c in active_creds(user, policy) if not radius or c.type in m.RADIUS_TYPES])


def grace_allows(policy: m.Policy) -> bool:
    if policy.no_credential_action == "allow":
        return True
    if policy.no_credential_action == "allow_until" and policy.grace_until:
        return m.utcnow() < policy.grace_until
    return False


# ---------- out-of-band codes ----------

class TooManyPrompts(Exception):
    """The user was sent too many push requests or codes. The message can be shown to the user."""


def check_code_limit(db: Session, user: m.User) -> None:
    """Raises TooManyPrompts. Holds the user's row until commit, so parallel requests cannot pass the limit together."""
    limit = get_settings().max_codes_sent
    if not limit:
        return
    lock_user(db, user)
    # codes live for OOB_MINUTES, so this is every code sent in the last PROMPT_WINDOW
    since = m.utcnow() - PROMPT_WINDOW + timedelta(minutes=OOB_MINUTES)
    sent = db.scalar(select(func.count(m.OtpChallenge.id)).where(m.OtpChallenge.user_id == user.id, m.OtpChallenge.expires_at > since)) or 0
    if sent >= limit:
        raise TooManyPrompts("Too many codes were sent. Try again in 10 minutes, or use another method.")


def send_oob(db: Session, user: m.User, cred: m.Credential, limit: bool = True) -> None:
    """Send a code by text message or voice call. Commits before sending, so no row stays locked while the provider is contacted.
    Raises TooManyPrompts (unless limit is False: help desk) or providers.DeliveryError."""
    if limit:
        check_code_limit(db, user)
    code = numeric_code(6)
    ch = create_oob(db, user, cred, code, minutes=OOB_MINUTES)
    db.commit()
    try:
        if cred.type == m.CRED_VOICE:
            providers.send_voice(db, cred.phone or user.phone, code)
        else:
            providers.send_sms(db, cred.phone or user.phone, code)
    except providers.DeliveryError:
        db.delete(ch)  # never arrived: does not count
        db.commit()
        raise


# ---------- push ----------

def _check_push_limit(db: Session, user: m.User) -> None:
    limit = get_settings().max_push_prompts
    if not limit:
        return
    lock_user(db, user)
    rows = db.scalars(select(m.PushRequest).where(m.PushRequest.user_id == user.id, m.PushRequest.created_at > m.utcnow() - PROMPT_WINDOW,
                                                  m.PushRequest.status.not_in(("approved", "consumed")))).all()
    if sum(1 for r in rows if r.context.get("type") not in UNLIMITED_PUSH) >= limit:
        raise TooManyPrompts("Too many push requests. Try again in 10 minutes, or use another method.")


def create_push(db: Session, user: m.User, context: dict, timeout: int, number_match: bool = False) -> m.PushRequest:
    """Create a push request and notify the user's devices. With number_match the user must tap the
    number shown at sign-in; the phone only gets the three choices, never the answer.

    Raises TooManyPrompts when too many recent sign-in requests were not approved (someone may have the password)."""
    if context.get("type") not in UNLIMITED_PUSH:
        _check_push_limit(db, user)
    pr = m.PushRequest(id=random_token(16), user_id=user.id, context=context, expires_at=m.utcnow() + timedelta(seconds=timeout))
    if number_match:
        nums = secrets.SystemRandom().sample(range(10, 100), 3)
        pr.number = nums[0]
        secrets.SystemRandom().shuffle(nums)
        pr.choices = nums
    db.add(pr)
    db.flush()
    from . import notify

    notify.push_to_devices(user.id, {"title": "Sign-in request", "body": f"{context.get('app', 'Sign-in')} - tap to review", "push_id": pr.id, "url": "/authenticator"})
    return pr


def _move_push(db: Session, push_id: str, old: str, new: str) -> bool:
    """Change the status only if it is still `old`. True for exactly one of several parallel callers."""
    return db.execute(update(m.PushRequest).where(m.PushRequest.id == push_id, m.PushRequest.status == old).values(status=new)
                      .execution_options(synchronize_session=False)).rowcount == 1


def consume_push(db: Session, push_id: str) -> bool:
    """Use an approval. An approval signs in once; False means another request has used it."""
    return _move_push(db, push_id, "approved", "consumed")


def wait_push(push_id: str, timeout: int) -> str:
    """Block until the push is answered or times out. "approved" is returned once per push; after that it is "consumed".
    Uses a fresh session to see other commits."""
    deadline = time.monotonic() + timeout
    while True:
        with SessionLocal() as s:
            status = s.scalar(select(m.PushRequest.status).where(m.PushRequest.id == push_id)) or "expired"
            if status == "pending" and time.monotonic() >= deadline:
                if _move_push(s, push_id, "pending", "expired"):
                    s.commit()
                    return "expired"
                s.rollback()
                continue  # answered at the last moment
            if status == "approved":
                status = "approved" if consume_push(s, push_id) else "consumed"
                s.commit()
            if status != "pending":
                return status
        time.sleep(0.5)


def load_public_key(pem_or_b64: str):
    data = pem_or_b64.strip()
    if data.startswith("-----BEGIN"):
        return serialization.load_pem_public_key(data.encode())
    return serialization.load_der_public_key(base64.b64decode(data))


def verify_device_signature(cred: m.Credential, message: str, signature_b64: str) -> bool:
    """Verify an ECDSA P-256 signature from WebCrypto (raw r||s) or DER."""
    try:
        key = load_public_key(cred.data["public_key"])
        sig = base64.b64decode(signature_b64)
        if len(sig) == 64:
            sig = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
        key.verify(sig, message.encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False
