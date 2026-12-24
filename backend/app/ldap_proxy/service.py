"""Synchronous DB and authentication logic for the LDAP proxy. Every function takes a Session and runs in a worker thread."""
import ipaddress
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..deps import recent_ip_failures
from ..services import audit, authflow, directory
from ..services.otp import verify_any
from .gate import AttemptGate, Slot
from .protocol import ResultCode, normalize_bind_name, normalize_dn
from .upstream import DirSnapshot

log = logging.getLogger("openmfa.ldap_proxy")

ACTOR_TYPE = "ldap"
BIND_ACTION = "ldap_bind"
SEARCH_ACTION = "ldap_search"
REFUSED_ACTION = "ldap_connection_refused"
STATUS_KEY = "ldap_proxy_status"  # m.Setting row; not in settings_store.DEFAULTS, so admins can't edit it
STATUS_STALE_SECONDS = 90
MAX_FAILED_BINDS_PER_CONNECTION = 5
GENERIC_FAILURE = "Invalid credentials"
TLS_REQUIRED = "TLS required"
USER_BUSY = "too many sign-ins at once for this user"
# Not guesses, so they never throttle an address: an outage must not leave the app server throttled after the directory is back, and a
# bind refused for missing TLS or for being busy never had its password checked.
NOT_GUESSES = ("directory unreachable", "directory disabled", "no directory", TLS_REQUIRED, USER_BUSY)
GATE_WAIT_SECONDS = 5.0  # how long an attempt waits for earlier ones when the next failures could reach a limit
GATE_POLL_SECONDS = 0.2
IP_GATE = AttemptGate()
USER_GATE = AttemptGate()


@dataclass(frozen=True)
class AppSnapshot:
    id: int
    name: str
    directory: DirSnapshot | None
    policy_id: int | None
    group_ids: tuple[int, ...]
    mfa_mode: str
    service_accounts: frozenset[str]  # normalized with normalize_bind_name
    require_tls: bool
    allow_search: bool
    allow_user_search: bool
    search_base: str  # normalized; app.search_base_dn or directory.base_dn
    max_search_results: int


@dataclass
class BindOutcome:
    ok: bool
    code: ResultCode
    message: str  # generic text for the client
    kind: Literal["", "service", "user"] = ""
    identity: str = ""  # bound DN, or username for local users
    username: str = ""
    user_id: int | None = None
    upstream_dn: str | None = None
    upstream_password: str | None = field(default=None, repr=False)  # only when allow_user_search and the user is directory-sourced


# ---------------- app lookup ----------------

def _snapshot(db: Session, row: m.LdapApp) -> AppSnapshot:
    d = db.get(m.Directory, row.directory_id) if row.directory_id else None
    dsnap = None
    if d is not None and d.kind in ("ad", "ldap"):
        dsnap = DirSnapshot(d.id, d.name, d.kind, d.url, bool(d.start_tls), bool(d.verify_tls), d.base_dn, bool(d.enabled))
    base = normalize_dn(row.search_base_dn) if row.search_base_dn else (normalize_dn(dsnap.base_dn) if dsnap else "")
    accounts = {n for n in (normalize_bind_name(str(x)) for x in (row.service_account_dns or [])) if n}
    return AppSnapshot(
        id=row.id, name=row.name, directory=dsnap, policy_id=row.policy_id,
        group_ids=tuple(int(g) for g in (row.group_ids or []) if isinstance(g, int)),
        mfa_mode=row.mfa_mode if row.mfa_mode in m.LDAP_MFA_MODES else "append", service_accounts=frozenset(accounts),
        require_tls=bool(row.require_tls), allow_search=bool(row.allow_search), allow_user_search=bool(row.allow_user_search),
        search_base=base or "", max_search_results=max(1, int(row.max_search_results or 1)))


def match_app(db: Session, ip: str) -> AppSnapshot | None:
    """The enabled app whose networks contain ip. The most specific prefix wins; on a tie the lowest id."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    best: tuple[int, int] | None = None  # (-prefix, id)
    best_row: m.LdapApp | None = None
    for row in db.scalars(select(m.LdapApp).where(m.LdapApp.enabled.is_(True)).order_by(m.LdapApp.id)):
        for net in row.allowed_networks or []:
            try:
                n = ipaddress.ip_network(str(net).strip(), strict=False)
            except ValueError:
                continue
            if n.version != addr.version or addr not in n:
                continue
            key = (-n.prefixlen, row.id)
            if best is None or key < best:
                best, best_row = key, row
    return _snapshot(db, best_row) if best_row is not None else None


def load_app(db: Session, app_id: int) -> AppSnapshot | None:
    row = db.get(m.LdapApp, app_id)
    if row is None or not row.enabled:
        return None
    return _snapshot(db, row)


def is_service_account(app: AppSnapshot, bind_name: str) -> bool:
    n = normalize_bind_name(bind_name)
    return bool(n) and n in app.service_accounts


def ip_failures(db: Session, ip: str) -> int:
    return recent_ip_failures(db, ip, (BIND_ACTION,), NOT_GUESSES) if ip else 0


def ip_limit() -> int:
    return get_settings().ldap_max_failures_per_ip


def ip_throttled(db: Session, ip: str) -> bool:
    return bool(ip) and ip_failures(db, ip) >= ip_limit()


# ---------------- audit helpers ----------------

def record_bind_event(db: Session, app: AppSnapshot, peer_ip: str, *, result: str, detail: str, username: str = "", method: str = "") -> None:
    audit.record(db, "auth", BIND_ACTION, result=result, actor=app.name, actor_type=ACTOR_TYPE, client=app.name, source_ip=peer_ip,
                 username=username[:150], method=method, detail=detail)
    db.commit()


def record_service_bind(db: Session, app: AppSnapshot, bind_name: str, peer_ip: str, ok: bool, detail: str = "") -> None:
    record_bind_event(db, app, peer_ip, result="success" if ok else "failure", detail=detail, username=bind_name, method="service_account")


def record_search_refused(db: Session, app: AppSnapshot | None, identity: str, peer_ip: str, detail: str) -> None:
    audit.record(db, "auth", SEARCH_ACTION, result="failure", actor=app.name if app else "", actor_type=ACTOR_TYPE, client=app.name if app else "",
                 source_ip=peer_ip, username=identity[:150], detail=detail)
    db.commit()


def record_connection_refused(db: Session, peer_ip: str, detail: str) -> None:
    audit.record(db, "auth", REFUSED_ACTION, result="failure", actor_type=ACTOR_TYPE, source_ip=peer_ip, detail=detail)
    db.commit()


def user_still_allowed(db: Session, user_id: int) -> bool:
    u = db.get(m.User, user_id)
    if u is None or u.status != "active":
        return False
    allowed = not authflow.is_locked(u)
    db.commit()
    return allowed


def touch_app(db: Session, app_id: int) -> None:
    row = db.get(m.LdapApp, app_id)
    if row is not None:
        row.last_used_at = m.utcnow()
        db.commit()


def record_service_success(db: Session, app: AppSnapshot, bind_name: str, peer_ip: str) -> None:
    record_service_bind(db, app, bind_name, peer_ip, True)
    touch_app(db, app.id)


# ---------------- status heartbeat ----------------

def write_status(db: Session, status: dict) -> None:
    row = db.get(m.Setting, STATUS_KEY)
    if row is None:
        db.add(m.Setting(key=STATUS_KEY, value=dict(status)))
    else:
        row.value = dict(status)
    db.commit()


def read_status(db: Session) -> dict:
    row = db.get(m.Setting, STATUS_KEY)
    if row is None or not isinstance(row.value, dict):
        return {"online": False}
    value = dict(row.value)
    online = False
    try:
        age = (m.utcnow() - datetime.fromisoformat(str(value.get("updated_at")))).total_seconds()
        online = age <= STATUS_STALE_SECONDS
    except (TypeError, ValueError):
        online = False
    return {"online": online, **value}


# ---------------- user bind ----------------

def _push_ok(app: AppSnapshot, user: m.User | None, policy: m.Policy) -> bool:
    return bool(
        user is not None and app.mfa_mode in ("append_or_push", "push") and not policy.push_number_match
        and m.CRED_PUSH in policy.allowed_methods and authflow.active_creds(user, policy, [m.CRED_PUSH]))


def _otp_types(policy: m.Policy) -> list[str]:
    return [t for t in policy.allowed_methods if t in m.LDAP_TYPES and t != m.CRED_PUSH]


def _otp_creds(user: m.User, policy: m.Policy, types: list[str]) -> list[m.Credential]:
    return authflow.active_creds(user, policy, types) if types else []  # active_creds treats [] as "every allowed type"


def _enter_user_gate(db: Session, user: m.User, policy: m.Policy) -> Slot | None:
    """Take a slot for one attempt on this account, so parallel guesses cannot pass the lockout threshold. None: still busy after waiting.

    Blocks a worker thread, which is safe: the attempts it waits for already have their own thread until they release their slot."""
    deadline = time.monotonic() + GATE_WAIT_SECONDS
    while True:
        slot = USER_GATE.enter(user.id)
        try:
            db.refresh(user)
            # position 0 always goes ahead: an administrator may have lowered the threshold below the failures already counted
            if not policy.lockout_threshold or slot.position == 0 or user.failed_attempts + slot.position < policy.lockout_threshold:
                return slot
        except BaseException:
            slot.release()
            raise
        slot.release()
        db.commit()  # do not sit in a transaction while waiting
        if time.monotonic() >= deadline:
            return None
        time.sleep(GATE_POLL_SECONDS)


def authenticate_user(db: Session, app: AppSnapshot, bind_name: str, password: str, peer_ip: str, ip_slot: Slot | None = None) -> BindOutcome:
    """First factor against the app's directory, then the second factor. Writes exactly one ldap_bind audit row.

    The attempt slots are held until the result is committed, or until the password is proven and only a push is outstanding."""
    slots = [ip_slot] if ip_slot is not None else []
    try:
        return _authenticate(db, app, bind_name, password, peer_ip, slots)
    finally:
        for s in slots:
            s.release()


def _authenticate(db: Session, app: AppSnapshot, bind_name: str, password: str, peer_ip: str, slots: list[Slot]) -> BindOutcome:
    def done(ok: bool, detail: str, username: str, *, method: str = "", code: ResultCode = ResultCode.INVALID_CREDENTIALS,
             text: str = GENERIC_FAILURE) -> BindOutcome | None:
        audit.record(db, "auth", BIND_ACTION, result="success" if ok else "failure", actor=app.name, actor_type=ACTOR_TYPE, client=app.name,
                     source_ip=peer_ip, username=username[:150], method=method, detail=detail)
        db.commit()
        return None if ok else BindOutcome(False, code, text)

    unavailable = {"code": ResultCode.UNAVAILABLE, "text": "Authentication service unavailable"}
    app_row = db.get(m.LdapApp, app.id)
    if app.directory is None or app_row is None:
        return done(False, "no directory", bind_name, **unavailable)
    d = db.get(m.Directory, app.directory.id)
    if d is None or not d.enabled or d.kind not in ("ad", "ldap"):
        return done(False, "directory disabled", bind_name, **unavailable)

    # 1. who is binding
    is_dn = "=" in bind_name
    bind_dn = bind_name.strip() if is_dn else None
    if is_dn:
        directory.reset_unavailable()
        info = directory.lookup_dn(d, bind_name)
        if info is None and directory.last_unavailable():
            return done(False, "directory unreachable", bind_name, **unavailable)
        if info is None:
            return done(False, "unknown DN", bind_name)
        username = (info.get("username") or "").strip()
        if not username:
            return done(False, "entry has no username attribute", bind_name)
        again = directory.lookup(d, username)
        if again is None and directory.last_unavailable():
            return done(False, "directory unreachable", username, **unavailable)
        if again is None or normalize_dn(again["dn"]) is None or normalize_dn(again["dn"]) != normalize_dn(bind_name):
            return done(False, "bind DN does not match the user's entry", username)
    else:
        username = bind_name.strip()
        if not username:
            return done(False, "unknown user", bind_name)

    # 2. the user row
    user = authflow.find_user(db, username)
    if user is not None:
        if user.source == "directory" and user.directory_id != app.directory.id:
            return done(False, "user belongs to another directory", username)
        if is_dn and user.source == "local":
            return done(False, "local user cannot bind with a DN", username)
        # 3. never forward a bind for a locked or disabled user (protects the directory's own lockout counter)
        if user.status != "active" or authflow.is_locked(user):
            return done(False, "locked or disabled", username)

    # 4. policy
    policy = authflow.resolve_policy(db, user, app_row)
    if user is not None:
        db.commit()  # keeps an expired lock that is_locked has just cleared, before the row is read again
        slot = _enter_user_gate(db, user, policy)
        if slot is None:
            return done(False, USER_BUSY, username, code=ResultCode.BUSY, text="Server busy")
        slots.append(slot)
        if user.status != "active" or authflow.is_locked(user):  # locked by an attempt that finished while this one waited
            return done(False, "locked or disabled", username)
    ctx = {"source_ip": peer_ip, "client": app.name, "actor_type": ACTOR_TYPE, "actor": app.name}
    code: str | None = None
    ff_password: str | None = None

    if policy.first_factor == "none":
        # OTP only: the whole password field is the code (or the word "push")
        if user is None:
            return done(False, "unknown user", username)
        if app.group_ids and user.group_id not in app.group_ids:
            return done(False, "not in an allowed group", username)
        word = password.strip().lower()
        if word == "push" and _push_ok(app, user, policy):
            pass  # push below
        elif app.mfa_mode != "push" and password.isascii() and password.isdigit():
            code = password
        else:
            authflow.register_failure(db, user, policy, **ctx)
            return done(False, "invalid security code", username)
    else:
        # 7. first factor (optionally with the code appended to the password)
        digits = [6]
        if user is not None:
            digits = sorted({c.digits for c in _otp_creds(user, policy, _otp_types(policy))} | {6}, reverse=True)
        ok = False

        def first_factor(pw: str) -> tuple[m.User | None, bool]:
            directory.reset_unavailable()
            return authflow.check_first_factor(db, username, pw, directory_id=app.directory.id)

        if app.mfa_mode in ("append_or_push", "append"):
            for n in digits:
                tail = password[-n:]
                if len(password) > n and tail.isascii() and tail.isdigit():
                    user2, ok = first_factor(password[:-n])
                    if ok:
                        code, user, ff_password = tail, user2, password[:-n]
                        break
        if not ok:
            user2, ok = first_factor(password)
            user = user2 or user
            ff_password = password
        if not ok:
            if directory.last_unavailable():  # the directory could not be reached: not the user's fault, so no lockout failure
                return done(False, "directory unreachable", username, **unavailable)
            if user is not None:
                authflow.register_failure(db, user, policy, **ctx)
            return done(False, "invalid first factor" if user is not None else "unknown user", username)
        if user is None:  # cannot happen after a successful first factor; fail closed anyway
            return done(False, "unknown user", username)
        policy = authflow.resolve_policy(db, user, app_row)  # a freshly provisioned user may now resolve differently
        # 8. group restriction (not a lockout failure)
        if app.group_ids and user.group_id not in app.group_ids:
            return done(False, "not in an allowed group", username)

    # 9. grace is only for users with nothing enrolled. A method that exists but cannot be used over LDAP (text message, passkey,
    # push with number matching, push in append mode) must not turn into a password-only sign-in. Grace also needs a verified
    # first factor: with first_factor "none" nothing has been checked yet, so grace there would accept any password.
    push_ok = _push_ok(app, user, policy)
    method = ""
    if not authflow.active_creds(user, policy):
        if policy.first_factor != "none" and ff_password is not None and authflow.grace_allows(policy):
            return _success(db, app, app_row, user, d, is_dn, bind_dn, ff_password, "grace", "no credential; allowed by policy", done)
        return done(False, "no credential enrolled", username)

    # 10. one-time code
    if code is not None:
        ok, method, _ = verify_any(db, user, code, _otp_types(policy))
        if not ok:
            authflow.register_failure(db, user, policy, **ctx)
            return done(False, "invalid security code", user.username)
        return _success(db, app, app_row, user, d, is_dn, bind_dn, ff_password, method, "", done)
    if app.mfa_mode == "append" or not push_ok:
        authflow.register_failure(db, user, policy, **ctx)
        detail = "push not available over LDAP (number matching)" if policy.push_number_match and app.mfa_mode != "append" else "security code missing"
        return done(False, detail, user.username)

    # 11. push (blocks until answered or timed out)
    pr = authflow.create_push(db, user, {"app": app.name, "ip": peer_ip, "type": "ldap"}, policy.push_timeout, number_match=False)
    db.commit()
    for s in slots:  # nothing left to guess, and waiting for a person must not hold up other sign-ins
        s.release()
    status = authflow.wait_push(pr.id, max(1, policy.push_timeout))
    db.expire_all()
    if status == "approved":
        return _success(db, app, app_row, user, d, is_dn, bind_dn, ff_password, "push", "", done)
    authflow.register_failure(db, user, policy, **ctx)
    return done(False, f"push {status}", user.username)


def _success(db, app, app_row, user, d, is_dn, bind_dn, ff_password, method, detail, done) -> BindOutcome:
    directory_user = user.source == "directory"
    want_search = app.allow_user_search and directory_user and ff_password is not None
    upstream_dn = bind_dn if is_dn else None
    if upstream_dn is None and want_search:  # before the success audit row: if this raises, the bind fails and no success is recorded
        found = directory.lookup(d, user.username)
        upstream_dn = found["dn"] if found else None
    if not authflow.claim_success(db, user):
        return done(False, "locked or disabled", user.username)
    done(True, detail, user.username, method=method)
    row = db.get(m.LdapApp, app_row.id)
    if row is not None:
        row.last_used_at = m.utcnow()
        db.commit()
    return BindOutcome(True, ResultCode.SUCCESS, "", kind="user", identity=bind_dn if is_dn else user.username, username=user.username,
                       user_id=user.id, upstream_dn=upstream_dn if directory_user else None,
                       upstream_password=ff_password if want_search else None)
