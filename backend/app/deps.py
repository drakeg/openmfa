from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from . import models as m
from .db import get_db
from .security import read_session
from .services import attempts

ROLE_RANK = {"auditor": 0, "helpdesk": 1, "admin": 2, "superadmin": 3}


def _trusted(ip: str) -> bool:
    import ipaddress

    from .config import get_settings

    spec = get_settings().trusted_proxies
    if spec.strip() == "*":
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for part in spec.split(","):
        try:
            if part.strip() and addr in ipaddress.ip_network(part.strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def client_ip(request: Request) -> str:
    """Real client IP. X-Forwarded-For is honored only from trusted proxies (right-most untrusted hop)."""
    peer = request.client.host if request.client else ""
    fwd = request.headers.get("x-forwarded-for", "")
    if not fwd or not _trusted(peer):
        return peer
    from .config import get_settings

    if get_settings().trusted_proxies.strip() == "*":
        return fwd.split(",")[0].strip()
    for hop in reversed([h.strip() for h in fwd.split(",") if h.strip()]):
        if not _trusted(hop):
            return hop
    return peer


RATE_WINDOW_MIN = 10
RATE_MAX_FAILURES = 20


def recent_ip_failures(db: Session, ip: str, actions: tuple[str, ...], ignore_details: tuple[str, ...] = (),
                       only_details: tuple[str, ...] = (), client: str | None = None) -> int:
    """Failed sign-ins from one IP in the throttle window, counted from the audit log (works across workers and restarts)."""
    from datetime import timedelta

    from sqlalchemy import func, select

    since = m.utcnow() - timedelta(minutes=RATE_WINDOW_MIN)
    q = select(func.count(m.AuditEvent.id)).where(
        m.AuditEvent.source_ip == ip, m.AuditEvent.result == "failure", m.AuditEvent.action.in_(actions), m.AuditEvent.ts >= since)
    if ignore_details:
        q = q.where(func.coalesce(m.AuditEvent.detail, "").not_in(ignore_details))
    if only_details:
        q = q.where(m.AuditEvent.detail.in_(only_details))
    if client is not None:
        q = q.where(m.AuditEvent.client == client)
    return db.scalar(q) or 0


def ip_attempt(db: Session, ip: str, action: str) -> attempts.Slot:
    """Take a slot for one sign-in from this address, or raise 429 after too many recent failures. Attempts that are still being checked
    count too, so parallel guesses cannot pass the limit. Use as a context manager around the attempt, including its commit."""
    if not ip:
        return attempts.Slot()
    try:
        return attempts.enter(db, attempts.ip_key(action, ip), lambda: recent_ip_failures(db, ip, (action,)), RATE_MAX_FAILURES)
    except attempts.LimitReached as e:
        raise HTTPException(429, f"Too many failed attempts from your network. Try again in {RATE_WINDOW_MIN} minutes.") from e
    except attempts.Busy as e:
        raise busy() from e


def busy() -> HTTPException:
    return HTTPException(429, "Too many sign-ins at once. Wait a moment and try again.", headers={"Retry-After": "2"})


def _bearer(authorization: str) -> str:
    if authorization.lower().startswith("bearer "):
        return authorization[7:]
    return ""


def staff_user(min_role: str = "auditor", allow_auditor_read: bool = False):
    def dep(db: Session = Depends(get_db), authorization: str = Header(default="")) -> m.StaffUser:
        claims = read_session(_bearer(authorization), "staff")
        if not claims:
            raise HTTPException(401, "Not signed in")
        su = db.get(m.StaffUser, int(claims["sub"]))
        if not su or not su.active:
            raise HTTPException(401, "Account disabled")
        if ROLE_RANK.get(su.role, -1) < ROLE_RANK[min_role] and not (allow_auditor_read and su.role == "auditor"):
            raise HTTPException(403, "Insufficient role")
        return su

    return dep


def portal_user(db: Session = Depends(get_db), authorization: str = Header(default="")) -> m.User:
    claims = read_session(_bearer(authorization), "user")
    if not claims:
        raise HTTPException(401, "Not signed in")
    u = db.get(m.User, int(claims["sub"]))
    if not u or u.status != "active":
        raise HTTPException(401, "Account disabled")
    return u
