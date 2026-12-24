"""OpenID Connect Back-Channel Logout 1.0: session tracking, logout tokens and a persistent delivery outbox.

HTTP calls never happen inside a request: notices are written to the outbox in the request's transaction and a
background thread sends them after the commit. The logout token is minted at send time and never stored.
"""
import ipaddress
import logging
import os
import re
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta
from urllib.parse import urlencode, urlsplit, urlunsplit

import certifi
import httpx
from sqlalchemy import event, select, update
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..db import SessionLocal
from ..security import random_token
from . import audit
from . import oidc as oidc_svc

log = logging.getLogger("openmfa.backchannel")

EVENT = "http://schemas.openid.net/event/backchannel-logout"
TOKEN_TTL = 120  # logout token exp - iat, seconds
SESSION_HOURS = 12  # RP session tracking lifetime when no refresh token is issued
TIMEOUT = httpx.Timeout(5.0, connect=3.0)
MAX_ATTEMPTS = 5
BACKOFF = (30, 120, 600, 3600)  # seconds before attempts 2..5
LEASE_SECONDS = 60  # claim lease so two workers don't send the same notice at once
BATCH = 50
MAX_URI = 1000
MAX_CLIENT_USERS = 5000  # cap for end_client_sessions
OP_END_REASONS = frozenset({"rp_logout", "portal_logout", "saml_slo", "mfa_reset"})  # reasons that end the whole sid

_PRIVATE_MSG = "The address points to a private or local network. Set OPENMFA_BACKCHANNEL_ALLOW_PRIVATE=true to allow private networks."
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_TRANSITION = tuple(ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"))


class BackchannelError(ValueError):
    pass


# ---------------- URI / address checks (SSRF) ----------------

def ip_allowed(ip: str, allow_private: bool | None = None) -> bool:
    """May the OP connect to this address? allow_private=None reads the setting."""
    if allow_private is None:
        allow_private = get_settings().backchannel_allow_private
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    if isinstance(a, ipaddress.IPv6Address) and any(a in n for n in _TRANSITION):
        return False  # NAT64 / 6to4 / Teredo can embed any IPv4 address, so they are never allowed
    if a.is_multicast or a.is_unspecified or a.is_link_local:
        return False
    if a.is_loopback:  # checked before is_reserved: Python treats ::1 as reserved
        return allow_private
    if a.is_reserved:
        return False
    if a.is_global:
        return True
    return bool(allow_private and (a.is_private or (a.version == 4 and a in _CGNAT)))


def _is_loopback_host(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_uri(uri: str) -> str:
    """Static check used when an admin saves a client (and again before each send).
    Returns the stripped URI or raises BackchannelError(message)."""
    uri = (uri or "").strip()
    if len(uri) > MAX_URI:
        raise BackchannelError("The address is too long.")
    try:
        p = urlsplit(uri)
        _ = p.port
        host = (p.hostname or "").lower()
    except ValueError as e:
        raise BackchannelError("The address could not be read.") from e
    allow_private = get_settings().backchannel_allow_private
    scheme = p.scheme.lower()
    if scheme != "https" and not (scheme == "http" and allow_private and _is_loopback_host(host)):
        raise BackchannelError("The address must use https.")
    if p.username is not None or p.password is not None or "@" in p.netloc:
        raise BackchannelError("The address must not contain a user name or password.")
    if "#" in uri:
        raise BackchannelError("The address must not contain a #fragment.")
    if not host:
        raise BackchannelError("The address has no host name.")
    is_local_name = host == "localhost" or host.endswith(".localhost")
    literal = True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        literal = False
    if (is_local_name and not allow_private) or (literal and not ip_allowed(host, allow_private)):
        raise BackchannelError(_PRIVATE_MSG)
    if not literal and (re.fullmatch(r"[0-9.]+", host) or "0x" in host):
        raise BackchannelError("The address has an unusual numeric host name.")
    return uri


def resolve(host: str, port: int) -> list[str]:
    """Resolve host and refuse the whole answer if ANY address is not allowed. socket.gaierror propagates."""
    ips: list[str] = []
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        ip = str(info[4][0]).split("%", 1)[0]
        if ip not in ips:
            ips.append(ip)
    if not ips or not all(ip_allowed(ip) for ip in ips):
        raise BackchannelError("blocked address")
    return ips


# ---------------- sessions ----------------

def touch_session(db: Session, client: m.OidcClient, user_id: int, sid: str, refresh: bool) -> None:
    """Record (or extend) one app's sign-in within a portal session."""
    now = m.utcnow()
    life = timedelta(days=max(1, client.refresh_days or 30)) if refresh else timedelta(hours=SESSION_HOURS)
    row = db.scalar(select(m.OidcSession).where(m.OidcSession.sid == sid, m.OidcSession.client_id == client.client_id,
                                                m.OidcSession.user_id == user_id))
    if row is None:
        db.add(m.OidcSession(sid=sid, client_id=client.client_id, user_id=user_id, expires_at=now + life))
        return
    row.expires_at = max(row.expires_at, now + life)
    if row.ended_at is not None and row.end_reason not in OP_END_REASONS:
        row.ended_at, row.end_reason = None, ""


def sid_ended(db: Session, sid: str) -> bool:
    """True if any session with this sid was ended at the OP level."""
    return db.scalar(select(m.OidcSession.id).where(m.OidcSession.sid == sid, m.OidcSession.ended_at.is_not(None),
                                                    m.OidcSession.end_reason.in_(OP_END_REASONS)).limit(1)) is not None


def end_sessions(db: Session, *, user_id: int, reason: str, client_id: str | None = None, sid: str | None = None,
                 exclude_client_id: str | None = None) -> int:
    """End active RP sessions (filtered), revoke matching refresh tokens, enqueue notices. Returns notices enqueued."""
    now = m.utcnow()
    user = db.get(m.User, user_id)
    username = user.username if user else ""
    q = select(m.OidcSession).where(m.OidcSession.user_id == user_id, m.OidcSession.ended_at.is_(None), m.OidcSession.expires_at > now)
    if client_id is not None:
        q = q.where(m.OidcSession.client_id == client_id)
    if sid is not None:
        q = q.where(m.OidcSession.sid == sid)
    ended: list[m.OidcSession] = []
    for row in db.scalars(q.order_by(m.OidcSession.id)).all():
        res = db.execute(update(m.OidcSession).where(m.OidcSession.id == row.id, m.OidcSession.ended_at.is_(None))
                         .values(ended_at=now, end_reason=reason))
        if res.rowcount == 1:
            ended.append(row)
    legacy_clients: set[str] = set()
    if sid is None:  # legacy refresh tokens (no sid) that are about to be revoked
        lq = select(m.OidcRefreshToken.client_id).where(
            m.OidcRefreshToken.user_id == user_id, m.OidcRefreshToken.revoked.is_(False), m.OidcRefreshToken.rotated.is_(False),
            m.OidcRefreshToken.expires_at > now, m.OidcRefreshToken.sid == "").distinct()
        if client_id is not None:
            lq = lq.where(m.OidcRefreshToken.client_id == client_id)
        legacy_clients = set(db.scalars(lq))
    rq = update(m.OidcRefreshToken).where(m.OidcRefreshToken.user_id == user_id, m.OidcRefreshToken.revoked.is_(False))
    if client_id is not None:
        rq = rq.where(m.OidcRefreshToken.client_id == client_id)
    if sid is not None:
        rq = rq.where(m.OidcRefreshToken.sid == sid)
    db.execute(rq.values(revoked=True))
    targets = {(r.client_id, r.sid) for r in ended}
    have = {c for c, _ in targets}
    targets |= {(c, "") for c in legacy_clients if c not in have}
    count = 0
    for cid, s in sorted(targets):
        if cid == exclude_client_id:
            continue
        client = db.scalar(select(m.OidcClient).where(m.OidcClient.client_id == cid))
        if not client or not client.backchannel_logout_uri:
            continue
        if s == "" and client.backchannel_logout_session_required:
            audit.record(db, "auth", "sso_backchannel_logout", result="failure", actor_type="system", client=client.name, username=username,
                         method="oidc", detail="skipped: the app requires a session ID and this sign-in has none")
            continue
        count += int(enqueue(db, client, str(user_id), s, username, reason))
    db.flush()
    return count


def end_family(db: Session, family: str, reason: str, notify: bool = True) -> int:
    """Revoke a refresh-token family and end the session it belongs to."""
    row = db.scalar(select(m.OidcRefreshToken).where(m.OidcRefreshToken.family == family).limit(1))
    if row is None:
        return 0
    cid, uid, sid = row.client_id, row.user_id, row.sid
    oidc_svc.revoke_family(db, family)
    return end_sessions(db, user_id=uid, client_id=cid, sid=sid or None, reason=reason, exclude_client_id=None if notify else cid)


def end_client_sessions(db: Session, client: m.OidcClient, reason: str) -> int:
    """All users' active sessions at one client (app disabled/deleted). Returns notices enqueued."""
    now = m.utcnow()
    uids = set(db.scalars(select(m.OidcSession.user_id).where(
        m.OidcSession.client_id == client.client_id, m.OidcSession.ended_at.is_(None), m.OidcSession.expires_at > now).distinct()))
    uids |= set(db.scalars(select(m.OidcRefreshToken.user_id).where(
        m.OidcRefreshToken.client_id == client.client_id, m.OidcRefreshToken.revoked.is_(False),
        m.OidcRefreshToken.expires_at > now).distinct()))
    ordered = sorted(uids)
    if len(ordered) > MAX_CLIENT_USERS:
        log.warning("back-channel logout for %s capped at %d users", client.name, MAX_CLIENT_USERS)
        ordered = ordered[:MAX_CLIENT_USERS]
    return sum(end_sessions(db, user_id=uid, client_id=client.client_id, reason=reason) for uid in ordered)


# ---------------- tokens & outbox ----------------

def logout_token(db: Session, client_id: str, sub: str, sid: str) -> str:
    now = int(time.time())
    claims: dict = {"iss": oidc_svc.issuer(), "aud": client_id, "iat": now, "exp": now + TOKEN_TTL, "jti": random_token(16),
                    "events": {EVENT: {}}, "sub": sub}
    if sid:
        claims["sid"] = sid
    return oidc_svc.sign(db, claims, typ="logout+jwt")


def enqueue(db: Session, client: m.OidcClient, sub: str, sid: str, username: str, reason: str) -> bool:
    """Queue one notice (no network validation here; that happens at send time). Skips an identical pending one."""
    db.flush()  # SessionLocal has autoflush off; make pending rows from this transaction visible to the check
    dup = db.scalar(select(m.OidcLogoutDelivery.id).where(
        m.OidcLogoutDelivery.client_id == client.client_id, m.OidcLogoutDelivery.sub == sub, m.OidcLogoutDelivery.sid == sid,
        m.OidcLogoutDelivery.status == "pending").limit(1))
    if dup is not None:
        return False
    db.add(m.OidcLogoutDelivery(client_id=client.client_id, client_name=client.name, uri=client.backchannel_logout_uri, sub=sub, sid=sid,
                                username=username, reason=reason, next_attempt_at=m.utcnow()))
    db.info["backchannel_kick"] = True
    return True


_ca_lock = threading.Lock()
_ca_cache: dict[tuple[str, int], ssl.SSLContext] = {}
_ca_logged: set[tuple[str, int]] = set()


def _ca_unreadable(key: tuple[str, int], why: str) -> "BackchannelError":
    with _ca_lock:
        first = key not in _ca_logged
        _ca_logged.add(key)
    if first:
        log.error("OPENMFA_BACKCHANNEL_CA_FILE %s could not be used (%s); back-channel logout notices fail until it is fixed", key[0], why)
    return BackchannelError("The CA file could not be read.")


def _verify() -> "ssl.SSLContext | bool":
    """True (public roots) when OPENMFA_BACKCHANNEL_CA_FILE is empty. Otherwise an SSL context that trusts the public roots plus
    the extra CA file (cached by path and modification time). Raises BackchannelError if the file cannot be used."""
    path = (get_settings().backchannel_ca_file or "").strip()
    if not path:
        return True
    try:
        key = (path, os.stat(path).st_mtime_ns)
    except OSError as e:
        raise _ca_unreadable((path, -1), type(e).__name__) from e
    with _ca_lock:
        ctx = _ca_cache.get(key)
    if ctx is not None:
        return ctx
    try:
        ctx = ssl.create_default_context(cafile=certifi.where())
        ctx.load_verify_locations(cafile=path)
    except (OSError, ssl.SSLError) as e:
        raise _ca_unreadable(key, type(e).__name__) from e
    with _ca_lock:
        _ca_cache.clear()
        _ca_cache[key] = ctx
    return ctx


def _send(uri: str, token: str) -> tuple[bool, bool, str]:
    """POST the logout token to the RP. Returns (ok, retryable, error). Connects only to a vetted IP."""
    try:
        validate_uri(uri)
    except BackchannelError as e:
        return False, False, f"blocked: {e}"
    try:
        verify = _verify()
    except BackchannelError:
        return False, False, "CA file could not be read"
    p = urlsplit(uri)
    host = p.hostname or ""
    port = p.port or (443 if p.scheme == "https" else 80)
    try:
        ips = resolve(host, port)
    except BackchannelError:
        return False, False, "blocked address"
    except OSError:  # includes socket.gaierror
        return False, True, "DNS lookup failed"
    ip = ips[0]
    netloc = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
    target = urlunsplit((p.scheme, netloc, p.path, p.query, ""))
    headers = {"Host": p.netloc, "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "OpenMFA"}
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False, trust_env=False, verify=verify) as c:
            with c.stream("POST", target, content=urlencode({"logout_token": token}), headers=headers,
                          extensions={"sni_hostname": host}) as r:
                code = r.status_code
    except httpx.TimeoutException:
        return False, True, "timeout"
    except httpx.HTTPError:
        return False, True, "connection failed"
    if 200 <= code < 300:
        return True, False, ""
    if 300 <= code < 400:
        return False, False, f"HTTP {code} (redirects are not followed)"
    if code in (408, 425, 429) or code >= 500:
        return False, True, f"HTTP {code}"
    return False, False, f"HTTP {code}"


def deliver_due(db: Session, now: datetime | None = None, limit: int = BATCH) -> dict:
    """Send due notices. No transaction is held while the HTTP call runs."""
    now = now or m.utcnow()
    D = m.OidcLogoutDelivery
    out = {"delivered": 0, "retry": 0, "failed": 0}
    ids = list(db.scalars(select(D.id).where(D.status == "pending", D.next_attempt_at <= now).order_by(D.id).limit(limit)))
    db.commit()
    for did in ids:
        res = db.execute(update(D).where(D.id == did, D.status == "pending", D.next_attempt_at <= now)
                         .values(attempts=D.attempts + 1, next_attempt_at=now + timedelta(seconds=LEASE_SECONDS)))
        db.commit()
        if res.rowcount == 0:
            continue
        row = db.get(D, did)
        if row is None:
            continue
        db.refresh(row)
        uri, cid, sub, sid = row.uri, row.client_id, row.sub, row.sid
        try:
            token = logout_token(db, cid, sub, sid)
            db.commit()  # the signing key may have been created
            ok, retryable, err = _send(uri, token)
        except Exception as e:  # noqa: BLE001 - a delivery problem must never escape
            ok, retryable, err = False, True, f"error: {type(e).__name__}"
        row = db.get(D, did)
        if row is None:
            continue
        db.refresh(row)
        if ok:
            row.status, row.finished_at, row.last_error = "delivered", now, ""
            audit.record(db, "auth", "sso_backchannel_logout", actor_type="system", client=row.client_name, username=row.username,
                         method="oidc", detail=f"delivered ({row.reason}, attempt {row.attempts})")
            out["delivered"] += 1
        elif retryable and row.attempts < MAX_ATTEMPTS:
            row.next_attempt_at = now + timedelta(seconds=BACKOFF[min(row.attempts, len(BACKOFF)) - 1])
            row.last_error = err[:300]
            out["retry"] += 1
        else:
            row.status, row.finished_at, row.last_error = "failed", now, err[:300]
            audit.record(db, "auth", "sso_backchannel_logout", result="failure", actor_type="system", client=row.client_name,
                         username=row.username, method="oidc",
                         detail=f"not delivered after {row.attempts} attempt(s) ({row.reason}): {err}")
            out["failed"] += 1
        db.commit()
    return out


# ---------------- background delivery ----------------

_lock = threading.Lock()
_again = False


def _run() -> None:
    global _again
    try:
        while True:
            _again = False
            try:
                with SessionLocal() as db:
                    deliver_due(db)
            except Exception:  # noqa: BLE001
                log.exception("back-channel logout delivery failed")
            if not _again:
                break
    finally:
        _lock.release()


def kick() -> threading.Thread | None:
    """Start a background delivery run unless one is already running in this process."""
    global _again
    if not _lock.acquire(blocking=False):
        _again = True
        return None
    try:
        t = threading.Thread(target=_run, name="openmfa-backchannel", daemon=True)
        t.start()
    except Exception:
        _lock.release()
        raise
    return t


@event.listens_for(SessionLocal, "after_commit")
def _after_commit(session) -> None:
    if session.info.pop("backchannel_kick", False):
        kick()


@event.listens_for(SessionLocal, "after_rollback")
def _after_rollback(session) -> None:
    session.info.pop("backchannel_kick", None)
