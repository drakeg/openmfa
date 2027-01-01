"""Background housekeeping: purge expired state and run scheduled directory syncs.

Runs in every API worker; on PostgreSQL an advisory lock makes sure only one worker does
the work per tick. SQLite deployments run a single process anyway.
"""
import logging
import threading
from datetime import timedelta

from sqlalchemy import delete, or_, select, text

from .. import models as m
from ..db import SessionLocal, engine
from . import audit, backchannel, directory, radius_trace

log = logging.getLogger("openmfa.scheduler")
TICK_SECONDS = 60
LOCK_ID = 7342001
_stop = threading.Event()


def cleanup(db) -> dict:
    now = m.utcnow()
    res = {
        "auth_attempts": db.execute(delete(m.AuthAttempt).where(m.AuthAttempt.expires_at < now)).rowcount,
        "radius_states": db.execute(delete(m.RadiusState).where(m.RadiusState.expires_at < now)).rowcount,
        "push_requests": db.execute(delete(m.PushRequest).where(m.PushRequest.expires_at < now - timedelta(days=7))).rowcount,
        "otp_challenges": db.execute(delete(m.OtpChallenge).where(m.OtpChallenge.expires_at < now - timedelta(days=1))).rowcount,
        "temp_codes": db.execute(delete(m.TempCode).where(m.TempCode.expires_at < now - timedelta(days=30))).rowcount,
        "enrollment_tokens": db.execute(delete(m.EnrollmentToken).where(m.EnrollmentToken.expires_at < now - timedelta(days=7))).rowcount,
        "oidc_codes": db.execute(delete(m.OidcCode).where(m.OidcCode.expires_at < now - timedelta(days=1))).rowcount,
        "oidc_refresh_tokens": db.execute(delete(m.OidcRefreshToken).where(m.OidcRefreshToken.expires_at < now - timedelta(days=1))).rowcount,
        "saml_sessions": db.execute(delete(m.SamlSession).where(
            or_(m.SamlSession.expires_at < now - timedelta(days=1), m.SamlSession.ended_at < now - timedelta(days=1)))).rowcount,
        "oidc_sessions": db.execute(delete(m.OidcSession).where(
            or_(m.OidcSession.expires_at < now - timedelta(days=1), m.OidcSession.ended_at < now - timedelta(days=1)))).rowcount,
        "oidc_logout_deliveries": db.execute(delete(m.OidcLogoutDelivery).where(
            m.OidcLogoutDelivery.status.in_(("delivered", "failed")), m.OidcLogoutDelivery.finished_at < now - timedelta(days=7))).rowcount,
        "unknown_radius_clients": db.execute(delete(m.UnknownRadiusClient).where(m.UnknownRadiusClient.last_seen_at < now - timedelta(days=7))).rowcount,
        "radius_exchanges": radius_trace.cleanup(db),
        "saml_logout_flows": db.execute(delete(m.SamlLogoutFlow).where(m.SamlLogoutFlow.expires_at < now - timedelta(days=1))).rowcount,
    }
    return res


def due_syncs(db) -> list[m.Directory]:
    now = m.utcnow()
    out = []
    for d in db.scalars(select(m.Directory).where(m.Directory.enabled.is_(True), m.Directory.sync_interval_minutes > 0)):
        if not d.last_sync_at or d.last_sync_at + timedelta(minutes=d.sync_interval_minutes) <= now:
            out.append(d)
    return out


def _my_turn(db) -> bool:
    """One worker at a time. Held until commit."""
    if engine.dialect.name != "postgresql":
        return True
    return bool(db.execute(text("select pg_try_advisory_xact_lock(:k)"), {"k": LOCK_ID}).scalar())


def tick() -> None:
    with SessionLocal() as db:
        if not _my_turn(db):
            return
        cleanup(db)
        db.commit()  # a directory sync can take minutes, and sign-ins must not wait for the rows deleted here
        if not _my_turn(db):
            return
        for d in due_syncs(db):
            r = directory.sync(db, d)
            audit.record(db, "system", "directory_synced", result="success" if r["ok"] else "failure", detail=f"{d.name} (scheduled): {r['message']}")
        db.commit()


def _loop() -> None:
    while not _stop.wait(TICK_SECONDS):
        try:
            tick()
            backchannel.kick()
        except Exception:  # noqa: BLE001  housekeeping must never kill the worker
            log.exception("scheduler tick failed")


def start() -> None:
    _stop.clear()
    threading.Thread(target=_loop, name="openmfa-scheduler", daemon=True).start()


def stop() -> None:
    _stop.set()
