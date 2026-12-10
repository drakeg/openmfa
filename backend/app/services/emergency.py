"""Emergency mode: a time-limited, audited break-glass that lets RADIUS sign-ins through on the
first factor alone while the second factor is unavailable (phone network or SMS outage, etc.).

Rules: admin-only, a reason is required, it always expires, it can be scoped to RADIUS clients
and/or groups, the password check still runs, and disabled or locked users are still refused.
OTP-only policies (no first factor) are never bypassed.
"""

from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from .. import models as m
from . import audit, notify

KEY = "emergency_mode"  # own settings row, outside settings_store.DEFAULTS, so the generic PUT can't touch it
MAX_MINUTES = 12 * 60


def _row(db: Session) -> m.Setting | None:
    return db.get(m.Setting, KEY)


def status(db: Session) -> dict | None:
    """Current emergency mode, or None. Expires lazily: the first read after `until` ends it and audits that."""
    row = _row(db)
    if not row:
        return None
    v = dict(row.value)
    if m.utcnow() >= datetime.fromisoformat(v["until"]):
        db.delete(row)
        audit.record(db, "admin", "emergency_mode_expired", result="info", actor_type="system", actor="system", detail=v.get("reason", ""))
        db.flush()
        return None
    return v


def start(db: Session, actor: str, reason: str, minutes: int, client_ids: list[int], group_ids: list[int]) -> dict:
    value = {
        "reason": reason.strip(), "started_by": actor, "started_at": m.utcnow().isoformat(),
        "until": (m.utcnow() + timedelta(minutes=minutes)).isoformat(),
        "client_ids": sorted(set(client_ids)), "group_ids": sorted(set(group_ids)),
    }
    row = _row(db)
    if row:
        row.value = value
    else:
        db.add(m.Setting(key=KEY, value=value))
    notify.alert("emergency_mode", "Emergency mode turned ON",
                 f"{actor} turned on emergency mode for {minutes} minutes. Sign-ins in scope skip the second factor.\nReason: {value['reason']}")
    return value


def stop(db: Session, actor: str) -> bool:
    row = _row(db)
    if not row:
        return False
    db.delete(row)
    notify.alert("emergency_mode", "Emergency mode turned off", f"{actor} turned off emergency mode.")
    return True


def applies(db: Session, user: m.User, client: m.RadiusClient | None) -> dict | None:
    """The active emergency mode if it covers this user and RADIUS client, else None."""
    v = status(db)
    if not v:
        return None
    if v["client_ids"] and (not client or client.id not in v["client_ids"]):
        return None
    if v["group_ids"] and user.group_id not in v["group_ids"]:
        return None
    return v
