"""API for the OpenMFA Authenticator (installable PWA push approver).

Every call after pairing is signed with the device's non-exportable ECDSA P-256 key.
"""
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import models as m
from ..db import get_db
from ..services import audit, authflow, notify, settings_store
from ..services import credentials as cs

router = APIRouter(prefix="/api/device", tags=["device"])
MAX_SKEW = 120


class PairIn(BaseModel):
    token: str
    public_key: str
    device_name: str = "Phone"


class SignedIn(BaseModel):
    credential_id: int
    ts: int
    signature: str
    push_id: str = ""
    decision: str = ""
    choice: int | None = None
    subscription: dict | None = None


@router.post("/pair")
def pair(body: PairIn, db: Session = Depends(get_db)):
    c = cs.pair_device(db, body.token, body.public_key, body.device_name)
    user = c.user
    audit.record(db, "portal", "credential_added", actor_type="user", actor=user.username, username=user.username, method="push", detail=f"push {c.serial} {body.device_name}")
    db.commit()
    org = settings_store.get(db, "branding")["org_name"]
    return {"credential_id": c.id, "serial": c.serial, "username": user.username, "display_name": user.display_name or user.username, "org": org}


def _verify(db: Session, body: SignedIn, message: str) -> m.Credential:
    if abs(time.time() - body.ts) > MAX_SKEW:
        raise HTTPException(400, "Device clock is out of sync")
    c = db.get(m.Credential, body.credential_id)
    if not c or c.type != m.CRED_PUSH or not c.user_id:
        raise HTTPException(404, "This device is no longer registered")
    if not authflow.verify_device_signature(c, message, body.signature):
        raise HTTPException(401, "Bad signature")
    if c.status != "active":
        raise HTTPException(403, "This device has been disabled")
    return c


@router.post("/pending")
def pending(body: SignedIn, db: Session = Depends(get_db)):
    c = _verify(db, body, f"pending|{body.credential_id}|{body.ts}")
    now = m.utcnow()
    prs = db.scalars(
        select(m.PushRequest).where(m.PushRequest.user_id == c.user_id, m.PushRequest.status == "pending", m.PushRequest.expires_at > now).order_by(m.PushRequest.created_at.desc())
    ).all()
    return {
        "username": c.user.username,
        "requests": [{"id": p.id, "context": p.context, "created_at": p.created_at, "choices": p.choices or [],
                      "expires_in": int((p.expires_at - now).total_seconds())} for p in prs],
    }


@router.post("/respond")
def respond(body: SignedIn, db: Session = Depends(get_db)):
    if body.decision not in ("approve", "deny"):
        raise HTTPException(400, "decision must be approve or deny")
    pr = db.get(m.PushRequest, body.push_id)
    msg = f"{body.push_id}|{body.decision}|{body.ts}"
    if pr and pr.number is not None and body.decision == "approve":
        msg = f"{body.push_id}|approve|{body.choice}|{body.ts}"
    c = _verify(db, body, msg)
    if not pr or pr.user_id != c.user_id:
        raise HTTPException(404, "Request not found")
    if pr.status != "pending" or pr.expires_at < m.utcnow():
        raise HTTPException(409, "This request already expired")
    wrong_number = pr.number is not None and body.decision == "approve" and body.choice != pr.number
    status = "approved" if body.decision == "approve" and not wrong_number else "denied"
    done = db.execute(update(m.PushRequest).where(m.PushRequest.id == pr.id, m.PushRequest.status == "pending")
                      .values(status=status, responded_at=m.utcnow(), responded_credential_id=c.id).execution_options(synchronize_session=False))
    if done.rowcount != 1:  # answered on another device, or timed out, in this moment
        db.rollback()
        raise HTTPException(409, "This request already expired")
    c.last_used_at = m.utcnow()
    audit.record(db, "auth", "push_" + status, result="success" if status == "approved" else "failure",
                 actor_type="user", actor=c.user.username, username=c.user.username, method="push",
                 client=str(pr.context.get("app", "")), source_ip=str(pr.context.get("ip", "")),
                 detail="wrong number selected" if wrong_number else ("user reported fraud" if body.decision == "deny" else ""))
    db.commit()
    if status == "denied":
        notify.alert("push_denied", f"Push denied by {c.user.username}",
                     f"{c.user.username} {'picked the wrong number on' if wrong_number else 'denied'} a sign-in request from "
                     f"{pr.context.get('app', '?')} ({pr.context.get('ip', 'unknown IP')}). This may be an attacker with their password.")
    return {"status": status, "wrong_number": wrong_number}


@router.get("/vapid-public-key")
def vapid_key(db: Session = Depends(get_db)):
    k = notify.public_key(db)
    db.commit()
    return {"public_key": k}


@router.post("/subscribe")
def subscribe(body: SignedIn, db: Session = Depends(get_db)):
    """Store the browser's Web Push subscription so sign-in requests notify the phone."""
    c = _verify(db, body, f"subscribe|{body.credential_id}|{body.ts}")
    sub = body.subscription or {}
    if not str(sub.get("endpoint", "")).startswith("https://") or "keys" not in sub:
        raise HTTPException(400, "Invalid push subscription")
    c.data = {**c.data, "webpush": {"endpoint": sub["endpoint"], "keys": sub["keys"]}}
    db.commit()
    return {"ok": True}


@router.post("/unpair")
def unpair(body: SignedIn, db: Session = Depends(get_db)):
    c = _verify(db, body, f"unpair|{body.credential_id}|{body.ts}")
    user = c.user
    user.credentials.remove(c)
    db.delete(c)
    audit.record(db, "portal", "credential_removed", actor_type="user", actor=user.username, username=user.username, method="push", detail="unpaired from device")
    db.commit()
    return {"ok": True}
