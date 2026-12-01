"""API for the OpenMFA Authenticator (installable PWA push approver).

Every call after pairing is signed with the device's non-exportable ECDSA P-256 key.
"""
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models as m
from ..db import get_db
from ..services import audit, authflow, settings_store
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
        "requests": [{"id": p.id, "context": p.context, "created_at": p.created_at, "expires_in": int((p.expires_at - now).total_seconds())} for p in prs],
    }


@router.post("/respond")
def respond(body: SignedIn, db: Session = Depends(get_db)):
    if body.decision not in ("approve", "deny"):
        raise HTTPException(400, "decision must be approve or deny")
    c = _verify(db, body, f"{body.push_id}|{body.decision}|{body.ts}")
    pr = db.get(m.PushRequest, body.push_id)
    if not pr or pr.user_id != c.user_id:
        raise HTTPException(404, "Request not found")
    if pr.status != "pending" or pr.expires_at < m.utcnow():
        raise HTTPException(409, "This request already expired")
    pr.status = "approved" if body.decision == "approve" else "denied"
    pr.responded_at = m.utcnow()
    pr.responded_credential_id = c.id
    c.last_used_at = m.utcnow()
    audit.record(db, "auth", "push_" + pr.status, result="success" if pr.status == "approved" else "failure",
                 actor_type="user", actor=c.user.username, username=c.user.username, method="push",
                 client=str(pr.context.get("app", "")), source_ip=str(pr.context.get("ip", "")),
                 detail="user reported fraud" if body.decision == "deny" else "")
    db.commit()
    return {"status": pr.status}


@router.post("/unpair")
def unpair(body: SignedIn, db: Session = Depends(get_db)):
    c = _verify(db, body, f"unpair|{body.credential_id}|{body.ts}")
    user = c.user
    user.credentials.remove(c)
    db.delete(c)
    audit.record(db, "portal", "credential_removed", actor_type="user", actor=user.username, username=user.username, method="push", detail="unpaired from device")
    db.commit()
    return {"ok": True}
