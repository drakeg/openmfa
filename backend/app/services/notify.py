"""Web Push to the Authenticator, and admin alerts (email + webhook)."""
import base64
import json
import logging
import threading

import httpx
from cryptography.hazmat.primitives import serialization
from py_vapid import Vapid02
from pywebpush import WebPushException, webpush
from sqlalchemy.orm import Session

from .. import models as m
from ..db import SessionLocal
from ..security import decrypt, encrypt
from . import providers, settings_store

log = logging.getLogger("openmfa.notify")


# ---------------- VAPID / Web Push ----------------

def ensure_vapid(db: Session) -> dict:
    row = db.get(m.Setting, "vapid")
    if row and row.value.get("private_pem"):
        return row.value
    v = Vapid02()
    v.generate_keys()
    pem = v.private_pem().decode()
    raw = v.public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    value = {"private_pem": encrypt(pem), "public_key": base64.urlsafe_b64encode(raw).decode().rstrip("=")}
    if row:
        row.value = value
    else:
        db.add(m.Setting(key="vapid", value=value))
    db.flush()
    return value


def public_key(db: Session) -> str:
    return ensure_vapid(db)["public_key"]


def _send_one(sub: dict, payload: dict, pem: str, contact: str) -> int:
    try:
        webpush(subscription_info=sub, data=json.dumps(payload), vapid_private_key=Vapid02.from_pem(pem.encode()),
                vapid_claims={"sub": contact}, ttl=60, timeout=10)
        return 200
    except WebPushException as e:
        code = e.response.status_code if e.response is not None else 0
        log.warning("web push failed (%s): %s", code, e)
        return code
    except Exception as e:  # noqa: BLE001  network errors must never break sign-in
        log.warning("web push error: %s", e)
        return 0


def push_to_devices(user_id: int, payload: dict) -> None:
    """Send a notification to every subscribed push device of the user, in a background thread."""

    def run():
        with SessionLocal() as db:
            vap = ensure_vapid(db)
            pem = decrypt(vap["private_pem"])
            contact = settings_store.get(db, "branding").get("support_email") or "mailto:admin@localhost"
            if not contact.startswith("mailto:"):
                contact = "mailto:" + contact
            creds = db.query(m.Credential).filter(m.Credential.user_id == user_id, m.Credential.type == m.CRED_PUSH, m.Credential.status == "active").all()
            for c in creds:
                sub = c.data.get("webpush")
                if not sub:
                    continue
                code = _send_one(sub, payload, pem, contact)
                if code in (404, 410):  # subscription gone
                    c.data = {k: v for k, v in c.data.items() if k != "webpush"}
            db.commit()

    threading.Thread(target=run, daemon=True).start()


# ---------------- admin alerts ----------------

ALERT_EVENTS = {"push_denied": "on_push_denied", "user_locked": "on_lockout", "staff_login_failed": "on_staff_login_failure", "temp_code_issued": "on_temp_code", "emergency_mode": "on_emergency_mode"}


def alert(event: str, subject: str, text: str) -> None:
    """Fire-and-forget alert by email and/or webhook (Slack, Teams or any JSON endpoint)."""

    def run():
        with SessionLocal() as db:
            cfg = settings_store.get(db, "alerts")
            if not cfg.get(ALERT_EVENTS.get(event, ""), False):
                return
            org = settings_store.get(db, "branding")["org_name"]
            for to in [x.strip() for x in (cfg.get("emails") or "").split(",") if x.strip()]:
                try:
                    providers.send_email(db, to, f"[{org} MFA] {subject}", text)
                except providers.DeliveryError as e:
                    log.warning("alert email failed: %s", e)
            url = cfg.get("webhook_url")
            if url:
                try:
                    httpx.post(url, json={"text": f"*{subject}*\n{text}", "event": event, "subject": subject, "message": text}, timeout=8)
                except httpx.HTTPError as e:
                    log.warning("alert webhook failed: %s", e)

    threading.Thread(target=run, daemon=True).start()
