"""Delivery providers for SMS, voice and email. 'console' logs instead of sending (development)."""
import logging
import smtplib
from email.message import EmailMessage
from xml.sax.saxutils import escape

import httpx
from sqlalchemy.orm import Session

from . import settings_store

log = logging.getLogger("openmfa.providers")
# Last messages per destination, for tests and the dev console.
OUTBOX: list[dict] = []


class DeliveryError(Exception):
    pass


def _remember(kind: str, to: str, body: str) -> None:
    OUTBOX.append({"kind": kind, "to": to, "body": body})
    del OUTBOX[:-200]


def _twilio(cfg: dict, path: str, data: dict) -> None:
    url = f"https://api.twilio.com/2010-04-01/Accounts/{cfg['twilio_sid']}/{path}.json"
    try:
        r = httpx.post(url, data=data, auth=(cfg["twilio_sid"], cfg["twilio_token"]), timeout=10)
    except httpx.HTTPError as e:
        raise DeliveryError(str(e)) from e
    if r.status_code >= 300:
        raise DeliveryError(f"Twilio error {r.status_code}: {r.text[:200]}")


def _gateway(cfg: dict, kind: str, to: str, message: str, code: str) -> None:
    """Any HTTP gateway (the company's own SMS service, or the test lab's inbox): one JSON POST per message, any 2xx answer = accepted."""
    url = (cfg.get("webhook_url") or "").strip()
    if not url.lower().startswith(("http://", "https://")):
        raise DeliveryError("The SMS gateway address is not set (Settings, SMS / voice)")
    headers = {"Authorization": f"Bearer {cfg['webhook_token']}"} if cfg.get("webhook_token") else {}
    try:
        r = httpx.post(url, json={"type": kind, "to": to, "message": message, "code": code}, headers=headers, timeout=10)
    except (httpx.HTTPError, httpx.InvalidURL) as e:
        raise DeliveryError(f"SMS gateway: {e}") from e
    if not 200 <= r.status_code < 300:
        raise DeliveryError(f"SMS gateway answered {r.status_code}")


def send_sms(db: Session, to: str, code: str) -> None:
    cfg = settings_store.get(db, "sms")
    org = settings_store.get(db, "branding")["org_name"]
    body = cfg["message"].format(org=org, code=code)
    _remember("sms", to, body)
    if cfg["provider"] == "twilio":
        _twilio(cfg, "Messages", {"To": to, "From": cfg["twilio_from"], "Body": body})
    elif cfg["provider"] == "webhook":
        _gateway(cfg, "sms", to, body, code)
    else:
        log.warning("[console sms] to=%s %s", to, body)


def send_voice(db: Session, to: str, code: str) -> None:
    cfg = settings_store.get(db, "sms")
    spoken = ", ".join(code)
    _remember("voice", to, code)
    if cfg["provider"] == "twilio":
        twiml = f"<Response><Say>Your security code is {escape(spoken)}. Again, {escape(spoken)}.</Say></Response>"
        _twilio(cfg, "Calls", {"To": to, "From": cfg["twilio_from"], "Twiml": twiml})
    elif cfg["provider"] == "webhook":
        _gateway(cfg, "voice", to, f"Your security code is {spoken}. Again, {spoken}.", code)
    else:
        log.warning("[console voice] to=%s code=%s", to, code)


def send_email(db: Session, to: str, subject: str, body: str) -> None:
    cfg = settings_store.get(db, "email")
    _remember("email", to, body)
    if cfg["provider"] != "smtp":
        log.warning("[console email] to=%s subject=%s\n%s", to, subject, body)
        return
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = cfg["from_addr"], to, subject
    msg.set_content(body)
    try:
        with smtplib.SMTP(cfg["host"], int(cfg["port"]), timeout=15) as s:
            if cfg.get("starttls"):
                s.starttls()
            if cfg.get("username"):
                s.login(cfg["username"], cfg["password"])
            s.send_message(msg)
    except (OSError, smtplib.SMTPException) as e:
        raise DeliveryError(str(e)) from e
