import base64
import hashlib

from sqlalchemy.orm import Session

from .. import models as m
from ..security import decrypt, encrypt

DEFAULTS: dict[str, dict] = {
    "branding": {
        "org_name": "Your Company",
        "product_name": "Secure Access",
        "primary_color": "#1f4fd1",
        "support_email": "",
        "support_phone": "",
        "portal_message": "Manage the sign-in methods that protect your account.",
    },
    "sms": {"provider": "console", "twilio_sid": "", "twilio_token": "", "twilio_from": "", "webhook_url": "", "webhook_token": "",
            "message": "{org} security code: {code}"},
    "email": {"provider": "console", "host": "", "port": 587, "username": "", "password": "", "from_addr": "", "starttls": True},
    "enrollment": {"invite_hours": 72, "issuer": "OpenMFA"},
    "alerts": {"emails": "", "webhook_url": "", "on_push_denied": True, "on_lockout": True, "on_staff_login_failure": True, "on_temp_code": False, "on_emergency_mode": True},
    "syslog": {"enabled": False, "host": "", "port": 514, "protocol": "udp", "format": "rfc5424"},
}
SECRET_FIELDS = {"sms": ["twilio_token", "webhook_token"], "email": ["password"]}


def get(db: Session, key: str, reveal: bool = True) -> dict:
    row = db.get(m.Setting, key)
    val = {**DEFAULTS.get(key, {}), **(row.value if row else {})}
    for f in SECRET_FIELDS.get(key, []):
        if val.get(f):
            val[f] = decrypt(val[f]) if reveal else "********"
    return val


def put(db: Session, key: str, value: dict) -> dict:
    row = db.get(m.Setting, key)
    current = dict(row.value) if row else {}
    for k, v in value.items():
        if k not in DEFAULTS.get(key, {}):
            continue
        if k in SECRET_FIELDS.get(key, []):
            if v == "********":
                continue
            v = encrypt(v) if v else ""
        current[k] = v
    if row:
        row.value = current
    else:
        db.add(m.Setting(key=key, value=current))
    return get(db, key, reveal=False)


# The logo lives in its own row, outside DEFAULTS, so the generic settings PUT can't touch it.
LOGO_KEY = "branding_logo"


def set_logo(db: Session, mime: str, data: bytes) -> None:
    row = db.get(m.Setting, LOGO_KEY)
    if not data:
        if row:
            db.delete(row)
        return
    value = {"mime": mime, "data": base64.b64encode(data).decode(), "v": hashlib.sha256(data).hexdigest()[:12]}
    if row:
        row.value = value
    else:
        db.add(m.Setting(key=LOGO_KEY, value=value))


def get_logo(db: Session) -> tuple[str, bytes] | None:
    row = db.get(m.Setting, LOGO_KEY)
    if not row or not row.value.get("data"):
        return None
    return row.value["mime"], base64.b64decode(row.value["data"])


def logo_url(db: Session) -> str:
    row = db.get(m.Setting, LOGO_KEY)
    return f"/api/public/logo?v={row.value['v']}" if row and row.value.get("v") else ""
