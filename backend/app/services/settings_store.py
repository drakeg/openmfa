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
    "sms": {"provider": "console", "twilio_sid": "", "twilio_token": "", "twilio_from": "", "message": "{org} security code: {code}"},
    "email": {"provider": "console", "host": "", "port": 587, "username": "", "password": "", "from_addr": "", "starttls": True},
    "enrollment": {"invite_hours": 72, "issuer": "OpenMFA"},
    "alerts": {"emails": "", "webhook_url": "", "on_push_denied": True, "on_lockout": True, "on_staff_login_failure": True, "on_temp_code": False},
    "syslog": {"enabled": False, "host": "", "port": 514, "protocol": "udp", "format": "rfc5424"},
}
SECRET_FIELDS = {"sms": ["twilio_token"], "email": ["password"]}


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
