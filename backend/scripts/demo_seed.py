"""Populate a demo database with users, credentials, RADIUS clients, tokens and history.

Usage (from backend/):  python -m scripts.demo_seed
Never run against production.
"""
import random
from datetime import timedelta

import pyotp

from app import models as m
from app.db import Base, SessionLocal, engine
from app.main import bootstrap
from app.security import encrypt, hash_password, lookup_hash, serial
from app.services import authflow

PEOPLE = [
    ("jsmith", "Jordan Smith"), ("amartinez", "Ana Martinez"), ("kchen", "Kevin Chen"), ("lpatel", "Leela Patel"),
    ("mobrien", "Maeve O'Brien"), ("dnguyen", "David Nguyen"), ("sjohnson", "Sam Johnson"), ("rgarcia", "Rosa Garcia"),
    ("tkim", "Taylor Kim"), ("bwilliams", "Brooke Williams"), ("ehughes", "Ethan Hughes"), ("pthomas", "Priya Thomas"),
]


def run():
    Base.metadata.create_all(engine)
    bootstrap()
    rnd = random.Random(7)
    with SessionLocal() as db:
        if db.query(m.User).count():
            print("Database already has users; skipping.")
            return
        authflow.default_policy(db)
        vpn = m.Policy(name="VPN – push preferred", description="Remote access VPN", auto_push=True, radius_mode="challenge", push_timeout=30)
        db.add(vpn)
        db.flush()
        db.add(m.Group(name="Remote workers", description="Full-time remote staff", policy_id=vpn.id))
        db.add_all([
            m.RadiusClient(name="fw-hq-vpn", address="10.10.0.1", secret_enc=encrypt("demo-secret-1"), nas_type="paloalto", description="HQ GlobalProtect", policy_id=vpn.id),
            m.RadiusClient(name="wifi-ctrl", address="10.20.0.0/24", secret_enc=encrypt("demo-secret-2"), nas_type="aruba", description="Corporate Wi-Fi"),
            m.RadiusClient(name="citrix-gw", address="10.30.5.12", secret_enc=encrypt("demo-secret-3"), nas_type="citrix", description="Citrix NetScaler Gateway"),
        ])
        for i in range(12):
            db.add(m.Credential(type=m.CRED_HARDWARE, serial=f"OTPC{40031200 + i}", name="OTP card", status="active",
                                secret_enc=encrypt(pyotp.random_base32()), period=30, data={"model": "OTP c200"}))
        db.flush()
        types = [m.CRED_PUSH, m.CRED_TOTP, m.CRED_TOTP, m.CRED_SMS, m.CRED_HARDWARE, m.CRED_PUSH, m.CRED_TOTP]
        users = []
        for idx, (un, name) in enumerate(PEOPLE):
            u = m.User(username=un, display_name=name, email=f"{un}@example.com", phone=f"+1555010{idx:04d}", password_hash=hash_password("Demo!Pass123"))
            db.add(u)
            db.flush()
            users.append(u)
            if idx >= 10:
                continue  # not enrolled yet
            t = types[idx % len(types)]
            if t == m.CRED_HARDWARE:
                tok = db.query(m.Credential).filter(m.Credential.user_id.is_(None)).first()
                tok.user_id = u.id
            else:
                db.add(m.Credential(user_id=u.id, type=t, serial=serial("OMSW"), name={"push": "iPhone 16", "totp": "Authenticator app", "sms": "Mobile"}[t],
                                    status="active", secret_enc=encrypt(pyotp.random_base32()), phone=u.phone if t == m.CRED_SMS else "",
                                    data={"device_name": "iPhone"} if t == m.CRED_PUSH else {}))
            if idx % 3 == 0:
                db.add(m.Credential(user_id=u.id, type=m.CRED_BACKUP, serial=serial("OMBK"), name="Backup codes", status="active",
                                    data={"codes": [lookup_hash(str(rnd.randrange(10**8))) for _ in range(8)]}))
        users[4].locked = True
        users[4].failed_attempts = 5
        now = m.utcnow()
        clients = ["fw-hq-vpn", "wifi-ctrl", "citrix-gw"]
        for d in range(14):
            for _ in range(rnd.randint(25, 60)):
                u = rnd.choice(users[:10])
                ok = rnd.random() > 0.08
                db.add(m.AuditEvent(ts=now - timedelta(days=d, minutes=rnd.randint(0, 1400)), category="auth", action="radius_auth",
                                    result="success" if ok else "failure", actor_type="radius", actor="radius", username=u.username,
                                    method=rnd.choice(["push", "push", "totp", "totp", "sms", "hardware"]) if ok else "",
                                    source_ip=f"203.0.113.{rnd.randint(2, 250)}", client=rnd.choice(clients),
                                    detail="" if ok else rnd.choice(["invalid security code", "invalid first factor", "push denied or timed out"])))
        db.add(m.AuditEvent(ts=now - timedelta(hours=3), category="helpdesk", action="temp_code_issued", actor_type="staff", actor="admin",
                            username="kchen", detail="8h, 1 use(s): forgot phone, ticket #4471"))
        db.commit()
        print("Demo data created. Users' password: Demo!Pass123")


if __name__ == "__main__":
    run()
