import base64
import hashlib
import json
import os
import struct
import time

import cbor2
from conftest import enroll_totp, portal_login
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from app import models as m
from app.db import SessionLocal
from app.services import directory

ORIGIN, RP_ID = "http://localhost:8080", "localhost"


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


class SoftKey:
    """Minimal software WebAuthn authenticator (packed 'none' attestation, ES256)."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cid = os.urandom(16)
        self.count = 0

    def _client_data(self, typ, challenge):
        return json.dumps({"type": typ, "challenge": challenge, "origin": ORIGIN, "crossOrigin": False}).encode()

    def register(self, options):
        n = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        auth = hashlib.sha256(RP_ID.encode()).digest() + bytes([0x45]) + struct.pack(">I", 0) + bytes(16) + struct.pack(">H", 16) + self.cid + cose
        cd = self._client_data("webauthn.create", options["challenge"])
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth})
        return {"id": b64u(self.cid), "rawId": b64u(self.cid), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "attestationObject": b64u(att), "transports": ["internal"]}}

    def sign(self, options):
        self.count += 1
        auth = hashlib.sha256(RP_ID.encode()).digest() + bytes([0x05]) + struct.pack(">I", self.count)
        cd = self._client_data("webauthn.get", options["challenge"])
        sig = self.key.sign(auth + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64u(self.cid), "rawId": b64u(self.cid), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "authenticatorData": b64u(auth), "signature": b64u(sig), "userHandle": None}}


def test_passkey_register_and_login(client, make_user, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "public_url", ORIGIN)
    _, uname = make_user()
    h, _, _ = enroll_totp(client, uname)
    r = client.post("/api/portal/credentials", json={"type": "webauthn"}, headers=h).json()
    key = SoftKey()
    reg = client.post("/api/portal/credentials/webauthn/finish", json={"wa_ticket": r["wa_ticket"], "credential": key.register(r["options"]), "name": "YubiKey"}, headers=h)
    assert reg.status_code == 200, reg.text
    d = portal_login(client, uname)
    assert "webauthn" in d["methods"]
    b = client.post("/api/portal/login/webauthn/begin", json={"ticket": d["ticket"]}).json()
    ok = client.post("/api/portal/login/webauthn/finish", json={"ticket": d["ticket"], "wa_ticket": b["wa_ticket"], "credential": key.sign(b["options"])})
    assert ok.status_code == 200 and ok.json()["token"], ok.text
    # replaying the same assertion fails (challenge/sign count)
    bad = client.post("/api/portal/login/webauthn/finish", json={"ticket": d["ticket"], "wa_ticket": b["wa_ticket"], "credential": key.sign({"challenge": b64u(b"wrong")})})
    assert bad.status_code == 401


def test_passkey_only_user_cannot_use_radius(client, make_user, monkeypatch):
    from conftest import RADIUS

    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "public_url", ORIGIN)
    _, uname = make_user()
    h = {"Authorization": f"Bearer {portal_login(client, uname)['token']}"}
    r = client.post("/api/portal/credentials", json={"type": "webauthn"}, headers=h).json()
    client.post("/api/portal/credentials/webauthn/finish", json={"wa_ticket": r["wa_ticket"], "credential": SoftKey().register(r["options"])}, headers=h)
    body = {"User-Name": {"value": [uname]}, "User-Password": {"value": ["Passw0rd!"]}}
    res = client.post("/api/radius/authenticate", json=body, headers=RADIUS).json()
    assert res["control:Response-Packet-Type"] == "Access-Reject" and "No sign-in method" in res["reply:Reply-Message"]


def test_remember_device(client, staff_token, make_user):
    p = client.post("/api/admin/policies", json={"name": f"rem{time.time()}", "remember_device_days": 30}, headers=staff_token).json()
    uid, uname = make_user()
    client.patch(f"/api/admin/users/{uid}", json={"policy_id": p["id"]}, headers=staff_token)
    _, totp, _ = enroll_totp(client, uname)
    d = portal_login(client, uname)
    assert d["mfa_required"] and d["can_remember"]
    s = client.post("/api/portal/login/verify", json={"ticket": d["ticket"], "code": totp.at(time.time() + 30), "remember": True}).json()
    tok = s["device_token"]
    r = client.post("/api/portal/login", json={"username": uname, "password": "Passw0rd!", "device_token": tok}).json()
    assert not r["mfa_required"] and r["token"]
    # another user's token doesn't work
    _, other = make_user()
    enroll_totp(client, other)
    assert client.post("/api/portal/login", json={"username": other, "password": "Passw0rd!", "device_token": tok}).json()["mfa_required"]
    # help desk revokes remembered devices
    time.sleep(1.1)
    client.post(f"/api/helpdesk/users/{uid}/forget-devices", headers=staff_token)
    assert client.post("/api/portal/login", json={"username": uname, "password": "Passw0rd!", "device_token": tok}).json()["mfa_required"]


def test_upstream_radius_first_factor(client, monkeypatch):
    calls = []

    def fake(d, u, p):
        calls.append((d.name, u))
        return {"dn": "", "username": u, "email": "", "phone": "", "display_name": "", "groups": [], "nested_groups": [], "disabled": False} if p == "npsPass1" else None

    from app.services import upstream_radius

    monkeypatch.setattr(upstream_radius, "authenticate", fake)
    with SessionLocal() as db:
        from app.security import encrypt

        db.add(m.Directory(name=f"nps{time.time()}", kind="radius", url="10.0.0.9:1812", bind_password_enc=encrypt("s3cret"), base_dn="", priority=1))
        db.commit()
    assert client.post("/api/portal/login", json={"username": "npsuser", "password": "wrong"}).status_code == 401
    r = client.post("/api/portal/login", json={"username": "npsuser", "password": "npsPass1"})
    assert r.status_code == 200, r.text
    with SessionLocal() as db:
        u = db.query(m.User).filter_by(username="npsuser").one()
        assert u.source == "directory"
        assert directory.sync(db, db.get(m.Directory, u.directory_id))["ok"] is False
    assert calls
    with SessionLocal() as db:
        for d in db.query(m.Directory).filter_by(kind="radius"):
            d.enabled = False
        db.commit()


def test_enrollment_qr_codes(client, staff_token, make_user):
    r = client.get("/api/admin/portal-qr", headers=staff_token).json()
    assert r["qr"].startswith("data:image/svg+xml") and r["url"].endswith("/")
    uid, _ = make_user()
    inv = client.post(f"/api/helpdesk/users/{uid}/invite", headers=staff_token).json()
    assert inv["qr"].startswith("data:image/svg+xml") and "/enroll#" in inv["url"]
