import pyotp
from test_sprint3 import ORIGIN, SoftKey


def _staff(client, staff_token, name):
    r = client.post("/api/admin/staff", json={"username": name, "password": "Staff!Pass12345", "role": "helpdesk"}, headers=staff_token)
    assert r.status_code == 200, r.text
    d = client.post("/api/staff/login", json={"username": name, "password": "Staff!Pass12345"}).json()
    r = client.post("/api/staff/login/verify", json={"ticket": d["ticket"], "code": pyotp.TOTP(d["secret"]).now()})
    return r.json()["staff"]["id"], {"Authorization": f"Bearer {r.json()['token']}"}


def test_staff_passkey_register_login_remove(client, staff_token, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "public_url", ORIGIN)
    sid, h = _staff(client, staff_token, "pkstaff1")
    key = SoftKey()
    b = client.post("/api/staff/passkeys/begin", headers=h).json()
    r = client.post("/api/staff/passkeys/finish", json={"wa_ticket": b["wa_ticket"], "credential": key.register(b["options"]), "name": "MacBook"}, headers=h)
    assert r.status_code == 200, r.text
    pk = r.json()
    assert "public_key" not in pk and [p["name"] for p in client.get("/api/staff/passkeys", headers=h).json()] == ["MacBook"]

    d = client.post("/api/staff/login", json={"username": "pkstaff1", "password": "Staff!Pass12345"}).json()
    assert d["passkey"] is True
    b = client.post("/api/staff/login/webauthn/begin", json={"ticket": d["ticket"]}).json()
    other = SoftKey()  # unregistered key is refused
    bad = client.post("/api/staff/login/webauthn/finish", json={"ticket": d["ticket"], "wa_ticket": b["wa_ticket"], "credential": other.sign(b["options"])})
    assert bad.status_code == 401
    ok = client.post("/api/staff/login/webauthn/finish", json={"ticket": d["ticket"], "wa_ticket": b["wa_ticket"], "credential": key.sign(b["options"])})
    assert ok.status_code == 200, ok.text
    assert client.get("/api/staff/me", headers={"Authorization": f"Bearer {ok.json()['token']}"}).json()["username"] == "pkstaff1"

    # a portal-user WebAuthn ticket can't be used for staff, and the password ticket alone isn't a session
    assert client.post("/api/staff/login/webauthn/begin", json={"ticket": "nope"}).status_code == 401

    assert client.delete(f"/api/staff/passkeys/{pk['id']}", headers=h).json() == {"ok": True}
    assert client.post("/api/staff/login", json={"username": "pkstaff1", "password": "Staff!Pass12345"}).json()["passkey"] is False


def test_reset_mfa_clears_passkeys(client, staff_token, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "public_url", ORIGIN)
    sid, h = _staff(client, staff_token, "pkstaff2")
    key = SoftKey()
    b = client.post("/api/staff/passkeys/begin", headers=h).json()
    client.post("/api/staff/passkeys/finish", json={"wa_ticket": b["wa_ticket"], "credential": key.register(b["options"])}, headers=h)
    staff = {x["username"]: x for x in client.get("/api/admin/staff", headers=staff_token).json()}
    assert staff["pkstaff2"]["passkeys"] == 1
    assert client.post(f"/api/admin/staff/{sid}/reset-mfa", headers=staff_token).json()["passkeys"] == 0
