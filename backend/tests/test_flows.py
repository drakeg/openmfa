import base64
import io
import threading
import time

import pyotp
from conftest import RADIUS, enroll_totp, portal_login
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from app.services import providers


def rad(client, **attrs):
    body = {k.replace("_", "-"): {"type": "string", "value": [v]} for k, v in attrs.items()}
    r = client.post("/api/radius/authenticate", json=body, headers=RADIUS)
    assert r.status_code == 200, r.text
    return r.json()


def is_accept(r):
    return r.get("control:Response-Packet-Type") == "Access-Accept"


def next_code(totp):
    return totp.at(time.time() + 30)


def test_health_and_branding(client):
    assert client.get("/api/health").json()["status"] == "ok"
    assert "org_name" in client.get("/api/public/branding").json()


def test_radius_requires_key(client):
    assert client.post("/api/radius/authenticate", json={}).status_code == 401


def test_radius_challenge_and_append(client, make_user):
    _, uname = make_user()
    h, totp, _ = enroll_totp(client, uname)
    # wrong password
    r = rad(client, User_Name=uname, User_Password="nope")
    assert r["control:Response-Packet-Type"] == "Access-Reject"
    # challenge flow
    r = rad(client, User_Name=uname, User_Password="Passw0rd!")
    assert r["control:Response-Packet-Type"] == "Access-Challenge"
    assert "security code" in r["reply:Reply-Message"]
    state = r["reply:State"]
    r = rad(client, User_Name=uname, User_Password="000000", State=state)
    assert r["control:Response-Packet-Type"] == "Access-Challenge"  # retry allowed
    r = rad(client, User_Name=uname, User_Password=next_code(totp), State=state)
    assert is_accept(r), r
    # appended mode: password+code, code for step+? must be new (replay protection)
    code = totp.at(time.time() + 30)
    r = rad(client, User_Name=uname, User_Password="Passw0rd!" + code)
    assert r["control:Response-Packet-Type"] == "Access-Reject"  # replayed step
    time.sleep(0)


def test_lockout_and_helpdesk_unlock(client, make_user, staff_token):
    uid, uname = make_user()
    enroll_totp(client, uname)
    for _ in range(5):
        rad(client, User_Name=uname, User_Password="bad")
    r = rad(client, User_Name=uname, User_Password="Passw0rd!")
    assert r["reply:Reply-Message"].startswith("Account locked")
    d = client.get(f"/api/helpdesk/users/{uid}", headers=staff_token).json()
    assert d["user"]["locked"]
    assert client.post(f"/api/helpdesk/users/{uid}/unlock", headers=staff_token).status_code == 200
    r = rad(client, User_Name=uname, User_Password="Passw0rd!")
    assert r["control:Response-Packet-Type"] == "Access-Challenge"


def test_temp_code(client, make_user, staff_token):
    uid, uname = make_user()
    enroll_totp(client, uname)
    r = client.post(f"/api/helpdesk/users/{uid}/temp-code", json={"hours": 4, "uses": 1, "reason": "left phone at home"}, headers=staff_token)
    code = r.json()["code"]
    st = rad(client, User_Name=uname, User_Password="Passw0rd!")["reply:State"]
    assert is_accept(rad(client, User_Name=uname, User_Password=code, State=st))
    st = rad(client, User_Name=uname, User_Password="Passw0rd!")["reply:State"]
    assert not is_accept(rad(client, User_Name=uname, User_Password=code, State=st))  # single use


def test_sms_via_challenge(client, make_user):
    _, uname = make_user()
    data = portal_login(client, uname)
    h = {"Authorization": f"Bearer {data['token']}"}
    r = client.post("/api/portal/credentials", json={"type": "sms", "phone": "+1 555 222 3333"}, headers=h)
    cid = r.json()["credential"]["id"]
    code = providers.OUTBOX[-1]["body"].split()[-1]
    assert client.post(f"/api/portal/credentials/{cid}/confirm", json={"code": code}, headers=h).status_code == 200
    st = rad(client, User_Name=uname, User_Password="Passw0rd!")
    assert "2 for a text message" in st["reply:Reply-Message"]
    r = rad(client, User_Name=uname, User_Password="2", State=st["reply:State"])
    assert r["control:Response-Packet-Type"] == "Access-Challenge"
    code = providers.OUTBOX[-1]["body"].split()[-1]
    assert is_accept(rad(client, User_Name=uname, User_Password=code, State=r["reply:State"]))


def _sign(key, msg: str) -> str:
    der = key.sign(msg.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


def test_push_pairing_and_radius_push(client, make_user):
    _, uname = make_user()
    h, _, _ = enroll_totp(client, uname)
    # second login requires MFA now; just reuse enroll session token
    r = client.post("/api/portal/credentials", json={"type": "push", "name": "iPhone"}, headers=h)
    token = r.json()["pair_token"]
    key = ec.generate_private_key(ec.SECP256R1())
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    r = client.post("/api/device/pair", json={"token": token, "public_key": pub, "device_name": "Test phone"})
    assert r.status_code == 200, r.text
    cid = r.json()["credential_id"]
    # bad signature rejected
    ts = int(time.time())
    assert client.post("/api/device/pending", json={"credential_id": cid, "ts": ts, "signature": base64.b64encode(b"x" * 64).decode()}).status_code == 401

    def approver():
        for _ in range(40):
            ts = int(time.time())
            p = client.post("/api/device/pending", json={"credential_id": cid, "ts": ts, "signature": _sign(key, f"pending|{cid}|{ts}")}).json()
            if p["requests"]:
                pid = p["requests"][0]["id"]
                ts = int(time.time())
                client.post("/api/device/respond", json={"credential_id": cid, "ts": ts, "push_id": pid, "decision": "approve",
                                                         "signature": _sign(key, f"{pid}|approve|{ts}")})
                return
            time.sleep(0.25)

    st = rad(client, User_Name=uname, User_Password="Passw0rd!")
    assert "1 for a push" in st["reply:Reply-Message"]
    t = threading.Thread(target=approver)
    t.start()
    r = rad(client, User_Name=uname, User_Password="1", State=st["reply:State"])
    t.join()
    assert is_accept(r), r


def test_backup_codes_and_portal_mfa_login(client, make_user):
    _, uname = make_user()
    h, totp, _ = enroll_totp(client, uname)
    codes = client.post("/api/portal/credentials", json={"type": "backup_codes"}, headers=h).json()["codes"]
    assert len(codes) == 10
    data = portal_login(client, uname)
    assert data["mfa_required"]
    r = client.post("/api/portal/login/verify", json={"ticket": data["ticket"], "code": codes[0]})
    assert r.status_code == 200
    me = client.get("/api/portal/me", headers={"Authorization": f"Bearer {r.json()['token']}"}).json()
    bk = [c for c in me["credentials"] if c["type"] == "backup_codes"][0]
    assert bk["remaining"] == 9


def test_hardware_import_assign_resync(client, make_user, staff_token):
    secret_hex = "3132333435363738393031323334353637383930"  # RFC 4226 test seed
    csv = f"serial,secret,format,type,digits\nHWTEST0001,{secret_hex},hex,hotp,6\n"
    r = client.post("/api/admin/tokens/import", files={"file": ("t.csv", io.BytesIO(csv.encode()), "text/csv")}, headers=staff_token)
    assert r.json()["created"] == 1, r.text
    uid, uname = make_user()
    hotp = pyotp.HOTP(base64.b32encode(bytes.fromhex(secret_hex)).decode())
    assert hotp.at(0) == "755224"
    r = client.post(f"/api/helpdesk/users/{uid}/hardware", json={"serial": "HWTEST0001", "code": hotp.at(0)}, headers=staff_token)
    assert r.status_code == 200, r.text
    cred_id = r.json()["id"]
    # token drifted far ahead -> resync with codes 50,51
    r = client.post(f"/api/helpdesk/credentials/{cred_id}/resync", json={"code1": hotp.at(50), "code2": hotp.at(51)}, headers=staff_token)
    assert r.status_code == 200, r.text
    assert is_accept(rad(client, User_Name=uname, User_Password="Passw0rd!" + hotp.at(52)))


def test_admin_crud_and_clients_conf(client, staff_token):
    r = client.post("/api/admin/radius-clients", json={"name": "vpn-fw1", "address": "10.0.0.1", "secret": "s3cr3t\"x", "nas_type": "other"}, headers=staff_token)
    assert r.status_code == 200, r.text
    assert r.json()["secret"] == "********"
    assert client.post("/api/admin/radius-clients", json={"name": "bad", "address": "nope", "secret": "x"}, headers=staff_token).status_code == 400
    conf = client.get("/api/radius/clients.conf", headers=RADIUS).text
    assert "client vpn-fw1" in conf and 'secret = "s3cr3t\\"x"' in conf
    r = client.post("/api/admin/policies", json={"name": "VPN push", "auto_push": True, "radius_mode": "challenge"}, headers=staff_token)
    assert r.status_code == 200
    d = client.get("/api/admin/dashboard", headers=staff_token).json()
    assert d["users"] >= 1
    assert client.get("/api/admin/audit?q=radius", headers=staff_token).json()["total"] >= 1
    assert client.get("/api/admin/audit/export.csv", headers=staff_token).status_code == 200


def test_otp_only_policy(client, make_user, staff_token):
    p = client.post("/api/admin/policies", json={"name": "OTP only", "first_factor": "none"}, headers=staff_token).json()
    uid, uname = make_user()
    _, totp, _ = enroll_totp(client, uname)
    client.patch(f"/api/admin/users/{uid}", json={"policy_id": p["id"]}, headers=staff_token)
    assert is_accept(rad(client, User_Name=uname, User_Password=next_code(totp)))


def test_role_enforcement(client, staff_token):
    r = client.post("/api/admin/staff", json={"username": "hd1", "password": "HelpDesk!Pass99", "role": "helpdesk"}, headers=staff_token)
    assert r.status_code == 200, r.text
    r = client.post("/api/staff/login", json={"username": "hd1", "password": "HelpDesk!Pass99"}).json()
    tok = client.post("/api/staff/login/verify", json={"ticket": r["ticket"], "code": pyotp.TOTP(r["secret"]).now()}).json()["token"]
    hh = {"Authorization": f"Bearer {tok}"}
    assert client.get("/api/helpdesk/users", headers=hh).status_code == 200
    assert client.get("/api/admin/dashboard", headers=hh).status_code == 403
