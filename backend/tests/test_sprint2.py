import base64
import hashlib
import hmac
import io
import os
import threading
import time

import pyotp
from conftest import RADIUS, enroll_totp, portal_login
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app import models as m
from app.db import SessionLocal
from app.services import scheduler


def rad(client, **attrs):
    body = {k.replace("_", "-"): {"type": "string", "value": [v]} for k, v in attrs.items()}
    r = client.post("/api/radius/authenticate", json=body, headers=RADIUS)
    assert r.status_code == 200, r.text
    return r.json()


def sign(key, msg):
    r, s = decode_dss_signature(key.sign(msg.encode(), ec.ECDSA(hashes.SHA256())))
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


def pair_device(client, h):
    token = client.post("/api/portal/credentials", json={"type": "push", "name": "Phone"}, headers=h).json()["pair_token"]
    key = ec.generate_private_key(ec.SECP256R1())
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    cid = client.post("/api/device/pair", json={"token": token, "public_key": pub, "device_name": "T"}).json()["credential_id"]
    return key, cid


def pending(client, key, cid):
    ts = int(time.time())
    return client.post("/api/device/pending", json={"credential_id": cid, "ts": ts, "signature": sign(key, f"pending|{cid}|{ts}")}).json()["requests"]


def respond(client, key, cid, pid, choice):
    ts = int(time.time())
    return client.post("/api/device/respond", json={"credential_id": cid, "ts": ts, "push_id": pid, "decision": "approve", "choice": choice,
                                                    "signature": sign(key, f"{pid}|approve|{choice}|{ts}")}).json()


def _policy_user(client, staff_token, make_user, **policy):
    p = client.post("/api/admin/policies", json={"name": f"p{time.time()}", **policy}, headers=staff_token).json()
    uid, uname = make_user()
    client.patch(f"/api/admin/users/{uid}", json={"policy_id": p["id"]}, headers=staff_token)
    return uid, uname


def test_radius_number_matching(client, staff_token, make_user):
    uid, uname = _policy_user(client, staff_token, make_user, push_number_match=True)
    h, _, _ = enroll_totp(client, uname)
    key, cid = pair_device(client, h)
    st = rad(client, User_Name=uname, User_Password="Passw0rd!")
    r = rad(client, User_Name=uname, User_Password="1", State=st["reply:State"])
    assert r["control:Response-Packet-Type"] == "Access-Challenge"
    number = int(r["reply:Reply-Message"].split("tap ")[1].split(",")[0])
    req = pending(client, key, cid)[0]
    assert number in req["choices"] and len(req["choices"]) == 3
    assert respond(client, key, cid, req["id"], number)["status"] == "approved"
    r2 = rad(client, User_Name=uname, User_Password="", State=r["reply:State"])
    assert r2["control:Response-Packet-Type"] == "Access-Accept"


def test_number_matching_wrong_choice_denies(client, staff_token, make_user):
    uid, uname = _policy_user(client, staff_token, make_user, push_number_match=True)
    h, _, _ = enroll_totp(client, uname)
    key, cid = pair_device(client, h)
    st = rad(client, User_Name=uname, User_Password="Passw0rd!")
    r = rad(client, User_Name=uname, User_Password="push", State=st["reply:State"])
    number = int(r["reply:Reply-Message"].split("tap ")[1].split(",")[0])
    req = pending(client, key, cid)[0]
    wrong = next(c for c in req["choices"] if c != number)
    res = respond(client, key, cid, req["id"], wrong)
    assert res["status"] == "denied" and res["wrong_number"]
    assert rad(client, User_Name=uname, User_Password="", State=r["reply:State"])["control:Response-Packet-Type"] == "Access-Reject"


def test_push_without_number_match_still_works_async(client, make_user):
    _, uname = make_user()
    h, _, _ = enroll_totp(client, uname)
    key, cid = pair_device(client, h)

    def approve():
        for _ in range(40):
            reqs = pending(client, key, cid)
            if reqs:
                ts = int(time.time())
                pid = reqs[0]["id"]
                client.post("/api/device/respond", json={"credential_id": cid, "ts": ts, "push_id": pid, "decision": "approve", "signature": sign(key, f"{pid}|approve|{ts}")})
                return
            time.sleep(0.2)

    st = rad(client, User_Name=uname, User_Password="Passw0rd!")
    t = threading.Thread(target=approve)
    t.start()
    r = rad(client, User_Name=uname, User_Password="1", State=st["reply:State"])
    t.join()
    assert r["control:Response-Packet-Type"] == "Access-Accept"


def test_group_reply_attributes(client, staff_token, make_user):
    g = client.post("/api/admin/groups", json={"name": f"vpn-admins-{time.time()}", "reply_attributes": {"Class": "vpn-admins", "Filter-Id": "full"}}, headers=staff_token)
    assert g.status_code == 200, g.text
    assert client.post("/api/admin/groups", json={"name": "bad", "reply_attributes": {"Auth Type!": "x"}}, headers=staff_token).status_code == 400
    uid, uname = make_user()
    client.patch(f"/api/admin/users/{uid}", json={"group_id": g.json()["id"]}, headers=staff_token)
    _, totp, _ = enroll_totp(client, uname)
    r = rad(client, User_Name=uname, User_Password="Passw0rd!" + totp.at(time.time() + 30))
    assert r["control:Response-Packet-Type"] == "Access-Accept"
    assert r["reply:Class"] == "vpn-admins" and r["reply:Filter-Id"] == "full"


def test_enroll_requires_invite(client, staff_token, make_user):
    uid, uname = _policy_user(client, staff_token, make_user, enroll_requires_invite=True)
    r = client.post("/api/portal/login", json={"username": uname, "password": "Passw0rd!"})
    assert r.status_code == 403 and "enrollment link" in r.json()["detail"]
    url = client.post(f"/api/helpdesk/users/{uid}/invite", headers=staff_token).json()["url"]
    assert client.get(f"/api/portal/invite/{url.split('#')[1]}").status_code == 200


def test_ip_rate_limit(client, make_user):
    _, uname = make_user()
    hdr = {"X-Forwarded-For": "198.51.100.77"}
    codes = [client.post("/api/portal/login", json={"username": f"nobody{i}", "password": "x"}, headers=hdr).status_code for i in range(22)]
    assert codes[0] == 401 and codes[-1] == 429
    # a different IP is unaffected
    assert client.post("/api/portal/login", json={"username": uname, "password": "Passw0rd!"}, headers={"X-Forwarded-For": "198.51.100.78"}).status_code == 200


def _pskc(encrypted: bool, psk: bytes, secret: bytes) -> bytes:
    if not encrypted:
        data = f"<pskc:Secret><pskc:PlainValue>{base64.b64encode(secret).decode()}</pskc:PlainValue></pskc:Secret>"
        mac = ""
    else:
        mac_key = os.urandom(20)

        def enc(b):
            iv = os.urandom(16)
            p = padding.PKCS7(128).padder()
            e = Cipher(algorithms.AES(psk), modes.CBC(iv)).encryptor()
            return iv + e.update(p.update(b) + p.finalize()) + e.finalize()

        ct = enc(secret)
        vmac = base64.b64encode(hmac.new(mac_key, ct, hashlib.sha1).digest()).decode()
        alg = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
        mac = (f'<pskc:MACMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1"><pskc:MACKey><xenc:EncryptionMethod Algorithm="{alg}"/>'
               f"<xenc:CipherData><xenc:CipherValue>{base64.b64encode(enc(mac_key)).decode()}</xenc:CipherValue></xenc:CipherData></pskc:MACKey></pskc:MACMethod>")
        data = (f'<pskc:Secret><pskc:EncryptedValue><xenc:EncryptionMethod Algorithm="{alg}"/><xenc:CipherData><xenc:CipherValue>'
                f"{base64.b64encode(ct).decode()}</xenc:CipherValue></xenc:CipherData></pskc:EncryptedValue><pskc:ValueMAC>{vmac}</pskc:ValueMAC></pskc:Secret>")
    serial = "PSKC" + ("E" if encrypted else "P") + str(int(time.time() * 1000) % 10**7)
    return f'''<?xml version="1.0"?>
<pskc:KeyContainer Version="1.0" xmlns:pskc="urn:ietf:params:xml:ns:keyprov:pskc" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
{mac}<pskc:KeyPackage><pskc:DeviceInfo><pskc:Manufacturer>Acme</pskc:Manufacturer><pskc:SerialNo>{serial}</pskc:SerialNo><pskc:Model>Fob</pskc:Model></pskc:DeviceInfo>
<pskc:Key Id="1" Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp"><pskc:AlgorithmParameters><pskc:ResponseFormat Encoding="DECIMAL" Length="6"/></pskc:AlgorithmParameters>
<pskc:Data>{data}<pskc:Counter><pskc:PlainValue>0</pskc:PlainValue></pskc:Counter></pskc:Data></pskc:Key></pskc:KeyPackage></pskc:KeyContainer>'''.encode(), serial


def test_pskc_import_plain_and_encrypted(client, staff_token, make_user):
    secret = bytes.fromhex("3132333435363738393031323334353637383930")
    psk = bytes.fromhex("12345678901234567890123456789012")
    for enc in (False, True):
        xml, serial = _pskc(enc, psk, secret)
        files = {"file": ("t.xml", io.BytesIO(xml), "text/xml")}
        if enc:
            bad = client.post("/api/admin/tokens/import", files={"file": ("t.xml", io.BytesIO(xml), "text/xml")}, data={"psk": "00" * 16}, headers=staff_token)
            assert bad.status_code == 400
        r = client.post("/api/admin/tokens/import", files=files, data={"psk": psk.hex() if enc else ""}, headers=staff_token)
        assert r.status_code == 200 and r.json()["created"] == 1, r.text
        uid, uname = make_user()
        hotp = pyotp.HOTP(base64.b32encode(secret).decode())
        r = client.post(f"/api/helpdesk/users/{uid}/hardware", json={"serial": serial, "code": hotp.at(0)}, headers=staff_token)
        assert r.status_code == 200, r.text


def test_device_subscribe_and_vapid(client, make_user):
    k = client.get("/api/device/vapid-public-key").json()["public_key"]
    assert len(base64.urlsafe_b64decode(k + "==")) == 65
    _, uname = make_user()
    h = {"Authorization": f"Bearer {portal_login(client, uname)['token']}"}
    key, cid = pair_device(client, h)
    ts = int(time.time())
    sub = {"endpoint": "https://push.example.com/abc", "keys": {"p256dh": "x", "auth": "y"}}
    r = client.post("/api/device/subscribe", json={"credential_id": cid, "ts": ts, "signature": sign(key, f"subscribe|{cid}|{ts}"), "subscription": sub})
    assert r.status_code == 200
    with SessionLocal() as db:
        assert db.get(m.Credential, cid).data["webpush"]["endpoint"] == sub["endpoint"]


def test_scheduler_cleanup(client):
    with SessionLocal() as db:
        u = db.query(m.User).first()
        db.add(m.RadiusState(id="old-state", user_id=u.id, expires_at=m.utcnow().replace(year=2020)))
        db.commit()
        res = scheduler.cleanup(db)
        db.commit()
        assert res["radius_states"] >= 1 and db.get(m.RadiusState, "old-state") is None


def test_forwarded_for_only_from_trusted_proxies(monkeypatch):
    from starlette.requests import Request

    from app.config import get_settings
    from app.deps import client_ip

    def req(peer, xff):
        return Request({"type": "http", "client": (peer, 1234), "headers": [(b"x-forwarded-for", xff.encode())]})

    monkeypatch.setattr(get_settings(), "trusted_proxies", "127.0.0.1,172.16.0.0/12")
    assert client_ip(req("203.0.113.9", "1.2.3.4")) == "203.0.113.9"  # untrusted peer can't spoof
    assert client_ip(req("172.18.0.5", "1.2.3.4")) == "1.2.3.4"  # via Caddy
    assert client_ip(req("172.18.0.5", "6.6.6.6, 1.2.3.4, 172.18.0.9")) == "1.2.3.4"  # spoofed left-most value ignored
