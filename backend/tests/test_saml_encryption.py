"""SAML encrypted assertions (sign, encrypt, sign the envelope) and its fail-closed behaviour."""
import base64
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLVerifier
from sqlalchemy import func, select
from test_sprint4 import _full_token

from app import models as m
from app.db import SessionLocal
from app.services import saml as svc

NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
      "md": "urn:oasis:names:tc:SAML:2.0:metadata", "ds": "http://www.w3.org/2000/09/xmldsig#",
      "xenc": "http://www.w3.org/2001/04/xmlenc#", "xenc11": "http://www.w3.org/2009/xmlenc11#"}
ACS = "https://sp.example.com/saml/acs"
_n = [0]


def _rsa_cert(days_valid=365, bits=2048, not_before_days=-1):
    """(private key, cert PEM) with a validity window relative to now."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return key, _self_signed(key, days_valid, not_before_days)


def _self_signed(key, days_valid=365, not_before_days=-1) -> str:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test sp")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now + timedelta(days=not_before_days))
            .not_valid_after(now + timedelta(days=days_valid)).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _ec_cert() -> str:
    return _self_signed(ec.generate_private_key(ec.SECP256R1()))


def _decrypt(resp_xml: bytes | etree._Element, private_key) -> etree._Element:
    resp = etree.fromstring(resp_xml) if isinstance(resp_xml, bytes) else resp_xml
    ed = resp.find("saml:EncryptedAssertion/xenc:EncryptedData", NS)
    wrapped = base64.b64decode(ed.find("ds:KeyInfo/xenc:EncryptedKey/xenc:CipherData/xenc:CipherValue", NS).text)
    key = private_key.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    blob = base64.b64decode(ed.find("xenc:CipherData/xenc:CipherValue", NS).text)
    return etree.fromstring(AESGCM(key).decrypt(blob[:12], blob[12:], None))


def _app(client, staff_token, expect=200, **kw):
    _n[0] += 1
    body = {"name": f"Enc{_n[0]}", "entity_id": f"https://enc.example.com/{_n[0]}", "acs_url": ACS, "nameid_format": "username", **kw}
    r = client.post("/api/admin/saml/apps", json=body, headers=staff_token)
    assert r.status_code == expect, r.text
    return r.json()


def _idp_cert(client) -> str:
    md = etree.fromstring(client.get("/api/saml/metadata").content)
    return md.find(".//ds:X509Certificate", NS).text


def _signin(client, app, h):
    r = client.get(f"/api/saml/idp/{app['id']}", follow_redirects=False)
    req = parse_qs(urlparse(r.headers["location"]).query)["saml"][0]
    return client.post("/api/saml/complete", json={"req": req}, headers=h)


def _count_sessions() -> int:
    with SessionLocal() as db:
        return db.scalar(select(func.count(m.SamlSession.id)))


def test_encrypted_assertion_roundtrip_and_signature(client, staff_token, make_user):
    key, cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True)
    assert app["encrypt_assertions"] is True
    username, h = _full_token(client, make_user)
    out = _signin(client, app, h)
    assert out.status_code == 200, out.text
    raw = base64.b64decode(out.json()["saml_response"])
    resp = etree.fromstring(raw)
    assert len(resp.findall("saml:EncryptedAssertion", NS)) == 1
    assert resp.find("saml:Assertion", NS) is None
    asr = _decrypt(resp, key)
    assert asr.tag == f"{{{NS['saml']}}}Assertion"
    verified = XMLVerifier().verify(asr, x509_cert=_idp_cert(client)).signed_xml
    assert verified.find(".//saml:NameID", NS).text == username
    assert verified.find(".//saml:Audience", NS).text == app["entity_id"]
    assert verified.find(".//saml:SubjectConfirmationData", NS).get("Recipient") == ACS
    names = {a.get("Name") for a in verified.iterfind(".//saml:Attribute", NS)}
    assert {"username", "email", "name"} <= names


def test_response_signature_covers_encrypted_assertion(client, staff_token, make_user):
    key, cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True, sign_response=True)
    _, h = _full_token(client, make_user)
    resp = etree.fromstring(base64.b64decode(_signin(client, app, h).json()["saml_response"]))
    XMLVerifier().verify(resp, x509_cert=_idp_cert(client))
    ed = resp.find("saml:EncryptedAssertion/xenc:EncryptedData", NS)
    assert ed.get("Type") == svc.ENC_ELEMENT
    assert ed.find("xenc:EncryptionMethod", NS).get("Algorithm") == svc.ENC_DATA_ALG
    ek = ed.find("ds:KeyInfo/xenc:EncryptedKey", NS)
    assert ek.find("xenc:EncryptionMethod", NS).get("Algorithm") == svc.ENC_KEY_ALG
    assert ek.find("xenc:EncryptionMethod/ds:DigestMethod", NS).get("Algorithm") == svc.ENC_DIGEST_ALG
    assert ek.find("xenc:EncryptionMethod/xenc11:MGF", NS).get("Algorithm") == svc.ENC_MGF_ALG
    # tampering with the ciphertext breaks the envelope signature
    ed.find("xenc:CipherData/xenc:CipherValue", NS).text = base64.b64encode(b"x" * 64).decode()
    with pytest.raises(Exception):  # noqa: B017
        XMLVerifier().verify(resp, x509_cert=_idp_cert(client))
    # the signed Assertion still verifies on its own when the Response is not signed
    app2 = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True, sign_response=False)
    resp2 = etree.fromstring(base64.b64decode(_signin(client, app2, h).json()["saml_response"]))
    assert resp2.find("ds:Signature", NS) is None
    XMLVerifier().verify(_decrypt(resp2, key), x509_cert=_idp_cert(client))


def test_no_plaintext_leak(client, staff_token, make_user):
    key, cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True)
    username, h = _full_token(client, make_user)
    raw = base64.b64decode(_signin(client, app, h).json()["saml_response"])
    for needle in (username.encode(), b"u@example.com", app["entity_id"].encode(), b"AttributeStatement", b"NameID"):
        assert needle not in raw
    assert b"EncryptedAssertion" in raw


def test_fresh_key_and_iv_per_response(client, staff_token, make_user):
    key, cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True)
    _, h = _full_token(client, make_user)
    vals = []
    for _ in range(2):
        resp = etree.fromstring(base64.b64decode(_signin(client, app, h).json()["saml_response"]))
        ed = resp.find("saml:EncryptedAssertion/xenc:EncryptedData", NS)
        vals.append((ed.find("ds:KeyInfo/xenc:EncryptedKey/xenc:CipherData/xenc:CipherValue", NS).text,
                     ed.find("xenc:CipherData/xenc:CipherValue", NS).text))
    assert vals[0][0] != vals[1][0] and vals[0][1] != vals[1][1]
    assert base64.b64decode(vals[0][1])[:12] != base64.b64decode(vals[1][1])[:12]


def test_separate_encryption_cert_preferred(client, staff_token, make_user):
    sign_key, sign_cert = _rsa_cert()
    enc_key, enc_cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=sign_cert, sp_encryption_cert=enc_cert, encrypt_assertions=True)
    assert app["sp_encryption_cert_fingerprint"] and app["sp_encryption_cert_expires"]
    _, h = _full_token(client, make_user)
    resp = etree.fromstring(base64.b64decode(_signin(client, app, h).json()["saml_response"]))
    assert _decrypt(resp, enc_key) is not None
    with pytest.raises(ValueError):
        _decrypt(resp, sign_key)


def test_ec_signing_cert_with_rsa_encryption_cert(client, staff_token, make_user):
    enc_key, enc_cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=_ec_cert(), sp_encryption_cert=enc_cert, encrypt_assertions=True)
    _, h = _full_token(client, make_user)
    resp = etree.fromstring(base64.b64decode(_signin(client, app, h).json()["saml_response"]))
    assert _decrypt(resp, enc_key) is not None


def test_save_rejects_missing_cert(client, staff_token):
    r = client.post("/api/admin/saml/apps", json={"name": "N", "entity_id": "https://enc.example.com/none", "acs_url": ACS,
                                                  "encrypt_assertions": True}, headers=staff_token)
    assert r.status_code == 400
    assert r.json()["detail"] == "Add the app's encryption certificate (or its signing certificate) to encrypt assertions."
    # removing the certificate later while encryption stays on is refused too
    _, cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True)
    body = {"name": app["name"], "entity_id": app["entity_id"], "acs_url": ACS, "sp_cert": "", "encrypt_assertions": True}
    assert client.put(f"/api/admin/saml/apps/{app['id']}", json=body, headers=staff_token).status_code == 400


def test_save_rejects_ec_only(client, staff_token):
    r = client.post("/api/admin/saml/apps", json={"name": "N", "entity_id": "https://enc.example.com/ec", "acs_url": ACS,
                                                  "sp_cert": _ec_cert(), "encrypt_assertions": True}, headers=staff_token)
    assert r.status_code == 400
    assert r.json()["detail"] == "Encrypted assertions need an RSA certificate (2048 bits or more)."
    # an EC certificate is also refused as the dedicated encryption certificate
    r = client.post("/api/admin/saml/apps", json={"name": "N", "entity_id": "https://enc.example.com/ec2", "acs_url": ACS,
                                                  "sp_encryption_cert": _ec_cert()}, headers=staff_token)
    assert r.status_code == 400


def test_save_rejects_small_rsa(client, staff_token):
    _, small = _rsa_cert(bits=1024)
    r = client.post("/api/admin/saml/apps", json={"name": "N", "entity_id": "https://enc.example.com/small", "acs_url": ACS,
                                                  "sp_encryption_cert": small}, headers=staff_token)
    assert r.status_code == 400
    assert "at least 2048 bits" in r.json()["detail"]


def test_save_rejects_expired_and_not_yet_valid(client, staff_token):
    _, expired = _rsa_cert(days_valid=-10, not_before_days=-400)
    r = client.post("/api/admin/saml/apps", json={"name": "N", "entity_id": "https://enc.example.com/exp", "acs_url": ACS,
                                                  "sp_encryption_cert": expired}, headers=staff_token)
    assert r.status_code == 400 and r.json()["detail"].startswith("The encryption certificate expired on ")
    _, future = _rsa_cert(days_valid=400, not_before_days=30)
    r = client.post("/api/admin/saml/apps", json={"name": "N", "entity_id": "https://enc.example.com/fut", "acs_url": ACS,
                                                  "sp_encryption_cert": future}, headers=staff_token)
    assert r.status_code == 400 and r.json()["detail"].startswith("The encryption certificate is not valid until ")
    r = client.post("/api/admin/saml/apps", json={"name": "N", "entity_id": "https://enc.example.com/junk", "acs_url": ACS,
                                                  "sp_encryption_cert": "x" * 30_000}, headers=staff_token)
    assert r.status_code == 400 and r.json()["detail"] == "The encryption certificate could not be read."


def _break_cert(app_id: int, pem: str) -> None:
    with SessionLocal() as db:
        a = db.get(m.SamlApp, app_id)
        a.sp_encryption_cert = pem
        db.commit()


def _failures() -> list[str]:
    with SessionLocal() as db:
        return [e.detail for e in db.scalars(select(m.AuditEvent).where(m.AuditEvent.action == "sso_login", m.AuditEvent.result == "failure"))]


def test_signin_fails_closed_when_cert_expired_later(client, staff_token, make_user):
    _, cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True)
    _, h = _full_token(client, make_user)
    _, expired = _rsa_cert(days_valid=-10, not_before_days=-400)
    _break_cert(app["id"], expired)
    before = _count_sessions()
    out = _signin(client, app, h)
    assert out.status_code == 400
    assert out.json()["detail"] == (f"{app['name']} is set up to receive encrypted sign-ins, but its encryption certificate is "
                                    "missing or not valid. Contact your administrator.")
    assert "saml_response" not in out.text
    assert _count_sessions() == before
    assert any(d.startswith("assertion encryption: ") for d in _failures())
    with SessionLocal() as db:
        assert db.get(m.SamlApp, app["id"]).last_used_at is None


def test_signin_fails_closed_on_garbage_cert_in_db(client, staff_token, make_user):
    _, cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True)
    _, h = _full_token(client, make_user)
    _break_cert(app["id"], "-----BEGIN CERTIFICATE-----\nnot a cert\n-----END CERTIFICATE-----")
    try:
        before = _count_sessions()
        out = _signin(client, app, h)
        assert out.status_code == 400 and "saml_response" not in out.text
        assert _count_sessions() == before
    finally:
        # The shared test DB must not keep a corrupt cert (admin list would 500 on it; see tests.md finding).
        _break_cert(app["id"], "")


def test_admin_list_survives_corrupt_stored_cert(client, staff_token):
    _, cert = _rsa_cert()
    bad = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True)
    good = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True)
    _break_cert(bad["id"], "-----BEGIN CERTIFICATE-----\nnot a cert\n-----END CERTIFICATE-----")
    try:
        r = client.get("/api/admin/saml/apps", headers=staff_token)
        assert r.status_code == 200
        apps = {a["id"]: a for a in r.json()["apps"]}
        assert apps[bad["id"]]["sp_encryption_cert_invalid"] is True
        assert apps[bad["id"]]["sp_encryption_cert_fingerprint"] == ""
        assert apps[good["id"]]["sp_encryption_cert_invalid"] is False
    finally:
        _break_cert(bad["id"], "")


def test_metadata_import_encryption_keydescriptor(client, staff_token):
    _, sign_cert = _rsa_cert()
    _, enc_cert = _rsa_cert()
    body = lambda c: "".join(c.strip().splitlines()[1:-1])  # noqa: E731
    xml = (f'<md:EntityDescriptor xmlns:md="{NS["md"]}" xmlns:ds="{NS["ds"]}" entityID="https://enc.example.com/md">'
           f'<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
           f'<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{body(sign_cert)}</ds:X509Certificate>'
           f'</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
           f'<md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{body(enc_cert)}</ds:X509Certificate>'
           f'</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
           f'<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{ACS}" index="0"/>'
           f'</md:SPSSODescriptor></md:EntityDescriptor>')
    r = client.post("/api/admin/saml/parse-metadata", json={"xml": xml}, headers=staff_token)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["sp_cert"].strip() == sign_cert.strip() or "BEGIN CERTIFICATE" in out["sp_cert"]
    assert "BEGIN CERTIFICATE" in out["sp_encryption_cert"] and out["sp_encryption_cert"] != out["sp_cert"]
    assert "encrypt_assertions" not in out


def test_idp_initiated_encrypted(client, staff_token, make_user):
    key, cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=cert, encrypt_assertions=True)
    _, h = _full_token(client, make_user)
    out = _signin(client, app, h).json()
    assert out["acs"] == ACS
    resp = etree.fromstring(base64.b64decode(out["saml_response"]))
    assert resp.get("InResponseTo") is None
    assert _decrypt(resp, key).find(".//saml:SubjectConfirmationData", NS).get("InResponseTo") is None


def test_unencrypted_app_unchanged(client, staff_token, make_user):
    _, cert = _rsa_cert()
    app = _app(client, staff_token, sp_cert=cert, sp_encryption_cert=cert)  # stored but not switched on
    assert app["encrypt_assertions"] is False and app["sp_encryption_cert"]
    _, h = _full_token(client, make_user)
    resp = etree.fromstring(base64.b64decode(_signin(client, app, h).json()["saml_response"]))
    assert resp.find("saml:Assertion", NS) is not None and resp.find("saml:EncryptedAssertion", NS) is None
    XMLVerifier().verify(resp.find("saml:Assertion", NS), x509_cert=_idp_cert(client))


def test_load_encryption_cert_accepts_bare_base64():
    _, pem = _rsa_cert()
    bare = "".join(pem.strip().splitlines()[1:-1])
    assert svc.load_encryption_cert(bare).startswith("-----BEGIN CERTIFICATE-----")
    with pytest.raises(svc.SamlError):
        svc.load_encryption_cert("")


@pytest.mark.parametrize("make,msg", [
    (lambda: "", "Add the app's encryption certificate (or its signing certificate) to encrypt assertions."),
    (lambda: "not a certificate", "The encryption certificate could not be read."),
    (lambda: "A" * 100000, "The encryption certificate could not be read."),
    (_ec_cert, "Encrypted assertions need an RSA certificate (2048 bits or more)."),
    (lambda: _rsa_cert(bits=1024)[1], "The encryption certificate's RSA key must be at least 2048 bits."),
    (lambda: _rsa_cert(days_valid=-2, not_before_days=-30)[1], "The encryption certificate expired on "),
    (lambda: _rsa_cert(days_valid=60, not_before_days=30)[1], "The encryption certificate is not valid until "),
])
def test_load_encryption_cert_messages(make, msg):
    with pytest.raises(svc.SamlError) as e:
        svc.load_encryption_cert(make())
    assert str(e.value).startswith(msg)


def test_encryption_cert_prefers_dedicated_and_fails_on_empty():
    _, a = _rsa_cert()
    _, b = _rsa_cert()
    assert svc.encryption_cert(m.SamlApp(sp_cert=a, sp_encryption_cert=b)) == svc.load_encryption_cert(b)
    assert svc.encryption_cert(m.SamlApp(sp_cert=a, sp_encryption_cert="")) == svc.load_encryption_cert(a)
    with pytest.raises(svc.SamlError):
        svc.encryption_cert(m.SamlApp(sp_cert="", sp_encryption_cert=""))
