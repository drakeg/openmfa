"""SAML signed AuthnRequests and single logout."""
import base64
import html
import re
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, quote_plus, unquote_plus, urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLVerifier
from test_sprint4 import _full_token

from app import models as m
from app.db import SessionLocal
from app.services import saml as svc
from app.services import scheduler

NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
      "md": "urn:oasis:names:tc:SAML:2.0:metadata", "ds": "http://www.w3.org/2000/09/xmldsig#"}
RSA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
RSA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
EC256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
ACS = "https://sp.example.com/saml/acs"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"


def _make_cert(key):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test sp")])
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=365)).sign(key, hashes.SHA256()))


def _pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _key_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


SP_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SP_CERT = _pem(_make_cert(SP_KEY))
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_CERT = _pem(_make_cert(OTHER_KEY))
EC_KEY = ec.generate_private_key(ec.SECP256R1())
EC_CERT = _pem(_make_cert(EC_KEY))
_n = [0]


def _app(client, staff_token, **kw):
    _n[0] += 1
    body = {"name": f"SLO{_n[0]}", "entity_id": f"https://slo.example.com/{_n[0]}", "acs_url": ACS, "nameid_format": "username",
            "sp_cert": SP_CERT, "slo_url": f"https://sp.example.com/slo/{_n[0]}", **kw}
    r = client.post("/api/admin/saml/apps", json=body, headers=staff_token)
    assert r.status_code == 200, r.text
    return r.json()


def _authn(entity, rid="_a1", dest=""):
    d = f' Destination="{dest}"' if dest else ""
    return (f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{rid}" Version="2.0" '
            f'IssueInstant="2026-12-04T00:00:00Z" AssertionConsumerServiceURL="{ACS}"{d}>'
            f'<saml:Issuer>{entity}</saml:Issuer></samlp:AuthnRequest>').encode()


def _now_str(delta=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _logout_request(entity, name_id, indexes=(), rid="_lr1", dest=None, not_on_or_after=None, issued=None):
    noa = not_on_or_after or (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sis = "".join(f"<samlp:SessionIndex>{i}</samlp:SessionIndex>" for i in indexes)
    return (f'<samlp:LogoutRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{rid}" Version="2.0" '
            f'IssueInstant="{issued or _now_str()}" Destination="{dest or svc.slo_url()}" NotOnOrAfter="{noa}">'
            f'<saml:Issuer>{entity}</saml:Issuer><saml:NameID>{name_id}</saml:NameID>{sis}</samlp:LogoutRequest>').encode()


def _logout_response(entity, irt, status=SUCCESS, dest=None):
    return (f'<samlp:LogoutResponse xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="_lresp" Version="2.0" '
            f'IssueInstant="2026-12-04T00:00:00Z" Destination="{dest or svc.slo_url()}" InResponseTo="{irt}">'
            f'<saml:Issuer>{entity}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>'
            '</samlp:LogoutResponse>').encode()


def _deflate_b64(xml: bytes) -> str:
    c = zlib.compressobj(wbits=-15)
    return base64.b64encode(c.compress(xml) + c.flush()).decode()


def _sign_redirect(param, xml, key, relay="", alg=RSA256, lower=False, sign=True) -> str:
    q = f"{param}={quote_plus(_deflate_b64(xml))}"
    if relay:
        q += f"&RelayState={quote_plus(relay)}"
    q += f"&SigAlg={quote_plus(alg)}"
    if lower:
        q = re.sub(r"%[0-9A-F]{2}", lambda mo: mo.group(0).lower(), q)
    if not sign:
        return q
    if isinstance(key, ec.EllipticCurvePrivateKey):
        sig = key.sign(q.encode(), ec.ECDSA(hashes.SHA256()))
    else:
        sig = key.sign(q.encode(), padding.PKCS1v15(), hashes.SHA1() if alg == RSA1 else hashes.SHA256())
    return q + "&Signature=" + quote_plus(base64.b64encode(sig).decode())


def _sign_post(xml: bytes, key=SP_KEY, cert=SP_CERT) -> bytes:
    root = etree.fromstring(xml)
    svc._placeholder(root)
    return etree.tostring(svc._sign(root, _key_pem(key), cert.encode()))


def _b64(xml: bytes) -> str:
    return base64.b64encode(xml).decode()


def _idp_cert(client) -> str:
    md = etree.fromstring(client.get("/api/saml/metadata").content)
    return "-----BEGIN CERTIFICATE-----\n" + md.find(".//ds:X509Certificate", NS).text + "\n-----END CERTIFICATE-----\n"


def _redirect_message(location, param):
    """(xml root, raw query) of a redirect-bound message; checks the IdP signature over the raw octets."""
    q = urlparse(location).query
    raw = svc.raw_query_params(q)
    octets = f"{param}={raw[param]}" + (f"&RelayState={raw['RelayState']}" if "RelayState" in raw else "") + f"&SigAlg={raw['SigAlg']}"
    assert unquote_plus(raw["SigAlg"]) == RSA256
    pub = x509.load_pem_x509_certificate(_idp_cert_cache[0].encode()).public_key()
    pub.verify(base64.b64decode(unquote_plus(raw["Signature"])), octets.encode(), padding.PKCS1v15(), hashes.SHA256())
    xml = zlib.decompress(base64.b64decode(unquote_plus(raw[param])), -15)
    return etree.fromstring(xml), raw


_idp_cert_cache: list[str] = []


def _post_message(page: str, param, client):
    """(xml root) of a POST-bound auto-submit page; checks the IdP's enveloped signature."""
    mo = re.search(rf'name="{param}" value="([^"]*)"', page)
    assert mo, page
    xml = base64.b64decode(html.unescape(mo.group(1)))
    root = etree.fromstring(xml)
    XMLVerifier().verify(root, x509_cert=_idp_cert(client))
    return root


def _signin(client, app, h):
    """Complete a SAML sign-in; returns (NameID, SessionIndex)."""
    r = client.get(f"/api/saml/idp/{app['id']}", follow_redirects=False)
    req = parse_qs(urlparse(r.headers["location"]).query)["saml"][0]
    out = client.post("/api/saml/complete", json={"req": req}, headers=h)
    assert out.status_code == 200, out.text
    resp = etree.fromstring(base64.b64decode(out.json()["saml_response"]))
    asr = resp.find("saml:Assertion", NS)
    return asr.find(".//saml:NameID", NS).text, asr.find(".//saml:AuthnStatement", NS).get("SessionIndex")


def _sso(client, qs):
    _idp_cert_cache[:] = [_idp_cert(client)]
    return client.get("/api/saml/sso?" + qs, follow_redirects=False)


# ---------------- metadata and admin ----------------

def test_metadata_has_slo(client):
    md = etree.fromstring(client.get("/api/saml/metadata").content)
    slo = md.findall(".//md:SingleLogoutService", NS)
    assert len(slo) == 2 and all(s.get("Location").endswith("/api/saml/slo") for s in slo)
    assert len(md.findall(".//md:SingleSignOnService", NS)) == 2
    idp = md.find("md:IDPSSODescriptor", NS)
    names = [etree.QName(c).localname for c in idp]
    assert names.index("SingleLogoutService") < names.index("NameIDFormat")


def test_admin_cert_and_slo_validation(client, staff_token):
    bare = "".join(SP_CERT.strip().splitlines()[1:-1])
    app = _app(client, staff_token, sp_cert=bare, require_signed_requests=True, slo_binding="post")
    assert app["sp_cert"].startswith("-----BEGIN CERTIFICATE-----")
    assert app["sp_cert_fingerprint"].count(":") == 31 and app["sp_cert_expires"]
    assert app["require_signed_requests"] and app["slo_binding"] == "post"
    base = {"name": "x", "acs_url": ACS}

    def post(**kw):
        _n[0] += 1
        return client.post("/api/admin/saml/apps", json={**base, "entity_id": f"https://bad.example.com/{_n[0]}", **kw}, headers=staff_token)

    assert post(sp_cert="garbage").status_code == 400
    assert post(require_signed_requests=True).status_code == 400
    assert post(slo_url="https://sp.example.com/slo").status_code == 400
    assert post(sp_cert=SP_CERT, slo_url="http://sp.example.com/slo").status_code == 400
    assert post(sp_cert=SP_CERT, slo_url="https://sp.example.com/slo", slo_binding="soap").status_code == 400
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    assert post(sp_cert=_pem(_make_cert(small))).status_code == 400
    assert client.get("/api/admin/saml/apps", headers=staff_token).json()["idp"]["slo_url"].endswith("/api/saml/slo")


def test_metadata_import_reads_cert_and_slo(client, staff_token):
    bare = "".join(SP_CERT.strip().splitlines()[1:-1])
    md = (f'<md:EntityDescriptor xmlns:md="{NS["md"]}" xmlns:ds="{NS["ds"]}" entityID="https://imp2.example">'
          f'<md:SPSSODescriptor AuthnRequestsSigned="true" protocolSupportEnumeration="{NS["samlp"]}">'
          f'<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{bare}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
          '<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://imp2.example/slo-post"/>'
          '<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://imp2.example/slo"/>'
          '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://imp2.example/acs" index="0"/>'
          '</md:SPSSODescriptor></md:EntityDescriptor>')
    r = client.post("/api/admin/saml/parse-metadata", json={"xml": md}, headers=staff_token).json()
    assert r["sp_cert"].startswith("-----BEGIN CERTIFICATE-----") and r["slo_url"] == "https://imp2.example/slo"
    assert r["slo_binding"] == "redirect" and r["require_signed_requests"] is True


# ---------------- signed AuthnRequests ----------------

def test_redirect_signed_authn(client, staff_token):
    app = _app(client, staff_token, require_signed_requests=True)
    xml = _authn(app["entity_id"])
    r = _sso(client, _sign_redirect("SAMLRequest", xml, SP_KEY, relay="/home"))
    assert r.status_code == 302 and r.headers["location"].startswith("/sso?saml=")
    # percent-escapes in lower case differ from quote_plus output but are the same raw octets the SP signed
    assert _sso(client, _sign_redirect("SAMLRequest", xml, SP_KEY, relay="/home", lower=True)).status_code == 302


def test_redirect_signature_failures(client, staff_token):
    app = _app(client, staff_token, require_signed_requests=True)
    xml = _authn(app["entity_id"])
    assert _sso(client, _sign_redirect("SAMLRequest", xml, SP_KEY, sign=False)).status_code == 400  # required but unsigned
    assert _sso(client, _sign_redirect("SAMLRequest", xml, OTHER_KEY)).status_code == 400  # wrong key
    assert _sso(client, _sign_redirect("SAMLRequest", xml, SP_KEY, alg=RSA1)).status_code == 400  # SHA-1
    good = _sign_redirect("SAMLRequest", xml, SP_KEY, relay="a")
    assert _sso(client, good.replace("RelayState=a", "RelayState=b")).status_code == 400  # tampered
    assert _sso(client, good.replace("&Signature=", "&Signature=AAAA")).status_code == 400
    assert _sso(client, good + "&Signature=AAAA").status_code == 400  # duplicate parameter
    r = _sso(client, _sign_redirect("SAMLRequest", xml, OTHER_KEY))
    assert "isn't signed correctly" in r.json()["detail"]
    with SessionLocal() as db:
        ev = db.query(m.AuditEvent).filter_by(action="sso_login", result="failure", client=app["name"]).count()
    assert ev >= 1


def test_redirect_optional_signing_and_ecdsa(client, staff_token):
    app = _app(client, staff_token)  # certificate but signatures optional
    xml = _authn(app["entity_id"])
    assert _sso(client, _sign_redirect("SAMLRequest", xml, SP_KEY, sign=False)).status_code == 302
    assert _sso(client, _sign_redirect("SAMLRequest", xml, OTHER_KEY)).status_code == 400
    ecapp = _app(client, staff_token, sp_cert=EC_CERT, require_signed_requests=True)
    assert _sso(client, _sign_redirect("SAMLRequest", _authn(ecapp["entity_id"]), EC_KEY, alg=EC256)).status_code == 302
    assert _sso(client, _sign_redirect("SAMLRequest", _authn(ecapp["entity_id"]), EC_KEY, alg=RSA256)).status_code == 400  # key/alg mismatch


def test_post_signed_authn(client, staff_token):
    app = _app(client, staff_token, require_signed_requests=True)
    signed = _sign_post(_authn(app["entity_id"]))
    assert client.post("/api/saml/sso", data={"SAMLRequest": _b64(signed)}, follow_redirects=False).status_code == 302
    bad = signed.replace(b'IssueInstant="2026-12-04T00:00:00Z"', b'IssueInstant="2026-12-05T00:00:00Z"')
    assert client.post("/api/saml/sso", data={"SAMLRequest": _b64(bad)}, follow_redirects=False).status_code == 400
    wrong = _sign_post(_authn(app["entity_id"]), OTHER_KEY, OTHER_CERT)
    assert client.post("/api/saml/sso", data={"SAMLRequest": _b64(wrong)}, follow_redirects=False).status_code == 400
    assert client.post("/api/saml/sso", data={"SAMLRequest": _b64(_authn(app["entity_id"]))}, follow_redirects=False).status_code == 400
    # signature that covers a child element, not the request
    root = etree.fromstring(_authn(app["entity_id"]))
    child = etree.SubElement(root, f"{{{NS['samlp']}}}Extensions", ID="_ext")
    child.insert(0, etree.Element(f"{{{NS['ds']}}}Signature", Id="placeholder", nsmap={"ds": NS["ds"]}))
    root.replace(child, svc._sign(child, _key_pem(SP_KEY), SP_CERT.encode()))
    assert client.post("/api/saml/sso", data={"SAMLRequest": _b64(etree.tostring(root))}, follow_redirects=False).status_code == 400
    wrong_dest = _sign_post(_authn(app["entity_id"], dest="https://elsewhere.example/sso"))
    assert client.post("/api/saml/sso", data={"SAMLRequest": _b64(wrong_dest)}, follow_redirects=False).status_code == 400


def test_oversize_and_dtd_messages(client, staff_token):
    app = _app(client, staff_token)
    assert client.post("/api/saml/sso", data={"SAMLRequest": "A" * (svc.MAX_MESSAGE_B64 + 1)}).status_code == 400
    bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><samlp:AuthnRequest xmlns:samlp="%s" ID="_x">&a;</samlp:AuthnRequest>' % NS["samlp"].encode()
    assert client.post("/api/saml/sso", data={"SAMLRequest": _b64(bomb)}).status_code == 400
    big = _authn(app["entity_id"]) + b"<!--" + b"a" * (svc.MAX_MESSAGE_BYTES + 10) + b"-->"
    assert client.get("/api/saml/sso", params={"SAMLRequest": _deflate_b64(big)}).status_code == 400
    assert client.post("/api/saml/slo", data={"SAMLRequest": _b64(bomb)}).status_code == 400


# ---------------- sessions ----------------

def test_complete_records_session(client, staff_token, make_user):
    app = _app(client, staff_token)
    _, h = _full_token(client, make_user)
    name_id, index = _signin(client, app, h)
    with SessionLocal() as db:
        s = db.query(m.SamlSession).filter_by(session_index=index).one()
        assert s.app_id == app["id"] and s.name_id == name_id and s.ended_at is None
    listed = client.get("/api/portal/apps", headers=h).json()
    assert [a["name"] for a in listed["saml"]] == [app["name"]]


# ---------------- single logout ----------------

def test_sp_initiated_logout_redirect(client, staff_token, make_user):
    app = _app(client, staff_token)
    _, h = _full_token(client, make_user)
    name_id, index = _signin(client, app, h)
    _idp_cert_cache[:] = [_idp_cert(client)]
    qs = _sign_redirect("SAMLRequest", _logout_request(app["entity_id"], name_id, [index], rid="_lr-a"), SP_KEY, relay="/bye")
    r = client.get("/api/saml/slo?" + qs, follow_redirects=False)
    assert r.status_code == 302, r.text
    assert r.headers["location"].startswith(app["slo_url"] + "?")
    root, raw = _redirect_message(r.headers["location"], "SAMLResponse")
    assert unquote_plus(raw["RelayState"]) == "/bye"
    assert root.get("InResponseTo") == "_lr-a" and root.find("saml:Issuer", NS).text == svc.entity_id()
    top = root.find("samlp:Status/samlp:StatusCode", NS)
    assert top.get("Value") == SUCCESS and top.find("samlp:StatusCode", NS) is None
    with SessionLocal() as db:
        assert db.query(m.SamlSession).filter_by(session_index=index).one().ended_at is not None
        assert db.query(m.AuditEvent).filter_by(action="sso_logout").count() >= 1
    assert client.get("/api/portal/apps", headers=h).json()["saml"] == []
    # replaying the same request ID is refused
    again = client.get("/api/saml/slo?" + qs, follow_redirects=False)
    assert again.status_code == 400


def test_logout_request_rejections(client, staff_token, make_user):
    app = _app(client, staff_token)
    noslo = _app(client, staff_token, slo_url="")
    _, h = _full_token(client, make_user)
    name_id, index = _signin(client, app, h)

    def get(xml, key=SP_KEY, **kw):
        return client.get("/api/saml/slo?" + _sign_redirect("SAMLRequest", xml, key, **kw), follow_redirects=False)

    ent = app["entity_id"]
    assert get(_logout_request(ent, name_id, [index]), sign=False).status_code == 400
    assert get(_logout_request(ent, name_id, [index]), key=OTHER_KEY).status_code == 400
    assert get(_logout_request("https://nobody.example", name_id)).status_code == 400
    assert get(_logout_request(noslo["entity_id"], name_id)).status_code == 400
    assert get(_logout_request(ent, name_id, rid="_exp", not_on_or_after="2020-01-01T00:00:00Z")).status_code == 400
    assert get(_logout_request(ent, name_id, rid="_dst", dest="https://elsewhere.example/slo")).status_code == 400
    assert get(_logout_request(ent, "", rid="_nonid")).status_code == 400
    # nothing above ended the session
    with SessionLocal() as db:
        assert db.query(m.SamlSession).filter_by(session_index=index).one().ended_at is None
    # unknown NameID: success, no propagation
    r = get(_logout_request(ent, "nobody-at-all"))
    assert r.status_code == 302 and r.headers["location"].startswith(app["slo_url"])


def test_sp_initiated_logout_propagates(client, staff_token, make_user):
    a = _app(client, staff_token)  # redirect binding
    b = _app(client, staff_token, slo_binding="post")
    _, h = _full_token(client, make_user)
    name_a, idx_a = _signin(client, a, h)
    name_b, idx_b = _signin(client, b, h)
    _idp_cert_cache[:] = [_idp_cert(client)]
    signed = _sign_post(_logout_request(a["entity_id"], name_a, [idx_a], rid="_lr-prop"))
    r = client.post("/api/saml/slo", data={"SAMLRequest": _b64(signed), "RelayState": "rs-1"})
    assert r.status_code == 200 and f'action="{b["slo_url"]}"' in r.text
    req = _post_message(r.text, "SAMLRequest", client)
    assert etree.QName(req).localname == "LogoutRequest"
    assert req.find("saml:NameID", NS).text == name_b and req.find("samlp:SessionIndex", NS).text == idx_b
    assert "RelayState" not in r.text  # never sent downstream
    resp = _sign_post(_logout_response(b["entity_id"], req.get("ID")))
    done = client.post("/api/saml/slo", data={"SAMLResponse": _b64(resp)}, follow_redirects=False)
    assert done.status_code == 302 and done.headers["location"].startswith(a["slo_url"])
    root, raw = _redirect_message(done.headers["location"], "SAMLResponse")
    assert root.get("InResponseTo") == "_lr-prop" and unquote_plus(raw["RelayState"]) == "rs-1"
    top = root.find("samlp:Status/samlp:StatusCode", NS)
    assert top.get("Value") == SUCCESS and top.find("samlp:StatusCode", NS) is None
    with SessionLocal() as db:
        assert db.query(m.SamlSession).filter(m.SamlSession.session_index.in_([idx_a, idx_b]), m.SamlSession.ended_at.is_(None)).count() == 0


def _partial_case(client, staff_token, make_user, reply):
    a = _app(client, staff_token)
    b = _app(client, staff_token, slo_binding="post")
    _, h = _full_token(client, make_user)
    name_a, idx_a = _signin(client, a, h)
    _signin(client, b, h)
    _idp_cert_cache[:] = [_idp_cert(client)]
    qs = _sign_redirect("SAMLRequest", _logout_request(a["entity_id"], name_a, [idx_a], rid="_lr-part"), SP_KEY)
    r = client.get("/api/saml/slo?" + qs, follow_redirects=False)
    req = _post_message(r.text, "SAMLRequest", client)
    done = client.post("/api/saml/slo", data={"SAMLResponse": _b64(reply(b, req.get("ID")))}, follow_redirects=False)
    assert done.status_code == 302
    root, _ = _redirect_message(done.headers["location"], "SAMLResponse")
    top = root.find("samlp:Status/samlp:StatusCode", NS)
    assert top.get("Value") == SUCCESS
    assert top.find("samlp:StatusCode", NS).get("Value").endswith("PartialLogout")
    with SessionLocal() as db:
        assert db.query(m.AuditEvent).filter_by(action="sso_logout", result="failure", client=b["name"]).count() >= 1


def test_unsigned_downstream_reply_is_partial(client, staff_token, make_user):
    _partial_case(client, staff_token, make_user, lambda b, rid: _logout_response(b["entity_id"], rid))


def test_wrongly_signed_downstream_reply_is_partial(client, staff_token, make_user):
    _partial_case(client, staff_token, make_user, lambda b, rid: _sign_post(_logout_response(b["entity_id"], rid), OTHER_KEY, OTHER_CERT))


def test_failure_status_downstream_reply_is_partial(client, staff_token, make_user):
    _partial_case(client, staff_token, make_user,
                  lambda b, rid: _sign_post(_logout_response(b["entity_id"], rid, "urn:oasis:names:tc:SAML:2.0:status:Responder")))


def test_idp_initiated_logout(client, staff_token, make_user):
    a = _app(client, staff_token)
    _, h = _full_token(client, make_user)
    assert client.post("/api/saml/logout").status_code == 401
    _signin(client, a, h)
    _idp_cert_cache[:] = [_idp_cert(client)]
    nxt = client.post("/api/saml/logout", headers=h).json()["next"]
    assert nxt.startswith("/api/saml/slo/next?flow=")
    r = client.get(nxt, follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith(a["slo_url"])
    req, _ = _redirect_message(r.headers["location"], "SAMLRequest")
    assert etree.QName(req).localname == "LogoutRequest"
    resp = _sign_redirect("SAMLResponse", _logout_response(a["entity_id"], req.get("ID")), SP_KEY)
    done = client.get("/api/saml/slo?" + resp, follow_redirects=False)
    assert done.status_code == 302 and done.headers["location"] == "/signed-out"
    assert client.get(nxt, follow_redirects=False).headers["location"] == "/signed-out?partial=1"
    assert client.get("/api/portal/apps", headers=h).json()["saml"] == []
    # nothing left to notify
    assert client.post("/api/saml/logout", headers=h).json() == {"next": "/signed-out"}


def test_unknown_in_response_to_and_bad_flow_link(client, staff_token):
    a = _app(client, staff_token)
    qs = _sign_redirect("SAMLResponse", _logout_response(a["entity_id"], "_never-sent"), SP_KEY)
    r = client.get("/api/saml/slo?" + qs, follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/signed-out?partial=1"
    assert client.get("/api/saml/slo/next?flow=nope", follow_redirects=False).headers["location"] == "/signed-out?partial=1"
    assert client.get("/api/saml/slo/next", follow_redirects=False).headers["location"] == "/signed-out?partial=1"
    assert client.get("/api/saml/slo", follow_redirects=False).status_code == 400


def test_cleanup_counts_saml_tables():
    with SessionLocal() as db:
        res = scheduler.cleanup(db)
        db.commit()
    assert "saml_sessions" in res and "saml_logout_flows" in res


def test_post_signature_wrapping(client, staff_token):
    app = _app(client, staff_token, require_signed_requests=True)
    signed = etree.fromstring(_sign_post(_authn(app["entity_id"], rid="_orig")))
    # forged outer request that embeds the genuinely signed one
    forged = etree.fromstring(_authn(app["entity_id"], rid="_evil"))
    ext = etree.SubElement(forged, f"{{{NS['samlp']}}}Extensions")
    ext.append(signed)
    r = client.post("/api/saml/sso", data={"SAMLRequest": _b64(etree.tostring(forged))}, follow_redirects=False)
    assert r.status_code == 400
    # signed request nested as a direct child of a second forged request
    forged2 = etree.fromstring(_authn(app["entity_id"], rid="_evil2"))
    forged2.insert(0, etree.fromstring(_sign_post(_authn(app["entity_id"], rid="_orig2"))))
    r = client.post("/api/saml/sso", data={"SAMLRequest": _b64(etree.tostring(forged2))}, follow_redirects=False)
    assert r.status_code == 400


def test_idp_initiated_logout_post_binding(client, staff_token, make_user):
    a = _app(client, staff_token, slo_binding="post")
    _, h = _full_token(client, make_user)
    _signin(client, a, h)
    nxt = client.post("/api/saml/logout", headers=h).json()["next"]
    r = client.get(nxt, follow_redirects=False)
    assert r.status_code == 200 and f'action="{a["slo_url"]}"' in r.text
    req = _post_message(r.text, "SAMLRequest", client)
    assert etree.QName(req).localname == "LogoutRequest"
    resp = _sign_post(_logout_response(a["entity_id"], req.get("ID")))
    done = client.post("/api/saml/slo", data={"SAMLResponse": _b64(resp)}, follow_redirects=False)
    assert done.status_code == 302 and done.headers["location"] == "/signed-out"


# ---------------- hardening ----------------

def test_logout_request_freshness_and_replay(client, staff_token, make_user):
    app = _app(client, staff_token)
    _, h = _full_token(client, make_user)
    name_id, index = _signin(client, app, h)
    ent = app["entity_id"]

    def get(xml):
        return client.get("/api/saml/slo?" + _sign_redirect("SAMLRequest", xml, SP_KEY), follow_redirects=False)

    # stale or far-future IssueInstant, even with a valid NotOnOrAfter, is refused
    assert get(_logout_request(ent, name_id, rid="_old", issued="2020-01-01T00:00:00Z")).status_code == 400
    assert get(_logout_request(ent, name_id, rid="_fut", issued=_now_str(3600))).status_code == 400
    # missing IssueInstant is refused
    noi = _logout_request(ent, name_id, rid="_noi").replace(b'IssueInstant="', b'Foo="')
    assert get(noi).status_code == 400
    with SessionLocal() as db:
        assert db.query(m.SamlSession).filter_by(session_index=index).one().ended_at is None
    # fresh request works once; the same ID is refused afterwards, even for a new session
    req = _logout_request(ent, name_id, rid="_once")
    assert get(req).status_code == 302
    _signin(client, app, h)
    assert get(req).status_code == 400
    with SessionLocal() as db:
        assert db.query(m.SamlSession).filter_by(app_id=app["id"], ended_at=None).count() == 1


def test_logout_ambiguous_nameid_fails_closed(client, staff_token, make_user):
    app = _app(client, staff_token, nameid_format="email")
    _, h1 = _full_token(client, make_user)
    _, h2 = _full_token(client, make_user)
    name_id, _ = _signin(client, app, h1)
    name_id2, _ = _signin(client, app, h2)
    assert name_id == name_id2  # test users share one email
    qs = _sign_redirect("SAMLRequest", _logout_request(app["entity_id"], name_id, rid="_amb"), SP_KEY)
    assert client.get("/api/saml/slo?" + qs, follow_redirects=False).status_code == 400
    with SessionLocal() as db:
        assert db.query(m.SamlSession).filter_by(app_id=app["id"], ended_at=None).count() == 2
        assert db.query(m.AuditEvent).filter_by(action="sso_logout", result="failure").count() >= 1


def test_logout_response_destination_checked(client, staff_token, make_user):
    def reply(b, rid):
        return _sign_post(_logout_response(b["entity_id"], rid, dest="https://elsewhere.example/slo"))
    _partial_case(client, staff_token, make_user, reply)  # wrong Destination is treated as not confirmed


def test_logout_response_correct_destination_confirms(client, staff_token, make_user):
    a = _app(client, staff_token)
    b = _app(client, staff_token, slo_binding="post")
    _, h = _full_token(client, make_user)
    name_a, idx_a = _signin(client, a, h)
    _signin(client, b, h)
    _idp_cert_cache[:] = [_idp_cert(client)]
    qs = _sign_redirect("SAMLRequest", _logout_request(a["entity_id"], name_a, [idx_a], rid="_lr-dst"), SP_KEY)
    r = client.get("/api/saml/slo?" + qs, follow_redirects=False)
    req = _post_message(r.text, "SAMLRequest", client)
    good = _sign_post(_logout_response(b["entity_id"], req.get("ID")))
    done = client.post("/api/saml/slo", data={"SAMLResponse": _b64(good)}, follow_redirects=False)
    root, _ = _redirect_message(done.headers["location"], "SAMLResponse")
    assert root.find("samlp:Status/samlp:StatusCode", NS).find("samlp:StatusCode", NS) is None


def test_lookalike_localhost_urls_rejected(client, staff_token):
    for bad in ("http://localhost.evil.com/slo", "http://127.0.0.1.evil.com/slo", "http://localhost@evil.com/slo", "http://localhostx/slo"):
        body = {"name": "x", "entity_id": "https://sp.example/x", "acs_url": bad, "nameid_format": "email"}
        assert client.post("/api/admin/saml/apps", json=body, headers=staff_token).status_code == 400, bad
        ok = {**body, "acs_url": "https://sp.example/acs", "sp_cert": SP_CERT, "slo_url": bad}
        assert client.post("/api/admin/saml/apps", json=ok, headers=staff_token).status_code == 400, bad
    for good in ("http://localhost:8080/acs", "http://127.0.0.1/acs"):
        body = {"name": "x", "entity_id": f"https://sp.example/{good[-6:]}", "acs_url": good, "nameid_format": "email"}
        assert client.post("/api/admin/saml/apps", json=body, headers=staff_token).status_code == 200, good
