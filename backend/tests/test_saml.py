import base64
import zlib
from urllib.parse import parse_qs, urlparse

from lxml import etree
from signxml import XMLVerifier
from test_sprint4 import _full_token

ACS = "https://sp.example.com/saml/acs"
NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
      "md": "urn:oasis:names:tc:SAML:2.0:metadata", "ds": "http://www.w3.org/2000/09/xmldsig#"}
_n = [0]


def _app(client, staff_token, **kw):
    _n[0] += 1
    body = {"name": "HR", "entity_id": f"https://sp.example.com/{_n[0]}", "acs_url": ACS, **kw}
    r = client.post("/api/admin/saml/apps", json=body, headers=staff_token)
    assert r.status_code == 200, r.text
    return r.json()


def _authn(entity, acs=ACS, rid="_req1", passive=False):
    pas = ' IsPassive="true"' if passive else ""
    return (f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{rid}" Version="2.0" '
            f'IssueInstant="2026-12-04T00:00:00Z" AssertionConsumerServiceURL="{acs}"{pas}>'
            f'<saml:Issuer>{entity}</saml:Issuer></samlp:AuthnRequest>').encode()


def _redirect(entity, **kw):
    c = zlib.compressobj(wbits=-15)
    return base64.b64encode(c.compress(_authn(entity, **kw)) + c.flush()).decode()


def _cert(client):
    md = etree.fromstring(client.get("/api/saml/metadata").content)
    return md.find(".//ds:X509Certificate", NS).text


def test_metadata(client):
    r = client.get("/api/saml/metadata")
    assert r.status_code == 200 and "samlmetadata" in r.headers["content-type"]
    md = etree.fromstring(r.content)
    assert md.get("entityID").endswith("/api/saml/metadata")
    assert len(md.findall(".//md:SingleSignOnService", NS)) == 2


def test_sp_initiated_redirect_flow(client, staff_token, make_user):
    app = _app(client, staff_token)
    r = client.get("/api/saml/sso", params={"SAMLRequest": _redirect(app["entity_id"]), "RelayState": "/home"}, follow_redirects=False)
    assert r.status_code == 302, r.text
    req = parse_qs(urlparse(r.headers["location"]).query)["saml"][0]
    assert client.get("/api/saml/request", params={"req": req}).json()["app"] == "HR"
    username, h = _full_token(client, make_user)
    out = client.post("/api/saml/complete", json={"req": req}, headers=h).json()
    assert out["acs"] == ACS and out["relay_state"] == "/home"
    resp = etree.fromstring(base64.b64decode(out["saml_response"]))
    assert resp.get("InResponseTo") == "_req1"
    cert = _cert(client)
    XMLVerifier().verify(resp, x509_cert=cert)  # whole response signed
    asr = XMLVerifier().verify(resp.find("saml:Assertion", NS), x509_cert=cert).signed_xml
    assert asr.find(".//saml:NameID", NS).text == "u@example.com"
    assert asr.find(".//saml:Audience", NS).text == app["entity_id"]
    assert asr.find(".//saml:SubjectConfirmationData", NS).get("Recipient") == ACS
    # Signature sits right after Issuer, as the schema requires
    assert [etree.QName(c).localname for c in resp.find("saml:Assertion", NS)][:2] == ["Issuer", "Signature"]
    assert [etree.QName(c).localname for c in resp][:2] == ["Issuer", "Signature"]
    users = [v.text for a in asr.iterfind(".//saml:Attribute", NS) if a.get("Name") == "username" for v in a]
    assert users == [username]


def test_post_binding_and_assertion_only_signing(client, staff_token, make_user):
    app = _app(client, staff_token, sign_response=False, nameid_format="persistent")
    r = client.post("/api/saml/sso", data={"SAMLRequest": base64.b64encode(_authn(app["entity_id"], rid="_p2")).decode()}, follow_redirects=False)
    assert r.status_code == 302, r.text
    req = parse_qs(urlparse(r.headers["location"]).query)["saml"][0]
    _, h = _full_token(client, make_user)
    resp = etree.fromstring(base64.b64decode(client.post("/api/saml/complete", json={"req": req}, headers=h).json()["saml_response"]))
    assert resp.find("ds:Signature", NS) is None
    asr = XMLVerifier().verify(resp.find("saml:Assertion", NS), x509_cert=_cert(client)).signed_xml
    assert asr.find(".//saml:NameID", NS).text.startswith("omfa-")


def test_tampered_assertion_fails_verification(client, staff_token, make_user):
    app = _app(client, staff_token)
    r = client.get(f"/api/saml/idp/{app['id']}", follow_redirects=False)
    req = parse_qs(urlparse(r.headers["location"]).query)["saml"][0]
    _, h = _full_token(client, make_user)
    raw = base64.b64decode(client.post("/api/saml/complete", json={"req": req}, headers=h).json()["saml_response"])
    resp = etree.fromstring(raw.replace(b"u@example.com", b"ceo@example.com"))
    assert resp.get("InResponseTo") is None  # IdP-initiated
    try:
        XMLVerifier().verify(resp.find("saml:Assertion", NS), x509_cert=_cert(client))
        raise AssertionError("tampered assertion verified")
    except Exception as e:  # noqa: BLE001
        assert "AssertionError" not in type(e).__name__


def test_rejects_unknown_sp_wrong_acs_passive_and_groups(client, staff_token, make_user):
    app = _app(client, staff_token)
    assert client.get("/api/saml/sso", params={"SAMLRequest": _redirect("https://nobody.example")}, follow_redirects=False).status_code == 400
    assert client.get("/api/saml/sso", params={"SAMLRequest": _redirect(app["entity_id"], acs="https://evil.example/acs")}, follow_redirects=False).status_code == 400
    assert client.get("/api/saml/sso", params={"SAMLRequest": "not-saml"}, follow_redirects=False).status_code == 400
    r = client.get("/api/saml/sso", params={"SAMLRequest": _redirect(app["entity_id"], passive=True)}, follow_redirects=False)
    assert r.status_code == 200 and "SAMLResponse" in r.text and 'action="https://sp.example.com/saml/acs"' in r.text
    g = client.post("/api/admin/groups", json={"name": "saml-only"}, headers=staff_token).json()
    client.put(f"/api/admin/saml/apps/{app['id']}", json={**app, "group_ids": [g["id"]]}, headers=staff_token)
    req = parse_qs(urlparse(client.get(f"/api/saml/idp/{app['id']}", follow_redirects=False).headers["location"]).query)["saml"][0]
    _, h = _full_token(client, make_user)
    assert client.post("/api/saml/complete", json={"req": req}, headers=h).status_code == 403
    assert client.post("/api/saml/complete", json={"req": req}).status_code == 401


def test_admin_validation_and_metadata_import(client, staff_token):
    app = _app(client, staff_token)
    dup = client.post("/api/admin/saml/apps", json={"name": "x", "entity_id": app["entity_id"], "acs_url": ACS}, headers=staff_token)
    assert dup.status_code == 409
    assert client.post("/api/admin/saml/apps", json={"name": "x", "entity_id": "e", "acs_url": "http://plain.example/acs"}, headers=staff_token).status_code == 400
    md = (f'<md:EntityDescriptor xmlns:md="{NS["md"]}" entityID="https://imp.example"><md:SPSSODescriptor protocolSupportEnumeration="{NS["samlp"]}">'
          '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://imp.example/acs" index="0"/>'
          '</md:SPSSODescriptor></md:EntityDescriptor>')
    r = client.post("/api/admin/saml/parse-metadata", json={"xml": md}, headers=staff_token)
    assert r.json()["entity_id"] == "https://imp.example" and r.json()["acs_url"] == "https://imp.example/acs" and not r.json()["sp_cert"]
    bomb = '<!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>'
    assert client.post("/api/admin/saml/parse-metadata", json={"xml": bomb}, headers=staff_token).status_code == 400
    listing = client.get("/api/admin/saml/apps", headers=staff_token).json()
    assert listing["idp"]["fingerprint"].count(":") == 31
    assert client.delete(f"/api/admin/saml/apps/{app['id']}", headers=staff_token).json() == {"ok": True}
