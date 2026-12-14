import base64
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, quote, urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner, XMLVerifier, methods
from test_saml import ACS, NS, _app, _authn, _cert

SLO = "https://sp.example.com/saml/slo"
SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"


def _sp_keys():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sp")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30)).sign(key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.PEM).decode()


KEY, CERT = _sp_keys()
OTHER_KEY, _ = _sp_keys()


def _deflate(xml: bytes) -> str:
    c = zlib.compressobj(wbits=-15)
    return base64.b64encode(c.compress(xml) + c.flush()).decode()


def _signed_query(param, xml, key=KEY, relay="rs1"):
    q = f"{param}={quote(_deflate(xml), safe='')}&RelayState={quote(relay, safe='')}&SigAlg={quote(SHA256, safe='')}"
    sig = base64.b64encode(key.sign(q.encode(), padding.PKCS1v15(), hashes.SHA256())).decode()
    return q + "&Signature=" + quote(sig, safe="")


def _post_signed(xml: bytes) -> str:
    root = etree.fromstring(xml)
    root.insert(1, etree.Element("{http://www.w3.org/2000/09/xmldsig#}Signature", Id="placeholder"))
    signed = XMLSigner(method=methods.enveloped, signature_algorithm="rsa-sha256", digest_algorithm="sha256",
                       c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#").sign(
        root, key=KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        cert=CERT, reference_uri=root.get("ID"))
    return base64.b64encode(etree.tostring(signed)).decode()


def _logout_req(entity, nameid="someone", rid="_lo1"):
    return (f'<samlp:LogoutRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{rid}" Version="2.0" '
            f'IssueInstant="2026-12-14T00:00:00Z"><saml:Issuer>{entity}</saml:Issuer><saml:NameID>{nameid}</saml:NameID>'
            '</samlp:LogoutRequest>').encode()


def test_metadata_has_slo(client):
    md = etree.fromstring(client.get("/api/saml/metadata").content)
    assert len(md.findall(".//md:SingleLogoutService", NS)) == 2


def test_signed_redirect_request(client, staff_token):
    app = _app(client, staff_token, sp_cert=CERT, require_signed_requests=True)
    ok = client.get("/api/saml/sso?" + _signed_query("SAMLRequest", _authn(app["entity_id"])), follow_redirects=False)
    assert ok.status_code == 302 and ok.headers["location"].startswith("/sso?saml=")
    bad = client.get("/api/saml/sso?" + _signed_query("SAMLRequest", _authn(app["entity_id"]), key=OTHER_KEY), follow_redirects=False)
    assert bad.status_code == 400 and "signature" in bad.json()["detail"]
    unsigned = client.get("/api/saml/sso", params={"SAMLRequest": _deflate(_authn(app["entity_id"]))}, follow_redirects=False)
    assert unsigned.status_code == 400 and "must sign" in unsigned.json()["detail"]


def test_signed_post_request(client, staff_token):
    app = _app(client, staff_token, sp_cert=CERT, require_signed_requests=True)
    r = client.post("/api/saml/sso", data={"SAMLRequest": _post_signed(_authn(app["entity_id"]))}, follow_redirects=False)
    assert r.status_code == 302, r.text
    tampered = base64.b64decode(_post_signed(_authn(app["entity_id"]))).replace(ACS.encode(), b"https://sp.example.com/other")
    r = client.post("/api/saml/sso", data={"SAMLRequest": base64.b64encode(tampered).decode()}, follow_redirects=False)
    assert r.status_code == 400


def test_require_signed_needs_cert(client, staff_token):
    r = client.post("/api/admin/saml/apps", json={"name": "x", "entity_id": "https://nc.example", "acs_url": ACS,
                                                  "require_signed_requests": True}, headers=staff_token)
    assert r.status_code == 400
    r = client.post("/api/admin/saml/apps", json={"name": "x", "entity_id": "https://nc.example", "acs_url": ACS, "sp_cert": "junk"},
                    headers=staff_token)
    assert r.status_code == 400


def test_slo_redirect_signed_response(client, staff_token):
    app = _app(client, staff_token, sp_cert=CERT, slo_url=SLO)
    r = client.get("/api/saml/slo?" + _signed_query("SAMLRequest", _logout_req(app["entity_id"])), follow_redirects=False)
    assert r.status_code == 302, r.text
    loc = r.headers["location"]
    assert loc.startswith(SLO + "?SAMLResponse=")
    q = urlparse(loc).query
    signed, _, sig = q.rpartition("&Signature=")
    idp = x509.load_pem_x509_certificate(("-----BEGIN CERTIFICATE-----\n" + _cert(client) + "\n-----END CERTIFICATE-----\n").encode())
    idp.public_key().verify(base64.b64decode(parse_qs("s=" + sig)["s"][0]), signed.encode(), padding.PKCS1v15(), hashes.SHA256())
    xml = zlib.decompress(base64.b64decode(parse_qs(q)["SAMLResponse"][0]), -15)
    root = etree.fromstring(xml)
    assert root.get("InResponseTo") == "_lo1" and parse_qs(q)["RelayState"] == ["rs1"]
    assert root.find(".//samlp:StatusCode", NS).get("Value").endswith(":Success")
    # an unsigned logout request is refused when the app has a certificate
    r = client.get("/api/saml/slo", params={"SAMLRequest": _deflate(_logout_req(app["entity_id"]))}, follow_redirects=False)
    assert r.status_code == 400


def test_slo_post_binding(client, staff_token):
    app = _app(client, staff_token, slo_url=SLO, slo_binding="post")
    r = client.post("/api/saml/slo", data={"SAMLRequest": base64.b64encode(_logout_req(app["entity_id"])).decode(), "RelayState": "x"})
    assert r.status_code == 200 and SLO in r.text
    val = r.text.split('name="SAMLResponse" value="')[1].split('"')[0]
    cert = "-----BEGIN CERTIFICATE-----\n" + _cert(client) + "\n-----END CERTIFICATE-----\n"
    res = XMLVerifier().verify(base64.b64decode(val), x509_cert=cert)
    assert res.signed_xml.tag.endswith("LogoutResponse")


def test_slo_without_url_goes_to_signed_out(client, staff_token):
    app = _app(client, staff_token)
    r = client.get("/api/saml/slo", params={"SAMLRequest": _deflate(_logout_req(app["entity_id"]))}, follow_redirects=False)
    assert r.headers["location"].startswith("/signed-out")


def test_metadata_import_reads_cert_and_slo(client, staff_token):
    b64 = "".join(CERT.strip().splitlines()[1:-1])
    md = (f'<md:EntityDescriptor xmlns:md="{NS["md"]}" xmlns:ds="{NS["ds"]}" entityID="https://imp2.example">'
          '<md:SPSSODescriptor AuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
          f'<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
          f'<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{SLO}"/>'
          '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://imp2.example/acs" index="0"/>'
          '</md:SPSSODescriptor></md:EntityDescriptor>')
    r = client.post("/api/admin/saml/parse-metadata", json={"xml": md}, headers=staff_token).json()
    assert r["sp_cert"].startswith("-----BEGIN CERTIFICATE") and r["slo_url"] == SLO and r["slo_binding"] == "redirect"
    assert r["require_signed_requests"] is True
