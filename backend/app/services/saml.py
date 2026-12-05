"""SAML 2.0 identity provider: signing certificate, metadata, AuthnRequest parsing and signed Responses."""
import base64
import zlib
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from defusedxml import ElementTree as SafeET
from lxml import etree
from signxml import XMLSigner, methods
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..security import decrypt, encrypt, random_token

NS_MD = "urn:oasis:names:tc:SAML:2.0:metadata"
NS_P = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_A = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
BIND_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
BIND_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
NAMEID = {
    "email": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    "username": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    "persistent": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
}
ATTR_BASIC = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
VALID_SECONDS = 300
SKEW = 60

_cache: dict = {}


class SamlError(ValueError):
    pass


def base() -> str:
    return get_settings().public_url.rstrip("/")


def entity_id() -> str:
    return base() + "/api/saml/metadata"


def sso_url() -> str:
    return base() + "/api/saml/sso"


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _ts(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def keypair(db: Session) -> tuple[bytes, bytes]:
    """(private key PEM, certificate PEM); a self-signed 10-year certificate is created on first use."""
    row = db.get(m.Setting, "saml_key")
    if not row or not row.value.get("private_pem"):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OpenMFA SAML signing")])
        now = _now()
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=3650)).sign(key, hashes.SHA256()))
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        value = {"private_pem": encrypt(pem), "cert_pem": cert.public_bytes(serialization.Encoding.PEM).decode()}
        if row:
            row.value = value
        else:
            row = m.Setting(key="saml_key", value=value)
            db.add(row)
        db.flush()
    cert_pem = row.value["cert_pem"]
    if _cache.get("cert") != cert_pem:
        _cache.update(cert=cert_pem, key=decrypt(row.value["private_pem"]).encode())
    return _cache["key"], cert_pem.encode()


def cert_b64(db: Session) -> str:
    _, cert = keypair(db)
    return "".join(cert.decode().strip().splitlines()[1:-1])


def fingerprint(db: Session) -> str:
    _, cert = keypair(db)
    fp = x509.load_pem_x509_certificate(cert).fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))


def metadata(db: Session) -> bytes:
    E = lambda ns, tag, **a: etree.Element(f"{{{ns}}}{tag}", **a)  # noqa: E731
    root = etree.Element(f"{{{NS_MD}}}EntityDescriptor", entityID=entity_id(), nsmap={"md": NS_MD, "ds": NS_DS})
    idp = etree.SubElement(root, f"{{{NS_MD}}}IDPSSODescriptor", WantAuthnRequestsSigned="false", protocolSupportEnumeration=NS_P)
    kd = etree.SubElement(idp, f"{{{NS_MD}}}KeyDescriptor", use="signing")
    ki = etree.SubElement(kd, f"{{{NS_DS}}}KeyInfo")
    etree.SubElement(etree.SubElement(ki, f"{{{NS_DS}}}X509Data"), f"{{{NS_DS}}}X509Certificate").text = cert_b64(db)
    for f in NAMEID.values():
        etree.SubElement(idp, f"{{{NS_MD}}}NameIDFormat").text = f
    for b in (BIND_REDIRECT, BIND_POST):
        idp.append(E(NS_MD, "SingleSignOnService", Binding=b, Location=sso_url()))
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def decode_request(saml_request: str, deflated: bool) -> dict:
    """Parse an AuthnRequest (HTTP-Redirect is deflated, HTTP-POST is not). Returns id, issuer, acs, passive."""
    try:
        raw = base64.b64decode(saml_request, validate=False)
        if deflated:
            raw = zlib.decompress(raw, -15)
        root = SafeET.fromstring(raw)
    except Exception as e:  # noqa: BLE001 - any decode/parse failure is a bad request
        raise SamlError("The sign-in request from the application could not be read.") from e
    if root.tag != f"{{{NS_P}}}AuthnRequest":
        raise SamlError("The application sent something other than a sign-in request.")
    issuer = root.find(f"{{{NS_A}}}Issuer")
    return {
        "id": root.get("ID", ""),
        "issuer": (issuer.text or "").strip() if issuer is not None else "",
        "acs": root.get("AssertionConsumerServiceURL", ""),
        "passive": root.get("IsPassive", "false").lower() == "true",
    }


def parse_sp_metadata(xml: str) -> dict:
    """Pull the entity ID and HTTP-POST ACS URL out of a service provider's metadata."""
    try:
        root = SafeET.fromstring(xml.encode())
    except Exception as e:  # noqa: BLE001
        raise SamlError("That doesn't look like SAML metadata (XML could not be read).") from e
    ent = root if root.tag == f"{{{NS_MD}}}EntityDescriptor" else root.find(f".//{{{NS_MD}}}EntityDescriptor")
    if ent is None or not ent.get("entityID"):
        raise SamlError("No EntityDescriptor with an entityID was found.")
    acs = ""
    for el in ent.iter(f"{{{NS_MD}}}AssertionConsumerService"):
        if el.get("Binding") == BIND_POST and (not acs or el.get("isDefault") == "true"):
            acs = el.get("Location", "")
    if not acs:
        raise SamlError("The metadata has no HTTP-POST AssertionConsumerService.")
    return {"entity_id": ent.get("entityID"), "acs_url": acs}


def _sign(el: etree._Element, key: bytes, cert: bytes) -> etree._Element:
    signer = XMLSigner(method=methods.enveloped, signature_algorithm="rsa-sha256", digest_algorithm="sha256",
                       c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#")
    return signer.sign(el, key=key, cert=cert, reference_uri=el.get("ID"))


def _placeholder(parent: etree._Element) -> None:
    """signxml puts the enveloped signature where this placeholder is; SAML requires it right after Issuer."""
    parent.insert(1, etree.Element(f"{{{NS_DS}}}Signature", Id="placeholder", nsmap={"ds": NS_DS}))


def nameid(app: m.SamlApp, user: m.User) -> str:
    if app.nameid_format == "persistent":
        return f"omfa-{user.id}"
    if app.nameid_format == "email" and user.email:
        return user.email
    return user.username


def response(db: Session, app: m.SamlApp, user: m.User, acs: str, in_response_to: str, auth_time: int) -> str:
    """A signed, base64-encoded SAML Response for the HTTP-POST binding."""
    key, cert = keypair(db)
    now = _now()
    nsmap = {"samlp": NS_P, "saml": NS_A}
    A = lambda parent, tag, **a: etree.SubElement(parent, f"{{{NS_A}}}{tag}", **a)  # noqa: E731
    irt = {"InResponseTo": in_response_to} if in_response_to else {}

    resp = etree.Element(f"{{{NS_P}}}Response", ID="_" + random_token(16).replace("-", "a").replace("_", "b"), Version="2.0",
                         IssueInstant=_ts(now), Destination=acs, nsmap=nsmap, **irt)
    A(resp, "Issuer").text = entity_id()
    etree.SubElement(etree.SubElement(resp, f"{{{NS_P}}}Status"), f"{{{NS_P}}}StatusCode", Value="urn:oasis:names:tc:SAML:2.0:status:Success")

    asr = etree.Element(f"{{{NS_A}}}Assertion", ID="_" + random_token(16).replace("-", "a").replace("_", "b"), Version="2.0",
                        IssueInstant=_ts(now), nsmap=nsmap)
    A(asr, "Issuer").text = entity_id()
    subj = A(asr, "Subject")
    A(subj, "NameID", Format=NAMEID.get(app.nameid_format, NAMEID["username"])).text = nameid(app, user)
    sc = A(subj, "SubjectConfirmation", Method="urn:oasis:names:tc:SAML:2.0:cm:bearer")
    A(sc, "SubjectConfirmationData", NotOnOrAfter=_ts(now + timedelta(seconds=VALID_SECONDS)), Recipient=acs, **irt)
    cond = A(asr, "Conditions", NotBefore=_ts(now - timedelta(seconds=SKEW)), NotOnOrAfter=_ts(now + timedelta(seconds=VALID_SECONDS)))
    A(A(cond, "AudienceRestriction"), "Audience").text = app.entity_id
    stmt = A(asr, "AuthnStatement", AuthnInstant=_ts(datetime.fromtimestamp(auth_time, timezone.utc)), SessionIndex="_" + random_token(12))
    A(A(stmt, "AuthnContext"), "AuthnContextClassRef").text = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
    attrs = A(asr, "AttributeStatement")
    values = {"username": [user.username], "email": [user.email] if user.email else [], "name": [user.display_name or user.username],
              "groups": [user.group.name] if user.group else []}
    for name, vals in values.items():
        if vals:
            at = A(attrs, "Attribute", Name=name, NameFormat=ATTR_BASIC)
            for v in vals:
                A(at, "AttributeValue").text = v

    _placeholder(asr)
    resp.append(_sign(asr, key, cert))
    if app.sign_response:
        _placeholder(resp)
        resp = _sign(resp, key, cert)
    return base64.b64encode(etree.tostring(resp)).decode()


def error_response(acs: str, in_response_to: str, status: str) -> str:
    """Unsigned failure Response (e.g. NoPassive), as allowed by the spec for non-assertion responses."""
    now = _now()
    resp = etree.Element(f"{{{NS_P}}}Response", ID="_" + random_token(16).replace("-", "a").replace("_", "b"), Version="2.0",
                         IssueInstant=_ts(now), Destination=acs, InResponseTo=in_response_to, nsmap={"samlp": NS_P, "saml": NS_A})
    etree.SubElement(resp, f"{{{NS_A}}}Issuer").text = entity_id()
    sc = etree.SubElement(etree.SubElement(resp, f"{{{NS_P}}}Status"), f"{{{NS_P}}}StatusCode", Value="urn:oasis:names:tc:SAML:2.0:status:Responder")
    etree.SubElement(sc, f"{{{NS_P}}}StatusCode", Value=f"urn:oasis:names:tc:SAML:2.0:status:{status}")
    return base64.b64encode(etree.tostring(resp)).decode()
