"""SAML 2.0 identity provider: signing certificate, metadata, AuthnRequest parsing and signed Responses."""
import base64
import html
import os
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import quote_plus, unquote_plus

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID
from defusedxml import ElementTree as SafeET
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from lxml import etree
from signxml import SignatureConfiguration, XMLSigner, XMLVerifier, methods
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..security import decrypt, encrypt, lookup_hash, random_token
from . import audit

NS_MD = "urn:oasis:names:tc:SAML:2.0:metadata"
NS_P = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_A = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
NS_XENC = "http://www.w3.org/2001/04/xmlenc#"
NS_XENC11 = "http://www.w3.org/2009/xmlenc11#"
ENC_ELEMENT = NS_XENC + "Element"
ENC_DATA_ALG = NS_XENC11 + "aes256-gcm"
ENC_KEY_ALG = NS_XENC11 + "rsa-oaep"
ENC_DIGEST_ALG = NS_XENC + "sha256"
ENC_MGF_ALG = NS_XENC11 + "mgf1sha256"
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
SIG_ALGS: dict[str, tuple[str, type[hashes.HashAlgorithm]]] = {
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": ("rsa", hashes.SHA256),
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": ("rsa", hashes.SHA384),
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": ("rsa", hashes.SHA512),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": ("ec", hashes.SHA256),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": ("ec", hashes.SHA384),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": ("ec", hashes.SHA512),
}
IDP_SIG_ALG = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
MAX_MESSAGE_B64 = 100_000  # max length of the base64 SAMLRequest/SAMLResponse parameter
MAX_MESSAGE_BYTES = 200_000  # max inflated/decoded XML size
MAX_CERT_CHARS = 20_000
SESSION_HOURS = 12  # how long a SamlSession is considered active for logout
FLOW_MINUTES = 10  # logout flow lifetime
MAX_FANOUT = 20  # max other apps notified in one logout
ST = "urn:oasis:names:tc:SAML:2.0:status:"

_cache: dict = {}


class SamlError(ValueError):
    pass


class UnsignedError(SamlError):
    """A message had to be signed but was not."""


def base() -> str:
    return get_settings().public_url.rstrip("/")


def entity_id() -> str:
    return base() + "/api/saml/metadata"


def sso_url() -> str:
    return base() + "/api/saml/sso"


def slo_url() -> str:
    return base() + "/api/saml/slo"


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
    for b in (BIND_REDIRECT, BIND_POST):
        idp.append(E(NS_MD, "SingleLogoutService", Binding=b, Location=slo_url()))
    for f in NAMEID.values():
        etree.SubElement(idp, f"{{{NS_MD}}}NameIDFormat").text = f
    for b in (BIND_REDIRECT, BIND_POST):
        idp.append(E(NS_MD, "SingleSignOnService", Binding=b, Location=sso_url()))
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


_BAD_MESSAGE = "The message from the application could not be read."


def decode_message(b64: str, deflated: bool) -> bytes:
    """base64 (+ raw DEFLATE for HTTP-Redirect) -> XML bytes, with size limits and no DTDs/entities."""
    try:
        if len(b64) > MAX_MESSAGE_B64:
            raise SamlError(_BAD_MESSAGE)
        raw = base64.b64decode(b64, validate=False)
        if deflated:
            d = zlib.decompressobj(-15)
            raw = d.decompress(raw, MAX_MESSAGE_BYTES + 1)
            if d.unconsumed_tail:
                raise SamlError(_BAD_MESSAGE)
        if len(raw) > MAX_MESSAGE_BYTES:
            raise SamlError(_BAD_MESSAGE)
        SafeET.fromstring(raw)  # rejects DTDs and entity declarations
    except SamlError:
        raise
    except Exception as e:  # noqa: BLE001 - any decode/parse failure is a bad request
        raise SamlError(_BAD_MESSAGE) from e
    return raw


def _parse(xml: bytes) -> etree._Element:
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    return etree.fromstring(xml, parser)


def _issuer(root: etree._Element) -> str:
    el = root.find(f"{{{NS_A}}}Issuer")
    return (el.text or "").strip() if el is not None else ""


def authn_fields(root: etree._Element) -> dict:
    """AuthnRequest fields (also used to re-read a signature-verified element)."""
    return {
        "id": root.get("ID", ""),
        "issuer": _issuer(root),
        "acs": root.get("AssertionConsumerServiceURL", ""),
        "passive": root.get("IsPassive", "false").lower() == "true",
        "destination": root.get("Destination", ""),
    }


def decode_request(saml_request: str, deflated: bool) -> dict:
    """Parse an AuthnRequest (HTTP-Redirect is deflated, HTTP-POST is not)."""
    try:
        raw = decode_message(saml_request, deflated)
        root = _parse(raw)
    except Exception as e:  # noqa: BLE001
        raise SamlError("The sign-in request from the application could not be read.") from e
    if root.tag != f"{{{NS_P}}}AuthnRequest":
        raise SamlError("The application sent something other than a sign-in request.")
    return {**authn_fields(root), "has_signature": root.find(f"{{{NS_DS}}}Signature") is not None, "raw": raw}


def parse_logout(xml: bytes | etree._Element) -> dict:
    """Parse a LogoutRequest or LogoutResponse."""
    try:
        root = _parse(xml) if isinstance(xml, (bytes, bytearray)) else xml
    except Exception as e:  # noqa: BLE001
        raise SamlError(_BAD_MESSAGE) from e
    if root.tag == f"{{{NS_P}}}LogoutRequest":
        kind = "request"
    elif root.tag == f"{{{NS_P}}}LogoutResponse":
        kind = "response"
    else:
        raise SamlError("The application sent something other than a sign-out message.")
    nid = root.find(f"{{{NS_A}}}NameID")
    noa = None
    if root.get("NotOnOrAfter"):
        try:
            noa = datetime.strptime(root.get("NotOnOrAfter", "")[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError as e:
            raise SamlError(_BAD_MESSAGE) from e
    issued = None
    if root.get("IssueInstant"):
        try:
            issued = datetime.strptime(root.get("IssueInstant", "")[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError as e:
            raise SamlError(_BAD_MESSAGE) from e
    status = ""
    if kind == "response":
        sc = root.find(f"{{{NS_P}}}Status/{{{NS_P}}}StatusCode")
        status = sc.get("Value", "") if sc is not None else ""
    return {
        "kind": kind,
        "id": root.get("ID", ""),
        "issuer": _issuer(root),
        "destination": root.get("Destination", ""),
        "in_response_to": root.get("InResponseTo", ""),
        "name_id": (nid.text or "").strip() if nid is not None else "",
        "name_id_format": nid.get("Format", "") if nid is not None else "",
        "session_indexes": [(e.text or "").strip() for e in root.findall(f"{{{NS_P}}}SessionIndex") if (e.text or "").strip()],
        "not_on_or_after": noa,
        "issue_instant": issued,
        "status": status,
        "has_signature": root.find(f"{{{NS_DS}}}Signature") is not None,
    }


def load_cert(text: str) -> str:
    """Normalize an SP certificate (PEM or bare base64 DER) to PEM; RSA >= 2048 bits or EC only."""
    text = (text or "").strip()
    if len(text) > MAX_CERT_CHARS:
        raise SamlError("The certificate is too large.")
    try:
        if "BEGIN CERTIFICATE" in text:
            cert = x509.load_pem_x509_certificate(text.encode())
        else:
            cert = x509.load_der_x509_certificate(base64.b64decode("".join(text.split()), validate=True))
        pub = cert.public_key()
    except Exception as e:  # noqa: BLE001
        raise SamlError("The certificate could not be read.") from e
    if isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size < 2048:
            raise SamlError("The certificate's RSA key must be at least 2048 bits.")
    elif not isinstance(pub, ec.EllipticCurvePublicKey):
        raise SamlError("The certificate must use an RSA or EC (ECDSA) key.")
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def cert_info(pem: str) -> dict:
    """Fingerprint, expiry and subject of a PEM certificate ({} when there is none)."""
    if not pem:
        return {}
    cert = x509.load_pem_x509_certificate(pem.encode())
    fp = cert.fingerprint(hashes.SHA256()).hex().upper()
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    return {"fingerprint": ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)), "not_after": not_after.isoformat(),
            "subject": cert.subject.rfc4514_string()}


def _cert_times(cert: x509.Certificate) -> tuple[datetime, datetime]:
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    return nb, na


def load_encryption_cert(text: str, now: datetime | None = None) -> str:
    """Normalize (PEM or bare base64 DER) and check an SP encryption certificate.
    RSA >= 2048 bits only, inside its validity period. Returns PEM. Raises SamlError with an admin-readable message."""
    text = (text or "").strip()
    if not text:
        raise SamlError("Add the app's encryption certificate (or its signing certificate) to encrypt assertions.")
    if len(text) > MAX_CERT_CHARS:
        raise SamlError("The encryption certificate could not be read.")
    try:
        if "BEGIN CERTIFICATE" in text:
            cert = x509.load_pem_x509_certificate(text.encode())
        else:
            cert = x509.load_der_x509_certificate(base64.b64decode("".join(text.split()), validate=True))
        pub = cert.public_key()
        not_before, not_after = _cert_times(cert)
    except Exception as e:  # noqa: BLE001
        raise SamlError("The encryption certificate could not be read.") from e
    if not isinstance(pub, rsa.RSAPublicKey):
        raise SamlError("Encrypted assertions need an RSA certificate (2048 bits or more).")
    if pub.key_size < 2048:
        raise SamlError("The encryption certificate's RSA key must be at least 2048 bits.")
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    if now > not_after:
        raise SamlError(f"The encryption certificate expired on {not_after.strftime('%Y-%m-%d')}.")
    if now < not_before:
        raise SamlError(f"The encryption certificate is not valid until {not_before.strftime('%Y-%m-%d')}.")
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def encryption_cert(app: m.SamlApp) -> str:
    """Effective encryption certificate PEM for an app with encrypt_assertions on:
    app.sp_encryption_cert or app.sp_cert, re-checked with load_encryption_cert. Raises SamlError if missing/invalid."""
    return load_encryption_cert(app.sp_encryption_cert or app.sp_cert or "")


def encrypt_assertion(signed_assertion: etree._Element, cert_pem: str) -> etree._Element:
    """Return a saml:EncryptedAssertion holding the signed assertion encrypted with AES-256-GCM,
    the key wrapped with RSA-OAEP (SHA-256, MGF1-SHA-256) to cert_pem."""
    pub = x509.load_pem_x509_certificate(cert_pem.encode()).public_key()
    if not isinstance(pub, rsa.RSAPublicKey):
        raise SamlError("Encrypted assertions need an RSA certificate (2048 bits or more).")
    plaintext = etree.tostring(signed_assertion)
    aes_key, iv = os.urandom(32), os.urandom(12)
    data = iv + AESGCM(aes_key).encrypt(iv, plaintext, None)
    wrapped = pub.encrypt(aes_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    X = lambda tag: f"{{{NS_XENC}}}{tag}"  # noqa: E731
    root = etree.Element(f"{{{NS_A}}}EncryptedAssertion", nsmap={"saml": NS_A})
    ed = etree.SubElement(root, X("EncryptedData"), nsmap={"xenc": NS_XENC, "ds": NS_DS}, Id=_rid(), Type=ENC_ELEMENT)
    etree.SubElement(ed, X("EncryptionMethod"), Algorithm=ENC_DATA_ALG)
    ki = etree.SubElement(ed, f"{{{NS_DS}}}KeyInfo")
    ek = etree.SubElement(ki, X("EncryptedKey"), Id=_rid())
    em = etree.SubElement(ek, X("EncryptionMethod"), Algorithm=ENC_KEY_ALG)
    etree.SubElement(em, f"{{{NS_DS}}}DigestMethod", Algorithm=ENC_DIGEST_ALG)
    etree.SubElement(em, f"{{{NS_XENC11}}}MGF", Algorithm=ENC_MGF_ALG, nsmap={"xenc11": NS_XENC11})
    etree.SubElement(etree.SubElement(ek, X("CipherData")), X("CipherValue")).text = base64.b64encode(wrapped).decode()
    etree.SubElement(etree.SubElement(ed, X("CipherData")), X("CipherValue")).text = base64.b64encode(data).decode()
    return root


def _first_cert(sp: etree._Element, use: str = "signing") -> str:
    """First readable cert from a KeyDescriptor whose use matches (a KeyDescriptor without use= matches both).
    For use="encryption", certificates that fail load_encryption_cert are skipped."""
    for kd in sp.findall(f"{{{NS_MD}}}KeyDescriptor"):
        if kd.get("use", use) != use:
            continue
        for c in kd.iter(f"{{{NS_DS}}}X509Certificate"):
            try:
                return load_encryption_cert(c.text or "") if use == "encryption" else load_cert(c.text or "")
            except SamlError:
                continue
    return ""


def parse_sp_metadata(xml: str) -> dict:
    """Pull entity ID, HTTP-POST ACS URL and (when present) signing cert, SLO and signed-request flag from SP metadata."""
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
    out = {"entity_id": ent.get("entityID"), "acs_url": acs}
    sp = ent.find(f"{{{NS_MD}}}SPSSODescriptor")
    if sp is not None:
        cert = _first_cert(sp, "signing")
        if cert:
            out["sp_cert"] = cert
        enc = _first_cert(sp, "encryption")
        if enc and enc != cert:
            out["sp_encryption_cert"] = enc
        slo: dict[str, str] = {}
        for el in sp.iter(f"{{{NS_MD}}}SingleLogoutService"):
            if el.get("Binding") == BIND_REDIRECT and el.get("Location"):
                slo.setdefault("redirect", el.get("Location", ""))
            elif el.get("Binding") == BIND_POST and el.get("Location"):
                slo.setdefault("post", el.get("Location", ""))
        if slo:
            kind = "redirect" if "redirect" in slo else "post"
            out["slo_url"], out["slo_binding"] = slo[kind], kind
        if (sp.get("AuthnRequestsSigned") or "").lower() == "true":
            out["require_signed_requests"] = True
    return out


# ---------------- signature verification ----------------

def raw_query_params(raw_query: str) -> dict[str, str]:
    """Split a query string on '&' and the first '=' WITHOUT decoding (signatures cover the raw octets)."""
    out: dict[str, str] = {}
    for part in raw_query.split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        if k in out:
            raise SamlError("The request has a duplicated parameter.")
        out[k] = v
    return out


def verify_redirect(raw_query: str, param: str, cert_pem: str) -> None:
    """Verify an HTTP-Redirect query-string signature over the raw, still URL-encoded parameters."""
    try:
        raw = raw_query_params(raw_query)
        if param not in raw or "SigAlg" not in raw or "Signature" not in raw:
            raise SamlError("The signature is incomplete.")
        alg = unquote_plus(raw["SigAlg"])
        if alg not in SIG_ALGS:
            if "sha1" in alg or "dsa" in alg:
                raise SamlError("SHA-1 signatures are not accepted. Use RSA-SHA256 or ECDSA-SHA256.")
            raise SamlError("The signature algorithm is not supported.")
        kind, hash_cls = SIG_ALGS[alg]
        octets = f"{param}={raw[param]}"
        if "RelayState" in raw:
            octets += f"&RelayState={raw['RelayState']}"
        octets += f"&SigAlg={raw['SigAlg']}"
        sig = base64.b64decode(unquote_plus(raw["Signature"]), validate=True)
        key = x509.load_pem_x509_certificate(cert_pem.encode()).public_key()
        if kind == "rsa" and isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, octets.encode(), padding.PKCS1v15(), hash_cls())
        elif kind == "ec" and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, octets.encode(), ec.ECDSA(hash_cls()))
        else:
            raise SamlError("The signature algorithm doesn't match the certificate.")
    except SamlError:
        raise
    except Exception as e:  # noqa: BLE001 - fail closed
        raise SamlError("The signature is not valid.") from e


def verify_post(raw_xml: bytes, cert_pem: str) -> etree._Element:
    """Verify an enveloped signature on the root element; return the verified element."""
    try:
        root = _parse(raw_xml)
        result = XMLVerifier().verify(raw_xml, x509_cert=cert_pem, expect_config=SignatureConfiguration())
        signed = result.signed_xml
        if signed.tag != root.tag or not root.get("ID") or signed.get("ID") != root.get("ID"):
            raise SamlError("The signature does not cover the whole message.")
        return signed
    except SamlError:
        raise
    except Exception as e:  # noqa: BLE001 - fail closed
        raise SamlError("The signature is not valid.") from e


def check_signature(app: m.SamlApp, binding: str, raw_query: str, raw_xml: bytes, param: str,
                    has_xml_signature: bool, required: bool) -> etree._Element | None:
    """Apply the signature policy. Returns the verified element for POST-signed messages, else None."""
    if not app.sp_cert:
        if required:
            raise SamlError("No signing certificate is registered for this app.")
        return None
    signed = "Signature" in raw_query_params(raw_query) if binding == "redirect" else has_xml_signature
    if not signed:
        if required:
            raise UnsignedError("The message must be signed.")
        return None
    if binding == "redirect":
        verify_redirect(raw_query, param, app.sp_cert)
        return None
    return verify_post(raw_xml, app.sp_cert)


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
    """A signed, base64-encoded SAML Response for the HTTP-POST binding (assertion encrypted when the app asks for it).
    Raises SamlError (before anything is built or stored) if encryption is on and the certificate is unusable."""
    enc_pem = encryption_cert(app) if app.encrypt_assertions else ""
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
    session_index = "_" + random_token(12)
    stmt = A(asr, "AuthnStatement", AuthnInstant=_ts(datetime.fromtimestamp(auth_time, timezone.utc)), SessionIndex=session_index)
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
    signed = _sign(asr, key, cert)
    resp.append(encrypt_assertion(signed, enc_pem) if enc_pem else signed)
    if app.sign_response:
        _placeholder(resp)
        resp = _sign(resp, key, cert)
    db.add(m.SamlSession(app_id=app.id, user_id=user.id, name_id=nameid(app, user), nameid_format=app.nameid_format,
                         session_index=session_index, expires_at=m.utcnow() + timedelta(hours=SESSION_HOURS)))
    db.flush()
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


# ---------------- single logout ----------------

def _rid() -> str:
    return "_" + random_token(16).replace("-", "a").replace("_", "b")


def logout_request(app: m.SamlApp, name_id: str, nameid_format: str, session_indexes: list[str]) -> tuple[str, bytes]:
    """An UNSIGNED LogoutRequest for the app; returns (request id, xml)."""
    now = _now()
    rid = _rid()
    req = etree.Element(f"{{{NS_P}}}LogoutRequest", ID=rid, Version="2.0", IssueInstant=_ts(now), Destination=app.slo_url,
                        NotOnOrAfter=_ts(now + timedelta(seconds=VALID_SECONDS)), nsmap={"samlp": NS_P, "saml": NS_A})
    etree.SubElement(req, f"{{{NS_A}}}Issuer").text = entity_id()
    etree.SubElement(req, f"{{{NS_A}}}NameID", Format=NAMEID.get(nameid_format, NAMEID["username"])).text = name_id
    for si in session_indexes:
        etree.SubElement(req, f"{{{NS_P}}}SessionIndex").text = si
    return rid, etree.tostring(req)


def logout_response(app: m.SamlApp, in_response_to: str, partial: bool) -> bytes:
    """An UNSIGNED LogoutResponse (Success, with a nested PartialLogout when some apps did not confirm)."""
    resp = etree.Element(f"{{{NS_P}}}LogoutResponse", ID=_rid(), Version="2.0", IssueInstant=_ts(_now()), Destination=app.slo_url,
                         InResponseTo=in_response_to, nsmap={"samlp": NS_P, "saml": NS_A})
    etree.SubElement(resp, f"{{{NS_A}}}Issuer").text = entity_id()
    sc = etree.SubElement(etree.SubElement(resp, f"{{{NS_P}}}Status"), f"{{{NS_P}}}StatusCode", Value=ST + "Success")
    if partial:
        etree.SubElement(sc, f"{{{NS_P}}}StatusCode", Value=ST + "PartialLogout")
    return etree.tostring(resp)


def autopost_form(action: str, fields: dict[str, str]) -> HTMLResponse:
    """An auto-submitting HTML form (HTTP-POST binding). Empty fields are left out."""
    e = html.escape
    inputs = "".join(f'<input type="hidden" name="{e(k)}" value="{e(v)}">' for k, v in fields.items() if v)
    body = (f'<!doctype html><html><body onload="document.forms[0].submit()"><form method="post" action="{e(action)}">'
            f'{inputs}<noscript><button type="submit">Continue</button></noscript></form></body></html>')
    return HTMLResponse(body, headers={"Cache-Control": "no-store"})


def outgoing(db: Session, app: m.SamlApp, xml: bytes, param: str, relay_state: str = "") -> Response:
    """Deliver a signed message to the app's SLO URL using its configured binding."""
    key, cert = keypair(db)
    if app.slo_binding == "post":
        root = _parse(xml)
        _placeholder(root)
        signed = _sign(root, key, cert)
        return autopost_form(app.slo_url, {param: base64.b64encode(etree.tostring(signed)).decode(), "RelayState": relay_state})
    c = zlib.compressobj(wbits=-15)
    b64 = base64.b64encode(c.compress(xml) + c.flush()).decode()
    query = f"{param}={quote_plus(b64)}"
    if relay_state:
        query += f"&RelayState={quote_plus(relay_state)}"
    query += f"&SigAlg={quote_plus(IDP_SIG_ALG)}"
    priv = serialization.load_pem_private_key(key, None)
    sig = priv.sign(query.encode(), padding.PKCS1v15(), hashes.SHA256())  # type: ignore[call-arg,union-attr]
    query += f"&Signature={quote_plus(base64.b64encode(sig).decode())}"
    sep = "&" if "?" in app.slo_url else "?"
    return RedirectResponse(app.slo_url + sep + query, 302, headers={"Cache-Control": "no-store"})


def start_logout(db: Session, user_id: int, origin: m.SamlApp | None, origin_request_id: str = "",
                 origin_relay_state: str = "") -> tuple[m.SamlLogoutFlow, str]:
    """End the user's active SAML sessions and create the flow that notifies the other apps."""
    now = m.utcnow()
    sessions = list(db.scalars(select(m.SamlSession).where(
        m.SamlSession.user_id == user_id, m.SamlSession.ended_at.is_(None), m.SamlSession.expires_at > now).order_by(m.SamlSession.id)))
    ended: list[m.SamlSession] = []
    for sess in sessions:  # guarded update: only sessions this call ended are notified
        res = db.execute(update(m.SamlSession).where(m.SamlSession.id == sess.id, m.SamlSession.ended_at.is_(None)).values(ended_at=now))
        if res.rowcount:
            ended.append(sess)
    by_app: dict[int, list[m.SamlSession]] = {}
    for sess in ended:
        if origin is None or sess.app_id != origin.id:
            by_app.setdefault(sess.app_id, []).append(sess)
    entries = []
    for app_id, rows in by_app.items():
        a = db.get(m.SamlApp, app_id)
        if a and a.enabled and a.slo_url:
            entries.append((a.name, {"app_id": a.id, "name_id": rows[0].name_id, "format": rows[0].nameid_format,
                                     "sessions": [r.session_index for r in rows]}))
    entries.sort(key=lambda t: t[0].lower())
    partial, failed = False, []
    if len(entries) > MAX_FANOUT:
        partial, failed = True, [n for n, _ in entries[MAX_FANOUT:]]
        entries = entries[:MAX_FANOUT]
    token = random_token()
    flow = m.SamlLogoutFlow(token_hash=lookup_hash(token), user_id=user_id, origin_app_id=origin.id if origin else None,
                            origin_request_id=origin_request_id, origin_relay_state=origin_relay_state,
                            pending=[e for _, e in entries], current_app_id=None, current_request_id="", notified=[], failed=failed,
                            partial=partial, done=False, expires_at=now + timedelta(minutes=FLOW_MINUTES))
    db.add(flow)
    db.flush()
    return flow, token


def advance(db: Session, flow: m.SamlLogoutFlow) -> Response:
    """Send the next app's LogoutRequest, or finish the flow."""
    pending = list(flow.pending or [])
    while pending:
        entry = pending.pop(0)
        app = db.get(m.SamlApp, entry["app_id"])
        if not app or not app.enabled or not app.slo_url:
            flow.failed = [*flow.failed, app.name if app else f"app #{entry['app_id']}"]
            flow.partial = True
            continue
        rid, xml = logout_request(app, entry["name_id"], entry["format"], entry["sessions"])
        flow.pending = pending
        flow.current_app_id = app.id
        flow.current_request_id = rid
        db.flush()
        return outgoing(db, app, xml, "SAMLRequest")
    flow.pending = []
    flow.done = True
    flow.current_request_id = ""
    origin = db.get(m.SamlApp, flow.origin_app_id) if flow.origin_app_id else None
    user = db.get(m.User, flow.user_id) if flow.user_id else None
    name = user.username if user else ""
    audit.record(db, "auth", "sso_logout", result="success", actor_type="user", actor=name, username=name, method="saml",
                 client=origin.name if origin else "",
                 detail="single logout complete" if not flow.partial else f"partial: {', '.join(flow.failed)} did not confirm")
    db.flush()
    if origin and origin.enabled and origin.slo_url:
        return outgoing(db, origin, logout_response(origin, flow.origin_request_id, flow.partial), "SAMLResponse", flow.origin_relay_state)
    return RedirectResponse("/signed-out" + ("?partial=1" if flow.partial else ""), 302)
