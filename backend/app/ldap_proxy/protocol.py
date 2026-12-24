"""LDAPv3 message parsing and encoding (RFC 4511) for the subset the proxy speaks."""
from dataclasses import dataclass
from enum import IntEnum
from typing import Literal

from ldap3.utils.dn import parse_dn

from .ber import BerError, Tlv, check_nesting, dec_bool, dec_int, enc_bool, enc_int, enc_seq, enc_set, enc_str, encode, read_tlv

DIAGNOSTIC_MAX = 200


class ResultCode(IntEnum):
    SUCCESS = 0
    OPERATIONS_ERROR = 1
    PROTOCOL_ERROR = 2
    TIME_LIMIT_EXCEEDED = 3
    SIZE_LIMIT_EXCEEDED = 4
    AUTH_METHOD_NOT_SUPPORTED = 7
    REFERRAL = 10
    UNAVAILABLE_CRITICAL_EXTENSION = 12
    CONFIDENTIALITY_REQUIRED = 13
    NO_SUCH_OBJECT = 32
    INVALID_DN_SYNTAX = 34
    INVALID_CREDENTIALS = 49
    INSUFFICIENT_ACCESS_RIGHTS = 50
    BUSY = 51
    UNAVAILABLE = 52
    UNWILLING_TO_PERFORM = 53
    OTHER = 80


# Application tags (identifier octets)
BIND_REQ = 0x60
BIND_RESP = 0x61
UNBIND_REQ = 0x42
SEARCH_REQ = 0x63
SEARCH_ENTRY = 0x64
SEARCH_DONE = 0x65
SEARCH_REF = 0x73
MODIFY_REQ = 0x66
MODIFY_RESP = 0x67
ADD_REQ = 0x68
ADD_RESP = 0x69
DEL_REQ = 0x4A
DEL_RESP = 0x6B
MODDN_REQ = 0x6C
MODDN_RESP = 0x6D
COMPARE_REQ = 0x6E
COMPARE_RESP = 0x6F
ABANDON_REQ = 0x50
EXT_REQ = 0x77
EXT_RESP = 0x78
WRITE_OPS = {MODIFY_REQ: MODIFY_RESP, ADD_REQ: ADD_RESP, DEL_REQ: DEL_RESP, MODDN_REQ: MODDN_RESP, COMPARE_REQ: COMPARE_RESP}

OID_STARTTLS = "1.3.6.1.4.1.1466.20037"
OID_WHOAMI = "1.3.6.1.4.1.4203.1.11.3"
OID_NOTICE_OF_DISCONNECTION = "1.3.6.1.4.1.1466.20036"
OID_PAGED_RESULTS = "1.2.840.113556.1.4.319"
FORWARDED_CONTROLS = frozenset({OID_PAGED_RESULTS})
# Attribute name -> OID. A directory accepts either form in a request, and may answer with the OID.
SECRET_ATTRIBUTE_OIDS = {
    "userPassword": "2.5.4.35",
    "authPassword": "1.3.6.1.4.1.4203.1.3.4",
    "pwdHistory": "1.3.6.1.4.1.42.2.27.8.1.20",
    "unicodePwd": "1.2.840.113556.1.4.90",
    "dBCSPwd": "1.2.840.113556.1.4.55",
    "ntPwdHistory": "1.2.840.113556.1.4.94",
    "lmPwdHistory": "1.2.840.113556.1.4.160",
    "supplementalCredentials": "1.2.840.113556.1.4.125",
    "msDS-ManagedPassword": "1.2.840.113556.1.4.2196",
    "ms-Mcs-AdmPwd": "1.2.840.113556.1.8000.2554.50051.45980.28112.18903.35903.6685103.1224907.2.1",
    "msLAPS-Password": "1.2.840.113556.1.6.44.1.2",
    "msLAPS-EncryptedPassword": "1.2.840.113556.1.6.44.1.3",
    "msLAPS-EncryptedPasswordHistory": "1.2.840.113556.1.6.44.1.4",
    "msLAPS-EncryptedDSRMPassword": "1.2.840.113556.1.6.44.1.5",
    "msLAPS-EncryptedDSRMPasswordHistory": "1.2.840.113556.1.6.44.1.6",
    "sambaLMPassword": "1.3.6.1.4.1.7165.2.1.24",
    "sambaNTPassword": "1.3.6.1.4.1.7165.2.1.25",
    "sambaPasswordHistory": "1.3.6.1.4.1.7165.2.1.54",
}
SECRET_ATTRIBUTES = frozenset(a.lower() for a in SECRET_ATTRIBUTE_OIDS) | frozenset(SECRET_ATTRIBUTE_OIDS.values())


class ProtocolError(ValueError):
    """Malformed LDAP (maps to a notice of disconnection and a closed connection)."""


@dataclass
class Control:
    oid: str
    critical: bool
    value: bytes | None


@dataclass
class LdapMessage:
    message_id: int
    op: Tlv
    controls: list[Control]


@dataclass
class BindRequest:
    version: int
    name: str
    method: Literal["simple", "sasl"]
    password: bytes
    mechanism: str


@dataclass
class SearchRequest:
    base: str
    scope: int
    deref: int
    size_limit: int
    time_limit: int
    types_only: bool
    filter_raw: bytes  # complete filter TLV, opaque
    attributes_raw: bytes  # complete AttributeSelection TLV, opaque
    attributes: list[str]


def _text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ProtocolError("invalid UTF-8") from e


def _expect(tlv: Tlv, tag: int) -> Tlv:
    if tlv.tag != tag:
        raise ProtocolError("unexpected element")
    return tlv


# ---------------- parsing ----------------

def parse_controls(tlv: Tlv | None) -> list[Control]:
    if tlv is None:
        return []
    out: list[Control] = []
    try:
        for c in tlv.children():
            parts = _expect(c, 0x30).children()
            if not parts:
                raise ProtocolError("empty control")
            oid = _text(_expect(parts[0], 0x04).value)
            critical, value = False, None
            for p in parts[1:]:
                if p.tag == 0x01:
                    critical = dec_bool(p.value)
                elif p.tag == 0x04:
                    value = p.value
                else:
                    raise ProtocolError("unexpected element in control")
            out.append(Control(oid, critical, value))
    except BerError as e:
        raise ProtocolError(str(e)) from e
    return out


def parse_message(data: bytes) -> LdapMessage:
    try:
        tlv, end = read_tlv(data, 0)
        if end != len(data):
            raise ProtocolError("trailing bytes after message")
        _expect(tlv, 0x30)
        check_nesting(data)
        parts = tlv.children()
        if len(parts) not in (2, 3):
            raise ProtocolError("bad message")
        mid = dec_int(_expect(parts[0], 0x02).value)
        if not 1 <= mid <= 2**31 - 1:
            raise ProtocolError("bad message id")
        op = parts[1]
        if op.tag & 0xC0 != 0x40:
            raise ProtocolError("not a protocol operation")
        controls: list[Control] = []
        if len(parts) == 3:
            controls = parse_controls(_expect(parts[2], 0xA0))
        return LdapMessage(mid, op, controls)
    except BerError as e:
        raise ProtocolError(str(e)) from e


def parse_bind(op: Tlv) -> BindRequest:
    try:
        _expect(op, BIND_REQ)
        parts = op.children()
        if len(parts) != 3:
            raise ProtocolError("bad bind request")
        version = dec_int(_expect(parts[0], 0x02).value)
        name = _text(_expect(parts[1], 0x04).value)
        auth = parts[2]
        if auth.tag == 0x80:
            return BindRequest(version, name, "simple", auth.value, "")
        if auth.tag == 0xA3:
            sasl = auth.children()
            mech = _text(_expect(sasl[0], 0x04).value) if sasl else ""
            return BindRequest(version, name, "sasl", b"", mech)
        raise ProtocolError("unknown authentication choice")
    except BerError as e:
        raise ProtocolError(str(e)) from e


def parse_search(op: Tlv) -> SearchRequest:
    try:
        _expect(op, SEARCH_REQ)
        p = op.children()
        if len(p) != 8:
            raise ProtocolError("bad search request")
        base = _text(_expect(p[0], 0x04).value)
        scope = dec_int(_expect(p[1], 0x0A).value)
        deref = dec_int(_expect(p[2], 0x0A).value)
        size = dec_int(_expect(p[3], 0x02).value)
        tlimit = dec_int(_expect(p[4], 0x02).value)
        types_only = dec_bool(_expect(p[5], 0x01).value)
        if scope not in (0, 1, 2) or deref not in (0, 1, 2, 3) or size < 0 or tlimit < 0:
            raise ProtocolError("bad search parameters")
        filt = p[6]
        if filt.tag & 0xC0 != 0x80:
            raise ProtocolError("bad filter")
        attrs_tlv = _expect(p[7], 0x30)
        attrs = [_text(_expect(a, 0x04).value) for a in attrs_tlv.children()]
        return SearchRequest(base, scope, deref, size, tlimit, types_only, filt.encode(), attrs_tlv.encode(), attrs)
    except BerError as e:
        raise ProtocolError(str(e)) from e


def encode_search(req: SearchRequest) -> bytes:
    body = (enc_str(req.base) + enc_int(req.scope, 0x0A) + enc_int(req.deref, 0x0A) + enc_int(req.size_limit) + enc_int(req.time_limit)
            + enc_bool(req.types_only) + req.filter_raw + req.attributes_raw)
    return encode(SEARCH_REQ, body)


def parse_extended(op: Tlv) -> tuple[str, bytes | None]:
    try:
        _expect(op, EXT_REQ)
        parts = op.children()
        if not parts or parts[0].tag != 0x80:
            raise ProtocolError("bad extended request")
        value = None
        for p in parts[1:]:
            if p.tag != 0x81:
                raise ProtocolError("bad extended request")
            value = p.value
        return _text(parts[0].value), value
    except BerError as e:
        raise ProtocolError(str(e)) from e


# ---------------- encoding ----------------

def encode_controls(controls: list[Control]) -> bytes:
    if not controls:
        return b""
    items = []
    for c in controls:
        parts = [enc_str(c.oid)]
        if c.critical:
            parts.append(enc_bool(True))
        if c.value is not None:
            parts.append(enc_str(c.value))
        items.append(enc_seq(*parts))
    return encode(0xA0, b"".join(items))


def result(op_tag: int, code: ResultCode | int, matched_dn: str = "", message: str = "", extra: bytes = b"") -> bytes:
    return encode(op_tag, enc_int(int(code), 0x0A) + enc_str(matched_dn) + enc_str(message[:DIAGNOSTIC_MAX]) + extra)


def message(message_id: int, op: bytes, controls: bytes = b"") -> bytes:
    return enc_seq(enc_int(message_id), op, controls)


def extended_response(code: ResultCode | int, message: str = "", name: str | None = None, value: bytes | None = None) -> bytes:
    extra = b""
    if name is not None:
        extra += enc_str(name, 0x8A)
    if value is not None:
        extra += enc_str(value, 0x8B)
    return result(EXT_RESP, code, "", message, extra)


def notice_of_disconnection(code: ResultCode, msg: str) -> bytes:
    return message(0, extended_response(code, msg, name=OID_NOTICE_OF_DISCONNECTION))


def search_entry(dn: str, attrs: dict[str, list[bytes]]) -> bytes:
    items = [enc_seq(enc_str(name), enc_set(*[enc_str(v) for v in values])) for name, values in attrs.items()]
    return encode(SEARCH_ENTRY, enc_str(dn) + enc_seq(*items))


def is_secret_attribute(name: str, denied: frozenset[str] = SECRET_ATTRIBUTES) -> bool:
    """True for a denied attribute given by name or OID, with or without options (";binary") or the old "OID." prefix."""
    return name.split(";", 1)[0].strip().lower().removeprefix("oid.") in denied


_FILTER_SETS = (0xA0, 0xA1, 0xA2)  # and, or, not
_FILTER_ASSERTIONS = (0xA3, 0xA4, 0xA5, 0xA6, 0xA8)  # equality, substrings, >=, <=, approx: the attribute comes first
_FILTER_PRESENT = 0x87
_FILTER_EXTENSIBLE = 0xA9


def filter_uses_secret(filter_raw: bytes) -> bool:
    """True if a search filter tests a secret attribute. Removing the attribute from the results is not enough: a caller could still
    guess its value one character at a time from which filters match. An extensible match without an attribute tests every attribute
    the rule applies to, so it counts as well."""

    def walk(f: Tlv) -> bool:
        if f.tag in _FILTER_SETS:
            return any([walk(c) for c in f.children()])  # a list, so that every branch is validated
        if f.tag in _FILTER_ASSERTIONS:
            return is_secret_attribute(_text(_expect(f.children()[0], 0x04).value))
        if f.tag == _FILTER_PRESENT:
            return is_secret_attribute(_text(f.value))
        if f.tag == _FILTER_EXTENSIBLE:
            types = [c for c in f.children() if c.tag == 0x82]
            return not types or any(is_secret_attribute(_text(c.value)) for c in types)
        raise ProtocolError("unknown filter")

    try:
        tlv, end = read_tlv(filter_raw, 0)
        if end != len(filter_raw):
            raise ProtocolError("bad filter")
        return walk(tlv)
    except (BerError, IndexError) as e:
        raise ProtocolError("bad filter") from e


def strip_attributes(entry_op: Tlv, denied: frozenset[str] = SECRET_ATTRIBUTES) -> bytes:
    """Re-encode a SearchResultEntry without the denied attributes (attribute options such as ;binary are ignored)."""
    try:
        parts = _expect(entry_op, SEARCH_ENTRY).children()
        if len(parts) != 2:
            raise ProtocolError("bad search entry")
        kept = []
        for attr in _expect(parts[1], 0x30).children():
            name = _text(_expect(attr, 0x30).children()[0].value)
            if is_secret_attribute(name, denied):
                continue
            kept.append(attr.encode())
        return encode(SEARCH_ENTRY, parts[0].encode() + enc_seq(*kept))
    except (BerError, IndexError) as e:
        raise ProtocolError("bad search entry") from e


# ---------------- DN helpers ----------------

_HEX = "0123456789abcdefABCDEF"
_ESCAPE_CHARS = set('\\,+"<>;=#')


def _unescape(value: str) -> str:
    raw = value.encode("utf-8")
    out = bytearray()
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == 0x5C and i + 1 < len(raw):
            if i + 2 < len(raw) and chr(raw[i + 1]) in _HEX and chr(raw[i + 2]) in _HEX:
                out.append(int(raw[i + 1:i + 3].decode(), 16))
                i += 3
                continue
            out.append(raw[i + 1])
            i += 2
            continue
        out.append(c)
        i += 1
    return out.decode("utf-8", "replace")


def _strip_unescaped(value: str) -> str:
    """Strip surrounding whitespace that is not escaped. An escaped space ("\\ " or "\\20") is part of the value, so
    "cn=svc\\20" must never normalise to the same DN as "cn=svc"."""
    value = value.lstrip()
    while value and value[-1].isspace():
        backslashes = len(value[:-1]) - len(value[:-1].rstrip("\\"))
        if backslashes % 2:  # the trailing space is escaped
            break
        value = value[:-1]
    return value


def _escape(value: str) -> str:
    return "".join("\\" + ch if ch in _ESCAPE_CHARS else ch for ch in value)


def split_dn(dn: str) -> list[str] | None:
    """Canonical RDN list (most specific first), lowercased, or None if the DN is not valid. "" is the root (empty list)."""
    if not isinstance(dn, str):
        return None
    dn = dn.strip()
    if dn == "":
        return []
    if "=" not in dn:
        return None
    try:
        triples = parse_dn(dn, strip=True)
    except Exception:  # noqa: BLE001 - any parser failure means "not a valid DN"
        return None
    rdns: list[list[str]] = []
    new = True
    try:
        for attr, value, sep in triples:
            attr = str(attr).strip().lower()
            value = _escape(_unescape(_strip_unescaped(str(value))).lower())
            if not attr or "=" in attr:
                return None
            if new:
                rdns.append([])
            rdns[-1].append(f"{attr}={value}")
            new = sep != "+"
    except (TypeError, ValueError):
        return None
    return ["+".join(sorted(r)) for r in rdns]


def normalize_dn(dn: str) -> str | None:
    rdns = split_dn(dn)
    return None if rdns is None else ",".join(rdns)


def dn_within(dn: str, base: str) -> bool:
    """True if dn equals base or lies below it, compared on RDN boundaries. An empty base never matches."""
    d, b = split_dn(dn), split_dn(base)
    if d is None or b is None or not b:
        return False
    return len(d) >= len(b) and d[len(d) - len(b):] == b


def normalize_bind_name(name: str) -> str | None:
    if "=" in name:
        return normalize_dn(name)
    return name.strip().lower()
