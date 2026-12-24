"""BER codec and LDAP protocol unit tests, including malformed input and requests captured from a real ldap3 client."""
import socket
import threading

import pytest
from ldap3 import ALL_ATTRIBUTES, NONE, SUBTREE, Connection, Server

from app.ldap_proxy import ber, protocol
from app.ldap_proxy.ber import BerError, Tlv

p = protocol


# ---------------- BER ----------------

@pytest.mark.parametrize("n", [0, 1, 127, 128, 255, 256, 65535, -1, -127, -128, -129, 2**31 - 1, -(2**31)])
def test_int_round_trip_is_minimal(n):
    raw = ber.enc_int(n)
    tlv, end = ber.read_tlv(raw)
    assert end == len(raw) and tlv.tag == 0x02
    assert ber.dec_int(tlv.value) == n
    # minimal two's complement: no redundant leading 0x00 / 0xFF octets
    v = tlv.value
    assert len(v) == 1 or not ((v[0] == 0 and v[1] < 0x80) or (v[0] == 0xFF and v[1] >= 0x80))


def test_int_decoding_limits():
    with pytest.raises(BerError):
        ber.dec_int(b"")
    with pytest.raises(BerError):
        ber.dec_int(b"\x01\x00\x00\x00\x00")
    assert ber.dec_int(b"\x01\x00\x00\x00\x00", max_octets=5) == 2**32


def test_bool_and_strings():
    assert ber.enc_bool(True) == b"\x01\x01\xff" and ber.enc_bool(False) == b"\x01\x01\x00"
    assert ber.dec_bool(b"\xff") is True and ber.dec_bool(b"\x00") is False
    with pytest.raises(BerError):
        ber.dec_bool(b"\x00\x00")
    assert ber.enc_str("héllo") == b"\x04\x06h\xc3\xa9llo"
    assert ber.enc_str(b"\x00\x01") == b"\x04\x02\x00\x01"


def test_long_form_lengths_round_trip():
    for size in (127, 128, 255, 256, 70000):
        raw = ber.enc_str(b"x" * size)
        tlv, end = ber.read_tlv(raw)
        assert end == len(raw) and len(tlv.value) == size
        assert ber.frame_length(raw, 1 << 20) == len(raw)


def test_frame_length_waits_for_more_bytes():
    raw = ber.enc_str(b"x" * 300)
    assert ber.frame_length(b"", 1000) is None
    assert ber.frame_length(raw[:1], 1000) is None
    assert ber.frame_length(raw[:2], 1000) is None  # long form: length octets missing
    assert ber.frame_length(raw[:10], 1000) is None
    assert ber.frame_length(raw, 1000) == len(raw)
    assert ber.frame_length(raw + b"trailing", 1000) == len(raw)


@pytest.mark.parametrize("raw,why", [
    (b"\x30\x80\x00\x00", "indefinite length"),
    (b"\x30\x85\x00\x00\x00\x00\x01", "five length octets"),
    (b"\x30\xff", "reserved length octet"),
    (b"\x1f\x81\x00\x00", "multi-byte tag"),
    (b"\x7f\x01\x00", "multi-byte tag, application class"),
])
def test_frame_length_rejects_bad_framing(raw, why):
    with pytest.raises(BerError):
        ber.frame_length(raw, 1 << 20)


def test_frame_length_rejects_oversize_before_the_body_arrives():
    with pytest.raises(BerError):
        ber.frame_length(b"\x30\x84\x00\x10\x00\x00", 4096)  # declares 1 MiB, only the header was received


def test_non_minimal_long_form_is_tolerated():
    assert ber.frame_length(b"\x04\x81\x01a", 100) == 4
    tlv, _ = ber.read_tlv(b"\x04\x82\x00\x01a")
    assert tlv.value == b"a"


def test_read_tlv_rejects_truncation_and_bad_headers():
    for raw in (b"", b"\x04", b"\x04\x05abc", b"\x04\x82\x01", b"\x04\x80ab", b"\x1f\x01\x00", b"\x04\x85\x00\x00\x00\x00\x00"):
        with pytest.raises(BerError):
            ber.read_tlv(raw)


def test_children_of_primitive_and_malformed():
    with pytest.raises(BerError):
        Tlv(0x04, b"abc").children()
    with pytest.raises(BerError):
        Tlv(0x30, b"\x04\x05ab").children()  # child claims 5 bytes, has 2
    assert [c.value for c in Tlv(0x30, ber.enc_str("a") + ber.enc_str("b")).children()] == [b"a", b"b"]
    with pytest.raises(BerError):
        Tlv(0x30, b"").children(depth=ber.MAX_DEPTH + 1)


def _nest(levels: int) -> bytes:
    raw = ber.enc_str("x")
    for _ in range(levels):
        raw = ber.enc_seq(raw)
    return raw


def test_nesting_depth_limit():
    ber.check_nesting(_nest(ber.MAX_DEPTH))
    with pytest.raises(BerError):
        ber.check_nesting(_nest(ber.MAX_DEPTH + 1))


# ---------------- protocol messages ----------------

def _msg(mid: int, op: bytes, controls: bytes = b"") -> bytes:
    return p.message(mid, op, controls)


def _bind_op(version=3, name="cn=x", password=b"pw") -> bytes:
    return ber.encode(p.BIND_REQ, ber.enc_int(version) + ber.enc_str(name) + ber.encode(0x80, password))


def test_parse_simple_and_sasl_bind():
    msg = p.parse_message(_msg(1, _bind_op()))
    req = p.parse_bind(msg.op)
    assert (req.version, req.name, req.method, req.password) == (3, "cn=x", "simple", b"pw")
    sasl = ber.encode(p.BIND_REQ, ber.enc_int(3) + ber.enc_str("") + ber.encode(0xA3, ber.enc_str("EXTERNAL")))
    req = p.parse_bind(p.parse_message(_msg(2, sasl)).op)
    assert req.method == "sasl" and req.mechanism == "EXTERNAL"


@pytest.mark.parametrize("mid", [0, 2**31, -1])
def test_message_id_range(mid):
    with pytest.raises(p.ProtocolError):
        p.parse_message(ber.enc_seq(ber.enc_int(mid), _bind_op()))


def test_message_id_bounds_are_accepted():
    assert p.parse_message(_msg(1, _bind_op())).message_id == 1
    assert p.parse_message(_msg(2**31 - 1, _bind_op())).message_id == 2**31 - 1


@pytest.mark.parametrize("raw", [
    b"",  # nothing
    ber.enc_str("not a sequence"),
    ber.enc_seq(ber.enc_int(1)),  # no operation
    ber.enc_seq(ber.enc_int(1), _bind_op(), ber.enc_str("junk")),  # garbage where controls belong
    ber.enc_seq(ber.enc_int(1), _bind_op(), ber.encode(0xA0, b""), ber.enc_str("more")),  # too many parts
    ber.enc_seq(ber.enc_int(1), ber.enc_str("x")),  # operation is not an application tag
    _msg(1, _bind_op()) + b"\x00",  # trailing bytes after the message
])
def test_parse_message_rejects_garbage(raw):
    with pytest.raises(p.ProtocolError):
        p.parse_message(raw)


def test_parse_message_rejects_deep_nesting():
    with pytest.raises(p.ProtocolError):
        p.parse_message(ber.enc_seq(ber.enc_int(1), ber.encode(0x60, _nest(ber.MAX_DEPTH + 2))))


def test_parse_message_wraps_truncated_input():
    raw = _msg(1, _bind_op())
    with pytest.raises(p.ProtocolError):
        p.parse_message(raw[:-3])


def test_controls_round_trip():
    controls = [p.Control(p.OID_PAGED_RESULTS, True, ber.enc_seq(ber.enc_int(5), ber.enc_str(b""))), p.Control("1.2.3", False, None)]
    raw = p.encode_controls(controls)
    assert raw[0] == 0xA0 and p.encode_controls([]) == b""
    parsed = p.parse_message(_msg(1, _bind_op(), raw)).controls
    assert [(c.oid, c.critical, c.value) for c in parsed] == [(c.oid, c.critical, c.value) for c in controls]


def test_bind_rejects_odd_shapes():
    with pytest.raises(p.ProtocolError):
        p.parse_bind(Tlv(p.BIND_REQ, ber.enc_int(3) + ber.enc_str("x")))
    with pytest.raises(p.ProtocolError):
        p.parse_bind(Tlv(p.BIND_REQ, ber.enc_int(3) + ber.enc_str("x") + ber.encode(0x85, b"?")))
    with pytest.raises(p.ProtocolError):
        p.parse_bind(Tlv(p.BIND_REQ, ber.enc_int(3) + ber.enc_str(b"\xff\xfe") + ber.encode(0x80, b"pw")))


def _search_op(base="dc=example,dc=com", scope=2, deref=0, size=0, tlimit=0, filt=None, attrs=("*",)) -> bytes:
    filt = filt or ber.encode(0x87, b"objectClass")
    body = (ber.enc_str(base) + ber.enc_int(scope, 0x0A) + ber.enc_int(deref, 0x0A) + ber.enc_int(size) + ber.enc_int(tlimit) + ber.enc_bool(False)
            + filt + ber.enc_seq(*[ber.enc_str(a) for a in attrs]))
    return ber.encode(p.SEARCH_REQ, body)


def test_search_round_trip_keeps_filter_and_attributes_verbatim():
    filt = ber.encode(0xA0, ber.encode(0xA3, ber.enc_str("cn") + ber.enc_str("a*b")) + ber.encode(0x87, b"mail"))
    op = _search_op(filt=filt, attrs=("cn", "mail"), size=7, tlimit=9)
    req = p.parse_search(p.parse_message(_msg(3, op)).op)
    assert (req.base, req.scope, req.size_limit, req.time_limit, req.attributes) == ("dc=example,dc=com", 2, 7, 9, ["cn", "mail"])
    assert req.filter_raw == filt
    assert p.encode_search(req) == op


@pytest.mark.parametrize("kw", [{"scope": 3}, {"deref": 4}, {"size": -1}, {"tlimit": -5}])
def test_search_parameter_validation(kw):
    with pytest.raises(p.ProtocolError):
        p.parse_search(p.parse_message(_msg(1, _search_op(**kw))).op)


def test_search_rejects_missing_parts():
    with pytest.raises(p.ProtocolError):
        p.parse_search(Tlv(p.SEARCH_REQ, ber.enc_str("dc=x")))


def test_extended_request_parse():
    op = ber.encode(p.EXT_REQ, ber.enc_str(p.OID_STARTTLS, 0x80))
    assert p.parse_extended(Tlv(*_tlv(op))) == (p.OID_STARTTLS, None)
    op = ber.encode(p.EXT_REQ, ber.enc_str("1.2.3", 0x80) + ber.enc_str(b"v", 0x81))
    assert p.parse_extended(Tlv(*_tlv(op))) == ("1.2.3", b"v")
    with pytest.raises(p.ProtocolError):
        p.parse_extended(Tlv(p.EXT_REQ, ber.enc_str("x")))


def _tlv(raw: bytes) -> tuple[int, bytes]:
    t, _ = ber.read_tlv(raw)
    return t.tag, t.value


def test_result_and_notice_encoding():
    raw = p.result(p.BIND_RESP, p.ResultCode.INVALID_CREDENTIALS, "", "x" * 500)
    tlv, _ = ber.read_tlv(raw)
    parts = tlv.children()
    assert tlv.tag == p.BIND_RESP and ber.dec_int(parts[0].value) == 49 and len(parts[2].value) == 200  # diagnostics are capped
    note, _ = ber.read_tlv(p.notice_of_disconnection(p.ResultCode.BUSY, "Too many connections"))
    mid, op = note.children()
    assert ber.dec_int(mid.value) == 0 and op.tag == p.EXT_RESP  # unsolicited: message id 0
    assert p.OID_NOTICE_OF_DISCONNECTION.encode() in op.value


def test_strip_attributes_removes_secrets_only():
    entry = p.search_entry("cn=a,dc=x", {"cn": [b"a"], "userPassword": [b"hash"], "UnicodePwd;binary": [b"\x00"], "mail": [b"a@x", b"b@x"]})
    tlv, _ = ber.read_tlv(entry)
    out, _ = ber.read_tlv(p.strip_attributes(tlv))
    dn, attrs = out.children()
    assert dn.value == b"cn=a,dc=x"
    names = [a.children()[0].value for a in attrs.children()]
    assert names == [b"cn", b"mail"]
    assert [v.value for v in attrs.children()[1].children()[1].children()] == [b"a@x", b"b@x"]


def test_strip_attributes_rejects_malformed_entries():
    with pytest.raises(p.ProtocolError):
        p.strip_attributes(Tlv(p.SEARCH_ENTRY, ber.enc_str("only a dn")))


# ---------------- DN helpers ----------------

def test_normalize_dn_basics():
    assert p.normalize_dn("CN=Alice Example, OU=People ,DC=Example,dc=com") == "cn=alice example,ou=people,dc=example,dc=com"
    assert p.normalize_dn("") == ""
    assert p.normalize_dn("not a dn") is None


def test_normalize_dn_keeps_escaped_edge_spaces():
    bs = "\\"
    plain = p.normalize_dn("cn=svc,dc=example,dc=com")
    for dn in ("cn=svc" + bs + "20,dc=example,dc=com", "cn=" + bs + "20svc,dc=example,dc=com"):
        n = p.normalize_dn(dn)
        assert n is not None and n != plain, dn
    assert p.normalize_dn("cn=svc" + bs + " ,dc=example,dc=com") != plain  # the parser rejects this form (None): refused, never a match
    assert p.normalize_dn("cn= svc ,dc=example,dc=com") == plain  # unescaped spaces around a value are not part of it


def test_normalize_dn_escaped_commas_are_one_value():
    n = p.normalize_dn(r"cn=Smith\, John,ou=People,dc=example,dc=com")
    assert n is not None and n.startswith("cn=smith\\, john,")
    assert p.normalize_dn(r"cn=Smith\2c John,ou=People,dc=example,dc=com") == n  # hex escape means the same thing


def test_dn_within_uses_rdn_boundaries():
    base = "ou=People,dc=example,dc=com"
    assert p.dn_within("ou=people,dc=example,dc=com", base)
    assert p.dn_within("CN=Alice,OU=People,DC=example,DC=com", base)
    assert not p.dn_within("ou=People2,dc=example,dc=com", base)  # shares a string suffix, not an RDN suffix
    assert not p.dn_within("cn=x,ou=aPeople,dc=example,dc=com", base)
    assert not p.dn_within("dc=example,dc=com", base)  # the parent is outside
    assert not p.dn_within("anything", "")  # an empty base never matches
    assert not p.dn_within("garbage", base) and not p.dn_within(base, "garbage")


def test_dn_within_escaped_comma_cannot_forge_a_boundary():
    base = "ou=people,dc=example,dc=com"
    assert not p.dn_within(r"cn=a\,ou=people,dc=example,dc=com", base)
    assert p.dn_within(r"cn=a\,b,ou=people,dc=example,dc=com", base)


def test_normalize_bind_name():
    assert p.normalize_bind_name("CN=Svc, DC=Example,DC=com") == "cn=svc,dc=example,dc=com"
    assert p.normalize_bind_name("  Svc@Example.com ") == "svc@example.com"
    assert p.normalize_bind_name("") == ""


# ---------------- requests captured from a real ldap3 client ----------------

class _Capture:
    """A one-connection server that records the frames ldap3 sends and answers bind and search with success."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.frames: list[bytes] = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        conn, _ = self.sock.accept()
        conn.settimeout(10)
        buf = bytearray()
        try:
            while True:
                n = ber.frame_length(buf, 1 << 20)
                if n is None:
                    chunk = conn.recv(65536)
                    if not chunk:
                        return
                    buf += chunk
                    continue
                data = bytes(buf[:n])
                del buf[:n]
                self.frames.append(data)
                msg = p.parse_message(data)
                if msg.op.tag == p.BIND_REQ:
                    conn.sendall(p.message(msg.message_id, p.result(p.BIND_RESP, 0)))
                elif msg.op.tag == p.SEARCH_REQ:
                    conn.sendall(p.message(msg.message_id, p.result(p.SEARCH_DONE, 0)))
                elif msg.op.tag == p.UNBIND_REQ:
                    return
        except (OSError, p.ProtocolError, BerError):
            return
        finally:
            conn.close()
            self.sock.close()


def test_parses_requests_captured_from_ldap3():
    cap = _Capture()
    conn = Connection(Server("127.0.0.1", port=cap.port, get_info=NONE), user="cn=svc,dc=example,dc=com", password="s3cret!", receive_timeout=10)
    assert conn.bind()
    conn.search("ou=People,dc=example,dc=com", "(&(objectClass=user)(sAMAccountName=alice))", SUBTREE, attributes=ALL_ATTRIBUTES, size_limit=5)
    conn.unbind()
    cap.thread.join(10)
    assert len(cap.frames) >= 2
    bind = p.parse_bind(p.parse_message(cap.frames[0]).op)
    assert (bind.version, bind.name, bind.method, bind.password) == (3, "cn=svc,dc=example,dc=com", "simple", b"s3cret!")
    search_msg = p.parse_message(cap.frames[1])
    req = p.parse_search(search_msg.op)
    assert (req.base, req.scope, req.size_limit) == ("ou=People,dc=example,dc=com", 2, 5)
    assert req.filter_raw[0] == 0xA0  # and
    assert p.encode_search(req) == ber.encode(*_tlv_pair(search_msg.op))


def _tlv_pair(op: Tlv) -> tuple[int, bytes]:
    return op.tag, op.value
