"""A small fake upstream LDAP server for tests, built on the proxy's own BER codec (helper module: no test_ prefix, not collected)."""
import asyncio
import threading

from app.ldap_proxy.ber import BerError, Tlv, enc_int, enc_seq, enc_str, frame_length, read_tlv
from app.ldap_proxy.protocol import (
    ABANDON_REQ,
    BIND_REQ,
    BIND_RESP,
    EXT_REQ,
    OID_PAGED_RESULTS,
    SEARCH_DONE,
    SEARCH_REF,
    SEARCH_REQ,
    UNBIND_REQ,
    Control,
    ProtocolError,
    encode_controls,
    message,
    normalize_bind_name,
    parse_bind,
    parse_message,
    parse_search,
    result,
    search_entry,
    split_dn,
)


class FakeLdap:
    """Entries are {dn: {attribute: [values]}}. passwords maps a bind DN (case-insensitive) to its password."""

    def __init__(self, entries: dict[str, dict[str, list[str]]], passwords: dict[str, str]) -> None:
        self.entries = entries
        self.passwords = {normalize_bind_name(k): v for k, v in passwords.items()}
        self.bind_log: list[tuple[str, bool]] = []
        self.search_log: list[dict] = []
        self.ignore_size_limit = False  # make the proxy enforce the cap itself
        self.emit_reference = False  # send a SearchResultReference after the entries
        self.done_referral = False  # finish with resultCode referral
        self.reply_garbage = False  # answer searches with a non-LDAP frame
        self.reply_oversized = False  # answer searches with a frame header that declares 16 MiB
        self.search_delay = 0.0
        self.fail_base: dict[str, int] = {}  # result code for a search with exactly this base
        self.port = 0
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.AbstractServer | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._writers: set[asyncio.StreamWriter] = set()

    # ---- lifecycle ----

    def start(self) -> int:
        self._thread = threading.Thread(target=lambda: asyncio.run(self._main()), daemon=True, name="fake-ldap")
        self._thread.start()
        assert self._ready.wait(10), "fake LDAP server did not start"
        return self.port

    async def _main(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._server = await asyncio.start_server(self._client, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        self._stop = asyncio.Event()
        self._ready.set()
        await self._stop.wait()
        self._server.close()
        for w in list(self._writers):
            w.close()

    def stop(self) -> None:
        if self._loop is not None and self._thread is not None and self._thread.is_alive():
            self._loop.call_soon_threadsafe(self._stop.set)
            self._thread.join(5)

    @property
    def binds(self) -> int:
        return len(self.bind_log)

    # ---- protocol ----

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._writers.add(writer)
        buf = bytearray()
        try:
            while True:
                n = frame_length(buf, 1 << 22)
                if n is None:
                    chunk = await reader.read(65536)
                    if not chunk:
                        return
                    buf += chunk
                    continue
                data = bytes(buf[:n])
                del buf[:n]
                if not await self._handle(parse_message(data), writer):
                    return
        except (BerError, ProtocolError, OSError):
            return
        finally:
            self._writers.discard(writer)
            writer.close()

    async def _send(self, writer: asyncio.StreamWriter, data: bytes) -> None:
        writer.write(data)
        await writer.drain()

    async def _handle(self, msg, writer: asyncio.StreamWriter) -> bool:
        tag, mid = msg.op.tag, msg.message_id
        if tag == UNBIND_REQ:
            return False
        if tag == ABANDON_REQ:
            return True
        if tag == BIND_REQ:
            req = parse_bind(msg.op)
            dn = req.name
            expected = self.passwords.get(normalize_bind_name(dn))
            ok = expected is not None and req.password.decode("utf-8", "replace") == expected and req.password != b""
            self.bind_log.append((dn, ok))
            await self._send(writer, message(mid, result(BIND_RESP, 0 if ok else 49, "", "" if ok else "invalid credentials")))
            return True
        if tag == SEARCH_REQ:
            await self._search(mid, msg, writer)
            return True
        if tag == EXT_REQ:
            await self._send(writer, message(mid, result(0x78, 2, "", "not supported")))
            return True
        await self._send(writer, message(mid, result(0x65, 2, "", "unsupported")))
        return True

    # ---- search ----

    def _matches(self, flt: Tlv, attrs: dict[str, list[str]]) -> bool:
        low = {k.lower(): v for k, v in attrs.items()}
        t = flt.tag
        if t == 0xA0:
            return all(self._matches(c, attrs) for c in flt.children())
        if t == 0xA1:
            return any(self._matches(c, attrs) for c in flt.children())
        if t == 0xA2:
            return not self._matches(flt.children()[0], attrs)
        if t == 0xA3:
            name, value = flt.children()
            want = value.value.decode("utf-8", "replace").lower()
            return any(v.lower() == want for v in low.get(name.value.decode().lower(), []))
        if t == 0x87:
            return flt.value.decode().lower() in low
        return True

    def _in_scope(self, dn: str, base: str, scope: int) -> bool:
        d, b = split_dn(dn), split_dn(base)
        if d is None or b is None:
            return False
        if scope == 0:
            return d == b
        if scope == 1:
            return len(d) == len(b) + 1 and d[1:] == b
        return len(d) >= len(b) and d[len(d) - len(b):] == b

    async def _search(self, mid: int, msg, writer: asyncio.StreamWriter) -> None:
        if self.reply_garbage:
            await self._send(writer, b"\xff\xff\xff\xff")
            return
        if self.reply_oversized:
            await self._send(writer, b"\x30\x84\x01\x00\x00\x00")
            return
        req = parse_search(msg.op)
        if self.search_delay:
            await asyncio.sleep(self.search_delay)
        flt, _ = read_tlv(req.filter_raw, 0)
        hits = [(dn, a) for dn, a in self.entries.items() if self._in_scope(dn, req.base, req.scope) and self._matches(flt, a)]
        self.search_log.append({"base": req.base, "scope": req.scope, "size_limit": req.size_limit, "time_limit": req.time_limit,
                                "controls": [c.oid for c in msg.controls], "hits": len(hits)})
        paged = next((c for c in msg.controls if c.oid == OID_PAGED_RESULTS), None)
        cookie_out = b""
        start = 0
        if paged is not None and paged.value is not None:
            size_tlv, cookie_tlv = read_tlv(paged.value, 0)[0].children()
            page_size = int.from_bytes(size_tlv.value, "big", signed=True)
            start = int(cookie_tlv.value.decode()) if cookie_tlv.value else 0
            end = start + page_size
            cookie_out = str(end).encode() if end < len(hits) else b""
            hits = hits[start:end]
        code = self.fail_base.get(req.base, 0)
        if code:
            hits = []
        if req.size_limit and not self.ignore_size_limit and len(hits) > req.size_limit:
            hits, code = hits[:req.size_limit], 4
        for dn, attrs in hits:
            await self._send(writer, message(mid, search_entry(dn, {k: [x.encode() for x in v] for k, v in attrs.items()})))
        if self.emit_reference:
            await self._send(writer, message(mid, enc_seq(enc_str("ldap://elsewhere.example.com/dc=x"), tag=SEARCH_REF)))
        if self.done_referral:
            code = 10
        controls = b""
        if paged is not None:
            value = enc_seq(enc_int(len(hits)), enc_str(cookie_out))
            controls = encode_controls([Control(OID_PAGED_RESULTS, False, value)])
        await self._send(writer, message(mid, result(SEARCH_DONE, code, "", ""), controls))


def sample_directory() -> tuple[dict[str, dict[str, list[str]]], dict[str, str]]:
    """Entries and bind passwords for the directory used by the proxy tests."""
    base = "dc=example,dc=com"
    entries: dict[str, dict[str, list[str]]] = {
        base: {"objectClass": ["top", "domain"], "dc": ["example"]},
        f"ou=People,{base}": {"objectClass": ["top", "organizationalUnit"], "ou": ["People"]},
        f"ou=People2,{base}": {"objectClass": ["top", "organizationalUnit"], "ou": ["People2"]},
        f"cn=svc,{base}": {"objectClass": ["top", "person"], "cn": ["svc"]},
    }
    passwords = {f"cn=svc,{base}": "svc-secret"}
    for name in ("alice", "bob", "carol"):
        dn = f"cn={name.title()},ou=People,{base}"
        entries[dn] = {"objectClass": ["top", "person", "user"], "objectCategory": ["person"], "sAMAccountName": [name], "cn": [name.title()],
                       "mail": [f"{name}@example.com"], "displayName": [name.title()], "userAccountControl": ["512"],
                       "userPassword": ["hash-must-not-leak"], "unicodePwd": ["also-secret"]}
        passwords[dn] = f"{name}-pass"
    entries[f"cn=Mallory,ou=People2,{base}"] = {"objectClass": ["top", "person", "user"], "sAMAccountName": ["mallory"], "cn": ["Mallory"]}
    return entries, passwords
