"""Async raw LDAP client for the upstream directory (bind and search forwarding)."""
import asyncio
import ssl
from collections.abc import AsyncIterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from .ber import BerError, Tlv, dec_int, enc_int, enc_str, encode, frame_length
from .protocol import (
    ABANDON_REQ,
    BIND_REQ,
    BIND_RESP,
    EXT_REQ,
    EXT_RESP,
    OID_STARTTLS,
    SEARCH_DONE,
    SEARCH_ENTRY,
    SEARCH_REF,
    UNBIND_REQ,
    Control,
    LdapMessage,
    ProtocolError,
    SearchRequest,
    encode_controls,
    encode_search,
    message,
    parse_message,
)

MAX_UPSTREAM_MESSAGE = 4 * 1024 * 1024
READ_TIMEOUT_CAP = 35.0


class UpstreamError(Exception):
    pass


class UpstreamTimeout(UpstreamError):
    pass


@dataclass(frozen=True)
class DirSnapshot:
    id: int
    name: str
    kind: str
    url: str
    start_tls: bool
    verify_tls: bool
    base_dn: str
    enabled: bool = True

    @property
    def encrypted(self) -> bool:
        return self.url.lower().startswith("ldaps://") or self.start_tls


def _tls_context(verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class Upstream:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        self._buf = bytearray()
        self.last_message_id = 0
        self._closed = False

    @classmethod
    async def connect(cls, d: DirSnapshot, timeout: float = 5.0) -> "Upstream":
        parts = urlsplit(d.url)
        scheme = parts.scheme.lower()
        if scheme not in ("ldap", "ldaps") or not parts.hostname:
            raise UpstreamError("unsupported directory URL")
        host = parts.hostname
        ldaps = scheme == "ldaps"
        try:
            port = parts.port or (636 if ldaps else 389)
        except ValueError as e:
            raise UpstreamError("bad directory URL") from e
        ctx = _tls_context(d.verify_tls) if (ldaps or d.start_tls) else None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx if ldaps else None, server_hostname=host if ldaps else None,
                                        ssl_handshake_timeout=timeout if ldaps else None),
                timeout)
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as e:
            raise UpstreamError(f"connect failed: {type(e).__name__}") from e
        up = cls(reader, writer)
        try:
            if d.start_tls and not ldaps:
                await up._start_tls(ctx, host, timeout)
        except BaseException:
            await up.close()
            raise
        return up

    async def _start_tls(self, ctx: ssl.SSLContext | None, host: str, timeout: float) -> None:
        mid = self._next_id()
        body = encode(EXT_REQ, enc_str(OID_STARTTLS, 0x80))
        await self._write(message(mid, body))
        msg = await self._recv(timeout, mid)
        if msg.op.tag != EXT_RESP or self._result_code(msg) != 0:
            raise UpstreamError("StartTLS refused")
        if self._buf:
            raise UpstreamError("unexpected data before TLS")
        try:
            await asyncio.wait_for(self._writer.start_tls(ctx, server_hostname=host), timeout)
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as e:
            raise UpstreamError(f"StartTLS failed: {type(e).__name__}") from e

    # ---- low level ----

    def _next_id(self) -> int:
        self.last_message_id = self.last_message_id % (2**31 - 2) + 1
        return self.last_message_id

    async def _write(self, data: bytes) -> None:
        if self._closed:
            raise UpstreamError("connection closed")
        try:
            self._writer.write(data)
            await asyncio.wait_for(self._writer.drain(), 10)
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as e:
            raise UpstreamError(f"write failed: {type(e).__name__}") from e

    async def _recv(self, timeout: float, want_id: int | None = None) -> LdapMessage:
        """Read the next LDAP message (skipping messages with another id when want_id is given)."""
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout
        while True:
            try:
                n = frame_length(self._buf, MAX_UPSTREAM_MESSAGE)
            except BerError as e:
                raise UpstreamError("malformed upstream message") from e
            if n is None:
                remaining = end - loop.time()
                if remaining <= 0:
                    raise UpstreamTimeout("timeout")
                try:
                    chunk = await asyncio.wait_for(self._reader.read(65536), remaining)
                except asyncio.TimeoutError as e:
                    raise UpstreamTimeout("timeout") from e
                except (OSError, ssl.SSLError) as e:
                    raise UpstreamError(f"read failed: {type(e).__name__}") from e
                if not chunk:
                    raise UpstreamError("connection closed by directory")
                self._buf += chunk
                continue
            data = bytes(self._buf[:n])
            del self._buf[:n]
            try:
                msg = parse_message(data)
            except ProtocolError as e:
                raise UpstreamError("malformed upstream message") from e
            if want_id is not None and msg.message_id != want_id:
                continue  # stale reply to an abandoned request
            return msg

    @staticmethod
    def _result_code(msg: LdapMessage) -> int:
        try:
            return dec_int(msg.op.children()[0].value)
        except (BerError, IndexError) as e:
            raise UpstreamError("malformed result") from e

    # ---- operations ----

    async def bind(self, dn: str, password: str) -> int:
        mid = self._next_id()
        body = encode(BIND_REQ, enc_int(3) + enc_str(dn) + encode(0x80, password.encode("utf-8")))
        await self._write(message(mid, body))
        msg = await self._recv(10.0, mid)
        if msg.op.tag != BIND_RESP:
            raise UpstreamError("unexpected reply to bind")
        return self._result_code(msg)

    async def search(self, req: SearchRequest, controls: list[Control], deadline: float) -> AsyncIterator[tuple[int, Tlv, list[Control]]]:
        """Forward a search. Yields (op_tag, op_tlv, response_controls) for entries, references and the final done message."""
        mid = self._next_id()
        await self._write(message(mid, encode_search(req), encode_controls(controls)))
        loop = asyncio.get_running_loop()
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise UpstreamTimeout("search deadline passed")
            msg = await self._recv(min(remaining, READ_TIMEOUT_CAP), mid)
            tag = msg.op.tag
            if tag not in (SEARCH_ENTRY, SEARCH_REF, SEARCH_DONE):
                raise UpstreamError("unexpected reply to search")
            yield tag, msg.op, msg.controls
            if tag == SEARCH_DONE:
                return

    async def abandon(self, message_id: int) -> None:
        try:
            await self._write(message(self._next_id(), encode(ABANDON_REQ, enc_int(message_id)[2:])))
        except UpstreamError:
            pass

    async def close(self) -> None:
        if self._closed:
            return
        try:
            self._writer.write(message(self._next_id(), encode(UNBIND_REQ, b"")))
            await asyncio.wait_for(self._writer.drain(), 2)
        except (OSError, ssl.SSLError, asyncio.TimeoutError, RuntimeError):
            pass
        self._closed = True
        try:
            self._writer.close()
            await asyncio.wait_for(self._writer.wait_closed(), 2)
        except (OSError, ssl.SSLError, asyncio.TimeoutError, RuntimeError):
            pass
