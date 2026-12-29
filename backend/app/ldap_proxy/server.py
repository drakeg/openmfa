"""asyncio LDAP listeners and the per-connection state machine. Every handler fails closed."""
import asyncio
import dataclasses
import functools
import logging
import socket
import ssl
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from .. import __version__
from ..config import Settings
from ..db import SessionLocal
from ..services import attempts
from . import service
from .ber import BerError, frame_length
from .protocol import (
    ABANDON_REQ,
    BIND_REQ,
    BIND_RESP,
    EXT_REQ,
    EXT_RESP,
    FORWARDED_CONTROLS,
    OID_PAGED_RESULTS,
    OID_STARTTLS,
    OID_WHOAMI,
    SEARCH_DONE,
    SEARCH_ENTRY,
    SEARCH_REF,
    SEARCH_REQ,
    UNBIND_REQ,
    WRITE_OPS,
    Control,
    ProtocolError,
    ResultCode,
    SearchRequest,
    dn_within,
    encode_controls,
    extended_response,
    filter_uses_secret,
    message,
    normalize_bind_name,
    normalize_dn,
    notice_of_disconnection,
    parse_bind,
    parse_extended,
    parse_message,
    parse_search,
    result,
    search_entry,
    strip_attributes,
)
from .upstream import Upstream, UpstreamError, UpstreamTimeout

log = logging.getLogger("openmfa.ldap_proxy")

SYNC_WAIT_SECONDS = 10
REFUSAL_AUDIT_INTERVAL = 60.0
REFUSAL_TRACKED_IPS = 10_000
MAX_DIAGNOSTIC = 200
RESPONSE_TAG = {BIND_REQ: BIND_RESP, SEARCH_REQ: SEARCH_DONE, EXT_REQ: EXT_RESP, **WRITE_OPS}


class ProxyConfigError(Exception):
    pass


class BusyError(Exception):
    pass


@dataclass
class ProxyConfig:
    host: str = "0.0.0.0"
    ldap_port: int | None = 1389  # None = off; 0 = ephemeral (tests)
    ldaps_port: int | None = None
    tls_cert: str = ""
    tls_key: str = ""
    max_connections: int = 200
    max_connections_per_ip: int = 20
    idle_timeout: float = 120.0  # to receive the next complete request
    write_timeout: float = 60.0  # total time one response may wait for the client to read
    max_message_bytes: int = 262144
    worker_threads: int = 32  # bound on concurrent DB/ldap3 work
    heartbeat_seconds: float = 30.0  # 0 = no heartbeat


def config_from_settings(s: Settings) -> ProxyConfig:
    return ProxyConfig(
        host=s.ldap_listen, ldap_port=s.ldap_port or None, ldaps_port=s.ldaps_port or None, tls_cert=s.ldap_tls_cert, tls_key=s.ldap_tls_key,
        max_connections=s.ldap_max_connections, max_connections_per_ip=s.ldap_max_connections_per_ip, idle_timeout=float(s.ldap_idle_timeout),
        write_timeout=float(s.ldap_write_timeout),
        max_message_bytes=s.ldap_max_message_bytes)


def _db_call(fn, *args):
    """Run fn(db, *args) in a fresh session, committing on success and rolling back on error."""
    with SessionLocal() as db:
        try:
            out = fn(db, *args)
            db.commit()
            return out
        except Exception:
            db.rollback()
            raise


def _norm_ip(ip: str) -> str:
    return ip.split("%", 1)[0]


class ProxyServer:
    def __init__(self, cfg: ProxyConfig) -> None:
        self.cfg = cfg
        self._servers: list[asyncio.AbstractServer] = []
        self._ports: dict[str, int | None] = {"ldap": None, "ldaps": None}
        self._ctx: ssl.SSLContext | None = None
        self._conns: set[Connection] = set()
        self._per_ip: dict[str, int] = {}
        self._sem: asyncio.Semaphore | None = None
        self._executor: ThreadPoolExecutor | None = None
        self._stopped: asyncio.Event | None = None
        self._heartbeat: asyncio.Task | None = None
        self._refused: OrderedDict[str, float] = OrderedDict()
        self._cert_info: dict = {}

    # ---- configuration ----

    def _build_tls(self) -> None:
        cfg = self.cfg
        if cfg.ldap_port is None and cfg.ldaps_port is None:
            raise ProxyConfigError("Both listeners are off: set a LDAP or LDAPS port.")
        if bool(cfg.tls_cert) != bool(cfg.tls_key):
            raise ProxyConfigError("Set both the TLS certificate and the TLS key, or neither.")
        if cfg.ldaps_port is not None and not (cfg.tls_cert and cfg.tls_key):
            raise ProxyConfigError("LDAPS needs OPENMFA_LDAP_TLS_CERT and OPENMFA_LDAP_TLS_KEY.")
        if not cfg.tls_cert:
            return
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            ctx.load_cert_chain(cfg.tls_cert, cfg.tls_key)
        except (OSError, ssl.SSLError, ValueError) as e:
            raise ProxyConfigError(f"The TLS certificate or key could not be loaded ({type(e).__name__}). Check the paths and that they match.") from e
        self._ctx = ctx
        self._cert_info = self._read_cert(cfg.tls_cert)

    @staticmethod
    def _read_cert(path: str) -> dict:
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes

            with open(path, "rb") as fh:
                cert = x509.load_pem_x509_certificate(fh.read())
            fp = cert.fingerprint(hashes.SHA256()).hex().upper()
            return {"cert_expires": cert.not_valid_after_utc.replace(tzinfo=None).isoformat(timespec="seconds"),
                    "cert_fingerprint": ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))}
        except Exception as e:  # noqa: BLE001 - informational only
            log.warning("could not read the certificate for the status card: %s", type(e).__name__)
            return {}

    @property
    def ports(self) -> dict[str, int | None]:
        return dict(self._ports)

    @property
    def starttls_available(self) -> bool:
        return self._ctx is not None

    @property
    def connection_count(self) -> int:
        return len(self._conns)

    @property
    def tls_context(self) -> ssl.SSLContext | None:
        return self._ctx

    # ---- lifecycle ----

    async def start(self) -> None:
        self._build_tls()
        cfg = self.cfg
        self._sem = asyncio.Semaphore(cfg.worker_threads)
        self._executor = ThreadPoolExecutor(max_workers=cfg.worker_threads, thread_name_prefix="ldap-proxy")
        self._stopped = asyncio.Event()
        try:
            if cfg.ldap_port is not None:
                srv = await asyncio.start_server(lambda r, w: self._accept(r, w, False), cfg.host, cfg.ldap_port)
                self._servers.append(srv)
                self._ports["ldap"] = srv.sockets[0].getsockname()[1]
            if cfg.ldaps_port is not None:
                srv = await asyncio.start_server(lambda r, w: self._accept(r, w, True), cfg.host, cfg.ldaps_port, ssl=self._ctx,
                                                 ssl_handshake_timeout=10)
                self._servers.append(srv)
                self._ports["ldaps"] = srv.sockets[0].getsockname()[1]
        except OSError as e:
            await self.stop()
            raise ProxyConfigError(f"Could not listen on the configured port: {e}") from e
        if cfg.heartbeat_seconds > 0:
            await self._write_heartbeat()
            self._heartbeat = asyncio.create_task(self._heartbeat_loop())
        log.info("LDAP proxy listening: %s (StartTLS %s)", self._ports, "on" if self.starttls_available else "off")

    async def serve_forever(self) -> None:
        assert self._stopped is not None
        await self._stopped.wait()

    async def stop(self) -> None:
        if self._heartbeat is not None:
            self._heartbeat.cancel()
            self._heartbeat = None
        for srv in self._servers:
            srv.close()
        for conn in list(self._conns):
            conn.abort()
        for _ in range(50):  # give connection tasks a moment to unwind
            if not self._conns:
                break
            await asyncio.sleep(0.05)
        for srv in self._servers:
            try:
                await asyncio.wait_for(srv.wait_closed(), 2)
            except (asyncio.TimeoutError, OSError):
                pass
        self._servers.clear()
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
        if self._stopped is not None:
            self._stopped.set()

    # ---- helpers for connections ----

    async def run_sync(self, fn, *args):
        """Run blocking work in the bounded worker pool. Replies BUSY (BusyError) when the pool stays saturated."""
        assert self._sem is not None and self._executor is not None
        try:
            await asyncio.wait_for(self._sem.acquire(), SYNC_WAIT_SECONDS)
        except asyncio.TimeoutError as e:
            raise BusyError() from e
        try:
            return await asyncio.get_running_loop().run_in_executor(self._executor, fn, *args)
        finally:
            self._sem.release()

    async def run_db(self, fn, *args):
        """run_sync for a service function that takes a Session first."""
        return await self.run_sync(_db_call, fn, *args)

    async def release(self, slot: attempts.DetachedSlot) -> None:
        """Free a slot in the worker pool, even when the pool is saturated or the connection is being cancelled."""
        if not slot.held or self._executor is None:
            return
        try:
            await asyncio.shield(asyncio.get_running_loop().run_in_executor(self._executor, slot.release))
        except RuntimeError:  # the pool has shut down; the slot's lease frees it
            log.debug("slot not released: shutting down")

    async def enter_ip(self, ip: str) -> attempts.DetachedSlot | None:
        """service.enter_ip. A slot taken for a connection that is cancelled meanwhile is given back."""
        task = asyncio.ensure_future(self.run_db(service.enter_ip, ip))
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            task.add_done_callback(self._give_back)
            raise

    def _give_back(self, task: asyncio.Future) -> None:
        if task.cancelled() or task.exception() is not None or task.result() is None or self._executor is None:
            return
        try:
            self._executor.submit(task.result().release)
        except RuntimeError:
            log.debug("slot not released: shutting down")

    def should_audit_refusal(self, ip: str) -> bool:
        now = time.monotonic()
        last = self._refused.get(ip)
        if last is not None and now - last < REFUSAL_AUDIT_INTERVAL:
            return False
        self._refused[ip] = now
        self._refused.move_to_end(ip)
        while len(self._refused) > REFUSAL_TRACKED_IPS:
            self._refused.popitem(last=False)
        return True

    # ---- connections ----

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, tls: bool) -> None:
        peer = writer.get_extra_info("peername")
        ip = _norm_ip(str(peer[0])) if peer else ""
        conn = Connection(self, reader, writer, ip, tls)
        if len(self._conns) >= self.cfg.max_connections or self._per_ip.get(ip, 0) >= self.cfg.max_connections_per_ip:
            await conn.refuse_busy()
            return
        self._conns.add(conn)
        self._per_ip[ip] = self._per_ip.get(ip, 0) + 1
        try:
            await conn.run()
        finally:
            self._conns.discard(conn)
            left = self._per_ip.get(ip, 1) - 1
            if left > 0:
                self._per_ip[ip] = left
            else:
                self._per_ip.pop(ip, None)

    # ---- heartbeat ----

    def _status(self) -> dict:
        return {"updated_at": datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds"), "version": __version__,
                "host": socket.gethostname(), "ldap_port": self._ports["ldap"], "ldaps_port": self._ports["ldaps"],
                "starttls": self.starttls_available, "connections": len(self._conns), **self._cert_info}

    async def _write_heartbeat(self) -> None:
        try:
            await self.run_db(service.write_status, self._status())
        except Exception as e:  # noqa: BLE001 - never stop the server for a status write
            log.warning("could not write the proxy status: %s", type(e).__name__)

    async def _heartbeat_loop(self) -> None:
        while True:
            await asyncio.sleep(self.cfg.heartbeat_seconds)
            await self._write_heartbeat()


class ProxyThread:
    """Runs a ProxyServer on its own event loop in a daemon thread (tests and the browser-test harness)."""

    def __init__(self, cfg: ProxyConfig) -> None:
        self.ports: dict[str, int | None] = {}
        self._cfg = cfg
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: ProxyServer | None = None
        self._ready = threading.Event()
        self._error: BaseException | None = None
        self._thread = threading.Thread(target=self._run, name="ldap-proxy", daemon=True)

    @property
    def server(self) -> ProxyServer | None:
        return self._server

    def _run(self) -> None:
        try:
            asyncio.run(self._main())
        except BaseException as e:  # noqa: BLE001
            self._error = self._error or e
        finally:
            self._ready.set()

    async def _main(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._server = ProxyServer(self._cfg)
        try:
            await self._server.start()
        except BaseException as e:
            self._error = e
            self._ready.set()
            return
        self.ports = self._server.ports
        self._ready.set()
        try:
            await self._server.serve_forever()
        finally:
            await self._server.stop()

    def start(self, timeout: float = 15.0) -> None:
        self._thread.start()
        if not self._ready.wait(timeout):
            raise ProxyConfigError("The LDAP proxy did not start in time.")
        if self._error is not None:
            raise self._error

    def stop(self, timeout: float = 5.0) -> None:
        if self._loop is not None and self._server is not None and self._thread.is_alive():
            try:
                asyncio.run_coroutine_threadsafe(self._server.stop(), self._loop).result(timeout)
            except Exception:  # noqa: BLE001
                pass
        self._thread.join(timeout)


def run_in_thread(cfg: ProxyConfig) -> ProxyThread:
    pt = ProxyThread(cfg)
    pt.start()
    return pt


class Connection:
    def __init__(self, server: ProxyServer, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer_ip: str, tls: bool) -> None:
        self.server = server
        self.reader = reader
        self.writer = writer
        self.peer_ip = peer_ip
        self.tls = tls
        self.app_id: int | None = None
        self.bound_kind: Literal["", "service", "user"] = ""
        self.bound_identity = ""
        self.user_id: int | None = None
        self.upstream: Upstream | None = None
        self.failed_binds = 0
        self._buf = bytearray()
        self._closing = False
        self._write_budget = server.cfg.write_timeout

    # ---- output ----

    async def _send(self, data: bytes) -> None:
        if self._closing and self.writer.is_closing():
            return
        started = time.monotonic()
        try:
            self.writer.write(data)
            await asyncio.wait_for(self.writer.drain(), max(0.0, self._write_budget))
            self._write_budget -= time.monotonic() - started  # shared by the whole response, so a slow reader cannot renew it per entry
        except asyncio.TimeoutError:
            self._closing = True
            self.writer.transport.abort()  # a normal close would wait for the unread data
        except (OSError, ssl.SSLError, RuntimeError):
            self._closing = True  # the client is gone; keep going quietly so the audit trail stays complete

    async def _reply(self, mid: int, op: bytes, controls: bytes = b"") -> None:
        await self._send(message(mid, op, controls))

    async def _notice(self, code: ResultCode, text: str) -> None:
        await self._send(notice_of_disconnection(code, text))
        self._closing = True

    async def refuse_busy(self) -> None:
        await self._notice(ResultCode.BUSY, "Too many connections")
        await self._close()

    def abort(self) -> None:
        self._closing = True
        try:
            self.writer.close()
        except Exception:  # noqa: BLE001
            pass

    async def _close(self) -> None:
        self._closing = True
        if self.upstream is not None:
            up, self.upstream = self.upstream, None
            await up.close()
        try:
            self.writer.close()
            await asyncio.wait_for(self.writer.wait_closed(), 2)
        except (OSError, ssl.SSLError, asyncio.TimeoutError, RuntimeError):
            pass

    async def _reset_auth(self) -> None:
        self.bound_kind, self.bound_identity, self.user_id = "", "", None
        if self.upstream is not None:
            up, self.upstream = self.upstream, None
            await up.close()

    # ---- main loop ----

    async def run(self) -> None:
        try:
            await self._run()
        except asyncio.CancelledError:
            raise
        except (OSError, ssl.SSLError, asyncio.IncompleteReadError):
            pass
        except Exception:  # noqa: BLE001
            log.exception("LDAP connection from %s failed", self.peer_ip)
        finally:
            await self._close()
            self.bound_identity = ""

    async def _run(self) -> None:
        try:
            snap = await self.server.run_db(service.match_app, self.peer_ip)
        except Exception as e:  # noqa: BLE001
            log.warning("could not match an LDAP app for %s: %s", self.peer_ip, type(e).__name__)
            await self._notice(ResultCode.UNAVAILABLE, "Service unavailable")
            return
        if snap is None:
            if self.server.should_audit_refusal(self.peer_ip):
                try:
                    await self.server.run_db(service.record_connection_refused, self.peer_ip, "no LDAP app for this address")
                except Exception as e:  # noqa: BLE001
                    log.warning("could not audit a refused connection: %s", type(e).__name__)
            await self._notice(ResultCode.UNWILLING_TO_PERFORM, "This address is not allowed")
            return
        self.app_id = snap.id
        cfg = self.server.cfg
        loop = asyncio.get_running_loop()
        deadline = loop.time() + cfg.idle_timeout  # for a whole request: sending it a byte at a time does not extend it
        while not self._closing:
            try:
                n = frame_length(self._buf, cfg.max_message_bytes)
            except BerError:
                await self._notice(ResultCode.PROTOCOL_ERROR, "Malformed request")
                return
            if n is None:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    return
                try:
                    chunk = await asyncio.wait_for(self.reader.read(65536), remaining)
                except asyncio.TimeoutError:
                    return
                if not chunk:
                    return
                self._buf += chunk
                continue
            data = bytes(self._buf[:n])
            del self._buf[:n]
            self._write_budget = cfg.write_timeout
            await self._handle(data)
            deadline = loop.time() + cfg.idle_timeout

    async def _handle(self, data: bytes) -> None:
        try:
            msg = parse_message(data)
        except ProtocolError:
            await self._notice(ResultCode.PROTOCOL_ERROR, "Malformed request")
            return
        op, mid = msg.op, msg.message_id
        if op.tag == UNBIND_REQ:
            self._closing = True
            return
        if op.tag == ABANDON_REQ:
            return
        known = op.tag in (BIND_REQ, SEARCH_REQ, EXT_REQ) or op.tag in WRITE_OPS
        if not known:
            await self._notice(ResultCode.PROTOCOL_ERROR, "Unsupported request")
            return
        try:
            app = await self.server.run_db(service.load_app, self.app_id)
        except Exception as e:  # noqa: BLE001
            log.warning("could not load the LDAP app: %s", type(e).__name__)
            await self._notice(ResultCode.UNAVAILABLE, "Service unavailable")
            return
        if app is None:
            await self._notice(ResultCode.UNAVAILABLE, "Application disabled")
            return
        allowed = FORWARDED_CONTROLS if op.tag == SEARCH_REQ else frozenset()
        if any(c.critical and c.oid not in allowed for c in msg.controls):
            await self._reply(mid, result(RESPONSE_TAG[op.tag], ResultCode.UNAVAILABLE_CRITICAL_EXTENSION, "", "Unsupported critical control"))
            return
        try:
            if op.tag == BIND_REQ:
                await self._bind(mid, op, app)
            elif op.tag == SEARCH_REQ:
                await self._search(mid, op, msg.controls, app)
            elif op.tag == EXT_REQ:
                await self._extended(mid, op)
            else:
                await self._reply(mid, result(WRITE_OPS[op.tag], ResultCode.UNWILLING_TO_PERFORM, "", "This server is read-only"))
        except ProtocolError:
            await self._notice(ResultCode.PROTOCOL_ERROR, "Malformed request")
        except BusyError:
            await self._fail_closed(mid, op.tag, ResultCode.BUSY, "Server busy")
        except Exception:  # noqa: BLE001
            log.exception("LDAP request failed")
            await self._fail_closed(mid, op.tag, ResultCode.UNAVAILABLE, "Service unavailable")

    async def _fail_closed(self, mid: int, tag: int, code: ResultCode, text: str) -> None:
        """Answer a request whose handler failed unexpectedly. The connection never keeps a bound state after a failed bind or search."""
        if tag == BIND_REQ:
            await self._reset_auth()
        elif tag == SEARCH_REQ:
            await self._reset_auth()
        resp = RESPONSE_TAG.get(tag)
        if resp is None:
            return
        if tag == EXT_REQ:
            code = ResultCode.OTHER
        await self._reply(mid, result(resp, code, "", text))

    # ---- bind ----

    async def _bind(self, mid: int, op, app: service.AppSnapshot) -> None:
        await self._reset_auth()  # a failed bind leaves the connection anonymous (RFC 4511)
        req = parse_bind(op)
        try:
            code, text = await self._bind_decide(req, app)
        except BusyError:
            await self._reset_auth()
            code, text = ResultCode.BUSY, "Server busy"
        except Exception:  # noqa: BLE001
            log.exception("LDAP bind failed")  # never logs the request: it holds the password
            await self._reset_auth()
            code, text = ResultCode.UNAVAILABLE, "Authentication service unavailable"
        if code == ResultCode.SUCCESS and not self.bound_kind:
            code, text = ResultCode.UNAVAILABLE, "Authentication service unavailable"  # only an explicit success branch may succeed
        if code != ResultCode.SUCCESS:
            await self._reset_auth()
        await self._reply(mid, result(BIND_RESP, code, "", text))
        if code in (ResultCode.INVALID_CREDENTIALS, ResultCode.CONFIDENTIALITY_REQUIRED):
            self.failed_binds += 1
            if self.failed_binds >= service.MAX_FAILED_BINDS_PER_CONNECTION:
                await self._notice(ResultCode.UNWILLING_TO_PERFORM, "Too many failed sign-ins")

    async def _record(self, app: service.AppSnapshot, detail: str, result_: str = "failure") -> None:
        try:
            await self.server.run_db(functools.partial(service.record_bind_event, result=result_, detail=detail), app, self.peer_ip)
        except Exception as e:  # noqa: BLE001
            log.warning("could not write an audit event: %s", type(e).__name__)

    async def _connect_upstream(self, app: service.AppSnapshot, dn: str, password: str) -> tuple[Upstream | None, int | None]:
        """Open and bind an upstream connection. Returns (upstream or None, result code or None when unreachable)."""
        assert app.directory is not None
        up: Upstream | None = None
        try:
            up = await Upstream.connect(app.directory)
            code = await up.bind(dn, password)
        except (UpstreamError, OSError, ssl.SSLError, asyncio.TimeoutError):
            if up is not None:
                await up.close()
            return None, None
        except BaseException:
            if up is not None:
                await up.close()
            raise
        if code != 0:
            await up.close()
            return None, code
        return up, 0

    async def _enter_ip_gate(self) -> attempts.DetachedSlot | None:
        """Take a slot for one attempt from this address, so parallel guesses cannot pass the per-address limit, also when they go to
        several proxies. None: over the limit. Waits without holding a worker, because the attempts it waits for may still need one."""
        deadline = time.monotonic() + service.GATE_WAIT_SECONDS
        while True:
            try:
                return await self.server.enter_ip(self.peer_ip)
            except attempts.Full as e:
                if e.position >= service.ip_limit() + attempts.MAX_QUEUE or time.monotonic() >= deadline:
                    raise BusyError() from e
            await asyncio.sleep(service.GATE_POLL_SECONDS)

    async def _bind_decide(self, req, app: service.AppSnapshot) -> tuple[ResultCode, str]:
        if req.version != 3:
            return ResultCode.PROTOCOL_ERROR, "Only LDAP version 3 is supported"
        if req.method == "sasl":
            return ResultCode.AUTH_METHOD_NOT_SUPPORTED, "SASL is not supported"
        if req.name == "" and req.password == b"":
            return ResultCode.UNWILLING_TO_PERFORM, "Anonymous binds are not allowed"
        if req.password == b"":
            return ResultCode.UNWILLING_TO_PERFORM, "Unauthenticated binds are not allowed"
        try:
            password = req.password.decode("utf-8")
        except UnicodeDecodeError:
            await self._record(app, "invalid password encoding", "failure")
            return ResultCode.INVALID_CREDENTIALS, service.GENERIC_FAILURE
        if app.require_tls and not self.tls:
            await self._record(app, service.TLS_REQUIRED)
            return ResultCode.CONFIDENTIALITY_REQUIRED, "Use LDAPS or StartTLS before signing in"
        if app.directory is None:
            await self._record(app, "no directory")
            return ResultCode.UNAVAILABLE, "Directory not configured"
        if not app.directory.enabled:
            await self._record(app, "directory disabled")
            return ResultCode.UNAVAILABLE, "Directory not configured"
        try:
            slot = await self._enter_ip_gate()
        except BusyError:
            await self._record(app, "too many sign-ins at once from this address", "info")
            raise
        if slot is None:
            await self._record(app, "rate limited", "info")
            return ResultCode.UNWILLING_TO_PERFORM, "Too many failed attempts from your network. Try again later."
        try:
            return await self._bind_checked(req.name, password, app, slot)
        finally:
            await self.server.release(slot)  # after the result is committed; authenticate_user releases it earlier while a push is waiting

    async def _bind_checked(self, name: str, password: str, app: service.AppSnapshot, slot: attempts.DetachedSlot) -> tuple[ResultCode, str]:
        if not normalize_bind_name(name):
            await self._record(app, "invalid bind DN")
            return ResultCode.INVALID_CREDENTIALS, service.GENERIC_FAILURE

        if service.is_service_account(app, name):
            up, code = await self._connect_upstream(app, name, password)
            if up is None and code is None:
                await self._record(app, "directory unreachable")
                return ResultCode.UNAVAILABLE, "Authentication service unavailable"
            if up is None:
                await self.server.run_db(service.record_service_bind, app, name, self.peer_ip, False, f"upstream result {code}")
                return ResultCode.INVALID_CREDENTIALS, service.GENERIC_FAILURE
            self.upstream = up  # owned by the connection from here on, so every failure path below closes it
            await self.server.run_db(service.record_service_success, app, name, self.peer_ip)
            if not app.allow_search:
                self.upstream = None
                await up.close()
            self.bound_kind, self.bound_identity, self.user_id = "service", name, None
            return ResultCode.SUCCESS, ""

        outcome = await self.server.run_sync(_db_call, service.authenticate_user, app, name, password, self.peer_ip, slot)
        if not outcome.ok:
            return outcome.code, outcome.message
        self.bound_kind, self.bound_identity, self.user_id = "user", outcome.identity, outcome.user_id
        upstream_password, outcome.upstream_password = outcome.upstream_password, None
        if upstream_password and app.allow_user_search and outcome.upstream_dn:
            up, _ = await self._connect_upstream(app, outcome.upstream_dn, upstream_password)
            self.upstream = up  # None makes later searches answer UNAVAILABLE
        del upstream_password
        return ResultCode.SUCCESS, ""

    # ---- search ----

    async def _search(self, mid: int, op, controls: list[Control], app: service.AppSnapshot) -> None:
        req = parse_search(op)
        if req.base == "" and req.scope == 0:
            await self._root_dse(mid, req, app)
            return
        if not self.bound_kind:
            await self._done(mid, ResultCode.INSUFFICIENT_ACCESS_RIGHTS, "Sign in first")
            return
        if (self.bound_kind == "service" and not app.allow_search) or (self.bound_kind == "user" and not app.allow_user_search):
            await self._refuse_search(mid, app, "search not allowed for this account", "Search is not allowed for this account")
            return
        if self.bound_kind == "user":
            allowed = False
            if self.user_id is not None:
                allowed = await self.server.run_db(service.user_still_allowed, self.user_id)
            if not allowed:
                identity = self.bound_identity
                await self._reset_auth()
                await self.server.run_db(service.record_search_refused, app, identity, self.peer_ip, "user locked or disabled since bind")
                await self._done(mid, ResultCode.INSUFFICIENT_ACCESS_RIGHTS, "Search is not allowed for this account")
                return
        if normalize_dn(req.base) is None:
            await self._done(mid, ResultCode.INVALID_DN_SYNTAX, "Invalid base DN")
            return
        if not dn_within(req.base, app.search_base):
            await self._refuse_search(mid, app, "search base outside the allowed subtree", "Search base is outside the allowed subtree")
            return
        if filter_uses_secret(req.filter_raw):
            await self._refuse_search(mid, app, "filter on a secret attribute", "The filter uses an attribute that cannot be searched")
            return
        if self.upstream is None:
            await self._done(mid, ResultCode.UNAVAILABLE, "Directory search unavailable; sign in again")
            return
        await self._forward_search(mid, req, controls, app)

    async def _refuse_search(self, mid: int, app: service.AppSnapshot, detail: str, text: str) -> None:
        try:
            await self.server.run_db(service.record_search_refused, app, self.bound_identity, self.peer_ip, detail)
        except Exception as e:  # noqa: BLE001
            log.warning("could not audit a refused search: %s", type(e).__name__)
        await self._done(mid, ResultCode.INSUFFICIENT_ACCESS_RIGHTS, text)

    async def _done(self, mid: int, code: ResultCode | int, text: str = "", matched: str = "", controls: bytes = b"") -> None:
        await self._reply(mid, result(SEARCH_DONE, code, matched, text), controls)

    async def _root_dse(self, mid: int, req: SearchRequest, app: service.AppSnapshot) -> None:
        ext = [OID_WHOAMI.encode()]
        if self.server.starttls_available and not self.tls:
            ext.append(OID_STARTTLS.encode())
        attrs: dict[str, list[bytes]] = {
            "objectClass": [b"top"], "supportedLDAPVersion": [b"3"], "supportedExtension": ext, "supportedControl": [OID_PAGED_RESULTS.encode()],
            "vendorName": [b"OpenMFA"], "vendorVersion": [__version__.encode()]}
        if app.search_base:
            attrs["namingContexts"] = [app.search_base.encode()]
        wanted = {a.lower() for a in req.attributes}
        if wanted and "*" not in wanted and "+" not in wanted:
            attrs = {k: v for k, v in attrs.items() if k.lower() in wanted}
        await self._reply(mid, search_entry("", attrs))
        await self._done(mid, ResultCode.SUCCESS)

    async def _forward_search(self, mid: int, req: SearchRequest, controls: list[Control], app: service.AppSnapshot) -> None:
        up = self.upstream
        assert up is not None
        size = app.max_search_results if req.size_limit == 0 else min(req.size_limit, app.max_search_results)
        tl = 30 if req.time_limit == 0 else min(req.time_limit, 30)
        fwd = dataclasses.replace(req, size_limit=size, time_limit=tl)
        forwarded = [c for c in controls if c.oid in FORWARDED_CONTROLS]
        loop = asyncio.get_running_loop()
        gen = up.search(fwd, forwarded, loop.time() + tl + 5)
        count = 0
        try:
            async for tag, eop, ctrls in gen:
                if self._closing:  # the client is gone or too slow: stop reading from the directory
                    await up.abandon(up.last_message_id)
                    return
                if tag == SEARCH_ENTRY:
                    count += 1
                    if count > app.max_search_results:
                        await up.abandon(up.last_message_id)
                        await self._done(mid, ResultCode.SIZE_LIMIT_EXCEEDED, "Size limit exceeded")
                        return
                    await self._reply(mid, strip_attributes(eop))
                elif tag == SEARCH_REF:
                    continue  # referrals are never forwarded
                elif tag == SEARCH_DONE:
                    parts = eop.children()
                    code = int.from_bytes(parts[0].value, "big", signed=True)
                    matched = parts[1].value.decode("utf-8", "replace") if len(parts) > 1 else ""
                    diag = parts[2].value.decode("utf-8", "replace")[:MAX_DIAGNOSTIC] if len(parts) > 2 else ""
                    if code == ResultCode.REFERRAL:
                        await self._done(mid, ResultCode.NO_SUCH_OBJECT, "")
                    else:
                        keep = [c for c in ctrls if c.oid in FORWARDED_CONTROLS]
                        await self._done(mid, code, diag, matched, encode_controls(keep))
                    log.debug("search app=%s base=%s scope=%s entries=%d", app.name, req.base, req.scope, count)
                    return
        except (UpstreamError, BerError, IndexError) as e:
            timed_out = isinstance(e, UpstreamTimeout)
            self.upstream = None
            await up.close()
            await self._reset_auth()
            await self._done(mid, ResultCode.TIME_LIMIT_EXCEEDED if timed_out else ResultCode.UNAVAILABLE,
                             "Search timed out" if timed_out else "Directory unavailable")
        except Exception:
            self.upstream = None
            await up.close()
            await self._reset_auth()
            log.exception("LDAP search failed")
            await self._done(mid, ResultCode.UNAVAILABLE, "Directory unavailable")
        finally:
            await gen.aclose()

    # ---- extended operations ----

    async def _extended(self, mid: int, op) -> None:
        try:
            oid, _value = parse_extended(op)
            if oid == OID_WHOAMI:
                value = b""
                if self.bound_kind:
                    value = (b"dn:" if "=" in self.bound_identity else b"u:") + self.bound_identity.encode("utf-8")
                await self._reply(mid, extended_response(ResultCode.SUCCESS, "", value=value))
            elif oid == OID_STARTTLS:
                await self._starttls(mid)
            else:
                await self._reply(mid, extended_response(ResultCode.PROTOCOL_ERROR, "Unsupported extended operation"))
        except ProtocolError:
            raise
        except Exception:
            log.exception("LDAP extended operation failed")
            await self._reply(mid, extended_response(ResultCode.OTHER, "Extended operation failed"))

    async def _starttls(self, mid: int) -> None:
        ctx = self.server.tls_context
        if ctx is None:
            await self._reply(mid, extended_response(ResultCode.PROTOCOL_ERROR, "StartTLS is not available", name=OID_STARTTLS))
            return
        if self.tls:
            await self._reply(mid, extended_response(ResultCode.OPERATIONS_ERROR, "TLS is already active", name=OID_STARTTLS))
            return
        if self.bound_kind:
            await self._reply(mid, extended_response(ResultCode.OPERATIONS_ERROR, "StartTLS must come before sign-in", name=OID_STARTTLS))
            return
        # Stop reading plaintext before answering: anything that arrives after this point stays in the socket and is handed to
        # the TLS layer (where it fails the handshake), so it can never be parsed as if it had been sent over TLS.
        transport = self.writer.transport
        transport.pause_reading()
        if self._buf or getattr(self.reader, "_buffer", b""):
            transport.resume_reading()
            await self._notice(ResultCode.PROTOCOL_ERROR, "Unexpected data after StartTLS")
            return
        await self._reply(mid, extended_response(ResultCode.SUCCESS, "", name=OID_STARTTLS))
        if getattr(self.reader, "_buffer", b""):  # fail closed if plaintext slipped into the reader anyway
            self._closing = True
            return
        if self._closing:
            return
        try:
            await self.writer.start_tls(ctx, ssl_handshake_timeout=10)
        except (OSError, ssl.SSLError, asyncio.TimeoutError):
            self._closing = True
            return
        self.tls = True

