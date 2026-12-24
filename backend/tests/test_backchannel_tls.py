"""Back-channel logout delivered over real TLS on loopback: the real _send and deliver_due, a throwaway CA, no network mocks."""
import logging
import os
import ssl
import threading
import time
import uuid
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from certs import TestCA
from sqlalchemy import delete, select

from app import models as m
from app.config import get_settings
from app.db import SessionLocal
from app.services import backchannel as bc
from app.services import oidc as oidc_svc

CLIENT_ID = "tls-client-id"


class TlsServer:
    """An HTTPS receiver on 127.0.0.1 that records requests. Behaviour is switched per test."""

    def __init__(self, cert_path: str, key_path: str) -> None:
        self.requests: list[dict] = []
        self.sni: list[str | None] = []
        self.status = 200
        self.delay = 0.0
        self.location = ""
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                outer.requests.append({"method": "POST", "path": self.path, "headers": dict(self.headers), "body": body.decode()})
                if outer.delay:
                    time.sleep(outer.delay)
                self.send_response(outer.status)
                if outer.location:
                    self.send_header("Location", outer.location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):  # noqa: N802
                outer.requests.append({"method": "GET", "path": self.path, "headers": dict(self.headers), "body": ""})
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):  # clients that abort or reject the certificate are expected here
                pass

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_path, key_path)
        ctx.sni_callback = lambda sock, name, c: self.sni.append(name)
        self.httpd = Server(("127.0.0.1", 0), Handler)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def paths(self) -> list[str]:
        return [r["path"] for r in self.requests]


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("bcl-tls")
    ca = TestCA()
    return {"dir": d, "ca": ca, "ca_path": ca.write(d / "ca.pem"),
            "good": ca.issue_to(d, ["127.0.0.1", "rp.localhost"], "good"),
            "wrong_name": ca.issue_to(d, ["other.example"], "wrong"),
            "expired": ca.issue_to(d, ["127.0.0.1", "rp.localhost"], "expired", expired=True)}


@pytest.fixture
def tls(client, pki, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "backchannel_allow_private", True)  # loopback must be allowed for the test, as for a lab install
    monkeypatch.setattr(s, "backchannel_ca_file", pki["ca_path"])
    bc._ca_cache.clear()
    bc._ca_logged.clear()
    servers: list[TlsServer] = []

    def start(which="good") -> TlsServer:
        srv = TlsServer(pki[which].cert_path, pki[which].key_path)
        servers.append(srv)
        return srv

    yield start
    for srv in servers:
        try:
            srv.stop()
        except OSError:
            pass


def _token(sid: str = "sid-123") -> str:
    with SessionLocal() as db:
        tok = bc.logout_token(db, CLIENT_ID, "42", sid)
        db.commit()
        return tok


def test_trusted_ca_ip_literal_delivers_a_verifiable_logout_token(tls):
    srv = tls()
    uri = f"https://127.0.0.1:{srv.port}/bcl"
    token = _token()
    assert bc._send(uri, token) == (True, False, "")
    (req,) = srv.requests
    assert req["method"] == "POST" and req["path"] == "/bcl"
    assert req["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert req["headers"]["Host"] == f"127.0.0.1:{srv.port}"
    got = parse_qs(req["body"])["logout_token"][0]
    with SessionLocal() as db:
        keys = jwt.PyJWKSet.from_dict(oidc_svc.jwks(db)).keys
    claims = jwt.decode(got, keys[0].key, algorithms=["RS256"], audience=CLIENT_ID, issuer=oidc_svc.issuer())
    assert claims["sid"] == "sid-123" and claims["sub"] == "42" and "nonce" not in claims
    assert bc.EVENT in claims["events"]
    assert jwt.get_unverified_header(got)["typ"] == "logout+jwt"


def test_token_without_a_sid_has_no_sid_claim(tls):
    srv = tls()
    assert bc._send(f"https://127.0.0.1:{srv.port}/bcl", _token(sid=""))[0] is True
    claims = jwt.decode(parse_qs(srv.requests[0]["body"])["logout_token"][0], options={"verify_signature": False})
    assert "sid" not in claims


def test_hostname_uri_connects_to_the_vetted_ip_and_sends_the_name_as_sni(tls, monkeypatch):
    srv = tls()
    seen = []
    monkeypatch.setattr(bc, "resolve", lambda host, port: seen.append((host, port)) or ["127.0.0.1"])
    assert bc._send(f"https://rp.localhost:{srv.port}/bcl", _token()) == (True, False, "")
    assert seen == [("rp.localhost", srv.port)]
    assert srv.sni == ["rp.localhost"]
    assert srv.requests[0]["headers"]["Host"] == f"rp.localhost:{srv.port}"


def test_without_the_ca_the_certificate_is_not_trusted(tls, monkeypatch):
    srv = tls()
    monkeypatch.setattr(get_settings(), "backchannel_ca_file", "")
    assert bc._send(f"https://127.0.0.1:{srv.port}/bcl", _token()) == (False, True, "connection failed")
    assert srv.requests == []


@pytest.mark.parametrize("which", ["wrong_name", "expired"])
def test_wrong_hostname_or_expired_certificate_is_refused(tls, which):
    srv = tls(which)
    assert bc._send(f"https://127.0.0.1:{srv.port}/bcl", _token()) == (False, True, "connection failed")
    assert srv.requests == []


def test_redirects_are_never_followed(tls):
    srv = tls()
    srv.status, srv.location = 302, "/elsewhere"
    assert bc._send(f"https://127.0.0.1:{srv.port}/bcl", _token()) == (False, False, "HTTP 302 (redirects are not followed)")
    assert srv.paths() == ["/bcl"]


@pytest.mark.parametrize("status,retryable", [(503, True), (500, True), (429, True), (400, False), (404, False), (401, False)])
def test_status_codes_decide_whether_to_retry(tls, status, retryable):
    srv = tls()
    srv.status = status
    assert bc._send(f"https://127.0.0.1:{srv.port}/bcl", _token()) == (False, retryable, f"HTTP {status}")


def test_a_slow_receiver_times_out(tls, monkeypatch):
    srv = tls()
    srv.delay = 2.0
    monkeypatch.setattr(bc, "TIMEOUT", httpx.Timeout(0.5, connect=3.0))
    started = time.monotonic()
    assert bc._send(f"https://127.0.0.1:{srv.port}/bcl", _token()) == (False, True, "timeout")
    assert time.monotonic() - started < 1.9


def test_private_addresses_stay_refused_when_not_allowed(tls, monkeypatch):
    srv = tls()
    monkeypatch.setattr(get_settings(), "backchannel_allow_private", False)
    ok, retryable, err = bc._send(f"https://127.0.0.1:{srv.port}/bcl", _token())
    assert (ok, retryable) == (False, False) and err.startswith("blocked")  # the extra CA does not weaken the SSRF rules
    assert srv.requests == []


# ---------------- CA file handling ----------------

def test_ca_file_is_optional_and_cached_by_path_and_mtime(pki, monkeypatch, tmp_path):
    s = get_settings()
    monkeypatch.setattr(s, "backchannel_ca_file", "")
    assert bc._verify() is True
    ca = tmp_path / "extra.pem"
    ca.write_bytes(pki["ca"].pem)
    monkeypatch.setattr(s, "backchannel_ca_file", str(ca))
    bc._ca_cache.clear()
    first = bc._verify()
    assert isinstance(first, ssl.SSLContext) and bc._verify() is first
    ca.write_bytes(pki["ca"].pem)
    os.utime(ca, ns=(time.time_ns() + 5_000_000_000, time.time_ns() + 5_000_000_000))
    assert bc._verify() is not first  # a changed file is read again


def test_an_unreadable_ca_file_fails_closed_and_logs_once_per_version(monkeypatch, tmp_path, caplog):
    s = get_settings()
    uri = "https://127.0.0.1:9/bcl"  # the CA check must come first, so nothing is ever contacted
    monkeypatch.setattr(s, "backchannel_allow_private", True)
    bc._ca_cache.clear()
    bc._ca_logged.clear()
    junk = tmp_path / "junk.pem"
    junk.write_text("this is not a certificate")
    for path in (str(tmp_path / "missing.pem"), str(junk)):
        monkeypatch.setattr(s, "backchannel_ca_file", path)
        with caplog.at_level(logging.ERROR, logger="openmfa.backchannel"):
            caplog.clear()
            assert bc._send(uri, "token") == (False, False, "CA file could not be read")
            assert bc._send(uri, "token") == (False, False, "CA file could not be read")
        assert len([r for r in caplog.records if "BACKCHANNEL_CA_FILE" in r.getMessage()]) == 1, path
    with pytest.raises(bc.BackchannelError, match="CA file could not be read"):
        bc._verify()


# ---------------- the whole outbox ----------------

def _client(db, uri: str) -> m.OidcClient:
    c = m.OidcClient(name=f"TLS RP {uuid.uuid4().hex[:5]}", client_id=CLIENT_ID + uuid.uuid4().hex[:6], redirect_uris=["https://rp.example.com/cb"],
                     backchannel_logout_uri=uri)
    db.add(c)
    db.flush()
    return c


def test_deliver_due_marks_the_row_delivered_and_audits_it(tls, monkeypatch):
    monkeypatch.setattr(bc, "kick", lambda: None)
    srv = tls()
    with SessionLocal() as db:
        db.execute(delete(m.OidcLogoutDelivery))
        c = _client(db, f"https://127.0.0.1:{srv.port}/bcl")
        assert bc.enqueue(db, c, "7", "sid-outbox", "tls-user", "portal_logout")
        name, cid = c.name, c.client_id
        db.commit()
        assert bc.deliver_due(db) == {"delivered": 1, "retry": 0, "failed": 0}
        row = db.scalar(select(m.OidcLogoutDelivery).where(m.OidcLogoutDelivery.client_id == cid))
        assert (row.status, row.attempts, row.last_error) == ("delivered", 1, "")
        ev = db.scalar(select(m.AuditEvent).where(m.AuditEvent.action == "sso_backchannel_logout", m.AuditEvent.client == name))
        assert ev.result == "success" and ev.detail.startswith("delivered") and ev.username == "tls-user"
    (req,) = srv.requests
    claims = jwt.decode(parse_qs(req["body"])["logout_token"][0], options={"verify_signature": False})
    assert claims["aud"] == cid and claims["sid"] == "sid-outbox"


def test_deliver_due_with_the_receiver_down_keeps_the_row_pending(tls, monkeypatch):
    monkeypatch.setattr(bc, "kick", lambda: None)
    srv = tls()
    uri = f"https://127.0.0.1:{srv.port}/bcl"
    srv.stop()  # nothing is listening on that port any more
    with SessionLocal() as db:
        db.execute(delete(m.OidcLogoutDelivery))
        c = _client(db, uri)
        assert bc.enqueue(db, c, "8", "sid-down", "tls-user", "portal_logout")
        cid = c.client_id
        db.commit()
        now = m.utcnow() + timedelta(seconds=1)  # after the notice became due
        assert bc.deliver_due(db, now) == {"delivered": 0, "retry": 1, "failed": 0}
        row = db.scalar(select(m.OidcLogoutDelivery).where(m.OidcLogoutDelivery.client_id == cid))
        assert (row.status, row.attempts, row.last_error) == ("pending", 1, "connection failed")
        assert row.next_attempt_at == now + timedelta(seconds=bc.BACKOFF[0])
        assert db.scalar(select(m.AuditEvent).where(m.AuditEvent.action == "sso_backchannel_logout", m.AuditEvent.client == c.name)) is None
