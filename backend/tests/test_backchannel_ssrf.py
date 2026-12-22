"""Back-channel logout: URI validation, address checks and the pinned, redirect-free delivery request."""
import socket

import httpx
import pytest

from app.config import get_settings
from app.services import backchannel as bc

PUBLIC = "93.184.216.34"
PRIVATE_MSG = "private or local network"
OK = ["https://rp.example.com/x", "https://rp.example.com:8443/a?b=1"]
REJECT = [
    ("http://rp.example.com/x", "must use https"),
    ("ftp://rp.example.com/x", "must use https"),
    ("https://user:pw@rp.example.com/x", "user name or password"),
    ("https://rp.example.com/x#frag", "#fragment"),
    ("https:///x", "no host name"),
    ("https://[::1", "could not be read"),
    ("https://localhost/x", PRIVATE_MSG),
    ("https://foo.localhost/x", PRIVATE_MSG),
    ("https://127.0.0.1/x", PRIVATE_MSG),
    ("https://10.0.0.1/x", PRIVATE_MSG),
    ("https://[::1]/x", PRIVATE_MSG),
    ("https://169.254.169.254/latest", PRIVATE_MSG),
    ("https://[fe80::1]/x", PRIVATE_MSG),
    ("https://[::ffff:127.0.0.1]/x", PRIVATE_MSG),
    ("https://0.0.0.0/x", PRIVATE_MSG),
    ("https://224.0.0.1/x", PRIVATE_MSG),
    ("https://2130706433/x", "unusual numeric host name"),
    ("https://0x7f000001/x", "unusual numeric host name"),
    ("https://rp.example.com/" + "a" * 1000, "too long"),
]


@pytest.mark.parametrize("uri", OK)
def test_validate_uri_accepts(uri):
    assert bc.validate_uri(f"  {uri}  ") == uri


@pytest.mark.parametrize(("uri", "msg"), REJECT)
def test_validate_uri_rejects(uri, msg):
    with pytest.raises(bc.BackchannelError) as e:
        bc.validate_uri(uri)
    assert msg in str(e.value)


@pytest.fixture
def allow_private(monkeypatch):
    monkeypatch.setattr(get_settings(), "backchannel_allow_private", True)


def test_validate_uri_allow_private(allow_private):
    for uri in ("https://10.0.0.1/x", "https://localhost/x", "https://[::1]/x", "http://127.0.0.1:8080/x", "http://localhost/x"):
        assert bc.validate_uri(uri) == uri
    for uri in ("https://169.254.169.254/latest", "https://[fe80::1]/x", "https://0.0.0.0/x", "https://224.0.0.1/x",
                "http://10.0.0.1/x", "http://rp.example.com/x"):
        with pytest.raises(bc.BackchannelError):
            bc.validate_uri(uri)


@pytest.mark.parametrize(("ip", "default", "private"), [
    (PUBLIC, True, True), ("2606:2800:220:1:248:1893:25c8:1946", True, True),
    ("10.0.0.1", False, True), ("172.16.5.5", False, True), ("192.168.1.1", False, True), ("127.0.0.1", False, True),
    ("::1", False, True), ("fd00::1", False, True), ("100.64.0.1", False, True), ("::ffff:10.0.0.1", False, True),
    ("169.254.169.254", False, False), ("fe80::1", False, False), ("0.0.0.0", False, False), ("::", False, False),
    ("224.0.0.1", False, False), ("ff02::1", False, False), ("240.0.0.1", False, False), ("not-an-ip", False, False),
    ("64:ff9b::a9fe:a9fe", False, False), ("64:ff9b::808:808", False, False), ("64:ff9b::a00:1", False, False),
    ("64:ff9b:1::1", False, False), ("2002:a9fe:a9fe::1", False, False), ("2002:0808:0808::1", False, False),
    ("2001:0:4136:e378:8000:63bf:3fff:fdd2", False, False), ("::ffff:169.254.169.254", False, False),
])
def test_ip_allowed(ip, default, private):
    assert bc.ip_allowed(ip, False) is default
    assert bc.ip_allowed(ip, True) is private
    assert bc.ip_allowed(ip) is default  # None reads the setting (off by default)


@pytest.mark.parametrize("ip", [
    "2001:4860:4860::8888",  # neighbours of Teredo 2001::/32 stay reachable
    "2001:4:112::1", "2a00:1450:4001:81b::200e", "2003::1",
])
def test_ip_allowed_transition_neighbours_not_over_blocked(ip):
    assert bc.ip_allowed(ip, False) is True


@pytest.mark.parametrize("ip", [
    "64:ff9b::", "64:ff9b::ffff:ffff", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
    "2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
    "2001::1", "::ffff:0:0",
])
def test_ip_allowed_transition_range_edges_refused(ip):
    assert bc.ip_allowed(ip, False) is False
    assert bc.ip_allowed(ip, True) is False


def test_resolve_refuses_nat64_answer_even_with_allow_private(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _addrs(PUBLIC, "64:ff9b::a9fe:a9fe"))
    monkeypatch.setattr(get_settings(), "backchannel_allow_private", True)
    with pytest.raises(bc.BackchannelError):
        bc.resolve("rp.example.com", 443)


def _addrs(*ips):
    return lambda host, port, **kw: [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]


def test_resolve(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _addrs(PUBLIC, PUBLIC, "93.184.216.35"))
    assert bc.resolve("rp.example.com", 443) == [PUBLIC, "93.184.216.35"]
    monkeypatch.setattr(socket, "getaddrinfo", _addrs(PUBLIC, "10.0.0.5"))  # one bad answer poisons the whole set
    with pytest.raises(bc.BackchannelError):
        bc.resolve("rp.example.com", 443)
    monkeypatch.setattr(socket, "getaddrinfo", _addrs())
    with pytest.raises(bc.BackchannelError):
        bc.resolve("rp.example.com", 443)

    def fail(*a, **k):
        raise socket.gaierror("nope")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(socket.gaierror):
        bc.resolve("rp.example.com", 443)


def test_send_refuses_blocked_address_without_connecting(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("no connection may be made")
    monkeypatch.setattr(httpx, "Client", boom)
    for answer in ([PUBLIC, "10.0.0.5"], ["169.254.169.254"], ["127.0.0.1"]):
        monkeypatch.setattr(socket, "getaddrinfo", _addrs(*answer))
        assert bc._send("https://rp.example.com/bcl", "tok") == (False, False, "blocked address")
    assert bc._send("https://10.0.0.1/bcl", "tok") == (False, False, "blocked: The address points to a private or local network. "
                                                                    "Set OPENMFA_BACKCHANNEL_ALLOW_PRIVATE=true to allow private networks.")


def test_send_dns_failure_is_retryable(monkeypatch):
    def fail(*a, **k):
        raise socket.gaierror("nope")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert bc._send("https://rp.example.com/bcl", "tok") == (False, True, "DNS lookup failed")


class FakeClient:
    seen: dict = {}
    status = 200
    raises: Exception | None = None

    def __init__(self, **kw):
        FakeClient.seen = {"init": kw}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def stream(self, method, url, **kw):
        FakeClient.seen.update(method=method, url=url, **kw)
        if FakeClient.raises:
            raise FakeClient.raises
        return self

    @property
    def status_code(self):
        return FakeClient.status


def _fake(monkeypatch, status=200, raises=None, ips=(PUBLIC,)):
    FakeClient.status, FakeClient.raises = status, raises
    monkeypatch.setattr(socket, "getaddrinfo", _addrs(*ips))
    monkeypatch.setattr(httpx, "Client", FakeClient)


def test_send_pins_ip_host_and_sni(monkeypatch):
    _fake(monkeypatch)
    assert bc._send("https://rp.example.com:8443/bcl?x=1", "the.token") == (True, False, "")
    s = FakeClient.seen
    assert s["url"] == f"https://{PUBLIC}:8443/bcl?x=1" and s["method"] == "POST"
    assert s["headers"]["Host"] == "rp.example.com:8443"
    assert s["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert s["extensions"] == {"sni_hostname": "rp.example.com"}
    assert s["content"] == "logout_token=the.token"
    init = s["init"]
    assert init["follow_redirects"] is False and init["trust_env"] is False and init["verify"] is True
    assert init["timeout"] == bc.TIMEOUT


def test_send_real_transport_request_is_pinned(monkeypatch):
    """Use the real httpx client with a recording transport: the request that reaches the transport must target the
    vetted IP, carry the original Host header and ask for the original hostname as SNI / certificate name."""
    seen = {}

    class Recorder(httpx.BaseTransport):
        def handle_request(self, request):
            seen["url"], seen["host"] = str(request.url), request.headers["host"]
            seen["sni"] = request.extensions.get("sni_hostname")
            seen["body"] = request.read()
            return httpx.Response(200)

    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=Recorder(), **kw))
    monkeypatch.setattr(socket, "getaddrinfo", _addrs(PUBLIC))
    assert bc._send("https://rp.example.com:8443/bcl", "tk") == (True, False, "")
    assert seen == {"url": f"https://{PUBLIC}:8443/bcl", "host": "rp.example.com:8443", "sni": "rp.example.com",
                    "body": b"logout_token=tk"}


def test_send_allow_private_still_refuses_metadata_and_link_local(monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "backchannel_allow_private", True)
    _fake(monkeypatch, ips=("10.0.0.5",))
    assert bc._send("https://rp.example.com/bcl", "t")[0] is True  # RFC 1918 allowed when opted in
    FakeClient.seen = {}
    for answer in (["169.254.169.254"], ["fe80::1"], ["10.0.0.5", "169.254.169.254"]):
        monkeypatch.setattr(socket, "getaddrinfo", _addrs(*answer))
        assert bc._send("https://rp.example.com/bcl", "t") == (False, False, "blocked address")
    assert FakeClient.seen == {}  # never connected


def test_send_does_not_follow_redirects_and_ignores_proxies(monkeypatch):
    _fake(monkeypatch, status=307)
    ok, retryable, err = bc._send("https://rp.example.com/bcl", "t")
    assert (ok, retryable) == (False, False) and "redirects are not followed" in err
    assert FakeClient.seen["init"]["follow_redirects"] is False and FakeClient.seen["init"]["trust_env"] is False


def test_send_ipv6_target_is_bracketed(monkeypatch):
    _fake(monkeypatch, ips=("2606:2800:220:1:248:1893:25c8:1946",))
    assert bc._send("https://rp.example.com/bcl", "t")[0] is True
    assert FakeClient.seen["url"] == "https://[2606:2800:220:1:248:1893:25c8:1946]:443/bcl"


@pytest.mark.parametrize(("status", "expected"), [
    (200, (True, False, "")), (204, (True, False, "")),
    (302, (False, False, "HTTP 302 (redirects are not followed)")), (301, (False, False, "HTTP 301 (redirects are not followed)")),
    (400, (False, False, "HTTP 400")), (401, (False, False, "HTTP 401")), (404, (False, False, "HTTP 404")),
    (408, (False, True, "HTTP 408")), (425, (False, True, "HTTP 425")), (429, (False, True, "HTTP 429")),
    (500, (False, True, "HTTP 500")), (503, (False, True, "HTTP 503")),
])
def test_send_status_mapping(monkeypatch, status, expected):
    _fake(monkeypatch, status=status)
    assert bc._send("https://rp.example.com/bcl", "t") == expected


def test_send_network_errors_are_retryable(monkeypatch):
    _fake(monkeypatch, raises=httpx.ReadTimeout("slow"))
    assert bc._send("https://rp.example.com/bcl", "t") == (False, True, "timeout")
    _fake(monkeypatch, raises=httpx.ConnectError("refused"))
    assert bc._send("https://rp.example.com/bcl", "t") == (False, True, "connection failed")


@pytest.mark.parametrize("uri", ["http://rp.example.com/x", "https://10.0.0.1/x", "https://169.254.169.254/latest",
                                 "https://user:pw@rp.example.com/x", "https://localhost/x", "https://rp.example.com/x#frag"])
def test_admin_api_rejects_bad_uris(client, staff_token, uri):
    r = client.post("/api/admin/sso/apps", json={"name": "Bad", "redirect_uris": ["https://app.example.com/callback"],
                                                 "backchannel_logout_uri": uri}, headers=staff_token)
    assert r.status_code == 400
    assert r.json()["detail"].startswith("Back-channel logout URI: ")
