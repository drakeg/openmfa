"""Clients shared by the sample apps and the automatic check: RADIUS, and signing in to an LDAP application."""
import io
import os
import socket
import ssl
from dataclasses import dataclass, field

from ldap3 import NONE, Connection, Server, Tls
from pyrad import packet
from pyrad.client import Client, Timeout
from pyrad.dictionary import Dictionary

_DICT = """ATTRIBUTE User-Name 1 string
ATTRIBUTE User-Password 2 string encrypt=1
ATTRIBUTE NAS-IP-Address 4 ipaddr
ATTRIBUTE Filter-Id 11 string
ATTRIBUTE Reply-Message 18 string
ATTRIBUTE State 24 octets
ATTRIBUTE Class 25 octets
ATTRIBUTE Calling-Station-Id 31 string
ATTRIBUTE NAS-Identifier 32 string
ATTRIBUTE Acct-Status-Type 40 integer
ATTRIBUTE Acct-Session-Id 44 string
ATTRIBUTE Message-Authenticator 80 octets
"""
NAMES = {packet.AccessAccept: "Access-Accept", packet.AccessReject: "Access-Reject", packet.AccessChallenge: "Access-Challenge"}


@dataclass
class RadiusReply:
    result: str  # Access-Accept, Access-Reject, Access-Challenge or "No answer"
    message: str = ""
    state: bytes = b""
    attributes: dict = field(default_factory=dict)

    @property
    def accepted(self) -> bool:
        return self.result == "Access-Accept"


def _client() -> Client:
    c = Client(server="freeradius", authport=1812, acctport=1813, secret=os.environ["LAB_RADIUS_SECRET"].encode(), dict=Dictionary(io.StringIO(_DICT)))
    c.timeout, c.retries = 40, 1  # a push may take the whole policy timeout; never send the same answer twice
    return c


def radius(username: str, password: str, state: bytes = b"", caller: str = "") -> RadiusReply:
    c = _client()
    req = c.CreateAuthPacket(code=packet.AccessRequest, User_Name=username, NAS_Identifier="lab-vpn")
    req["User-Password"] = req.PwCrypt(password)
    if state:
        req["State"] = state
    if caller:
        req["Calling-Station-Id"] = caller
    req.add_message_authenticator()
    try:
        r = c.SendPacket(req)
    except (Timeout, OSError, packet.PacketError) as e:
        return RadiusReply("No answer", f"{type(e).__name__}: is the FreeRADIUS container running?")
    attrs = {}
    for name in ("Class", "Filter-Id"):
        if name in r:
            attrs[name] = ", ".join(v.decode(errors="replace") if isinstance(v, bytes) else str(v) for v in r[name])
    return RadiusReply(NAMES.get(r.code, str(r.code)), " ".join(r["Reply-Message"]) if "Reply-Message" in r else "",
                       bytes(r["State"][0]) if "State" in r else b"", attrs)


def accounting(username: str, session: str) -> bool:
    c = _client()
    c.timeout = 10
    req = c.CreateAcctPacket(User_Name=username, NAS_Identifier="lab-vpn")
    req["Acct-Status-Type"] = 1
    req["Acct-Session-Id"] = session
    try:
        return c.SendPacket(req).code == packet.AccountingResponse
    except (Timeout, OSError, packet.PacketError):
        return False


def ldap_sign_in(username: str, password: str, tls: bool = True) -> tuple[bool, str]:
    """What an application does that signs users in with an LDAP bind: StartTLS, then a bind with the user's name and password."""
    server = Server("ldap-proxy", port=1389, get_info=NONE, connect_timeout=5, tls=Tls(validate=ssl.CERT_NONE))  # throwaway certificate
    conn = Connection(server, user=username, password=password, receive_timeout=70, raise_exceptions=False)
    try:
        conn.open()
        if tls and not conn.start_tls():
            return False, "StartTLS failed"
        ok = conn.bind()
        return bool(ok), str(conn.result.get("message") or conn.result.get("description") or "")
    except Exception as e:  # noqa: BLE001  shown to the person testing
        return False, f"{type(e).__name__}: {e}"
    finally:
        try:
            conn.unbind()
        except Exception:  # noqa: BLE001
            pass


def can_connect(host: str, port: int) -> bool:
    try:
        socket.create_connection((host, port), 3).close()
        return True
    except OSError:
        return False
