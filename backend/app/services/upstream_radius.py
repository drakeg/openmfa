"""First factor against an existing RADIUS server (Windows NPS, another FreeRADIUS, ...).

A Directory with kind="radius" uses url = "host[:port]" and the bind password as the shared secret.
"""
import io
import logging

from pyrad.client import Client, Timeout
from pyrad.dictionary import Dictionary
from pyrad.packet import AccessAccept, AccessRequest

from .. import models as m
from ..security import decrypt

log = logging.getLogger("openmfa.upstream_radius")
_DICT = """ATTRIBUTE User-Name 1 string
ATTRIBUTE User-Password 2 string encrypt=1
ATTRIBUTE NAS-IP-Address 4 ipaddr
ATTRIBUTE Reply-Message 18 string
ATTRIBUTE NAS-Identifier 32 string
ATTRIBUTE Message-Authenticator 80 octets
"""


def _client(d: m.Directory) -> Client:
    host, _, port = d.url.replace("radius://", "").partition(":")
    c = Client(server=host, authport=int(port or 1812), secret=decrypt(d.bind_password_enc).encode(), dict=Dictionary(io.StringIO(_DICT)))
    c.timeout, c.retries = 5, 2
    return c


def authenticate(d: m.Directory, username: str, password: str) -> dict | None:
    if not password:
        return None
    try:
        c = _client(d)
        req = c.CreateAuthPacket(code=AccessRequest, User_Name=username, NAS_Identifier="openmfa")
        req["User-Password"] = req.PwCrypt(password)
        req.add_message_authenticator()
        reply = c.SendPacket(req)
    except (Timeout, OSError, ValueError) as e:
        log.error("upstream RADIUS %s failed: %s", d.name, e)
        return None
    if reply.code != AccessAccept:
        return None
    return {"dn": "", "username": username, "email": "", "phone": "", "display_name": "", "groups": [], "nested_groups": [], "disabled": False}


def test(d: m.Directory, username: str = "") -> dict:
    try:
        c = _client(d)
        req = c.CreateAuthPacket(code=AccessRequest, User_Name=username or "openmfa-connectivity-test", NAS_Identifier="openmfa")
        req["User-Password"] = req.PwCrypt("not-a-real-password")
        req.add_message_authenticator()
        reply = c.SendPacket(req)
        return {"ok": True, "message": f"Server answered ({'Access-Accept' if reply.code == AccessAccept else 'Access-Reject'} for a dummy password), so the address and shared secret work."}
    except Timeout:
        return {"ok": False, "message": "No answer. Check the address, firewall, and that OpenMFA is a RADIUS client there with this shared secret."}
    except (OSError, ValueError) as e:
        return {"ok": False, "message": str(e)}
