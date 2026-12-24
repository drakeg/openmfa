"""The LDAP proxy against a real OpenLDAP server, as real processes: ldapwhoami/ldapsearch -> python -m app.ldap_proxy -> slapd.

Needs slapd and ldap-utils (apt install slapd ldap-utils); skipped without them. CI sets OPENMFA_REQUIRE_SLAPD=1, which turns a missing
server into a failure. Nothing system-wide is used: slapd runs as the current user, on free ports, from a temporary directory."""
import base64
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

import pyotp
import pytest
from certs import TestCA
from ldap3 import Connection, Server
from sqlalchemy import delete, select

from app import models as m
from app.db import SessionLocal
from app.ldap_proxy import service
from app.security import encrypt, serial
from app.services import directory

SLAPD = shutil.which("slapd") or ("/usr/sbin/slapd" if os.path.exists("/usr/sbin/slapd") else None)
MISSING = [n for n, path in (("slapd", SLAPD), ("ldapwhoami", shutil.which("ldapwhoami")), ("ldapsearch", shutil.which("ldapsearch"))) if not path]
if MISSING and os.environ.get("OPENMFA_REQUIRE_SLAPD") != "1":
    pytest.skip(f"not installed: {', '.join(MISSING)}", allow_module_level=True)

BASE = "dc=example,dc=com"
PEOPLE = f"ou=People,{BASE}"
ROOT_DN, ROOT_PW = f"cn=root,{BASE}", "root-secret"
SVC_DN, SVC_PW = f"cn=svc,{BASE}", "svc-secret"
VPN = f"cn=vpn,ou=Groups,{BASE}"
BACKEND = Path(__file__).resolve().parent.parent
INVALID, SIZE_LIMIT, TLS_NEEDED, DENIED, UNAVAILABLE = 49, 4, 13, 50, 52


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, log: Path) -> None:
    end = time.time() + 30
    while time.time() < end:
        if proc.poll() is not None:
            break
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"nothing listens on {port}\n{log.read_text()[-3000:]}")


def stop(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)


class Slapd:
    def __init__(self, work: Path, cert, ca_path: str) -> None:
        self.work, self.port, self.tls_port = work, free_port(), free_port()
        self.log = work / "slapd.log"
        self.proc: subprocess.Popen | None = None
        # Ubuntu's AppArmor profile only lets /usr/sbin/slapd use /etc/ldap and /var/lib/ldap. It is attached by path, so a copy runs freely.
        self.exe = shutil.copy(SLAPD, work / "slapd-under-test")
        (work / "db").mkdir()
        schema = next(d for d in ("/etc/ldap/schema", "/etc/openldap/schema") if os.path.isdir(d))
        modules = next(d for d in ("/usr/lib/ldap", "/usr/lib64/openldap", "/usr/lib/openldap") if os.path.isdir(d))
        # svc may read userPassword here on purpose: the proxy has to protect secrets even when the directory's own rules are too generous.
        (work / "slapd.conf").write_text(f"""
include {schema}/core.schema
include {schema}/cosine.schema
include {schema}/inetorgperson.schema
modulepath {modules}
moduleload back_mdb
moduleload memberof
pidfile {work}/slapd.pid
argsfile {work}/slapd.args
TLSCACertificateFile {ca_path}
TLSCertificateFile {cert.cert_path}
TLSCertificateKeyFile {cert.key_path}
database mdb
maxsize 10485760
suffix "{BASE}"
rootdn "{ROOT_DN}"
rootpw {ROOT_PW}
directory {work}/db
overlay memberof
access to attrs=userPassword
  by dn.exact="{SVC_DN}" read
  by anonymous auth
  by * none
access to *
  by dn.exact="{SVC_DN}" read
  by users read
  by * none
""")

    def start(self) -> None:
        with self.log.open("ab") as out:
            self.proc = subprocess.Popen([self.exe, "-f", str(self.work / "slapd.conf"), "-d", "0", "-h", f"ldap://127.0.0.1:{self.port} ldaps://127.0.0.1:{self.tls_port}"],
                                         stdout=out, stderr=out)
        wait_port(self.port, self.proc, self.log)

    def add(self, dn: str, classes: list[str], attrs: dict) -> None:
        c = Connection(Server("127.0.0.1", self.port, get_info=None), ROOT_DN, ROOT_PW, auto_bind=True)
        assert c.add(dn, classes, attrs), c.result
        c.unbind()

    def person(self, name: str, *, rdn: str | None = None) -> str:
        dn = f"{rdn or 'cn=' + name},{PEOPLE}"
        self.add(dn, ["inetOrgPerson"], {"uid": name, "sn": name, "mail": f"{name}@example.com", "displayName": name.title(), "userPassword": f"{name}-pass"})
        return dn


@dataclass
class Live:
    slapd: Slapd
    port: int
    tls_port: int
    ca: str
    directory_id: int
    proxy: subprocess.Popen
    log: Path

    def cli(self, tool: str, *args: str, user: str, password: str, mode: str = "starttls") -> subprocess.CompletedProcess:
        # by address: libldap replaces "localhost" with the machine's own host name before it checks the certificate
        url = f"ldaps://127.0.0.1:{self.tls_port}" if mode == "ldaps" else f"ldap://127.0.0.1:{self.port}"
        cmd = [tool, "-H", url, *(["-ZZ"] if mode == "starttls" else []), "-x", "-D", user, "-w", password, *args]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=40, env={**os.environ, "LDAPTLS_CACERT": self.ca, "LDAPTLS_REQCERT": "demand"})

    def bind(self, user: str, password: str, mode: str = "starttls") -> int:
        return self.cli("ldapwhoami", user=user, password=password, mode=mode).returncode

    def search(self, *args: str, user: str = SVC_DN, password: str = SVC_PW) -> subprocess.CompletedProcess:
        return self.cli("ldapsearch", "-LLL", "-o", "ldif-wrap=no", "-b", PEOPLE, *args, user=user, password=password)


@pytest.fixture(scope="module")
def live(client, tmp_path_factory):
    assert not MISSING, f"OPENMFA_REQUIRE_SLAPD=1 but not installed: {MISSING}"
    work = tmp_path_factory.mktemp("slapd")
    ca = TestCA()
    ca_path = ca.write(work / "ca.pem")
    cert = ca.issue_to(work, ["localhost", "127.0.0.1"], "server")
    slapd = Slapd(work, cert, ca_path)
    slapd.start()
    proxy = None
    try:
        slapd.add(BASE, ["dcObject", "organization"], {"dc": "example", "o": "Example"})
        slapd.add(PEOPLE, ["organizationalUnit"], {"ou": "People"})
        slapd.add(f"ou=Groups,{BASE}", ["organizationalUnit"], {"ou": "Groups"})
        slapd.add(SVC_DN, ["organizationalRole", "simpleSecurityObject"], {"userPassword": SVC_PW})
        for name in ("alice", "bob", "carol", "dave"):
            slapd.person(name)
        slapd.add(VPN, ["groupOfNames"], {"member": [f"cn=alice,{PEOPLE}"]})
        with SessionLocal() as db:
            d = m.Directory(name=f"openldap-{uuid.uuid4().hex[:6]}", kind="ldap", url=f"ldap://localhost:{slapd.port}", start_tls=True, verify_tls=True,
                            bind_dn=SVC_DN, bind_password_enc=encrypt(SVC_PW), base_dn=BASE, user_filter="(&(objectClass=inetOrgPerson)(uid={username}))",
                            sync_filter="(objectClass=inetOrgPerson)", username_attr="uid", email_attr="mail", display_attr="displayName")
            db.add(d)
            db.commit()
            did = d.id
        port, tls_port, log = free_port(), free_port(), work / "proxy.log"
        # SSL_CERT_FILE: the proxy verifies slapd's certificate against the system trust store, which here is the test CA
        proxy_env = {**os.environ, "SSL_CERT_FILE": ca_path, "OPENMFA_LDAP_LISTEN": "127.0.0.1", "OPENMFA_LDAP_PORT": str(port),
                     "OPENMFA_LDAPS_PORT": str(tls_port), "OPENMFA_LDAP_TLS_CERT": cert.cert_path, "OPENMFA_LDAP_TLS_KEY": cert.key_path}
        with log.open("wb") as out:
            proxy = subprocess.Popen([sys.executable, "-m", "app.ldap_proxy"], cwd=BACKEND, env=proxy_env, stdout=out, stderr=out)
        wait_port(port, proxy, log)
        yield Live(slapd, port, tls_port, ca_path, did, proxy, log)
        assert proxy.poll() is None, log.read_text()[-3000:]
        assert "Traceback" not in log.read_text(), log.read_text()[-6000:]
    finally:
        if proxy is not None:
            stop(proxy)
        stop(slapd.proc)


@pytest.fixture(autouse=True)
def app_row(live):
    """A fresh app and directory settings for each test, and no failures left over for the per-address limit."""
    with SessionLocal() as db:
        db.execute(delete(m.LdapApp))
        db.execute(delete(m.AuditEvent).where(m.AuditEvent.action.in_([service.BIND_ACTION, service.SEARCH_ACTION, service.REFUSED_ACTION])))
        pol = m.Policy(name=f"openldap-{uuid.uuid4().hex[:8]}", lockout_threshold=5, lockout_minutes=15, no_credential_action="reject", first_factor="directory")
        db.add(pol)
        db.flush()
        app = m.LdapApp(name="live", enabled=True, allowed_networks=["127.0.0.1/32", "::1/128"], directory_id=live.directory_id, group_ids=[], policy_id=pol.id,
                        mfa_mode="append_or_push", service_account_dns=[SVC_DN], require_tls=True, allow_search=True, allow_user_search=False,
                        search_base_dn="", max_search_results=1000)
        db.add(app)
        d = db.get(m.Directory, live.directory_id)
        d.required_group_dn, d.auto_provision, d.url, d.start_tls = "", False, f"ldap://localhost:{live.slapd.port}", True
        db.commit()
        return app.id


def change(model, row_id: int, **kw) -> None:
    with SessionLocal() as db:
        row = db.get(model, row_id)
        for k, v in kw.items():
            setattr(row, k, v)
        db.commit()


@dataclass
class Person:
    id: int
    name: str
    dn: str
    secret: str

    @property
    def password(self) -> str:
        return f"{self.name}-pass"

    @property
    def login(self) -> str:
        return self.password + pyotp.TOTP(self.secret).now()


def enroll(live: Live, name: str, dn: str | None = None) -> Person:
    """The OpenMFA side of a directory user, with a fresh authenticator (so no code is a replay)."""
    secret = pyotp.random_base32()
    with SessionLocal() as db:
        old = db.scalar(select(m.User).where(m.User.username == name))
        if old is not None:
            db.delete(old)
            db.flush()
        u = m.User(username=name, source="directory", directory_id=live.directory_id)
        db.add(u)
        db.flush()
        db.add(m.Credential(user_id=u.id, type=m.CRED_TOTP, serial=serial("T"), status="active", secret_enc=encrypt(secret), name="t"))
        db.commit()
        return Person(u.id, name, dn or f"cn={name},{PEOPLE}", secret)


def last_bind() -> m.AuditEvent:
    with SessionLocal() as db:
        return db.scalar(select(m.AuditEvent).where(m.AuditEvent.action == service.BIND_ACTION).order_by(m.AuditEvent.id.desc()))


# ---------------- sign-in ----------------

@pytest.mark.parametrize("mode", ["starttls", "ldaps"])
def test_password_and_code(live, mode):
    u = enroll(live, "alice")
    r = live.cli("ldapwhoami", user="alice", password=u.login, mode=mode)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "u:alice"
    assert (last_bind().result, last_bind().method) == ("success", "totp")


def test_dn_bind(live):
    u = enroll(live, "bob")
    r = live.cli("ldapwhoami", user=u.dn, password=u.login)
    assert (r.returncode, r.stdout.strip()) == (0, f"dn:{u.dn}")


def test_dn_with_escaped_characters(live):
    """OpenLDAP rewrites escapes (\\, becomes \\2C), so the DN it returns is not byte-equal to the one the app sends."""
    dn = live.slapd.person("jsmith", rdn="cn=Smith\\, Jane \\+ Co")
    u = enroll(live, "jsmith", dn)
    assert live.bind(dn, u.login) == 0


@pytest.mark.parametrize("password", ["alice-pass", "wrong-pass", "alice-pass000000"])
def test_one_factor_is_never_enough(live, password):
    enroll(live, "alice")
    assert live.bind("alice", password) == INVALID
    assert last_bind().result == "failure"


def test_unknown_user_and_wrong_service_password(live):
    assert live.bind("nobody", "nobody-pass123456") == INVALID
    assert live.bind(SVC_DN, "wrong") == INVALID


def test_plaintext_is_refused_when_tls_is_required(live):
    u = enroll(live, "alice")
    assert live.bind("alice", u.login, mode="plain") == TLS_NEEDED


def test_ldaps_to_the_directory(live):
    change(m.Directory, live.directory_id, url=f"ldaps://localhost:{live.slapd.tls_port}", start_tls=False)
    u = enroll(live, "alice")
    assert live.bind("alice", u.login) == 0
    assert "uid: bob" in live.search("(uid=bob)", "uid").stdout


def test_required_group_uses_member_of(live):
    """memberOf is an operational attribute in OpenLDAP: it is only returned when asked for by name."""
    change(m.Directory, live.directory_id, required_group_dn=VPN)
    alice, bob = enroll(live, "alice"), enroll(live, "bob")
    assert live.bind("alice", alice.login) == 0
    assert live.bind("bob", bob.login) == INVALID


def test_first_sign_in_creates_the_user(live):
    change(m.Directory, live.directory_id, auto_provision=True)
    with SessionLocal() as db:
        db.execute(delete(m.User).where(m.User.username == "carol"))
        db.commit()
    assert live.bind("carol", "carol-pass") == INVALID  # known now, but nothing enrolled and no grace
    with SessionLocal() as db:
        u = db.scalar(select(m.User).where(m.User.username == "carol"))
        assert (u.email, u.display_name, u.source) == ("carol@example.com", "Carol", "directory")


def test_lockout_stops_the_right_password(live):
    u = enroll(live, "dave")
    for _ in range(5):
        assert live.bind("dave", "wrong-pass") == INVALID
    assert live.bind("dave", u.login) == INVALID
    assert last_bind().detail == "locked or disabled"


def test_sync_imports_users(live):
    change(m.Directory, live.directory_id, start_tls=False, required_group_dn=VPN)
    with SessionLocal() as db:
        db.execute(delete(m.User).where(m.User.username.in_(["alice", "bob"])))
        db.commit()
        res = directory.sync(db, db.get(m.Directory, live.directory_id))
        db.commit()
        assert res["ok"], res
        assert db.scalar(select(m.User.email).where(m.User.username == "alice")) == "alice@example.com"
        assert db.scalar(select(m.User.id).where(m.User.username == "bob")) is None  # not in the group


# ---------------- search ----------------

def test_service_account_lookup(live):
    r = live.search("(uid=alice)", "mail", "memberOf")
    assert r.returncode == 0, r.stderr
    assert "mail: alice@example.com" in r.stdout and f"memberOf: {VPN}" in r.stdout


@pytest.mark.parametrize("attrs", [[], ["*", "+"], ["userPassword"], ["2.5.4.35"], ["cn", "2.5.4.35", "userPassword"]])
def test_password_values_never_leave_the_proxy(live, attrs):
    direct = subprocess.run(["ldapsearch", "-LLL", "-x", "-H", f"ldap://127.0.0.1:{live.slapd.port}", "-D", SVC_DN, "-w", SVC_PW, "-b", PEOPLE, "(uid=alice)", *attrs],
                            capture_output=True, text=True, timeout=20)
    leaked = base64.b64encode(b"alice-pass").decode()
    assert leaked in direct.stdout  # the directory itself does hand it out
    r = live.search("(uid=alice)", *attrs)
    assert r.returncode == 0 and f"dn: cn=alice,{PEOPLE}" in r.stdout
    assert leaked not in r.stdout and "userpassword" not in r.stdout.lower() and "2.5.4.35" not in r.stdout


@pytest.mark.parametrize("flt", ["(userPassword=alice-pass)", "(2.5.4.35=alice-pass)", "(!(userPassword=alice-pass))"])
def test_password_values_cannot_be_probed(live, flt):
    r = live.search(flt, "cn")
    assert r.returncode == DENIED and "dn:" not in r.stdout


def test_paged_results(live):
    r = live.search("-E", "pr=2/noprompt", "(objectClass=inetOrgPerson)", "uid")
    assert r.returncode == 0, r.stderr
    assert {"uid: alice", "uid: bob", "uid: carol", "uid: dave"} <= set(r.stdout.splitlines())


def test_size_limit(live, app_row):
    change(m.LdapApp, app_row, max_search_results=2)
    r = live.search("(objectClass=inetOrgPerson)", "uid")
    assert r.returncode == SIZE_LIMIT and r.stdout.count("dn:") == 2


def test_user_search_runs_with_the_users_own_rights(live, app_row):
    change(m.LdapApp, app_row, allow_user_search=True)
    u = enroll(live, "alice")
    r = live.search("(uid=bob)", "mail", user="alice", password=u.login)
    assert r.returncode == 0 and "mail: bob@example.com" in r.stdout


def test_search_outside_the_base_is_refused(live, app_row):
    change(m.LdapApp, app_row, search_base_dn=PEOPLE)
    r = live.cli("ldapsearch", "-LLL", "-b", f"ou=Groups,{BASE}", "(objectClass=*)", user=SVC_DN, password=SVC_PW)
    assert r.returncode == DENIED and "dn:" not in r.stdout


# ---------------- outage ----------------

def test_outage_fails_closed_and_recovers(live):
    u = enroll(live, "alice")
    stop(live.slapd.proc)
    try:
        assert live.bind("alice", u.login) == UNAVAILABLE
        assert live.bind(SVC_DN, SVC_PW) == UNAVAILABLE
        with SessionLocal() as db:
            assert db.get(m.User, u.id).failed_attempts == 0
    finally:
        live.slapd.start()
    assert live.bind("alice", u.login) == 0
