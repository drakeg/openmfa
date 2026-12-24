"""LDAP proxy end to end: a real ldap3 client talks to the proxy, which talks to an in-repo fake upstream directory."""
import asyncio
import itertools
import socket
import ssl
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta

import pyotp
import pytest
from certs import TestCA
from ldap3 import ALL_ATTRIBUTES, BASE, NONE, SIMPLE, SUBTREE, Connection, Server, Tls
from ldap_fake import FakeLdap, sample_directory
from sqlalchemy import delete, func, select

from app import models as m
from app.config import get_settings
from app.db import SessionLocal
from app.ldap_proxy import ProxyConfig, ProxyServer, ber, protocol, run_in_thread, service
from app.ldap_proxy.server import ProxyConfigError
from app.security import encrypt, hash_password, serial
from app.services import audit

p = protocol
BASE_DN = "dc=example,dc=com"
PEOPLE = f"ou=People,{BASE_DN}"
SVC_DN = f"cn=svc,{BASE_DN}"
SVC_PW = "svc-secret"
_n = itertools.count(1)


# ---------------- environment ----------------

@dataclass
class Env:
    fake: FakeLdap
    proxy: object
    directory_id: int
    other_directory_id: int
    base_policy_id: int
    ca_path: str
    cert_path: str
    key_path: str
    tmp: object

    @property
    def port(self) -> int:
        return self.proxy.ports["ldap"]

    @property
    def ldaps_port(self) -> int:
        return self.proxy.ports["ldaps"]


def _directory(name: str, url: str) -> int:
    with SessionLocal() as db:
        d = m.Directory(name=name, kind="ldap", url=url, start_tls=False, verify_tls=False, bind_dn=SVC_DN, bind_password_enc=encrypt(SVC_PW),
                        base_dn=BASE_DN, user_filter="(&(objectClass=user)(sAMAccountName={username}))", username_attr="sAMAccountName")
        db.add(d)
        db.commit()
        return d.id


def make_policy(**kw) -> int:
    with SessionLocal() as db:
        pol = m.Policy(name=f"ldap-pol-{next(_n)}-{uuid.uuid4().hex[:4]}", **kw)
        db.add(pol)
        db.commit()
        return pol.id


def make_group() -> int:
    with SessionLocal() as db:
        g = m.Group(name=f"ldap-grp-{next(_n)}-{uuid.uuid4().hex[:4]}")
        db.add(g)
        db.commit()
        return g.id


@pytest.fixture(scope="module")
def env(client, tmp_path_factory):
    tmp = tmp_path_factory.mktemp("ldap")
    entries_, passwords = sample_directory()
    fake = FakeLdap(entries_, passwords)
    fake_port = fake.start()
    ca = TestCA()
    ca_path = ca.write(tmp / "ca.pem")
    cert = ca.issue_to(tmp, ["127.0.0.1", "localhost"], "proxy")
    proxy = run_in_thread(ProxyConfig(host="127.0.0.1", ldap_port=0, ldaps_port=0, tls_cert=cert.cert_path, tls_key=cert.key_path,
                                      heartbeat_seconds=0, idle_timeout=30))
    tag = uuid.uuid4().hex[:6]
    e = Env(fake, proxy, _directory(f"fake-{tag}", f"ldap://127.0.0.1:{fake_port}"), _directory(f"other-{tag}", "ldap://127.0.0.1:1"),
            make_policy(no_credential_action="reject", lockout_threshold=5, lockout_minutes=15, push_timeout=5, first_factor="directory"),
            ca_path, cert.cert_path, cert.key_path, tmp)
    yield e
    proxy.stop()
    fake.stop()


@pytest.fixture(autouse=True)
def clean(env):
    """One app per test, and no leftover failures that would trip the per-IP throttle."""
    def wipe():
        with SessionLocal() as db:
            db.execute(delete(m.LdapApp))
            db.execute(delete(m.AuditEvent).where(m.AuditEvent.source_ip == "127.0.0.1",
                                                  m.AuditEvent.action.in_([service.BIND_ACTION, service.SEARCH_ACTION, service.REFUSED_ACTION])))
            db.commit()
    wipe()
    env.fake.ignore_size_limit = env.fake.emit_reference = env.fake.done_referral = False
    env.fake.reply_garbage = env.fake.reply_oversized = False
    yield
    wipe()


def make_app(env: Env, **kw) -> str:
    fields = dict(name=f"ldap-app-{next(_n)}-{uuid.uuid4().hex[:4]}", enabled=True, allowed_networks=["127.0.0.1/32"], directory_id=env.directory_id,
                  group_ids=[], policy_id=env.base_policy_id, mfa_mode="append_or_push", service_account_dns=[SVC_DN], require_tls=False,
                  allow_search=True, allow_user_search=False, search_base_dn="", max_search_results=1000)
    fields.update(kw)
    with SessionLocal() as db:
        db.add(m.LdapApp(**fields))
        db.commit()
    return fields["name"]


def update_app(name: str, **kw) -> None:
    with SessionLocal() as db:
        row = db.scalar(select(m.LdapApp).where(m.LdapApp.name == name))
        for k, v in kw.items():
            setattr(row, k, v)
        db.commit()


@dataclass
class U:
    id: int
    username: str
    password: str
    secret: str
    dn: str

    def code(self, offset: int = 0) -> str:
        return pyotp.TOTP(self.secret).at(time.time() + 30 * offset)


def make_user(env: Env, *, directory: bool = True, totp: bool = True, push: bool = False, status: str = "active", group_id: int | None = None,
              locked: bool = False, directory_id: int | None = None, in_directory: bool = True) -> U:
    name = f"lu{next(_n)}x{uuid.uuid4().hex[:5]}"
    password = f"{name}-pass"
    dn = f"cn={name},ou=People,{BASE_DN}"
    secret = pyotp.random_base32()
    if directory and in_directory:
        env.fake.entries[dn] = {"objectClass": ["top", "person", "user"], "objectCategory": ["person"], "sAMAccountName": [name], "cn": [name],
                                "mail": [f"{name}@example.com"], "userAccountControl": ["512"], "userPassword": ["leak"], "unicodePwd": ["leak"]}
        env.fake.passwords[p.normalize_bind_name(dn)] = password
    with SessionLocal() as db:
        u = m.User(username=name, status=status, group_id=group_id, locked=locked, locked_until=m.utcnow() + timedelta(days=1) if locked else None)
        if directory:
            u.source, u.directory_id = "directory", directory_id or env.directory_id
        else:
            u.password_hash = hash_password(password)
        db.add(u)
        db.flush()
        if totp:
            db.add(m.Credential(user_id=u.id, type=m.CRED_TOTP, serial=serial("T"), status="active", secret_enc=encrypt(secret), name="t"))
        if push:
            db.add(m.Credential(user_id=u.id, type=m.CRED_PUSH, serial=serial("P"), status="active", name="p", data={}))
        db.commit()
        return U(u.id, name, password, secret, dn)


def binds(app_name: str) -> list[m.AuditEvent]:
    with SessionLocal() as db:
        return list(db.scalars(select(m.AuditEvent).where(m.AuditEvent.action == service.BIND_ACTION, m.AuditEvent.client == app_name)
                               .order_by(m.AuditEvent.id)))


def one_bind_row(app_name: str) -> m.AuditEvent:
    rows = binds(app_name)
    assert len(rows) == 1, [(r.result, r.detail) for r in rows]
    return rows[0]


def _searches(app: str):
    with SessionLocal() as db:
        return db.scalars(select(m.AuditEvent).where(m.AuditEvent.action == service.SEARCH_ACTION, m.AuditEvent.client == app)).all()


def _all_pushes() -> int:
    with SessionLocal() as db:
        return db.scalar(select(func.count(m.PushRequest.id))) or 0


def push_count(user_id: int) -> int:
    with SessionLocal() as db:
        return db.scalar(select(func.count(m.PushRequest.id)).where(m.PushRequest.user_id == user_id)) or 0


# ---------------- clients ----------------

_open: list[Connection] = []


def connect(env: Env, mode: str = "plain") -> Connection:
    """An ldap3 connection. mode: plain | starttls | ldaps. TLS modes verify the proxy certificate against the test CA."""
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=env.ca_path)
    if mode == "ldaps":  # ldap3 matches host names only, not IP address SANs, so TLS modes connect by name
        server = Server("localhost", port=env.ldaps_port, use_ssl=True, tls=tls, get_info=NONE, connect_timeout=5)
    else:
        server = Server("localhost" if mode == "starttls" else "127.0.0.1", port=env.port, tls=tls, get_info=NONE, connect_timeout=5)
    conn = Connection(server, receive_timeout=30, raise_exceptions=False, auto_bind=False)
    conn.open()
    if mode == "starttls":
        assert conn.start_tls(), conn.result
    _open.append(conn)
    return conn


@pytest.fixture(autouse=True)
def close_clients():
    yield
    while _open:
        try:
            _open.pop().unbind()
        except Exception:  # noqa: BLE001 - the server may already have closed the connection
            pass


def do_bind(conn: Connection, user: str, password: str) -> int:
    """Simple bind (or re-bind) on an open connection. Returns the LDAP result code."""
    conn.user, conn.password, conn.authentication = user, password, SIMPLE
    conn.bind()
    return conn.result["result"]


def search(conn: Connection, base: str = PEOPLE, flt: str = "(objectClass=user)", scope=SUBTREE, attrs=("cn",)) -> int:
    """Run a search and return the LDAP result code (ldap3's boolean result does not reflect size-limit or referral outcomes)."""
    conn.search(base, flt, scope, attributes=list(attrs))
    return conn.result["result"]


def entries(conn: Connection) -> list[dict]:
    return [r for r in (conn.response or []) if r.get("type") == "searchResEntry"]


def as_list(v) -> list[str]:
    return [x.decode() if isinstance(x, bytes) else str(x) for x in (v if isinstance(v, list) else [v])]


def search_op(base: str = "", scope: int = 2) -> bytes:
    return ber.encode(p.SEARCH_REQ, ber.enc_str(base) + ber.enc_int(scope, 0x0A) + ber.enc_int(0, 0x0A) + ber.enc_int(0) + ber.enc_int(0)
                      + ber.enc_bool(False) + ber.encode(0x87, b"objectClass") + ber.enc_seq())


class Raw:
    """A bare socket client for protocol edge cases ldap3 will not produce."""

    def __init__(self, port: int, ctx: ssl.SSLContext | None = None) -> None:
        s = socket.create_connection(("127.0.0.1", port), 5)
        if ctx is not None:
            s = ctx.wrap_socket(s, server_hostname="127.0.0.1")
        s.settimeout(8)
        self.s, self.buf, self.mid = s, bytearray(), 0

    def send(self, op: bytes, controls: bytes = b"") -> int:
        self.mid += 1
        self.s.sendall(p.message(self.mid, op, controls))
        return self.mid

    def recv(self):
        """(message id, operation Tlv), or None when the server closed the connection."""
        while True:
            n = ber.frame_length(self.buf, 1 << 20)
            if n is not None:
                break
            try:
                chunk = self.s.recv(65536)
            except (ConnectionError, ssl.SSLError):
                return None
            if not chunk:
                return None
            self.buf += chunk
        data = bytes(self.buf[:n])
        del self.buf[:n]
        tlv, _ = ber.read_tlv(data)
        parts = tlv.children()
        return ber.dec_int(parts[0].value), parts[1]

    @staticmethod
    def code(op) -> int:
        return ber.dec_int(op.children()[0].value)

    def bind(self, name: str, password: bytes, version: int = 3, controls: bytes = b"") -> int:
        self.send(ber.encode(p.BIND_REQ, ber.enc_int(version) + ber.enc_str(name) + ber.encode(0x80, password)), controls)
        _, op = self.recv()
        assert op.tag == p.BIND_RESP
        return self.code(op)

    def extended(self, oid: str):
        self.send(ber.encode(p.EXT_REQ, ber.enc_str(oid, 0x80)))
        return self.recv()

    def close(self) -> None:
        try:
            self.s.close()
        except OSError:
            pass


@pytest.fixture
def raw(env):
    made: list[Raw] = []

    def factory(port: int | None = None, ctx=None) -> Raw:
        r = Raw(port or env.port, ctx)
        made.append(r)
        return r

    yield factory
    for r in made:
        r.close()


def approve_later(user_id: int, status: str = "approved", within: float = 10.0) -> threading.Thread:
    def run():
        end = time.time() + within
        while time.time() < end:
            with SessionLocal() as db:
                pr = db.scalar(select(m.PushRequest).where(m.PushRequest.user_id == user_id, m.PushRequest.status == "pending"))
                if pr:
                    pr.status, pr.responded_at = status, m.utcnow()
                    db.commit()
                    return
            time.sleep(0.1)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


# ---------------- sign-in: success paths ----------------

def test_starttls_then_dn_bind_with_appended_totp(env):
    app = make_app(env, require_tls=True)
    u = make_user(env)
    conn = connect(env, "starttls")
    assert do_bind(conn, u.dn, u.password + u.code()) == 0
    row = one_bind_row(app)
    assert (row.result, row.method, row.client, row.actor_type, row.actor, row.username) == ("success", "totp", app, "ldap", app, u.username)
    assert row.source_ip == "127.0.0.1"
    with SessionLocal() as db:
        assert db.scalar(select(m.LdapApp.last_used_at).where(m.LdapApp.name == app)) is not None


def test_ldaps_bind_by_username(env):
    app = make_app(env, require_tls=True)
    u = make_user(env)
    conn = connect(env, "ldaps")
    assert do_bind(conn, u.username, u.password + u.code()) == 0
    assert one_bind_row(app).method == "totp"


def test_local_user_binds_by_username_but_not_by_dn(env):
    app = make_app(env)
    u = make_user(env, directory=False)
    assert do_bind(connect(env), u.username, u.password + u.code()) == 0
    assert one_bind_row(app).result == "success"
    u2 = make_user(env, directory=False)
    assert do_bind(connect(env), f"cn={u2.username},{BASE_DN}", u2.password + u2.code()) == 49


def test_require_tls_refuses_plaintext_and_off_allows_it(env):
    app = make_app(env, require_tls=True)
    u = make_user(env)
    before = env.fake.binds
    assert do_bind(connect(env), u.username, u.password + u.code()) == 13  # confidentialityRequired
    row = one_bind_row(app)
    assert (row.result, row.detail, row.username) == ("failure", "TLS required", "")
    assert env.fake.binds == before  # the directory was never contacted
    update_app(app, require_tls=False)
    assert do_bind(connect(env), u.username, u.password + u.code()) == 0


def test_totp_replay_is_refused(env):
    app = make_app(env)
    u = make_user(env)
    code = u.code()
    assert do_bind(connect(env), u.username, u.password + code) == 0
    assert do_bind(connect(env), u.username, u.password + code) == 49
    assert binds(app)[-1].detail == "invalid security code"


def test_otp_only_policy_uses_the_whole_password_as_the_code(env):
    app = make_app(env, policy_id=make_policy(first_factor="none"))
    u = make_user(env, directory=False)
    assert do_bind(connect(env), u.username, u.code()) == 0
    assert one_bind_row(app).method == "totp"
    u2 = make_user(env, directory=False)
    assert do_bind(connect(env), u2.username, "not-a-code") == 49
    assert binds(app)[-1].detail == "invalid security code"


def test_auto_provision_comes_only_from_the_apps_directory(env):
    app = make_app(env)
    name = f"prov{next(_n)}x{uuid.uuid4().hex[:5]}"
    dn = f"cn={name},ou=People,{BASE_DN}"
    env.fake.entries[dn] = {"objectClass": ["top", "person", "user"], "sAMAccountName": [name], "cn": [name], "userAccountControl": ["512"]}
    env.fake.passwords[p.normalize_bind_name(dn)] = "pw-provisioned"
    assert do_bind(connect(env), name, "pw-provisioned") == 49  # provisioned, but no second factor is enrolled
    assert binds(app)[-1].detail == "no credential enrolled"
    with SessionLocal() as db:
        u = db.scalar(select(m.User).where(m.User.username == name))
        assert u is not None and u.source == "directory" and u.directory_id == env.directory_id


# ---------------- sign-in: failures ----------------

def _case_wrong_password(env, app):
    u = make_user(env)
    return u.username, u.password + "x" + u.code(), "invalid first factor"


def _case_wrong_code(env, app):
    u = make_user(env)
    bad = "000000" if u.code() != "000000" else "111111"
    return u.username, u.password + bad, "invalid security code"


def _case_missing_code(env, app):
    update_app(app, mfa_mode="append")
    u = make_user(env)
    return u.username, u.password, "security code missing"


def _case_unknown_user(env, app):
    return f"ghost{uuid.uuid4().hex[:6]}", "whatever123456", "unknown user"


def _case_locked(env, app):
    u = make_user(env, locked=True)
    return u.username, u.password + u.code(), "locked or disabled"


def _case_disabled(env, app):
    u = make_user(env, status="disabled")
    return u.username, u.password + u.code(), "locked or disabled"


def _case_other_directory(env, app):
    u = make_user(env, directory_id=env.other_directory_id)
    return u.username, u.password + u.code(), "user belongs to another directory"


def _case_group(env, app):
    update_app(app, group_ids=[make_group()])
    u = make_user(env)
    return u.username, u.password + u.code(), "not in an allowed group"


def _case_no_credential(env, app):
    u = make_user(env, totp=False)
    return u.username, u.password, "no credential enrolled"


@pytest.mark.parametrize("case", [_case_wrong_password, _case_wrong_code, _case_missing_code, _case_unknown_user, _case_locked, _case_disabled,
                                  _case_other_directory, _case_group, _case_no_credential])
def test_failures_return_invalid_credentials_and_one_audit_row(env, case):
    app = make_app(env)
    name, password, detail = case(env, app)
    assert do_bind(connect(env), name, password) == 49
    row = one_bind_row(app)
    assert row.result == "failure" and detail in row.detail
    assert row.client == app and row.actor_type == "ldap"


def test_locked_disabled_and_foreign_users_never_reach_the_directory(env):
    app = make_app(env)
    for kw in ({"locked": True}, {"status": "disabled"}, {"directory_id": env.other_directory_id}):
        u = make_user(env, **kw)
        before = env.fake.binds
        assert do_bind(connect(env), u.username, u.password + u.code()) == 49
        assert env.fake.binds == before, kw
    assert len(binds(app)) == 3


def test_grace_policy_allows_users_without_a_credential(env):
    app = make_app(env, policy_id=make_policy(no_credential_action="allow"))
    u = make_user(env, totp=False)
    assert do_bind(connect(env), u.username, u.password) == 0
    row = one_bind_row(app)
    assert (row.result, row.method) == ("success", "grace")


def test_lockout_threshold_then_correct_credentials_never_reach_the_directory(env):
    app = make_app(env, policy_id=make_policy(lockout_threshold=3, lockout_minutes=15))
    u = make_user(env)
    for _ in range(3):
        assert do_bind(connect(env), u.username, u.password + "wrong" + "123456") == 49
    with SessionLocal() as db:
        assert db.get(m.User, u.id).locked is True
        locked = db.scalars(select(m.AuditEvent).where(m.AuditEvent.action == "user_locked", m.AuditEvent.username == u.username)).all()
    assert len(locked) == 1 and locked[0].client == app
    before = env.fake.binds
    assert do_bind(connect(env), u.username, u.password + u.code()) == 49
    assert env.fake.binds == before
    assert binds(app)[-1].detail == "locked or disabled"


def test_wrong_password_flood_from_one_ip_is_throttled_before_the_directory(env):
    app = make_app(env)
    with SessionLocal() as db:
        for _ in range(20):
            audit.record(db, "auth", service.BIND_ACTION, result="failure", actor_type="ldap", client=app, source_ip="127.0.0.1", detail="seed")
        db.commit()
    u = make_user(env)
    before = env.fake.binds
    assert do_bind(connect(env), u.username, u.password + u.code()) == 53
    assert env.fake.binds == before
    row = binds(app)[-1]
    assert (row.detail, row.result) == ("rate limited", "info")  # an info row does not extend the window by itself


# ---------------- push ----------------

def test_push_approved(env):
    app = make_app(env, policy_id=make_policy(push_timeout=5))
    u = make_user(env, totp=False, push=True)
    approve_later(u.id, "approved")
    assert do_bind(connect(env), u.username, u.password) == 0
    assert one_bind_row(app).method == "push"
    with SessionLocal() as db:
        pr = db.scalar(select(m.PushRequest).where(m.PushRequest.user_id == u.id))
        assert pr.context["type"] == "ldap" and pr.context["app"] == app and pr.number is None


def test_push_denied(env):
    app = make_app(env, policy_id=make_policy(push_timeout=5))
    u = make_user(env, totp=False, push=True)
    approve_later(u.id, "denied")
    assert do_bind(connect(env), u.username, u.password) == 49
    assert binds(app)[-1].detail == "push denied"


def test_push_expires(env):
    app = make_app(env, policy_id=make_policy(push_timeout=1))
    u = make_user(env, totp=False, push=True)
    assert do_bind(connect(env), u.username, u.password) == 49
    assert binds(app)[-1].detail == "push expired"


def test_number_matching_policy_cannot_push_over_ldap(env):
    app = make_app(env, policy_id=make_policy(push_number_match=True, push_timeout=2))
    u = make_user(env, totp=False, push=True)
    assert do_bind(connect(env), u.username, u.password) == 49
    assert "number matching" in binds(app)[-1].detail
    assert push_count(u.id) == 0


@pytest.mark.parametrize("cred,app_kw,pol_kw", [
    (m.CRED_SMS, {}, {}),  # a text message cannot be asked for over LDAP
    (m.CRED_PUSH, {}, {"push_number_match": True}),
    (m.CRED_PUSH, {"mfa_mode": "append"}, {}),
])
def test_grace_never_covers_an_enrolled_method_that_ldap_cannot_use(env, cred, app_kw, pol_kw):
    app = make_app(env, policy_id=make_policy(no_credential_action="allow", push_timeout=1, allowed_methods=list(m.CRED_TYPES), **pol_kw), **app_kw)
    u = make_user(env, totp=False)
    with SessionLocal() as db:
        db.add(m.Credential(user_id=u.id, type=cred, serial=f"G{uuid.uuid4().hex[:10]}", status="active", name="g", data={}))
        db.commit()
    assert do_bind(connect(env), u.username, u.password) == 49
    assert binds(app)[-1].method != "grace"
    assert push_count(u.id) == 0


@pytest.mark.parametrize("password", ["000000", "123456", "push", "1"])
def test_grace_never_applies_when_the_policy_has_no_first_factor(env, password):
    # OTP-only policy plus grace: nothing verified the password, so a user with nothing enrolled must not sign in with any code
    app = make_app(env, policy_id=make_policy(first_factor="none", no_credential_action="allow", push_timeout=1))
    u = make_user(env, totp=False)
    assert do_bind(connect(env), u.username, password) == 49
    row = binds(app)[-1]
    assert (row.result, row.method) == ("failure", "")
    assert push_count(u.id) == 0


def test_push_only_app_refuses_codes_when_the_policy_has_no_first_factor(env):
    app = make_app(env, mfa_mode="push", policy_id=make_policy(first_factor="none", push_timeout=1))
    u = make_user(env, push=True)
    assert do_bind(connect(env), u.username, u.code()) == 49
    assert binds(app)[-1].detail == "invalid security code"


def test_append_mode_never_pushes(env):
    app = make_app(env, mfa_mode="append", policy_id=make_policy(push_timeout=2))
    u = make_user(env, totp=False, push=True)
    assert do_bind(connect(env), u.username, u.password) == 49
    assert binds(app)[-1].detail == "security code missing"
    assert push_count(u.id) == 0


def test_push_mode_needs_the_password_only(env):
    app = make_app(env, mfa_mode="push", policy_id=make_policy(push_timeout=5))
    u = make_user(env, totp=True, push=True)
    approve_later(u.id)
    assert do_bind(connect(env), u.username, u.password) == 0
    assert one_bind_row(app).method == "push"
    # with a code appended the whole string is the password, so the first factor fails
    u2 = make_user(env, totp=True, push=True)
    assert do_bind(connect(env), u2.username, u2.password + u2.code()) == 49
    assert binds(app)[-1].detail == "invalid first factor"


# ---------------- service accounts ----------------

def test_service_account_skips_mfa(env):
    app = make_app(env)
    pushes = _all_pushes()
    assert do_bind(connect(env), SVC_DN, SVC_PW) == 0
    row = one_bind_row(app)
    assert (row.result, row.method, row.username) == ("success", "service_account", SVC_DN)
    assert _all_pushes() == pushes
    assert do_bind(connect(env), "CN=SVC,DC=Example,DC=com", SVC_PW) == 0  # the DN comparison ignores case


def test_service_account_wrong_password(env):
    app = make_app(env)
    assert do_bind(connect(env), SVC_DN, "nope") == 49
    row = one_bind_row(app)
    assert (row.result, row.method, row.detail) == ("failure", "service_account", "upstream result 49")


def test_service_account_listed_by_upn_is_case_insensitive(env):
    app = make_app(env, service_account_dns=["Svc@Example.com"])
    env.fake.passwords["svc@example.com"] = "upn-pass"
    pushes = _all_pushes()
    assert do_bind(connect(env), "SVC@example.COM", "upn-pass") == 0
    row = one_bind_row(app)
    assert (row.method, row.result) == ("service_account", "success")
    assert _all_pushes() == pushes


# ---------------- search ----------------

def _service_conn(env, **app_kw):
    app = make_app(env, **app_kw)
    conn = connect(env)
    assert do_bind(conn, SVC_DN, SVC_PW) == 0
    return app, conn


def test_search_returns_entries_without_secret_attributes(env):
    _, conn = _service_conn(env)
    make_user(env)
    assert search(conn, attrs=ALL_ATTRIBUTES) == 0
    found = entries(conn)
    assert len(found) >= 3
    for entry in found:
        names = {k.lower() for k in entry["attributes"]}
        assert not names & {"userpassword", "unicodepwd"}, names
        assert "samaccountname" in names
    assert any("mail" in {k.lower() for k in e["attributes"]} for e in found)


def test_search_outside_the_subtree_is_refused(env):
    app, conn = _service_conn(env, search_base_dn=PEOPLE)
    assert search(conn) == 0
    for base in (BASE_DN, f"ou=People2,{BASE_DN}", f"cn=x\\,ou=People,{BASE_DN}"):
        assert search(conn, base, "(objectClass=*)") == 50, base
    refused = _searches(app)
    assert len(refused) == 3 and all("outside" in r.detail for r in refused)


def test_unbound_search_is_refused_but_root_dse_is_not(env):
    make_app(env)
    conn = connect(env)
    assert search(conn, PEOPLE, "(objectClass=*)") == 50
    assert search(conn, "", "(objectClass=*)", BASE, attrs=ALL_ATTRIBUTES) == 0
    attrs = {k.lower(): v for k, v in entries(conn)[0]["attributes"].items()}
    assert as_list(attrs["supportedldapversion"]) == ["3"]
    assert p.OID_STARTTLS in as_list(attrs["supportedextension"]) and p.OID_WHOAMI in as_list(attrs["supportedextension"])
    assert as_list(attrs["namingcontexts"]) == [BASE_DN]


def test_root_dse_does_not_offer_starttls_once_tls_is_active(env):
    make_app(env, require_tls=True)
    conn = connect(env, "ldaps")
    assert search(conn, "", "(objectClass=*)", BASE, attrs=["supportedExtension"]) == 0
    assert p.OID_STARTTLS not in as_list(entries(conn)[0]["attributes"]["supportedExtension"])


def test_size_cap_gives_the_cap_then_size_limit_exceeded(env):
    make_app(env, max_search_results=2)
    for _ in range(3):
        make_user(env)
    for ignore in (False, True):  # the directory enforces the cap, or the proxy has to
        env.fake.ignore_size_limit = ignore
        conn = connect(env)
        assert do_bind(conn, SVC_DN, SVC_PW) == 0
        assert search(conn) == 4
        assert len(entries(conn)) == 2


def test_paged_results_span_pages(env):
    _, conn = _service_conn(env)
    users = [make_user(env) for _ in range(3)]
    expected = sum(1 for dn, a in env.fake.entries.items() if "user" in a["objectClass"] and p.dn_within(dn, PEOPLE))
    assert expected >= len(users)
    seen = len(env.fake.search_log)
    got = conn.extend.standard.paged_search(PEOPLE, "(objectClass=user)", SUBTREE, attributes=["cn"], paged_size=2, generator=False)
    assert len([g for g in got if g.get("type") == "searchResEntry"]) == expected
    pages = [s for s in env.fake.search_log[seen:] if p.OID_PAGED_RESULTS in s["controls"]]
    assert len(pages) >= 2


def test_user_search_requires_the_app_to_allow_it(env):
    app = make_app(env, allow_user_search=False)
    u = make_user(env)
    conn = connect(env)
    assert do_bind(conn, u.dn, u.password + u.code()) == 0
    assert search(conn) == 50
    update_app(app, allow_user_search=True)
    u2 = make_user(env)
    conn2 = connect(env)
    assert do_bind(conn2, u2.dn, u2.password + u2.code()) == 0
    assert search(conn2) == 0
    assert len(entries(conn2)) >= 2
    # one directory bind to check the password, one more that carries the user's own search
    assert sum(1 for dn, ok in env.fake.bind_log if dn == u2.dn and ok) == 2


def test_service_search_can_be_switched_off(env):
    app, conn = _service_conn(env, allow_search=False)
    assert search(conn) == 50
    assert _searches(app)


def test_referrals_and_references_are_dropped(env):
    _, conn = _service_conn(env)
    env.fake.emit_reference = True
    assert search(conn) == 0
    assert entries(conn) and all(r.get("type") != "searchResRef" for r in conn.response)
    env.fake.emit_reference, env.fake.done_referral = False, True
    assert search(conn) == 32 and not conn.result.get("referrals")


def test_user_locked_after_bind_cannot_search(env):
    app = make_app(env, allow_user_search=True)
    u = make_user(env)
    conn = connect(env)
    assert do_bind(conn, u.dn, u.password + u.code()) == 0
    with SessionLocal() as db:
        db.get(m.User, u.id).status = "disabled"
        db.commit()
    assert search(conn) == 50
    assert search(conn) == 50  # the connection is anonymous now
    assert any("since bind" in r.detail for r in _searches(app))


def test_upstream_search_failure_resets_the_connection(env):
    _, conn = _service_conn(env)
    env.fake.reply_garbage = True
    try:
        assert search(conn) == 52
    finally:
        env.fake.reply_garbage = False
    assert search(conn) == 50  # anonymous again: sign in again


def test_oversized_upstream_frame_is_unavailable(env):
    _, conn = _service_conn(env)
    env.fake.reply_oversized = True
    try:
        assert search(conn) == 52
    finally:
        env.fake.reply_oversized = False


# ---------------- protocol edge cases ----------------

@pytest.mark.parametrize("req_tag", sorted(p.WRITE_OPS))
def test_write_operations_are_refused_with_the_matching_response(env, raw, req_tag):
    make_app(env)
    r = raw()
    r.send(ber.encode(req_tag, ber.enc_str("cn=x")))
    _, op = r.recv()
    assert op.tag == p.WRITE_OPS[req_tag] and r.code(op) == 53


def test_sasl_anonymous_unauthenticated_and_version_2(env, raw):
    make_app(env)
    r = raw()
    r.send(ber.encode(p.BIND_REQ, ber.enc_int(3) + ber.enc_str("") + ber.encode(0xA3, ber.enc_str("EXTERNAL"))))
    assert r.code(r.recv()[1]) == 7
    assert r.bind("", b"") == 53
    assert r.bind("cn=x", b"") == 53
    assert r.bind("cn=x", b"pw", version=2) == 2
    assert r.extended(p.OID_WHOAMI)[1].tag == p.EXT_RESP  # the connection survived all of that


def test_extended_operations(env, raw):
    make_app(env)
    r = raw()
    _, op = r.extended("1.2.3.4.5")
    assert op.tag == p.EXT_RESP and r.code(op) == 2
    _, op = r.extended(p.OID_WHOAMI)
    assert r.code(op) == 0
    assert r.bind(SVC_DN, SVC_PW.encode()) == 0
    _, op = r.extended(p.OID_WHOAMI)
    assert f"dn:{SVC_DN}".encode() in op.value
    _, op = r.extended(p.OID_STARTTLS)  # after sign-in
    assert r.code(op) == 1


def test_whoami_for_a_user_bound_by_name(env, raw):
    make_app(env)
    u = make_user(env)
    r = raw()
    assert r.bind(u.username, (u.password + u.code()).encode()) == 0
    _, op = r.extended(p.OID_WHOAMI)
    assert f"u:{u.username}".encode() in op.value


def test_starttls_twice_and_on_ldaps(env, raw):
    make_app(env, require_tls=True)
    ctx = ssl.create_default_context(cafile=env.ca_path)
    r = raw(env.ldaps_port, ctx)
    _, op = r.extended(p.OID_STARTTLS)
    assert r.code(op) == 1  # TLS is already active
    r2 = raw()
    _, op = r2.extended(p.OID_STARTTLS)
    assert r2.code(op) == 0
    r2.s = ctx.wrap_socket(r2.s, server_hostname="127.0.0.1")
    r2.buf = bytearray()
    _, op = r2.extended(p.OID_STARTTLS)
    assert r2.code(op) == 1


def test_starttls_with_pipelined_bytes_is_a_protocol_error(env, raw):
    make_app(env)
    r = raw()
    r.mid += 1
    r.s.sendall(p.message(r.mid, ber.encode(p.EXT_REQ, ber.enc_str(p.OID_STARTTLS, 0x80))) + b"\x16\x03\x01")
    mid, op = r.recv()
    assert mid == 0 and r.code(op) == 2
    assert r.recv() is None


def test_malformed_and_oversized_requests_close_the_connection(env, raw):
    make_app(env)
    for junk in (b"\x30\x80\x02\x01\x01\x00\x00", b"\x1f\x81\x00\x00", b"\x30\x85\x00\x00\x00\x00\x01\x00", b"\x30\x84\x00\x10\x00\x00",
                 p.message(1, ber.encode(p.BIND_REQ, b"\x04\x00"))):
        r = raw()
        r.s.sendall(junk)
        got = r.recv()
        assert got is not None and got[0] == 0 and r.code(got[1]) == 2, junk
        assert r.recv() is None
    r = raw()  # message id 0 in a request
    r.s.sendall(ber.enc_seq(ber.enc_int(0), ber.encode(p.EXT_REQ, ber.enc_str(p.OID_WHOAMI, 0x80))))
    got = r.recv()
    assert got is not None and r.code(got[1]) == 2 and r.recv() is None


def test_unknown_critical_control_is_refused_without_attempting_the_bind(env, raw):
    app = make_app(env)
    r = raw()
    assert r.bind(SVC_DN, SVC_PW.encode(), controls=p.encode_controls([p.Control("1.2.3.4", True, None)])) == 12
    assert binds(app) == []
    assert r.bind(SVC_DN, SVC_PW.encode(), controls=p.encode_controls([p.Control("1.2.3.4", False, None)])) == 0  # non-critical: ignored


def test_sixth_failed_bind_on_a_connection_closes_it(env, raw):
    make_app(env)
    r = raw()
    for _ in range(5):
        assert r.bind(f"ghost{uuid.uuid4().hex[:5]}", b"password123456") == 49
    got = r.recv()
    assert got is not None and got[0] == 0 and r.code(got[1]) == 53
    assert r.recv() is None


def test_a_failed_bind_leaves_the_connection_anonymous(env, raw):
    make_app(env)
    r = raw()
    assert r.bind(SVC_DN, SVC_PW.encode()) == 0
    assert r.bind(SVC_DN, b"wrong") == 49
    r.send(search_op(PEOPLE))
    _, op = r.recv()
    assert op.tag == p.SEARCH_DONE and r.code(op) == 50


def test_idle_connections_are_closed(env, raw):
    make_app(env)
    proxy = run_in_thread(ProxyConfig(host="127.0.0.1", ldap_port=0, heartbeat_seconds=0, idle_timeout=1))
    try:
        r = raw(proxy.ports["ldap"])
        r.s.settimeout(6)
        assert r.recv() is None
    finally:
        proxy.stop()


# ---------------- limits and unknown clients ----------------

def test_connection_from_an_address_without_an_app_is_refused_and_audited_once(env, raw):
    proxy = run_in_thread(ProxyConfig(host="127.0.0.1", ldap_port=0, heartbeat_seconds=0))
    try:
        for _ in range(3):
            r = raw(proxy.ports["ldap"])
            got = r.recv()
            assert got is not None and got[0] == 0 and r.code(got[1]) == 53
            assert r.recv() is None
        with SessionLocal() as db:
            rows = db.scalars(select(m.AuditEvent).where(m.AuditEvent.action == service.REFUSED_ACTION, m.AuditEvent.source_ip == "127.0.0.1")).all()
        assert len(rows) == 1
    finally:
        proxy.stop()


def test_app_networks_pick_the_most_specific_prefix(env):
    make_app(env, allowed_networks=["127.0.0.0/8"], name="wide-" + uuid.uuid4().hex[:4])
    narrow = make_app(env, allowed_networks=["127.0.0.1"])
    make_app(env, allowed_networks=["10.0.0.0/8"])
    make_app(env, allowed_networks=["127.0.0.1/32"], enabled=False)
    with SessionLocal() as db:
        got = service.match_app(db, "127.0.0.1")
        assert got is not None and got.name == narrow
        assert service.match_app(db, "::ffff:127.0.0.1").name == narrow  # IPv4-mapped IPv6
        assert service.match_app(db, "192.0.2.1") is None
        assert service.match_app(db, "not-an-ip") is None


def test_per_ip_connection_limit(env, raw):
    make_app(env)
    proxy = run_in_thread(ProxyConfig(host="127.0.0.1", ldap_port=0, heartbeat_seconds=0, max_connections_per_ip=2))
    try:
        first = [raw(proxy.ports["ldap"]) for _ in range(2)]
        for r in first:
            assert r.extended(p.OID_WHOAMI)[1].tag == p.EXT_RESP  # both are registered and serving
        third = raw(proxy.ports["ldap"])
        got = third.recv()
        assert got is not None and got[0] == 0 and third.code(got[1]) == 51
        assert third.recv() is None
        assert first[0].extended(p.OID_WHOAMI)[1].tag == p.EXT_RESP  # existing connections are unaffected
    finally:
        proxy.stop()


def test_total_connection_limit(env, raw):
    make_app(env)
    proxy = run_in_thread(ProxyConfig(host="127.0.0.1", ldap_port=0, heartbeat_seconds=0, max_connections=1))
    try:
        first = raw(proxy.ports["ldap"])
        assert first.extended(p.OID_WHOAMI)[1].tag == p.EXT_RESP
        second = raw(proxy.ports["ldap"])
        got = second.recv()
        assert got is not None and second.code(got[1]) == 51
    finally:
        proxy.stop()


# ---------------- fail closed ----------------

def test_unreachable_directory_is_unavailable_and_never_success(env):
    fake = FakeLdap(*sample_directory())
    port = fake.start()
    did = _directory(f"down-{uuid.uuid4().hex[:6]}", f"ldap://127.0.0.1:{port}")
    app = make_app(env, directory_id=did)
    u = make_user(env, directory_id=did, in_directory=False)
    fake.stop()
    assert do_bind(connect(env), SVC_DN, SVC_PW) == 52
    assert do_bind(connect(env), u.username, u.password + u.code()) == 52
    assert {r.detail for r in binds(app)} == {"directory unreachable"}
    with SessionLocal() as db:
        assert db.get(m.User, u.id).failed_attempts == 0  # an outage is not the user's failure


def test_an_outage_answers_dn_binds_with_unavailable_and_never_throttles_the_app(env):
    app = make_app(env, directory_id=env.other_directory_id)  # nothing listens there
    assert do_bind(connect(env), "cn=anyone," + BASE_DN, "Passw0rd!123456") == 52
    assert binds(app)[-1].detail == "directory unreachable"
    with SessionLocal() as db:
        for _ in range(25):
            audit.record(db, "auth", service.BIND_ACTION, result="failure", actor_type="ldap", client=app, source_ip="127.0.0.1", detail="directory unreachable")
        db.commit()
        assert service.ip_throttled(db, "127.0.0.1") is False


def test_the_per_address_limit_is_configurable(env, monkeypatch):
    app = make_app(env)
    monkeypatch.setattr(get_settings(), "ldap_max_failures_per_ip", 30)
    with SessionLocal() as db:
        for n in range(30):
            assert service.ip_throttled(db, "127.0.0.1") is False, n
            audit.record(db, "auth", service.BIND_ACTION, result="failure", actor_type="ldap", client=app, source_ip="127.0.0.1", detail="seed")
            db.commit()
        assert service.ip_throttled(db, "127.0.0.1") is True


def test_app_with_no_directory_or_a_disabled_one_refuses_every_bind(env):
    app = make_app(env, directory_id=None)
    u = make_user(env)
    assert do_bind(connect(env), u.username, u.password + u.code()) == 52
    assert do_bind(connect(env), SVC_DN, SVC_PW) == 52
    assert {r.detail for r in binds(app)} == {"no directory"}
    update_app(app, directory_id=env.directory_id)
    with SessionLocal() as db:
        db.get(m.Directory, env.directory_id).enabled = False
        db.commit()
    try:
        assert do_bind(connect(env), u.username, u.password + u.code()) == 52
        assert binds(app)[-1].detail == "directory disabled"
    finally:
        with SessionLocal() as db:
            db.get(m.Directory, env.directory_id).enabled = True
            db.commit()


def test_radius_kind_directory_counts_as_no_directory(env):
    with SessionLocal() as db:
        d = m.Directory(name=f"rad-{uuid.uuid4().hex[:6]}", kind="radius", url="127.0.0.1:1812", base_dn="")
        db.add(d)
        db.commit()
        did = d.id
    app = make_app(env, directory_id=did)
    assert do_bind(connect(env), SVC_DN, SVC_PW) == 52
    assert binds(app)[-1].detail == "no directory"


def test_disabling_the_app_closes_connected_clients(env, raw):
    app = make_app(env)
    r = raw()
    assert r.bind(SVC_DN, SVC_PW.encode()) == 0
    update_app(app, enabled=False)
    r.send(search_op(PEOPLE))
    got = r.recv()
    assert got is not None and got[0] == 0 and r.code(got[1]) == 52
    assert r.recv() is None


def test_deleting_the_app_closes_connected_clients(env, raw):
    make_app(env)
    r = raw()
    assert r.bind(SVC_DN, SVC_PW.encode()) == 0
    with SessionLocal() as db:
        db.execute(delete(m.LdapApp))
        db.commit()
    got = r.extended(p.OID_WHOAMI)
    assert got is not None and got[0] == 0 and r.code(got[1]) == 52


def test_a_crash_in_authentication_fails_closed(env, monkeypatch):
    make_app(env, allow_user_search=True)
    u = make_user(env)

    def boom(*a, **kw):
        raise RuntimeError("database exploded")

    monkeypatch.setattr(service, "authenticate_user", boom)
    conn = connect(env)
    assert do_bind(conn, u.username, u.password + u.code()) == 52
    assert search(conn) == 50  # still anonymous


def test_a_failed_rebind_drops_an_earlier_sign_in(env):
    make_app(env)
    conn = connect(env)
    assert do_bind(conn, SVC_DN, SVC_PW) == 0
    assert do_bind(conn, SVC_DN, "wrong") == 49
    assert search(conn) == 50


# ---------------- configuration and status ----------------

def _start(cfg: ProxyConfig):
    asyncio.run(ProxyServer(cfg).start())


def test_proxy_config_errors(env, tmp_path):
    with pytest.raises(ProxyConfigError):
        _start(ProxyConfig(ldap_port=None, ldaps_port=None))
    with pytest.raises(ProxyConfigError):
        _start(ProxyConfig(ldap_port=0, ldaps_port=0, tls_cert=""))
    with pytest.raises(ProxyConfigError):
        _start(ProxyConfig(ldap_port=0, ldaps_port=0, tls_cert=env.cert_path, tls_key=""))
    with pytest.raises(ProxyConfigError):
        _start(ProxyConfig(ldap_port=0, ldaps_port=0, tls_cert=str(tmp_path / "missing.crt"), tls_key=str(tmp_path / "missing.key")))
    other = TestCA("another").issue_to(tmp_path, ["127.0.0.1"], "other")
    with pytest.raises(ProxyConfigError):  # a certificate and a key that do not belong together
        _start(ProxyConfig(ldap_port=0, ldaps_port=0, tls_cert=env.cert_path, tls_key=other.key_path))


def test_no_certificate_means_no_starttls_and_tls_apps_cannot_sign_in(env, raw):
    app = make_app(env, require_tls=True)
    proxy = run_in_thread(ProxyConfig(host="127.0.0.1", ldap_port=0, heartbeat_seconds=0))
    try:
        assert proxy.server.starttls_available is False
        r = raw(proxy.ports["ldap"])
        _, op = r.extended(p.OID_STARTTLS)
        assert op.tag == p.EXT_RESP and r.code(op) == 2
        assert r.bind(SVC_DN, SVC_PW.encode()) == 13
        r.send(search_op("", 0))
        entry = r.recv()[1]
        assert p.OID_STARTTLS.encode() not in entry.value
    finally:
        proxy.stop()
    assert binds(app)[-1].detail == "TLS required"


def test_config_from_settings_maps_zero_to_off():
    from app.config import Settings
    from app.ldap_proxy import config_from_settings

    cfg = config_from_settings(Settings(ldap_port=0, ldaps_port=1636, ldap_tls_cert="c", ldap_tls_key="k", ldap_idle_timeout=7))
    assert (cfg.ldap_port, cfg.ldaps_port, cfg.tls_cert, cfg.tls_key, cfg.idle_timeout) == (None, 1636, "c", "k", 7.0)


def test_heartbeat_writes_the_status_row(env):
    proxy = run_in_thread(ProxyConfig(host="127.0.0.1", ldap_port=0, ldaps_port=0, tls_cert=env.cert_path, tls_key=env.key_path, heartbeat_seconds=5))
    try:
        with SessionLocal() as db:
            st = service.read_status(db)
        assert st["online"] is True and st["ldap_port"] == proxy.ports["ldap"] and st["ldaps_port"] == proxy.ports["ldaps"]
        assert st["starttls"] is True and st["cert_fingerprint"].count(":") == 31 and st["cert_expires"]
    finally:
        proxy.stop()
    with SessionLocal() as db:
        row = db.get(m.Setting, service.STATUS_KEY)
        row.value = {**row.value, "updated_at": "2000-01-01T00:00:00"}
        db.commit()
        assert service.read_status(db)["online"] is False
        db.delete(row)
        db.commit()
        assert service.read_status(db) == {"online": False}
