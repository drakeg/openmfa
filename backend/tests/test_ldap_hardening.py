"""LDAP proxy under pressure: parallel guesses, slow clients, failures half way through a bind, and secret attributes by any name."""
import asyncio
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import select
from test_ldap_proxy import (  # noqa: F401 - clean, close_clients, env and raw are fixtures
    PEOPLE,
    SVC_DN,
    SVC_PW,
    Raw,
    approve_later,
    binds,
    clean,
    close_clients,
    connect,
    do_bind,
    entries,
    env,
    make_app,
    make_policy,
    make_user,
    one_bind_row,
    raw,
    search,
)

from app import models as m
from app.config import get_settings
from app.db import SessionLocal
from app.ldap_proxy import ProxyConfig, ber, protocol, run_in_thread, service
from app.ldap_proxy.upstream import Upstream
from app.services import attempts, authflow, directory

p = protocol


def _user(uid: int) -> m.User:
    with SessionLocal() as db:
        return db.get(m.User, uid)


def _parallel(n: int, fn) -> list:
    """Run fn(i) in n threads that all start together."""
    barrier = threading.Barrier(n)

    def run(i):
        barrier.wait(10)
        return fn(i)

    with ThreadPoolExecutor(n) as ex:
        return list(ex.map(run, range(n)))


@pytest.fixture
def slow_directory(monkeypatch):
    """A directory that takes a moment to answer, so parallel attempts really overlap. Counts the password checks."""
    calls: list[str] = []
    real = directory.authenticate

    def slow(d, username, password):
        calls.append(username)
        time.sleep(0.15)
        return real(d, username, password)

    monkeypatch.setattr(directory, "authenticate", slow)
    return calls


# ---------------- attempt counters ----------------

IP_KEY = attempts.ip_key(service.BIND_ACTION, "127.0.0.1")


def _ip_slots() -> int:
    for _ in range(50):  # a slot is released just after the answer is sent
        with SessionLocal() as db:
            if not (n := attempts.inflight(db, IP_KEY)):
                return 0
        time.sleep(0.05)
    return n


def test_detached_slot_double_release(client):
    key = f"ip:test:{time.time_ns()}"
    with SessionLocal() as db:
        a, b = attempts._enter(db, key).detach(), attempts._enter(db, key).detach()
    assert (a.position, b.position, a.held) == (0, 1, True)
    a.release()
    a.release()  # must not free b's slot
    with SessionLocal() as db:
        assert (attempts.inflight(db, key), a.held) == (1, False)
        b.release()
        assert attempts.inflight(db, key) == 0


def test_parallel_failures_are_all_counted_and_lock_once(client):
    pid = make_policy(lockout_threshold=8, lockout_minutes=15)
    with SessionLocal() as db:
        u = m.User(username=f"par{time.time_ns()}")
        db.add(u)
        db.commit()
        uid, name = u.id, u.username

    def fail(_):
        with SessionLocal() as db:
            user, policy = db.get(m.User, uid), db.get(m.Policy, pid)
            time.sleep(0.05)  # everyone has read the old value
            authflow.register_failure(db, user, policy)
            db.commit()

    _parallel(8, fail)
    after = _user(uid)
    assert after.failed_attempts == 8 and after.locked
    with SessionLocal() as db:
        rows = db.scalars(select(m.AuditEvent).where(m.AuditEvent.action == "user_locked", m.AuditEvent.username == name)).all()
    assert len(rows) == 1


def test_parallel_guesses_cannot_pass_the_lockout_threshold(env, slow_directory):
    app = make_app(env, mfa_mode="push", policy_id=make_policy(lockout_threshold=3, lockout_minutes=15))
    u = make_user(env)
    codes = _parallel(10, lambda i: do_bind(connect(env), u.username, f"guess-{i}"))
    assert set(codes) <= {49, 51}
    assert len(slow_directory) == 3  # the threshold, not the number of connections
    assert _user(u.id).locked and _user(u.id).failed_attempts == 3
    assert all(r.result == "failure" for r in binds(app))
    with SessionLocal() as db:
        assert attempts.inflight(db, attempts.user_key(u.id)) == 0
    assert _ip_slots() == 0


def test_parallel_guesses_cannot_pass_the_address_limit(env, slow_directory, monkeypatch):
    make_app(env, mfa_mode="push")
    monkeypatch.setattr(get_settings(), "ldap_max_failures_per_ip", 4)
    users = [make_user(env) for _ in range(12)]
    codes = _parallel(12, lambda i: do_bind(connect(env), users[i].username, "wrong"))
    assert len(slow_directory) == 4
    assert codes.count(49) == 4 and set(codes) <= {49, 51, 53}


def test_the_address_limit_is_shared_by_two_proxies(env, slow_directory, monkeypatch):
    make_app(env, mfa_mode="push")
    monkeypatch.setattr(get_settings(), "ldap_max_failures_per_ip", 4)
    users = [make_user(env) for _ in range(12)]
    second = run_in_thread(ProxyConfig(host="127.0.0.1", ldap_port=0, heartbeat_seconds=0))
    ports = [env.port, second.ports["ldap"]]

    def guess(i):
        r = Raw(ports[i % 2])
        try:
            return r.bind(users[i].username, b"wrong")
        finally:
            r.close()

    try:
        codes = _parallel(12, guess)
    finally:
        second.stop()
    assert len(slow_directory) == 4
    assert codes.count(49) == 4 and set(codes) <= {49, 51, 53}
    assert _ip_slots() == 0


def test_a_slot_for_a_cancelled_connection_is_given_back(env, monkeypatch):
    """The client hangs up while its slot is being taken: the address must not lose that slot for the length of the lease."""
    make_app(env)
    started = threading.Event()
    real = service.enter_ip

    def slow(db, ip):
        slot = real(db, ip)
        started.set()
        time.sleep(0.5)
        return slot

    monkeypatch.setattr(service, "enter_ip", slow)
    proxy = run_in_thread(ProxyConfig(host="127.0.0.1", ldap_port=0, heartbeat_seconds=0))
    try:
        async def cancelled():
            task = asyncio.ensure_future(proxy.server.enter_ip("127.0.0.1"))
            await asyncio.sleep(0.2)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                return True

        assert asyncio.run_coroutine_threadsafe(cancelled(), proxy._loop).result(5)
        assert started.is_set()
        assert _ip_slots() == 0
    finally:
        proxy.stop()


def test_an_attempt_that_cannot_get_a_slot_is_busy_and_audited(env, slow_directory, monkeypatch):
    app = make_app(env)
    u = make_user(env)
    monkeypatch.setattr(service, "GATE_WAIT_SECONDS", 0.0)
    monkeypatch.setattr(get_settings(), "ldap_max_failures_per_ip", 1)
    with SessionLocal() as db:  # another proxy is checking an attempt from this address
        held = attempts._enter(db, IP_KEY).detach()
    try:
        assert do_bind(connect(env), u.username, u.password + u.code()) == 51
    finally:
        held.release()
    assert (one_bind_row(app).result, slow_directory) == ("info", [])
    monkeypatch.setattr(get_settings(), "ldap_max_failures_per_ip", 20)
    with SessionLocal() as db:
        held = [attempts._enter(db, attempts.user_key(u.id)) for _ in range(5)]  # another process holds the slots
        assert do_bind(connect(env), u.username, u.password + u.code()) == 51
        for s in held:
            s.release()
    assert binds(app)[-1].detail == service.USER_BUSY and slow_directory == []
    with SessionLocal() as db:
        assert service.ip_failures(db, "127.0.0.1") == 0
    assert do_bind(connect(env), u.username, u.password + u.code()) == 0


def test_parallel_correct_sign_ins_all_succeed(env, slow_directory):
    make_app(env)
    users = [make_user(env) for _ in range(12)]
    assert _parallel(12, lambda i: do_bind(connect(env), users[i].username, users[i].password + users[i].code())) == [0] * 12


def test_a_waiting_push_does_not_hold_up_other_sign_ins(env, monkeypatch):
    make_app(env)
    monkeypatch.setattr(get_settings(), "ldap_max_failures_per_ip", 1)  # one attempt at a time
    pushy, other = make_user(env, totp=False, push=True), make_user(env)
    got: list[int] = []
    t = threading.Thread(target=lambda: got.append(do_bind(connect(env), pushy.username, pushy.password)))
    t.start()
    end = time.time() + 5
    while time.time() < end:
        with SessionLocal() as db:
            if db.scalar(select(m.PushRequest.id).where(m.PushRequest.user_id == pushy.id)):
                break
        time.sleep(0.05)
    assert do_bind(connect(env), other.username, other.password + other.code()) == 0
    approve_later(pushy.id).join()
    t.join(10)
    assert got == [0]


@pytest.mark.parametrize("change", [{"locked": True}, {"status": "disabled"}])
def test_an_account_locked_or_disabled_during_the_push_cannot_sign_in(env, monkeypatch, change):
    app = make_app(env)
    u = make_user(env, totp=False, push=True)
    real = authflow.wait_push

    def lock_then_wait(push_id, timeout):
        with SessionLocal() as db:
            row = db.get(m.User, u.id)
            for k, v in change.items():
                setattr(row, k, v)
            db.commit()
        return real(push_id, timeout)

    monkeypatch.setattr(authflow, "wait_push", lock_then_wait)
    approve_later(u.id)
    assert do_bind(connect(env), u.username, u.password) == 49
    row = one_bind_row(app)
    assert (row.result, row.detail) == ("failure", "locked or disabled")


def test_an_expired_lock_is_cleared_and_the_user_signs_in(env):
    make_app(env)
    u = make_user(env)
    with SessionLocal() as db:
        row = db.get(m.User, u.id)
        row.locked, row.locked_until, row.failed_attempts = True, m.utcnow(), 5
        db.commit()
    assert do_bind(connect(env), u.username, u.password + u.code()) == 0
    after = _user(u.id)
    assert (after.locked, after.locked_until, after.failed_attempts) == (False, None, 0)


def test_lowering_the_threshold_does_not_block_an_unlocked_user(env):
    make_app(env, policy_id=make_policy(lockout_threshold=2, lockout_minutes=15))
    u = make_user(env)
    with SessionLocal() as db:
        db.get(m.User, u.id).failed_attempts = 4
        db.commit()
    assert do_bind(connect(env), u.username, u.password + u.code()) == 0


# ---------------- "TLS required" ----------------

def test_tls_required_refusals_do_not_throttle_the_address(env, monkeypatch):
    app = make_app(env, require_tls=True)
    monkeypatch.setattr(get_settings(), "ldap_max_failures_per_ip", 3)
    u = make_user(env)
    for _ in range(4):
        assert do_bind(connect(env), u.username, u.password) == 13
    assert {r.detail for r in binds(app)} == {service.TLS_REQUIRED}
    assert do_bind(connect(env, "ldaps"), u.username, u.password + u.code()) == 0


def test_repeated_plaintext_binds_close_the_connection(env, raw):
    make_app(env, require_tls=True)
    r = raw()
    assert [r.bind("someone", b"pw") for _ in range(service.MAX_FAILED_BINDS_PER_CONNECTION)] == [13] * service.MAX_FAILED_BINDS_PER_CONNECTION
    got = r.recv()
    assert got is not None and got[0] == 0  # notice of disconnection
    assert r.recv() is None


# ---------------- directory connections ----------------

def test_no_directory_connection_leaks_when_the_audit_write_fails(env, monkeypatch):
    make_app(env)
    opened: list[Upstream] = []
    real = Upstream.connect.__func__

    async def tracking(cls, *a, **kw):
        up = await real(cls, *a, **kw)
        opened.append(up)
        return up

    def boom(*a, **kw):
        raise RuntimeError("database is gone")

    monkeypatch.setattr(Upstream, "connect", classmethod(tracking))
    monkeypatch.setattr(service, "record_service_success", boom)
    conn = connect(env)
    assert do_bind(conn, SVC_DN, SVC_PW) == 52
    assert len(opened) == 1 and opened[0]._closed
    assert search(conn) == 50  # anonymous


# ---------------- slow clients ----------------

@pytest.fixture
def quick(env):
    proxy = run_in_thread(ProxyConfig(host="127.0.0.1", ldap_port=0, heartbeat_seconds=0, idle_timeout=1.5, write_timeout=1.0))
    yield proxy
    proxy.stop()


def _closed_after(s: socket.socket, step, limit: float) -> float:
    start = time.monotonic()
    while time.monotonic() - start < limit:
        try:
            step()
        except OSError:
            break
        s.settimeout(0.2)
        try:
            if s.recv(1) == b"":
                break
        except TimeoutError:
            continue
        except OSError:
            break
    return time.monotonic() - start


def test_a_request_sent_a_byte_at_a_time_does_not_extend_the_timeout(env, raw, quick):
    make_app(env)
    r = raw(quick.ports["ldap"])
    data = iter(p.message(1, ber.encode(p.EXT_REQ, ber.enc_str(p.OID_WHOAMI, 0x80) + ber.encode(0x81, b"x" * 100))))
    took = _closed_after(r.s, lambda: r.s.sendall(bytes([next(data)])), 8)
    assert 1.0 < took < 4


def test_a_busy_connection_is_not_idle(env, raw, quick):
    make_app(env)
    r = raw(quick.ports["ldap"])
    for _ in range(4):  # 2.4 seconds in all, longer than the timeout
        time.sleep(0.6)
        assert r.extended(p.OID_WHOAMI)[1].tag == p.EXT_RESP


def test_a_client_that_never_reads_is_dropped(env, quick):
    make_app(env)
    big = {f"cn=big{i},{PEOPLE}": {"objectClass": ["bulk"], "cn": [f"big{i}"], "description": ["x" * 60_000]} for i in range(400)}
    env.fake.entries.update(big)
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    try:
        s.connect(("127.0.0.1", quick.ports["ldap"]))
        r = Raw.__new__(Raw)
        s.settimeout(8)
        r.s, r.buf, r.mid = s, bytearray(), 0
        assert r.bind(SVC_DN, SVC_PW.encode()) == 0
        flt = ber.encode(0xA3, ber.enc_str("objectClass") + ber.enc_str("bulk"))
        r.send(ber.encode(p.SEARCH_REQ, ber.enc_str(PEOPLE) + ber.enc_int(2, 0x0A) + ber.enc_int(0, 0x0A) + ber.enc_int(0) + ber.enc_int(0)
                          + ber.enc_bool(False) + flt + ber.enc_seq()))
        end = time.monotonic() + 6
        while quick.server.connection_count and time.monotonic() < end:
            time.sleep(0.1)
        assert quick.server.connection_count == 0
    finally:
        s.close()
        for dn in big:
            env.fake.entries.pop(dn)


# ---------------- secret attributes ----------------

@pytest.mark.parametrize("name", ["userPassword", "USERPASSWORD;binary", "2.5.4.35", "OID.2.5.4.35", "2.5.4.35;x-opt", "1.2.840.113556.1.4.90",
                                  "ms-Mcs-AdmPwd", "msLAPS-EncryptedPasswordHistory", "pwdHistory"])
def test_secret_attributes_are_recognised_by_name_and_oid(name):
    assert p.is_secret_attribute(name)
    op, _ = ber.read_tlv(p.search_entry("cn=a", {name: [b"hash"], "cn": [b"a"]}))
    out, _ = ber.read_tlv(p.strip_attributes(op))
    assert b"hash" not in out.encode() and b"cn" in out.encode()


@pytest.mark.parametrize("name", ["cn", "mail", "2.5.4.3", "userPasswordHint", "2.5.4.350", "pwdLastSet"])
def test_ordinary_attributes_are_kept(name):
    assert not p.is_secret_attribute(name)


@pytest.mark.parametrize("flt", [
    "(userPassword=*)", "(userPassword=secret)", "(2.5.4.35=secret)", "(ms-Mcs-AdmPwd=a*)", "(unicodePwd>=a)", "(unicodePwd<=a)", "(userPassword~=a)",
    "(&(objectClass=user)(|(cn=alice)(!(ms-Mcs-AdmPwd=a*))))", "(userPassword:caseExactMatch:=x)", "(:caseExactMatch:=x)"])
def test_searches_cannot_probe_secret_attributes(env, flt):
    app = make_app(env)
    conn = connect(env)
    assert do_bind(conn, SVC_DN, SVC_PW) == 0
    before = len(env.fake.search_log)
    assert search(conn, flt=flt) == 50
    assert not entries(conn) and len(env.fake.search_log) == before  # never forwarded
    with SessionLocal() as db:
        row = db.scalar(select(m.AuditEvent).where(m.AuditEvent.action == service.SEARCH_ACTION, m.AuditEvent.client == app))
    assert row.detail == "filter on a secret attribute"
    assert search(conn, flt="(&(objectClass=user)(|(cn=alice)(mail=b*)(!(cn:caseIgnoreMatch:=x))))") == 0  # the connection still works


@pytest.mark.parametrize("raw_filter", [b"\xaa\x00", b"\xa3\x00", b"\xa0\x02\xaa\x00", b"\xa3\x02\x02\x00"])
def test_malformed_filters_are_protocol_errors(raw_filter):
    with pytest.raises(p.ProtocolError):
        p.filter_uses_secret(raw_filter)
