"""Parallel sign-ins on the portal, RADIUS and the staff consoles: guess limits, one-time codes used once, locks during a wait, prompt limits."""
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pyotp
import pytest
from conftest import RADIUS, enroll_totp, portal_login
from sqlalchemy import func, select, update
from test_migration_0010 import BACKEND, _alembic, _tables, _version
from test_sprint2 import _policy_user, pair_device, pending, rad, respond

from app import models as m
from app import security
from app.config import get_settings
from app.db import SessionLocal, engine
from app.routers import portal, radius, staff_auth
from app.security import encrypt, hash_password, lookup_hash
from app.services import attempts, authflow, providers, scheduler

PW = "Passw0rd!"
TYPE = "control:Response-Packet-Type"


def _parallel(n, fn):
    barrier = threading.Barrier(n)

    def run(i):
        barrier.wait(10)
        return fn(i)

    with ThreadPoolExecutor(n) as ex:
        return list(ex.map(run, range(n)))


def _user(uid) -> m.User:
    with SessionLocal() as db:
        return db.get(m.User, uid)


def _set_user(uid, **values):
    with SessionLocal() as db:
        db.execute(update(m.User).where(m.User.id == uid).values(**values))
        db.commit()


def _events(username, action):
    with SessionLocal() as db:
        return db.scalars(select(m.AuditEvent).where(m.AuditEvent.username == username, m.AuditEvent.action == action).order_by(m.AuditEvent.id)).all()


def _ip(name):
    return {"X-Forwarded-For": name}


def _login(client, username, password=PW, ip="10.9.0.1"):
    return client.post("/api/portal/login", json={"username": username, "password": password}, headers=_ip(ip))


def _verify(client, ticket, code, ip="10.9.0.1"):
    return client.post("/api/portal/login/verify", json={"ticket": ticket, "code": code}, headers=_ip(ip))


@pytest.fixture(autouse=True)
def _no_slot_left_behind():
    yield
    with SessionLocal() as db:
        assert db.scalar(select(func.count(m.AuthAttempt.id))) == 0


@pytest.fixture
def slow_password(monkeypatch):
    """A password check that takes a moment, so parallel attempts really overlap. Counts the checks."""
    calls = []
    real = security.verify_password

    def slow(password, hashed):
        calls.append(password)
        time.sleep(0.1)
        return real(password, hashed)

    monkeypatch.setattr(authflow, "verify_password", slow)
    monkeypatch.setattr(staff_auth, "verify_password", slow)
    return calls


@pytest.fixture
def slow_code(monkeypatch):
    calls = []
    for mod in (portal, radius):
        real = mod.verify_any

        def slow(db, user, code, allowed, real=real):
            calls.append(code)
            time.sleep(0.1)
            return real(db, user, code, allowed)

        monkeypatch.setattr(mod, "verify_any", slow)
    return calls


# ---------------- slots ----------------

def test_slots_are_visible_to_other_sessions_and_expire(client):
    with SessionLocal() as a, SessionLocal() as b:
        first, second = attempts._enter(a, "t:1"), attempts._enter(b, "t:1")
        other = attempts._enter(b, "t:2")
        assert (first.position, second.position, other.position) == (0, 1, 0)
        first.release()
        first.release()  # must not free the second one
        assert attempts.inflight(a, "t:1") == 1
        a.execute(update(m.AuthAttempt).values(expires_at=m.utcnow() - timedelta(seconds=1)))  # its worker died
        a.commit()
        third = attempts._enter(a, "t:1")
        assert third.position == 0
        for s in (second, other, third):
            s.release()


def test_cleanup_removes_expired_slots(client):
    with SessionLocal() as db:
        db.add_all([m.AuthAttempt(key="t:old", expires_at=m.utcnow() - timedelta(minutes=1)), m.AuthAttempt(key="t:new", expires_at=m.utcnow() + timedelta(minutes=1))])
        db.commit()
        scheduler.cleanup(db)
        db.commit()
        assert db.scalars(select(m.AuthAttempt.key)).all() == ["t:new"]
        db.query(m.AuthAttempt).delete()
        db.commit()


def test_slots_hold_across_processes(client, make_user):
    """The API runs several workers. Guesses from separate processes share one limit."""
    uid, _ = make_user()
    code = (
        "import sys,time\nfrom app import models as m\nfrom app.db import SessionLocal\nfrom app.services import attempts, authflow\n"
        "db=SessionLocal(); u=db.get(m.User,int(sys.argv[1])); p=authflow.resolve_policy(db,u); p.lockout_threshold=3; db.expunge(p)\n"
        "print('ready',flush=True); sys.stdin.readline()\n"
        "try: s=attempts.enter_user(db,u,p,wait=0)\n"
        "except attempts.Busy: print('busy'); sys.exit()\n"
        "if u.locked: print('locked'); s.release(); sys.exit()\n"
        "time.sleep(1.5); authflow.register_failure(db,u,p); db.commit(); s.release(); print('guessed')\n")
    env = {**os.environ, "PYTHONPATH": str(BACKEND)}
    ps = [subprocess.Popen([sys.executable, "-c", code, str(uid)], cwd=BACKEND, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for _ in range(6)]
    for p in ps:
        assert p.stdout.readline().strip() == "ready"
    for p in ps:
        p.stdin.write("\n")
        p.stdin.flush()
    out = [p.communicate(timeout=30)[0].strip() for p in ps]
    assert out.count("guessed") == 3, out
    assert _user(uid).locked


def test_failed_request_releases_its_slot(client, make_user, monkeypatch):
    uid, name = make_user()

    def boom(*a, **kw):
        raise RuntimeError("directory library crashed")

    monkeypatch.setattr(authflow, "check_first_factor", boom)
    with pytest.raises(RuntimeError):
        _login(client, name)
    with pytest.raises(RuntimeError):
        rad(client, User_Name=name, User_Password=PW)


# ---------------- parallel guesses ----------------

def test_portal_password_guesses_stop_at_the_threshold(client, staff_token, make_user, slow_password):
    uid, name = _policy_user(client, staff_token, make_user, lockout_threshold=3)
    codes = [r.status_code for r in _parallel(12, lambda i: _login(client, name, f"guess{i}", ip=f"10.1.0.{i}"))]
    assert len(slow_password) == 3 and set(codes) <= {401, 403, 429}
    assert _user(uid).locked and _user(uid).failed_attempts == 3


def test_portal_code_guesses_stop_at_the_threshold(client, staff_token, make_user, slow_code):
    uid, name = _policy_user(client, staff_token, make_user, lockout_threshold=3)
    enroll_totp(client, name)
    ticket = portal_login(client, name)["ticket"]
    codes = [r.status_code for r in _parallel(12, lambda i: _verify(client, ticket, f"{i:06d}", ip=f"10.2.0.{i}"))]
    assert len(slow_code) == 3 and set(codes) <= {401, 403, 429}
    assert _user(uid).locked


def test_radius_password_and_code_guesses_stop_at_the_threshold(client, staff_token, make_user, slow_password, slow_code):
    uid, name = _policy_user(client, staff_token, make_user, lockout_threshold=3, radius_mode="challenge")
    enroll_totp(client, name)
    slow_password.clear()
    out = _parallel(12, lambda i: rad(client, User_Name=name, User_Password=f"guess{i}"))
    assert len(slow_password) == 3 and {o[TYPE] for o in out} == {"Access-Reject"}
    assert _user(uid).locked
    _set_user(uid, locked=False, locked_until=None, failed_attempts=0)
    state = rad(client, User_Name=name, User_Password=PW)["reply:State"]
    out = _parallel(12, lambda i: rad(client, User_Name=name, User_Password=f"{i:06d}", State=state))
    assert len(slow_code) == 3 and "Access-Accept" not in {o[TYPE] for o in out}
    assert _user(uid).locked


def test_portal_and_radius_share_the_limit(client, staff_token, make_user, slow_password):
    uid, name = _policy_user(client, staff_token, make_user, lockout_threshold=4)
    _parallel(12, lambda i: _login(client, name, "x", ip=f"10.3.0.{i}") if i % 2 else client.post(
        "/api/radius/authenticate", json={"User-Name": name, "User-Password": "x"}, headers=RADIUS))
    assert _user(uid).failed_attempts == 4 and _user(uid).locked


def test_guesses_across_accounts_stop_at_the_address_limit(client, make_user, slow_password, monkeypatch):
    monkeypatch.setattr("app.deps.RATE_MAX_FAILURES", 4)
    names = [make_user()[1] for _ in range(12)]
    codes = [r.status_code for r in _parallel(12, lambda i: _login(client, names[i], "x", ip="10.4.0.1"))]
    assert codes.count(401) == 4 and codes.count(429) == 8 and len(slow_password) == 4


def test_radius_rounds_hold_without_a_lockout_policy(client, staff_token, make_user):
    _, name = _policy_user(client, staff_token, make_user, lockout_threshold=0, radius_mode="challenge")
    enroll_totp(client, name)
    state = rad(client, User_Name=name, User_Password=PW)["reply:State"]
    out = _parallel(12, lambda i: rad(client, User_Name=name, User_Password="000000", State=state))
    assert [o[TYPE] for o in out].count("Access-Challenge") == radius.MAX_ROUNDS


def test_busy_attempt_is_refused_audited_and_not_a_failure(client, make_user, monkeypatch):
    uid, name = make_user()
    monkeypatch.setattr(attempts, "WAIT_SECONDS", 0.0)
    with SessionLocal() as db:
        held = [attempts._enter(db, attempts.user_key(uid)) for _ in range(5)]
        r = _login(client, name)
        assert r.status_code == 429 and r.headers["Retry-After"]
        assert rad(client, User_Name=name, User_Password=PW)[TYPE] == "Access-Reject"
        for s in held:
            s.release()
    assert [(e.result, e.detail) for e in _events(name, "login")] == [("info", attempts.BUSY)]
    assert _events(name, "radius_auth")[0].detail == attempts.BUSY
    assert _user(uid).failed_attempts == 0
    assert _login(client, name).status_code == 200


def test_parallel_correct_sign_ins_succeed(client, make_user, slow_password):
    names = [make_user()[1] for _ in range(10)]
    assert {r.status_code for r in _parallel(10, lambda i: _login(client, names[i], ip="10.5.0.1"))} == {200}


def test_expired_lock_is_cleared_once(client, make_user):
    uid, _ = make_user()
    _set_user(uid, locked=True, locked_until=m.utcnow() - timedelta(seconds=1), failed_attempts=5)
    with SessionLocal() as a, SessionLocal() as b:
        ua, ub = a.get(m.User, uid), b.get(m.User, uid)
        a.commit()
        b.commit()
        assert not authflow.is_locked(ua)
        authflow.register_failure(a, ua, authflow.default_policy(a))
        a.commit()
        assert not authflow.is_locked(ub)  # still sees the old lock, but must not wipe the new failure
        b.commit()
    assert _user(uid).failed_attempts == 1


# ---------------- locked while the attempt was being checked ----------------

@pytest.mark.parametrize("change", [{"locked": True}, {"status": "disabled"}])
def test_lock_during_the_check_wins(client, staff_token, make_user, monkeypatch, change):
    uid, name = _policy_user(client, staff_token, make_user, radius_mode="both")
    _, totp, _ = enroll_totp(client, name)
    ticket = portal_login(client, name)["ticket"]
    reset = {"locked": False, "status": "active"}

    def then_lock(real):
        def f(db, user, *a):
            out = real(db, user, *a)
            db.commit()
            _set_user(uid, **change)
            return out
        return f

    monkeypatch.setattr(portal, "verify_any", then_lock(portal.verify_any))
    monkeypatch.setattr(radius, "verify_any", then_lock(radius.verify_any))
    r = _verify(client, ticket, totp.at(time.time() + 30))
    assert r.status_code == 403 and "token" not in r.json()
    _set_user(uid, **reset)
    with SessionLocal() as db:
        db.execute(update(m.Credential).where(m.Credential.user_id == uid).values(counter=0))
        db.commit()
    assert rad(client, User_Name=name, User_Password=PW + totp.now())[TYPE] == "Access-Reject"
    assert _events(name, "login")[-1].detail == _events(name, "radius_auth")[-1].detail == "locked or disabled"


def test_lock_during_a_push_wins(client, staff_token, make_user):
    uid, name = _policy_user(client, staff_token, make_user, auto_push=True, push_timeout=10)
    h, _, _ = enroll_totp(client, name)
    key, cid = pair_device(client, h)
    # portal
    ticket = portal_login(client, name)["ticket"]
    push = client.post("/api/portal/login/send", json={"ticket": ticket, "method": "push"}).json()["push_id"]
    _approve(uid)
    _set_user(uid, locked=True)
    assert client.get(f"/api/portal/login/push/{push}", params={"ticket": ticket}).status_code == 403
    _set_user(uid, locked=False)
    # RADIUS
    got = []
    t = threading.Thread(target=lambda: got.append(rad(client, User_Name=name, User_Password=PW)))
    t.start()
    _wait_pending(uid)
    _set_user(uid, locked=True)
    _approve(uid)
    t.join(15)
    assert got[0][TYPE] == "Access-Reject"


def _wait_pending(uid):
    end = time.time() + 8
    while time.time() < end:
        with SessionLocal() as db:
            pid = db.scalar(select(m.PushRequest.id).where(m.PushRequest.user_id == uid, m.PushRequest.status == "pending"))
        if pid:
            return pid
        time.sleep(0.05)
    raise AssertionError("no push request")


def _approve(uid):
    pid = _wait_pending(uid)
    with SessionLocal() as db:
        db.execute(update(m.PushRequest).where(m.PushRequest.id == pid).values(status="approved"))
        db.commit()
    return pid


# ---------------- everything works once ----------------

def _secret_user(make_user, kind):
    uid, name = make_user()
    with SessionLocal() as db:
        u = db.get(m.User, uid)
        code = "12345678"
        if kind == "totp":
            secret = pyotp.random_base32()
            db.add(m.Credential(user_id=uid, type="totp", serial=f"T{uid}", secret_enc=encrypt(secret)))
            code = pyotp.TOTP(secret).now()
        elif kind == "backup":
            db.add(m.Credential(user_id=uid, type="backup_codes", serial=f"B{uid}", data={"codes": [lookup_hash(code), lookup_hash("99999999")]}))
        else:
            c = m.Credential(user_id=uid, type="sms", serial=f"S{uid}", phone="+15550001111")
            db.add(c)
            db.flush()
            if kind == "sms":
                authflow.create_oob(db, u, c, code)
            else:
                db.add(m.TempCode(user_id=uid, code_hash=lookup_hash(code), expires_at=m.utcnow() + timedelta(hours=1), issued_by="t"))
        db.commit()
    return name, code


@pytest.mark.parametrize("kind", ["totp", "backup", "sms", "temp"])
def test_a_code_signs_in_once_even_in_parallel(client, make_user, kind):
    name, code = _secret_user(make_user, kind)
    ticket = portal_login(client, name)["ticket"]
    codes = [r.status_code for r in _parallel(4, lambda i: _verify(client, ticket, code, ip=f"10.6.0.{i}"))]
    assert codes.count(200) == 1, codes


def test_an_approval_signs_in_once(client, make_user):
    uid, name = make_user()
    h, _, _ = enroll_totp(client, name)
    pair_device(client, h)
    ticket = portal_login(client, name)["ticket"]
    push = client.post("/api/portal/login/send", json={"ticket": ticket, "method": "push"}).json()["push_id"]
    _approve(uid)
    out = _parallel(5, lambda i: client.get(f"/api/portal/login/push/{push}", params={"ticket": ticket}).json())
    assert sum("token" in o for o in out) == 1


def test_a_radius_challenge_and_its_approval_work_once(client, staff_token, make_user):
    _, name = _policy_user(client, staff_token, make_user, push_number_match=True)
    h, _, _ = enroll_totp(client, name)
    key, cid = pair_device(client, h)
    st = rad(client, User_Name=name, User_Password=PW)
    r = rad(client, User_Name=name, User_Password="1", State=st["reply:State"])
    req = pending(client, key, cid)[0]
    assert respond(client, key, cid, req["id"], int(r["reply:Reply-Message"].split("tap ")[1].split(",")[0]))["status"] == "approved"
    out = _parallel(3, lambda i: rad(client, User_Name=name, User_Password="", State=r["reply:State"])[TYPE])
    assert out.count("Access-Accept") == 1
    assert rad(client, User_Name=name, User_Password="", State=r["reply:State"])[TYPE] == "Access-Reject"


def test_a_vpn_approval_does_not_open_the_portal(client, make_user):
    uid, name = make_user()
    h, _, _ = enroll_totp(client, name)
    pair_device(client, h)
    ticket = portal_login(client, name)["ticket"]
    with SessionLocal() as db:
        pid = authflow.create_push(db, db.get(m.User, uid), {"app": "vpn", "type": "radius"}, 60).id
        db.commit()
    _approve(uid)
    assert client.get(f"/api/portal/login/push/{pid}", params={"ticket": ticket}).status_code == 404


def test_wrong_enrollment_codes_are_counted(client, make_user, monkeypatch):
    sent = []
    monkeypatch.setattr(providers, "send_sms", lambda db, phone, code: sent.append(code))
    _, name = make_user()
    h = {"Authorization": f"Bearer {portal_login(client, name)['token']}"}
    cid = client.post("/api/portal/credentials", json={"type": "sms", "phone": "+15551234567"}, headers=h).json()["credential"]["id"]
    wrong = "111111" if sent[0] != "111111" else "222222"
    for _ in range(5):
        assert client.post(f"/api/portal/credentials/{cid}/confirm", json={"code": wrong}, headers=h).status_code == 400
    assert client.post(f"/api/portal/credentials/{cid}/confirm", json={"code": sent[0]}, headers=h).status_code == 400


# ---------------- prompt limits ----------------

def test_push_prompts_are_limited(client, staff_token, make_user, monkeypatch):
    uid, name = _policy_user(client, staff_token, make_user, auto_push=True, push_timeout=1, lockout_threshold=0)
    h, totp, _ = enroll_totp(client, name)
    pair_device(client, h)
    ticket = portal_login(client, name)["ticket"]
    codes = [r.status_code for r in _parallel(9, lambda i: client.post("/api/portal/login/send", json={"ticket": ticket, "method": "push"}))]
    assert codes.count(200) == 5 and codes.count(429) == 4
    # RADIUS falls back to a challenge, where a code still works
    r = rad(client, User_Name=name, User_Password=PW)
    assert r[TYPE] == "Access-Challenge" and "Too many push requests" in r["reply:Reply-Message"]
    assert rad(client, User_Name=name, User_Password=totp.at(time.time() + 30), State=r["reply:State"])[TYPE] == "Access-Accept"
    # approved requests do not count, and the limit can be turned off
    with SessionLocal() as db:
        db.execute(update(m.PushRequest).where(m.PushRequest.user_id == uid).values(status="consumed"))
        db.commit()
    assert client.post("/api/portal/login/send", json={"ticket": ticket, "method": "push"}).status_code == 200
    monkeypatch.setattr(get_settings(), "max_push_prompts", 0)
    assert all(client.post("/api/portal/login/send", json={"ticket": ticket, "method": "push"}).status_code == 200 for _ in range(6))


def test_push_limit_rejects_when_the_nas_cannot_challenge(client, staff_token, make_user, monkeypatch):
    uid, name = _policy_user(client, staff_token, make_user, auto_push=True, radius_mode="append", push_timeout=1)
    h, _, _ = enroll_totp(client, name)
    pair_device(client, h)
    monkeypatch.setattr(get_settings(), "max_push_prompts", 1)
    assert rad(client, User_Name=name, User_Password=PW)[TYPE] == "Access-Reject"  # timed out
    before = _user(uid).failed_attempts
    assert "Too many push" in rad(client, User_Name=name, User_Password=PW)["reply:Reply-Message"]
    assert _user(uid).failed_attempts == before


def test_sent_codes_are_limited_but_not_for_the_help_desk(client, staff_token, make_user, monkeypatch):
    sent = []
    monkeypatch.setattr(providers, "send_sms", lambda db, phone, code: sent.append(code))
    uid, name = make_user()
    with SessionLocal() as db:
        db.add(m.Credential(user_id=uid, type="sms", serial=f"L{uid}", phone="+15550001111"))
        db.commit()
    ticket = portal_login(client, name)["ticket"]
    codes = [r.status_code for r in _parallel(8, lambda i: client.post("/api/portal/login/send", json={"ticket": ticket, "method": "sms"}))]
    assert codes.count(200) == 5 and codes.count(429) == 3 and len(sent) == 5
    state = rad(client, User_Name=name, User_Password=PW)["reply:State"]
    r = rad(client, User_Name=name, User_Password="2", State=state)
    assert r[TYPE] == "Access-Challenge" and "Too many codes" in r["reply:Reply-Message"] and len(sent) == 5
    assert client.post(f"/api/helpdesk/users/{uid}/verify-identity", json={"method": "sms"}, headers=staff_token).status_code == 200


def test_undelivered_code_is_reported_and_not_counted(client, make_user, monkeypatch):
    def down(*a):
        raise providers.DeliveryError("provider down")

    monkeypatch.setattr(providers, "send_sms", down)
    uid, name = make_user()
    with SessionLocal() as db:
        db.add(m.Credential(user_id=uid, type="sms", serial=f"D{uid}", phone="+15550001111"))
        db.commit()
    ticket = portal_login(client, name)["ticket"]
    for _ in range(6):
        assert client.post("/api/portal/login/send", json={"ticket": ticket, "method": "sms"}).status_code == 502
    state = rad(client, User_Name=name, User_Password=PW)["reply:State"]
    assert "could not be sent" in rad(client, User_Name=name, User_Password="2", State=state)["reply:Reply-Message"]


def test_failed_phone_enrollment_leaves_nothing_behind(client, make_user, monkeypatch):
    def down(*a):
        raise providers.DeliveryError("provider down")

    monkeypatch.setattr(providers, "send_sms", down)
    uid, name = make_user()
    h = {"Authorization": f"Bearer {portal_login(client, name)['token']}"}
    assert client.post("/api/portal/credentials", json={"type": "sms", "phone": "+15551234567"}, headers=h).status_code == 502
    with SessionLocal() as db:
        assert db.scalar(select(func.count(m.Credential.id)).where(m.Credential.user_id == uid)) == 0
        assert db.scalar(select(func.count(m.OtpChallenge.id)).where(m.OtpChallenge.user_id == uid)) == 0


def test_a_directory_sync_does_not_hold_the_rows_cleaned_up_before_it(client, monkeypatch):
    seen = []

    def sync(db, d):
        with SessionLocal() as other:  # a sign-in during the sync: the cleanup must be committed by now
            seen.append(attempts.inflight(other, "t:sync"))
            attempts._enter(other, "t:sync").release()
        return {"ok": True, "message": ""}

    with SessionLocal() as db:
        db.add(m.AuthAttempt(key="t:sync", expires_at=m.utcnow() - timedelta(minutes=1)))
        db.commit()
    monkeypatch.setattr(scheduler, "due_syncs", lambda db: [m.Directory(name="d")])
    monkeypatch.setattr(scheduler.directory, "sync", sync)
    scheduler.tick()
    assert seen == [0]


# ---------------- staff consoles ----------------

@pytest.fixture
def staff(client):
    secret = pyotp.random_base32()
    with SessionLocal() as db:
        s = m.StaffUser(username=f"st{time.time_ns()}", password_hash=hash_password(PW), totp_secret_enc=encrypt(secret), mfa_enrolled=True)
        db.add(s)
        db.commit()
        return s.id, s.username, pyotp.TOTP(secret)


def _staff(sid) -> m.StaffUser:
    with SessionLocal() as db:
        return db.get(m.StaffUser, sid)


def _staff_login(client, name, pw=PW, ip="10.7.0.1"):
    return client.post("/api/staff/login", json={"username": name, "password": pw}, headers=_ip(ip))


def _staff_verify(client, ticket, code, ip="10.7.0.1"):
    return client.post("/api/staff/login/verify", json={"ticket": ticket, "code": code}, headers=_ip(ip))


def test_staff_password_guesses_stop_at_the_limit(client, staff, slow_password):
    sid, name, _ = staff
    _parallel(20, lambda i: _staff_login(client, name, "x", ip=f"10.8.0.{i}"))
    assert len(slow_password) == staff_auth.MAX_FAILURES
    assert _staff(sid).failed_attempts >= staff_auth.MAX_FAILURES
    assert _staff_login(client, name).status_code == 401


def test_staff_code_guesses_lock_the_account_and_a_ticket_does_not_help(client, staff):
    sid, name, totp = staff
    ticket = _staff_login(client, name).json()["ticket"]
    for i in range(staff_auth.MAX_FAILURES):
        assert _staff_verify(client, ticket, "000000", ip=f"10.8.1.{i}").status_code == 401
    assert _staff_verify(client, ticket, totp.now()).status_code == 401  # locked now, although the ticket and the code are right


def test_staff_code_signs_in_once(client, staff):
    _, name, totp = staff
    ticket, code = _staff_login(client, name).json()["ticket"], totp.now()
    codes = [r.status_code for r in _parallel(4, lambda i: _staff_verify(client, ticket, code, ip=f"10.8.2.{i}"))]
    assert codes.count(200) == 1


def test_staff_disabled_during_the_check_is_refused(client, staff, monkeypatch):
    sid, name, totp = staff
    ticket = _staff_login(client, name).json()["ticket"]
    real = staff_auth._verify_totp

    def then_disable(db, s, code):
        ok = real(db, s, code)
        db.commit()
        with SessionLocal() as other:
            other.execute(update(m.StaffUser).where(m.StaffUser.id == sid).values(active=False))
            other.commit()
        return ok

    monkeypatch.setattr(staff_auth, "_verify_totp", then_disable)
    assert _staff_verify(client, ticket, totp.now()).status_code == 401


# ---------------- migration ----------------

HEAD = "0014"


def test_migration_0011(tmp_path):
    db = tmp_path / "scratch.db"
    _alembic(db, "upgrade", "0010")
    assert "auth_attempts" not in _tables(db)
    _alembic(db, "upgrade", "head")
    assert "auth_attempts" in _tables(db) and _version(db) == HEAD
    _alembic(db, "downgrade", "0010")
    assert "auth_attempts" not in _tables(db) and _version(db) == "0010"
    _alembic(db, "upgrade", "head")
    assert _version(db) == HEAD


def test_models_match_the_migrations(client):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    with engine.connect() as c:
        diff = [d for d in compare_metadata(MigrationContext.configure(c), m.Base.metadata) if any(x in repr(d) for x in ("auth_attempts", "unknown_radius", "nested_groups", "limit_callers"))]
    assert diff == []
