"""Sprint 12: limit on failed sign-ins per RADIUS caller, what devices send, pilot report."""
import sqlite3
import time

import pytest
from conftest import RADIUS, enroll_totp
from sqlalchemy import func, select
from test_attempts import _parallel, _set_user
from test_migration_0010 import _alembic, _version
from test_sprint2 import _policy_user, pair_device, pending, sign
from test_sprint10 import empty_server  # noqa: F401 - fixture

from app import cli
from app import models as m
from app.config import get_settings
from app.db import SessionLocal
from app.routers import radius
from app.security import encrypt
from app.services import authflow, directory, readiness

PW = "Passw0rd!"
TYPE, MSG = "control:Response-Packet-Type", "reply:Reply-Message"
LIMITED = "Too many failed sign-ins. Try again in 10 minutes."


@pytest.fixture(autouse=True)
def _no_slot_left_behind():
    yield
    with SessionLocal() as db:
        assert db.scalar(select(func.count(m.AuthAttempt.id))) == 0


_n = [0]


@pytest.fixture
def vpn():
    """A registered device, and a caller nobody else uses."""
    _n[0] += 1
    name = f"lim-{time.time_ns()}"
    with SessionLocal() as db:
        c = m.RadiusClient(name=name, address=f"192.0.2.{_n[0]}", secret_enc=encrypt("s" * 24))
        db.add(c)
        db.commit()
        cid = c.id

    class V:
        id, caller, ip = cid, f"198.51.100.{_n[0]}", c.address

    v = V()
    v.name = name
    yield v
    with SessionLocal() as db:
        db.delete(db.get(m.RadiusClient, cid))
        db.commit()


def ask(client, vpn, user, password="x", caller=None, state=None):
    body = {"User-Name": user, "User-Password": password, "FreeRADIUS-Client-Shortname": vpn.name, "FreeRADIUS-Client-IP-Address": vpn.ip}
    caller = vpn.caller if caller is None else caller
    if caller:
        body["Calling-Station-Id"] = caller
    if state:
        body["State"] = state
    r = client.post("/api/radius/authenticate", json=body, headers=RADIUS)
    assert r.status_code == 200, r.text
    return r.json()


def limit(monkeypatch, n):
    monkeypatch.setattr(get_settings(), "radius_max_failures_per_caller", n)


def details(vpn):
    with SessionLocal() as db:
        return list(db.scalars(select(m.AuditEvent.detail).where(m.AuditEvent.client == vpn.name).order_by(m.AuditEvent.id)))


# ---------------- limit per caller ----------------

def test_unknown_usernames_are_limited_per_caller(client, vpn, make_user, monkeypatch):
    limit(monkeypatch, 3)
    uid, name = make_user()
    for i in range(3):
        assert ask(client, vpn, f"ghost{i}")[MSG] == "Authentication failed"
    r = ask(client, vpn, name, PW)  # even the right password: otherwise the answer would tell
    assert r[TYPE] == "Access-Reject" and r[MSG] == LIMITED
    assert details(vpn)[-1] == radius.CALLER_LIMIT
    assert ask(client, vpn, name, PW, caller="198.51.100.250")[MSG] != LIMITED
    for _ in range(3):
        ask(client, vpn, "ghost")
    with SessionLocal() as db:  # refused attempts do not make it last longer
        c = db.get(m.RadiusClient, vpn.id)
        assert radius.recent_ip_failures(db, vpn.caller, ("radius_auth",), only_details=radius.GUESSES, client=c.name) == 3


def test_parallel_guesses_cannot_pass_the_limit(client, vpn, monkeypatch):
    limit(monkeypatch, 4)
    _parallel(12, lambda i: ask(client, vpn, f"ghost{i}"))
    assert details(vpn).count(radius.BAD_PASSWORD) == 4


def test_codes_count_and_a_challenge_does_not_get_around_it(client, vpn, make_user, monkeypatch):
    limit(monkeypatch, 2)
    uid, name = make_user()
    _, totp, _ = enroll_totp(client, name)
    state = ask(client, vpn, name, PW)["reply:State"]
    ask(client, vpn, name, "000000", state=state)
    ask(client, vpn, "ghost")
    assert ask(client, vpn, name, totp.at(time.time() + 30), state=state)[MSG] == LIMITED


def test_port_and_notation_do_not_get_around_it(client, vpn, monkeypatch):
    limit(monkeypatch, 3)
    for caller in (f"{vpn.caller}:5001", f"{vpn.caller}:5002", f"::ffff:{vpn.caller}"):
        ask(client, vpn, "ghost", caller=caller)
    assert ask(client, vpn, "ghost")[MSG] == LIMITED


@pytest.mark.parametrize("raw,want", [
    ("203.0.113.5", "203.0.113.5"), (" 203.0.113.5:4433 ", "203.0.113.5"), ("[2001:DB8::1]:443", "2001:db8::1"), ("2001:db8:0::1", "2001:db8::1"),
    ("AA-BB-CC-DD-EE-FF", "AA-BB-CC-DD-EE-FF"), ("", ""), ("x" * 200, "x" * 64), ("999.1.1.1:5", "999.1.1.1"), ("a\0b", "ab")])
def test_clean_caller(raw, want):
    assert radius.clean_caller(raw) == want


@pytest.mark.parametrize("caller", ["", "device", "0.0.0.0"])
def test_a_device_without_callers_is_not_limited(client, vpn, monkeypatch, caller):
    limit(monkeypatch, 1)
    for _ in range(3):
        assert ask(client, vpn, "ghost", caller=vpn.ip if caller == "device" else caller)[MSG] == "Authentication failed"


def test_off_for_one_device_and_off_for_all(client, vpn, monkeypatch, staff_token):
    limit(monkeypatch, 1)
    ask(client, vpn, "ghost")
    assert ask(client, vpn, "ghost")[MSG] == LIMITED
    url = f"/api/admin/radius-clients/{vpn.id}"
    assert client.patch(url, json={"limit_callers": None}, headers=staff_token).status_code == 400
    assert client.patch(url, json={"limit_callers": False}, headers=staff_token).json()["limit_callers"] is False
    assert ask(client, vpn, "ghost")[MSG] == "Authentication failed"
    assert client.patch(url, json={"limit_callers": True}, headers=staff_token).status_code == 200
    limit(monkeypatch, 0)
    assert ask(client, vpn, "ghost")[MSG] == "Authentication failed"


def test_devices_do_not_share_the_count(client, vpn, monkeypatch):
    limit(monkeypatch, 1)
    ask(client, vpn, "ghost")

    class Other:
        name, ip, caller = "another-vpn", "192.0.2.200", vpn.caller

    assert ask(client, Other, "ghost")[MSG] == "Authentication failed"


def test_locked_accounts_and_missing_methods_do_not_count(client, vpn, make_user, monkeypatch):
    limit(monkeypatch, 1)
    uid, name = make_user()
    for _ in range(2):
        assert "No sign-in method" in ask(client, vpn, name, PW)[MSG]
    _set_user(uid, locked=True)
    for _ in range(2):
        assert "locked" in ask(client, vpn, name, PW)[MSG]


def test_an_outage_of_the_directory_is_not_a_guess(client, vpn, monkeypatch):
    limit(monkeypatch, 1)
    with SessionLocal() as db:
        d = m.Directory(name=f"down-{vpn.name}", url="ldap://127.0.0.1:1", base_dn="dc=x", auto_provision=False)
        db.add(d)
        db.flush()
        u = m.User(username=f"down-{vpn.name}", source="directory", directory_id=d.id)
        db.add(u)
        db.commit()
        uid, name = u.id, u.username
    for _ in range(2):
        r = ask(client, vpn, name, "Whatever123456")
        assert r[TYPE] == "Access-Reject" and r[MSG] == "Authentication failed"
    assert set(details(vpn)) == {radius.UNREACHABLE}
    with SessionLocal() as db:
        assert db.get(m.User, uid).failed_attempts == 0

    # the password was refused once, then the directory went away while password+code was tried: that is a guess
    def answers(d, username, password):
        directory._last.unavailable = password != "Whatever123456"
        return None

    monkeypatch.setattr(directory, "authenticate", answers)
    ask(client, vpn, name, "Whatever123456")
    assert details(vpn)[-1] == radius.BAD_PASSWORD


def test_waiting_for_a_push_does_not_hold_up_others_behind_the_same_address(client, vpn, make_user, staff_token, monkeypatch):
    limit(monkeypatch, 1)
    uid, name = _policy_user(client, staff_token, make_user, push_number_match=False, push_timeout=15, radius_mode="both")
    h, _, _ = enroll_totp(client, name)
    key, cid = pair_device(client, h)
    state = ask(client, vpn, name, PW)["reply:State"]
    done = []

    def go(i):
        if i == 0:
            done.append(ask(client, vpn, name, "1", state=state))
            return None
        for _ in range(50):
            if reqs := pending(client, key, cid):
                break
            time.sleep(0.1)
        r = ask(client, vpn, "ghost")
        waiting = not done
        pid, ts = reqs[0]["id"], int(time.time())
        client.post("/api/device/respond", json={"credential_id": cid, "ts": ts, "push_id": pid, "decision": "approve",
                                                 "signature": sign(key, f"{pid}|approve|{ts}")})
        return r, waiting

    r, waiting = _parallel(2, go)[1]
    assert waiting and r[MSG] == "Authentication failed"
    assert done[0][TYPE] == "Access-Accept"


def test_a_very_long_username_is_refused(client, vpn):
    assert ask(client, vpn, "x" * 200)[TYPE] == "Access-Reject"


# ---------------- go-live check and pilot report ----------------

@pytest.fixture
def device(empty_server):  # noqa: F811
    with empty_server() as db:
        authflow.default_policy(db)
        db.add(m.RadiusClient(name="main vpn", address="192.0.2.0/28", secret_enc=encrypt("s" * 24)))
        db.commit()
        yield db


def event(db, ip, user="u", result="success", action="radius_auth", **kw):
    db.add(m.AuditEvent(category="auth", action=action, result=result, client="main_vpn", source_ip=ip, username=user, **kw))
    db.flush()


def caller_check(db):
    return next((c for c in readiness.report(db)["checks"] if c["key"] == "callers"), None)


def test_go_live_check_sees_what_the_device_sends(client, device, monkeypatch):
    db, c = device, device.scalar(select(m.RadiusClient))
    assert caller_check(db) is None  # nothing to tell from yet
    event(db, "192.0.2.1")
    assert "not sent" in caller_check(db)["detail"]
    event(db, "203.0.113.1")
    assert caller_check(db)["status"] == "ok"
    c.limit_callers = False
    assert "Turned off for main vpn" in caller_check(db)["detail"]
    c.limit_callers = True
    limit(monkeypatch, 0)
    assert caller_check(db)["status"] == "warn"


def test_go_live_check_finds_one_caller_address_for_everybody(client, device):
    for u in ("a", "b"):
        event(device, "10.1.1.1", u)
    assert caller_check(device)["status"] == "ok"
    event(device, "10.1.1.1", "c")
    r = caller_check(device)
    assert r["status"] == "warn" and "same caller address" in r["detail"]


def test_pilot_report(client, device, monkeypatch, capsys):
    db = device
    assert not readiness.pilot(db)[0]["complete"]
    event(db, "203.0.113.1", method="emergency")
    assert not any(s["done"] for s in readiness.pilot(db)[0]["steps"] if s["required"])
    event(db, "203.0.113.1", method="totp")
    event(db, "203.0.113.1", method="push")
    event(db, "203.0.113.1", result="failure", detail=radius.BAD_PASSWORD)
    assert not readiness.pilot(db)[0]["complete"]
    event(db, "203.0.113.1", result="failure", detail=radius.BAD_CODE)
    for why in (radius.USED_CODE, "push denied", "push expired"):
        assert not readiness.pilot(db)[0]["complete"]
        event(db, "203.0.113.1", result="failure", detail=why)
    d = readiness.pilot(db)[0]
    assert d["complete"] and {s["step"]: s["done"] for s in d["steps"]}["Accounting received"] is False

    class Args:
        pass

    assert cli.pilot(db, Args()) == 0
    out = capsys.readouterr().out
    assert "main vpn (192.0.2.0/28)" in out and "DONE  Signed in with a push approval: just now" in out and "Accounting received (optional)" in out
    db.delete(db.scalar(select(m.RadiusClient)))
    db.flush()
    assert cli.pilot(db, Args()) == 1


# ---------------- migration ----------------

def test_migration_0013(tmp_path):
    db = tmp_path / "scratch.db"
    _alembic(db, "upgrade", "0012")
    with sqlite3.connect(db) as c:
        need = [r[1] for r in c.execute("pragma table_info(radius_clients)") if r[3] and r[4] is None and not r[5]]
        c.execute(f"insert into radius_clients ({', '.join(need)}) values ({', '.join('1' for _ in need)})")
    _alembic(db, "upgrade", "head")
    with sqlite3.connect(db) as c:
        assert c.execute("select limit_callers from radius_clients").fetchall() == [(1,)]
    _alembic(db, "downgrade", "0012")
    assert _version(db) == "0012"
    _alembic(db, "upgrade", "head")
    assert _version(db) == "0014"
