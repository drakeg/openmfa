"""Sprint 13: what a VPN device does is recorded, and the pilot report says which of its settings to change."""
import time
from datetime import timedelta

import pytest
from conftest import RADIUS, enroll_totp
from sqlalchemy import delete, func, select
from test_migration_0010 import _alembic, _tables, _version
from test_sprint2 import _policy_user, pair_device, pending, sign
from test_sprint12 import MSG, PW, TYPE, ask, vpn  # noqa: F401 - vpn is a fixture

from app import cli
from app import models as m
from app.config import get_settings
from app.db import SessionLocal
from app.routers import radius
from app.services import authflow, radius_trace, readiness, scheduler


def rows(name):
    with SessionLocal() as db:
        return radius_trace._rows(db, name, 1000)


def found(name):
    with SessionLocal() as db:
        return {f["key"]: f for f in radius_trace.findings(db, name)}


@pytest.fixture
def past(vpn):  # noqa: F811
    """Add a request of this device from the past: past(seconds ago, answer, ...)."""
    def add(ago, answer, ms=50, **kw):
        with SessionLocal() as db:
            db.add(m.RadiusExchange(started_at=m.utcnow() - timedelta(seconds=ago), client=vpn.name, answer=answer, ms=ms,
                                    **{"username": "u", "password_kind": "PAP", **kw}))
            db.commit()
    return add


# ---------------- recording ----------------

def test_a_sign_in_is_recorded_as_one_without_secrets(client, vpn, make_user):  # noqa: F811
    _, name = make_user()
    _, totp, _ = enroll_totp(client, name)
    state = ask(client, vpn, name, PW)["reply:State"]
    ask(client, vpn, name, "000000", state=state)
    code = totp.at(time.time() + 30)
    assert ask(client, vpn, name, code, state=state)[TYPE] == "Access-Accept"
    got = rows(vpn.name)
    assert [(r.answer, r.continues, r.reason) for r in got] == [("challenge", False, ""), ("challenge", True, radius.BAD_CODE), ("accept", True, "")]
    assert len({r.flow for r in got}) == 1 and got[0].caller == vpn.caller and got[-1].method == "totp"
    everything = " ".join(str(getattr(r, c.key)) for r in got for c in m.RadiusExchange.__table__.columns if c.key not in ("id", "ms", "started_at"))
    for secret in (PW, code, "000000", state, bytes.fromhex(state[2:]).decode()):
        assert secret not in everything
    with SessionLocal() as db:
        one, = radius_trace.sign_ins(db, vpn.name)
        assert one["outcome"] == "accept" and len(one["rounds"]) == 3
        assert radius_trace.sign_ins(db, vpn.name, problems=True) == []


def test_the_number_to_tap_is_not_recorded(client, vpn, make_user, staff_token):  # noqa: F811
    _, name = _policy_user(client, staff_token, make_user, push_number_match=True, push_timeout=15, radius_mode="both")
    h, _, _ = enroll_totp(client, name)
    pair_device(client, h)
    state = ask(client, vpn, name, PW)["reply:State"]
    assert "tap ##" not in ask(client, vpn, name, "1", state=state)[MSG]
    assert "tap ##" in rows(vpn.name)[-1].message


def test_recording_never_changes_the_answer(client, vpn, make_user, monkeypatch):  # noqa: F811
    _, name = make_user()
    enroll_totp(client, name)

    def broken(*a, **kw):
        raise RuntimeError("no space left")

    with monkeypatch.context() as mp:
        mp.setattr(radius_trace.m, "RadiusExchange", broken)
        assert ask(client, vpn, name, PW)[TYPE] == "Access-Challenge"
        assert ask(client, vpn, name, "wrong")[TYPE] == "Access-Reject"
    assert rows(vpn.name) == []
    monkeypatch.setattr(get_settings(), "radius_trace_days", 0)
    assert ask(client, vpn, name, PW)[TYPE] == "Access-Challenge"
    assert rows(vpn.name) == []


def test_an_error_is_recorded_and_still_an_error(client, vpn, make_user, monkeypatch):  # noqa: F811
    _, name = make_user()

    def broken(*a, **kw):
        raise RuntimeError("bug")

    with monkeypatch.context() as mp:
        mp.setattr(authflow, "find_user", broken)
        with pytest.raises(RuntimeError):
            ask(client, vpn, name, PW)
    assert [r.answer for r in rows(vpn.name)] == ["error"]
    assert found(vpn.name)["error"]["status"] == "fail"
    ask(client, vpn, name, PW)
    assert "error" not in found(vpn.name)


def test_cleanup(client, past, vpn, monkeypatch):  # noqa: F811
    past(8 * 86400, "accept")
    past(60, "accept")
    with SessionLocal() as db:
        scheduler.cleanup(db)
        db.commit()
    assert len(rows(vpn.name)) == 1
    past(50, "reject")
    monkeypatch.setattr(radius_trace, "MAX_ROWS", 1)
    with SessionLocal() as db:
        radius_trace.cleanup(db)
        db.commit()
    assert [r.answer for r in rows(vpn.name)] == ["reject"]


# ---------------- requests without a readable password ----------------

@pytest.mark.parametrize("attr,kind", [("MS-CHAP2-Response", "MS-CHAPv2"), ("CHAP-Password", "CHAP"), ("EAP-Message", "EAP"), ("NAS-Port", "none")])
@pytest.mark.parametrize("first_factor", ["local", "none"])
@pytest.mark.parametrize("marked", [{}, {"User-Password": "none", "Tmp-String-8": "no-password"}])  # the second is what our virtual server sends
def test_a_device_that_does_not_use_pap(client, vpn, make_user, staff_token, attr, kind, first_factor, marked):  # noqa: F811
    extra = {"first_factor": "none"} if first_factor == "none" else {}
    uid, name = _policy_user(client, staff_token, make_user, **extra)
    enroll_totp(client, name)
    body = {"User-Name": name, **marked, attr: {"type": "octets", "value": ["0x01"]}, "FreeRADIUS-Client-Shortname": vpn.name, "Calling-Station-Id": vpn.caller}
    r = client.post("/api/radius/authenticate", json=body, headers=RADIUS)
    assert r.status_code == 200 and r.json()[TYPE] == "Access-Reject"
    f = found(vpn.name)["pap"]
    assert f["status"] == "fail" and "PAP" in f["detail"] and (kind == "none" or kind in f["detail"])
    with SessionLocal() as db:
        assert db.get(m.User, uid).failed_attempts == 0  # nobody guessed anything
        assert kind in db.scalar(select(m.AuditEvent.detail).where(m.AuditEvent.client == vpn.name))
    ask(client, vpn, name, PW)
    assert "pap" not in found(vpn.name)


def test_an_empty_answer_without_a_password_attribute(client, vpn, make_user, staff_token):  # noqa: F811
    """What our virtual server sends when the user only presses Enter: the placeholder is never used as a password or code."""
    _, name = _policy_user(client, staff_token, make_user, push_number_match=True, push_timeout=15, radius_mode="both")
    h, _, _ = enroll_totp(client, name)
    key, cid = pair_device(client, h)
    state = ask(client, vpn, name, "1", state=ask(client, vpn, name, PW)["reply:State"])["reply:State"]
    req, ts = pending(client, key, cid)[0], int(time.time())
    with SessionLocal() as db:
        n = db.get(m.PushRequest, req["id"]).number
    r = client.post("/api/device/respond", json={"credential_id": cid, "ts": ts, "push_id": req["id"], "decision": "approve", "choice": n,
                                                 "signature": sign(key, f"{req['id']}|approve|{n}|{ts}")})
    assert r.status_code == 200, r.text
    body = {"User-Name": name, "State": state, "User-Password": "none", "Tmp-String-8": "no-password", "FreeRADIUS-Client-Shortname": vpn.name}
    assert client.post("/api/radius/authenticate", json=body, headers=RADIUS).json()[TYPE] == "Access-Accept"
    assert found(vpn.name) == {}


# ---------------- used codes ----------------

def test_a_used_code_is_told_apart_and_still_counts(client, vpn, make_user, monkeypatch):  # noqa: F811
    monkeypatch.setattr(get_settings(), "radius_max_failures_per_caller", 2)
    uid, name = make_user()
    _, totp, _ = enroll_totp(client, name)
    code = totp.at(time.time() + 30)
    assert ask(client, vpn, name, code, state=ask(client, vpn, name, PW)["reply:State"])[TYPE] == "Access-Accept"
    state = ask(client, vpn, name, PW)["reply:State"]
    r = ask(client, vpn, name, code, state=state)
    assert r[TYPE] == "Access-Challenge" and r[MSG].startswith("Invalid code.")  # the user is not told the difference
    assert rows(vpn.name)[-1].reason == radius.USED_CODE
    with SessionLocal() as db:
        assert db.get(m.User, uid).failed_attempts == 1
    ask(client, vpn, name, "000000", state=state)
    assert rows(vpn.name)[-1].reason == radius.BAD_CODE
    assert "Too many failed" in ask(client, vpn, name, PW)[MSG]


# ---------------- findings ----------------

def test_nothing_to_say_about_a_healthy_device(client, past, vpn):  # noqa: F811
    assert found(vpn.name) == {}
    past(900, "challenge", flow="a")
    past(890, "accept", ms=20000, flow="a", continues=True, waited=True)
    past(600, "challenge", flow="b")  # somebody changed their mind
    past(500, "challenge", flow="c")
    past(400, "reject")
    assert found(vpn.name) == {}


def test_device_gives_up_while_a_push_waits(client, past, vpn):  # noqa: F811
    past(900, "reject", ms=30000, waited=True)
    past(895, "reject", ms=30000, waited=True, username="somebody else")
    assert found(vpn.name) == {}
    past(890, "reject", ms=30000, waited=True)
    f = found(vpn.name)["timeout"]
    assert f["count"] == 1 and "after 10 s" in f["detail"] and "60 seconds" in f["detail"]
    past(600, "accept", ms=4000, waited=True)
    assert "timeout" in found(vpn.name)  # quick approvals worked before too
    past(500, "accept", ms=15000, waited=True)
    assert "timeout" not in found(vpn.name)


def test_device_gives_up_on_an_answer_to_a_challenge(client, past, vpn):  # noqa: F811
    past(900, "challenge", flow="a")
    past(890, "reject", ms=30000, waited=True, continues=True, flow="a")
    past(885, "reject", ms=30000, waited=True, continues=True, flow="other")
    assert "timeout" not in found(vpn.name)
    past(880, "reject", ms=20000, waited=True, continues=True, flow="a")
    assert found(vpn.name)["timeout"]["count"] == 1


def test_device_that_cannot_show_a_challenge(client, past, vpn):  # noqa: F811
    past(900, "challenge", flow="a")
    past(10, "challenge", flow="b")  # may still be answered
    assert found(vpn.name) == {}
    past(800, "challenge", flow="c")
    assert "Appended code only" in found(vpn.name)["challenge"]["detail"]
    with SessionLocal() as db:
        assert [x["outcome"] for x in radius_trace.sign_ins(db, vpn.name)] == ["open", "unfinished", "unfinished"]
        assert len(radius_trace.sign_ins(db, vpn.name, problems=True)) == 2
    past(5, "reject", flow="b", continues=True)
    assert "challenge" not in found(vpn.name)


def test_state_changed_by_the_device_or_answered_too_late(client, vpn, make_user):  # noqa: F811
    _, name = make_user()
    enroll_totp(client, name)
    state = ask(client, vpn, name, PW)["reply:State"]
    assert "expired" in ask(client, vpn, name, "1", state=state[:-6])[MSG]
    assert found(vpn.name)["state"]["status"] == "fail"
    with SessionLocal() as db:
        db.execute(delete(m.RadiusState))
        db.commit()
    assert "expired" in ask(client, vpn, name, "1", state=state)[MSG]
    f = found(vpn.name)
    assert f["late"]["count"] == 1
    state = ask(client, vpn, name, PW)["reply:State"]
    ask(client, vpn, name, "000000", state=state)
    assert "state" not in found(vpn.name)


def test_slow_answers(client, past, vpn):  # noqa: F811
    past(100, "reject", ms=9000)
    assert "Up to 9 s" in found(vpn.name)["slow"]["detail"] and found(vpn.name)["slow"]["status"] == "warn"


def test_repeated_requests_from_the_freeradius_log(client, vpn):  # noqa: F811
    url, body = "/api/radius/repeats", {"clients": {vpn.name: 3, "nobody": 2, "x": 0}}
    assert client.post(url, json=body).status_code == 401
    assert client.post(url, json=body, headers=RADIUS).json() == {"recorded": 1}
    assert found(vpn.name)["repeat"]["status"] == "warn"
    with SessionLocal() as db:
        assert radius_trace.sign_ins(db, vpn.name) == []


# ---------------- a whole push, report and API ----------------

def test_push_wait_is_recorded(client, vpn, make_user, staff_token):  # noqa: F811
    _, name = _policy_user(client, staff_token, make_user, push_number_match=False, push_timeout=1, radius_mode="both")
    h, _, _ = enroll_totp(client, name)
    pair_device(client, h)
    assert ask(client, vpn, name, "1", state=ask(client, vpn, name, PW)["reply:State"])[TYPE] == "Access-Reject"
    last = rows(vpn.name)[-1]
    assert last.waited and last.ms >= 900 and last.reason == "push expired" and last.method == "push"


def test_report_in_the_terminal_and_the_console(client, vpn, past, staff_token, capsys):  # noqa: F811
    past(900, "reject", username="eve", password_kind="MS-CHAPv2", reason="no readable password", message="Authentication failed")
    with SessionLocal() as db:
        db.get(m.RadiusClient, vpn.id).description = "Model X, firmware 7.2"
        db.commit()
    with SessionLocal() as db:
        assert cli.pilot(db, None) == 1
        when = f"{db.scalar(select(func.max(m.RadiusExchange.started_at)).where(m.RadiusExchange.client == vpn.name)):%Y-%m-%d %H:%M:%S}"
    out = capsys.readouterr().out
    assert "Model X, firmware 7.2" in out and "FIX   Passwords cannot be read" in out and f"{when}  eve  reject: no readable password" in out

    d = next(x for x in client.get("/api/admin/pilot", headers=staff_token).json() if x["id"] == vpn.id)
    assert d["findings"][0]["key"] == "pap" and not d["complete"]
    got = client.get(f"/api/admin/pilot/{vpn.id}/sign-ins?problems=true", headers=staff_token).json()
    assert got[0]["username"] == "eve" and got[0]["rounds"][0]["password_kind"] == "MS-CHAPv2"
    r = client.get("/api/admin/pilot/report.txt", headers=staff_token)
    assert "Model X" in r.text and r.headers["content-type"].startswith("text/plain")
    assert client.get("/api/admin/pilot/999999/sign-ins", headers=staff_token).status_code == 404
    for url in ("/api/admin/pilot", "/api/admin/pilot/report.txt", f"/api/admin/pilot/{vpn.id}/sign-ins"):
        assert client.get(url).status_code == 401


def test_a_problem_keeps_the_pilot_from_being_complete(client, vpn, past):  # noqa: F811
    past(900, "error")
    with SessionLocal() as db:
        d = next(x for x in readiness.pilot(db) if x["id"] == vpn.id)
        for s in d["steps"]:
            s["done"] = True
        assert d["findings"] and not d["complete"]


def test_migration_0014(tmp_path):
    db = tmp_path / "scratch.db"
    _alembic(db, "upgrade", "0013")
    assert "radius_exchanges" not in _tables(db)
    _alembic(db, "upgrade", "head")
    assert "radius_exchanges" in _tables(db) and _version(db) == "0014"
    _alembic(db, "downgrade", "0013")
    assert "radius_exchanges" not in _tables(db)
