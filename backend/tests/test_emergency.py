from datetime import timedelta

from conftest import enroll_totp
from test_flows import is_accept, rad

from app import models as m
from app.db import SessionLocal

EM = "/api/admin/emergency"


def _on(client, staff_token, **kw):
    r = client.post(EM, json={"reason": "SMS provider outage", "minutes": 60, **kw}, headers=staff_token)
    assert r.status_code == 200, r.text
    return r.json()


def test_emergency_skips_second_factor_but_not_password(client, make_user, staff_token):
    _, name = make_user()
    enroll_totp(client, name)
    assert not is_accept(rad(client, User_Name=name, User_Password="Passw0rd!"))  # challenge, not accept
    assert _on(client, staff_token)["active"] is True
    assert is_accept(rad(client, User_Name=name, User_Password="Passw0rd!"))
    assert not is_accept(rad(client, User_Name=name, User_Password="wrong"))
    ev = client.get("/api/admin/audit", params={"username": name}, headers=staff_token).json()["items"]
    assert any(e["method"] == "emergency" and e["result"] == "success" for e in ev)
    assert client.delete(EM, headers=staff_token).json() == {"active": False}
    assert not is_accept(rad(client, User_Name=name, User_Password="Passw0rd!"))
    acts = [e["action"] for e in client.get("/api/admin/audit", params={"q": "emergency_mode"}, headers=staff_token).json()["items"]]
    assert "emergency_mode_enabled" in acts and "emergency_mode_disabled" in acts


def test_emergency_refuses_locked_and_disabled(client, make_user, staff_token):
    _, locked = make_user(locked=True)
    _, off = make_user(status="disabled")
    _on(client, staff_token)
    try:
        assert not is_accept(rad(client, User_Name=locked, User_Password="Passw0rd!"))
        assert not is_accept(rad(client, User_Name=off, User_Password="Passw0rd!"))
    finally:
        client.delete(EM, headers=staff_token)


def test_emergency_scope_by_group(client, make_user, staff_token):
    with SessionLocal() as db:
        g = m.Group(name="em-scope-grp")
        db.add(g)
        db.commit()
        gid = g.id
    _, inside = make_user(group_id=gid)
    _, outside = make_user()
    for n in (inside, outside):
        enroll_totp(client, n)
    out = _on(client, staff_token, group_ids=[gid])
    try:
        assert out["groups"] == ["em-scope-grp"]
        assert is_accept(rad(client, User_Name=inside, User_Password="Passw0rd!"))
        assert not is_accept(rad(client, User_Name=outside, User_Password="Passw0rd!"))
    finally:
        client.delete(EM, headers=staff_token)


def test_emergency_expires_and_validates(client, staff_token):
    assert client.post(EM, json={"reason": "x", "minutes": 60}, headers=staff_token).status_code == 400
    assert client.post(EM, json={"reason": "long enough", "minutes": 5}, headers=staff_token).status_code == 400
    assert client.post(EM, json={"reason": "long enough", "minutes": 13 * 60}, headers=staff_token).status_code == 400
    _on(client, staff_token)
    with SessionLocal() as db:
        row = db.get(m.Setting, "emergency_mode")
        row.value = {**row.value, "until": (m.utcnow() - timedelta(minutes=1)).isoformat()}
        db.commit()
    assert client.get(EM, headers=staff_token).json() == {"active": False}
    acts = [e["action"] for e in client.get("/api/admin/audit", params={"q": "emergency_mode_expired"}, headers=staff_token).json()["items"]]
    assert "emergency_mode_expired" in acts


def test_emergency_admin_only(client):
    assert client.post(EM, json={"reason": "outage now", "minutes": 60}).status_code == 401
