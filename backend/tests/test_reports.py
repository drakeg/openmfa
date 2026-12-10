import pyotp
from conftest import enroll_totp


def test_reports_and_bulk_reset(client, make_user, staff_token):
    a, an = make_user()
    b, bn = make_user()
    enroll_totp(client, an)
    r = client.get("/api/helpdesk/reports", headers=staff_token).json()
    s = r["summary"]
    assert s["enrolled"] >= 1 and s["total"] == s["enrolled"] + s["not_enrolled"] and s["enrolled_7d"] >= 1
    row = {u["username"]: u for u in r["users"]}
    assert row[an]["enrolled"] and not row[bn]["enrolled"]
    assert any(e["username"] == an for e in r["enrollments"])
    from datetime import timedelta

    from app import models as m
    from app.db import SessionLocal
    with SessionLocal() as db:
        db.get(m.User, a).last_auth_at = m.utcnow() - timedelta(days=120)
        db.commit()
    r = client.get("/api/helpdesk/reports", headers=staff_token).json()
    assert any(x["username"] == an for x in r["stale"])

    assert client.post("/api/helpdesk/users/reset-mfa", json={"ids": [a]}, headers=staff_token).json() == {"count": 1}
    r = client.get("/api/helpdesk/reports", headers=staff_token).json()
    assert not {u["username"]: u for u in r["users"]}[an]["enrolled"]
    assert any(ag["resets"] >= 1 for ag in r["agents"])


def test_assisted_totp_replace(client, make_user, staff_token):
    uid, name = make_user()
    enroll_totp(client, name)
    r = client.post(f"/api/helpdesk/users/{uid}/assisted-totp", json={"name": "Desktop app"}, headers=staff_token).json()
    cid, secret = r["credential"]["id"], r["secret"]
    bad = client.post(f"/api/helpdesk/users/{uid}/assisted-totp/confirm", json={"credential_id": cid, "code": "000000", "replace": True}, headers=staff_token)
    assert bad.status_code == 400
    ok = client.post(f"/api/helpdesk/users/{uid}/assisted-totp/confirm",
                     json={"credential_id": cid, "code": pyotp.TOTP(secret).now(), "replace": True}, headers=staff_token).json()
    assert ok["ok"] and len(ok["replaced"]) == 1
    creds = client.get(f"/api/helpdesk/users/{uid}", headers=staff_token).json()["credentials"]
    assert [c["name"] for c in creds if c["type"] == "totp"] == ["Desktop app"]


def test_temp_code_email(client, make_user, staff_token):
    uid, _ = make_user()
    r = client.post(f"/api/helpdesk/users/{uid}/temp-code", json={"hours": 2, "reason": "lost phone", "email_user": True}, headers=staff_token)
    assert r.status_code == 200 and r.json()["emailed"] is True
