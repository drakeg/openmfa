import io

from conftest import enroll_totp

H = "3132333435363738393031323334353637383930"


def _users(client, staff_token, **params):
    r = client.get("/api/admin/users", params={"limit": 500, **params}, headers=staff_token)
    assert r.status_code == 200, r.text
    return r.json()["items"]


def test_user_sort_and_filters(client, make_user, staff_token):
    a, an = make_user(username="tbl_aaa", display_name="Zed")
    b, bn = make_user(username="tbl_zzz", display_name="Amy", status="disabled")
    names = [u["username"] for u in _users(client, staff_token, q="tbl_", sort="username", dir="desc")]
    assert names == ["tbl_zzz", "tbl_aaa"]
    names = [u["username"] for u in _users(client, staff_token, q="tbl_", sort="display_name")]
    assert names == ["tbl_zzz", "tbl_aaa"]
    assert [u["username"] for u in _users(client, staff_token, q="tbl_", status="disabled")] == ["tbl_zzz"]
    enroll_totp(client, an)
    assert [u["username"] for u in _users(client, staff_token, q="tbl_", enrolled="yes")] == ["tbl_aaa"]
    assert [u["username"] for u in _users(client, staff_token, q="tbl_", enrolled="no")] == ["tbl_zzz"]
    assert [u["username"] for u in _users(client, staff_token, q="tbl_", sort="credential_count", dir="desc")] == ["tbl_aaa", "tbl_zzz"]
    # Unknown sort column falls back to username instead of erroring.
    assert len(_users(client, staff_token, q="tbl_", sort="password_hash")) == 2


def test_user_bulk_actions(client, make_user, staff_token):
    ids = [make_user(locked=True, status="disabled")[0] for _ in range(3)]
    r = client.post("/api/admin/users/bulk", json={"ids": ids, "action": "enable"}, headers=staff_token)
    assert r.json()["count"] == 3
    r = client.post("/api/admin/users/bulk", json={"ids": ids, "action": "unlock"}, headers=staff_token)
    r = client.post("/api/admin/users/bulk", json={"ids": ids[:2], "action": "invite"}, headers=staff_token)
    assert r.json() == {"ok": True, "count": 2, "emailed": 2}
    for uid in ids:
        u = client.get(f"/api/helpdesk/users/{uid}", headers=staff_token).json()
        u = u.get("user", u)
        assert u["status"] == "active" and not u["locked"]
    r = client.post("/api/admin/users/bulk", json={"ids": ids, "action": "delete"}, headers=staff_token)
    assert r.json()["count"] == 3
    assert client.get(f"/api/helpdesk/users/{ids[0]}", headers=staff_token).status_code == 404
    assert client.post("/api/admin/users/bulk", json={"ids": ids, "action": "nuke"}, headers=staff_token).status_code == 400
    assert client.post("/api/admin/users/bulk", json={"ids": [], "action": "enable"}, headers=staff_token).status_code == 400
    acts = [e["action"] for e in client.get("/api/admin/audit", params={"q": "bulk"}, headers=staff_token).json()["items"]]
    assert acts.count("user_deleted") >= 3 and "user_unlocked" in acts


def test_token_bulk_delete_skips_assigned(client, make_user, staff_token):
    csv = "serial,secret,format,type,digits\n" + "".join(f"BULK{i},{H},hex,hotp,6\n" for i in range(3))
    client.post("/api/admin/tokens/import", files={"file": ("t.csv", io.BytesIO(csv.encode()), "text/csv")}, headers=staff_token)
    toks = client.get("/api/admin/tokens", params={"q": "BULK"}, headers=staff_token).json()
    uid, _ = make_user()
    r = client.post(f"/api/helpdesk/users/{uid}/hardware", json={"serial": "BULK0"}, headers=staff_token)
    assert r.status_code == 200, r.text
    r = client.post("/api/admin/tokens/bulk-delete", json={"ids": [t["id"] for t in toks]}, headers=staff_token)
    assert r.json() == {"deleted": 2, "skipped": 1}


def test_audit_sort(client, staff_token):
    asc = client.get("/api/admin/audit", params={"sort": "ts", "dir": "asc", "limit": 5}, headers=staff_token).json()["items"]
    desc = client.get("/api/admin/audit", params={"sort": "ts", "dir": "desc", "limit": 5}, headers=staff_token).json()["items"]
    assert asc[0]["ts"] <= asc[-1]["ts"] and desc[0]["ts"] >= desc[-1]["ts"]
