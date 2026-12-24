"""Admin API for LDAP apps and the proxy status: CRUD, validation messages, audit events, roles, dashboard."""
import itertools
import uuid
from datetime import timedelta

import pyotp
import pytest
from sqlalchemy import select

from app import models as m
from app.db import SessionLocal
from app.ldap_proxy import service
from app.services import audit

_n = itertools.count(1)
DN_HELP = "Search base must be a DN, e.g. ou=People,dc=example,dc=com"


def _directory(client, staff_token, kind="ldap") -> int:
    body = {"name": f"adm-{kind}-{uuid.uuid4().hex[:6]}", "kind": kind, "url": "ldap://127.0.0.1:1" if kind != "radius" else "127.0.0.1:1812",
            "base_dn": "dc=example,dc=com" if kind != "radius" else ""}
    r = client.post("/api/admin/directories", json=body, headers=staff_token)
    assert r.status_code == 200, r.text
    return r.json()["id"]


@pytest.fixture(scope="module")
def did(client, staff_token) -> int:
    return _directory(client, staff_token)


def _body(did: int, **kw) -> dict:
    body = {"name": f"app-{next(_n)}-{uuid.uuid4().hex[:5]}", "allowed_networks": ["10.0.0.5"], "directory_id": did}
    body.update(kw)
    return body


def _create(client, staff_token, did, **kw):
    return client.post("/api/admin/ldap-apps", json=_body(did, **kw), headers=staff_token)


def _audit(action: str, detail: str) -> list[m.AuditEvent]:
    with SessionLocal() as db:
        return list(db.scalars(select(m.AuditEvent).where(m.AuditEvent.action == action, m.AuditEvent.detail == detail)))


def test_create_list_update_delete_with_audit(client, staff_token, did):
    r = _create(client, staff_token, did, description="HR portal", allowed_networks=[" 10.0.0.5 ", "10.1.0.0/24"], mfa_mode="append",
                service_account_dns=["cn=svc,dc=example,dc=com", "CN=SVC,DC=example,DC=com", "svc@example.com"], search_base_dn=" ou=People,dc=example,dc=com ")
    assert r.status_code == 200, r.text
    app = r.json()
    assert app["allowed_networks"] == ["10.0.0.5", "10.1.0.0/24"]  # stripped
    assert app["service_account_dns"] == ["cn=svc,dc=example,dc=com", "svc@example.com"]  # de-duplicated ignoring case
    assert app["search_base_dn"] == "ou=People,dc=example,dc=com"
    assert (app["enabled"], app["require_tls"], app["allow_search"], app["allow_user_search"]) == (True, True, True, False)
    assert (app["max_search_results"], app["last_used_at"], app["group_ids"], app["policy_id"]) == (1000, None, [], None)

    assert app["id"] in [a["id"] for a in client.get("/api/admin/ldap-apps", headers=staff_token).json()]
    created = _audit("ldap-apps_created", app["name"])
    assert len(created) == 1 and created[0].actor == "admin" and created[0].actor_type == "staff" and created[0].category == "admin"

    r = client.patch(f"/api/admin/ldap-apps/{app['id']}", json={"enabled": False, "max_search_results": 50}, headers=staff_token)
    assert r.status_code == 200, r.text
    assert (r.json()["enabled"], r.json()["max_search_results"], r.json()["mfa_mode"]) == (False, 50, "append")
    assert len(_audit("ldap-apps_updated", app["name"])) == 1

    assert client.delete(f"/api/admin/ldap-apps/{app['id']}", headers=staff_token).json() == {"ok": True}
    assert len(_audit("ldap-apps_deleted", app["name"])) == 1
    assert client.delete(f"/api/admin/ldap-apps/{app['id']}", headers=staff_token).status_code == 404


def test_last_used_at_cannot_be_written(client, staff_token, did):
    r = _create(client, staff_token, did, last_used_at="2020-01-01T00:00:00")
    assert r.status_code == 200 and r.json()["last_used_at"] is None
    r = client.patch(f"/api/admin/ldap-apps/{r.json()['id']}", json={"last_used_at": "2020-01-01T00:00:00"}, headers=staff_token)
    assert r.status_code == 200 and r.json()["last_used_at"] is None


def test_valid_group_and_policy_references_are_accepted(client, staff_token, did):
    gid = client.post("/api/admin/groups", json={"name": f"adm-g-{uuid.uuid4().hex[:6]}"}, headers=staff_token).json()["id"]
    pid = client.post("/api/admin/policies", json={"name": f"adm-p-{uuid.uuid4().hex[:6]}"}, headers=staff_token).json()["id"]
    r = _create(client, staff_token, did, group_ids=[gid, gid], policy_id=pid, allow_user_search=True, require_tls=False, allowed_networks=["2001:db8::/32"])
    assert r.status_code == 200, r.text
    assert (r.json()["group_ids"], r.json()["policy_id"], r.json()["allow_user_search"], r.json()["require_tls"]) == ([gid], pid, True, False)


BAD = [
    ({"name": "   "}, "Name is required"),
    ({"name": "x" * 101}, "Name is required"),
    ({"allowed_networks": []}, "Add at least one client IP address or CIDR range"),
    ({"allowed_networks": ["10.0.0.999"]}, "Invalid network: 10.0.0.999"),
    ({"allowed_networks": ["10.0.0.1", 5]}, "Invalid network: 5"),
    ({"allowed_networks": ["not-an-ip"]}, "Invalid network: not-an-ip"),
    ({"directory_id": None}, "Choose an Active Directory or LDAP directory"),
    ({"directory_id": 999999}, "Choose an Active Directory or LDAP directory"),
    ({"policy_id": 999999}, "Unknown policy"),
    ({"group_ids": [999999]}, "Unknown group"),
    ({"group_ids": ["1"]}, "Unknown group"),
    ({"mfa_mode": "sms"}, "Invalid second-factor mode"),
    ({"service_account_dns": ["=="]}, "Invalid service account: =="),
    ({"service_account_dns": [""]}, "Invalid service account: "),
    ({"search_base_dn": "not a dn"}, DN_HELP),
    ({"max_search_results": 0}, "Max search results must be between 1 and 10000"),
    ({"max_search_results": 10001}, "Max search results must be between 1 and 10000"),
    ({"max_search_results": "5"}, "Max search results must be between 1 and 10000"),
    ({"max_search_results": True}, "Max search results must be between 1 and 10000"),
    ({"require_tls": "yes"}, "Invalid value for require_tls"),
    ({"enabled": 1}, "Invalid value for enabled"),
    ({"allow_search": None}, "Invalid value for allow_search"),
    ({"allow_user_search": "false"}, "Invalid value for allow_user_search"),
]


@pytest.mark.parametrize("change,message", BAD)
def test_validation_messages(client, staff_token, did, change, message):
    r = _create(client, staff_token, did, **change)
    assert r.status_code == 400, r.text
    assert r.json()["detail"] == message


def test_too_many_networks_and_service_accounts(client, staff_token, did):
    assert _create(client, staff_token, did, allowed_networks=[f"10.0.{i}.1" for i in range(51)]).status_code == 400
    assert _create(client, staff_token, did, allowed_networks=[f"10.0.{i}.1" for i in range(50)]).status_code == 200
    assert _create(client, staff_token, did, service_account_dns=[f"svc{i}@example.com" for i in range(21)]).status_code == 400
    assert _create(client, staff_token, did, service_account_dns=["x" * 501]).status_code == 400


def test_a_radius_directory_is_refused(client, staff_token):
    rad = _directory(client, staff_token, kind="radius")
    r = _create(client, staff_token, rad)
    assert r.status_code == 400 and r.json()["detail"] == "Choose an Active Directory or LDAP directory"
    ad = _directory(client, staff_token, kind="ad")
    assert _create(client, staff_token, ad).status_code == 200


def test_duplicate_names_are_a_conflict(client, staff_token, did):
    name = f"dup-{uuid.uuid4().hex[:6]}"
    assert _create(client, staff_token, did, name=name).status_code == 200
    r = _create(client, staff_token, did, name=name)
    assert r.status_code == 409


def test_a_rejected_update_changes_nothing(client, staff_token, did):
    app = _create(client, staff_token, did).json()
    r = client.patch(f"/api/admin/ldap-apps/{app['id']}", json={"enabled": False, "max_search_results": 0}, headers=staff_token)
    assert r.status_code == 400
    again = [a for a in client.get("/api/admin/ldap-apps", headers=staff_token).json() if a["id"] == app["id"]][0]
    assert again["enabled"] is True and again["max_search_results"] == 1000
    assert not _audit("ldap-apps_updated", app["name"])


def test_deleting_a_directory_leaves_the_app_without_one(client, staff_token):
    d = _directory(client, staff_token)
    app = _create(client, staff_token, d).json()
    assert client.delete(f"/api/admin/directories/{d}", headers=staff_token).status_code == 200
    with SessionLocal() as db:  # (SQLite does not enforce ON DELETE SET NULL, so look at what the proxy sees)
        snap = service.load_app(db, app["id"])
    assert snap is not None and snap.directory is None  # the proxy refuses every bind for such an app


def test_roles(client, staff_token, did):
    def staff(role):
        name = f"ldaprole-{role}-{uuid.uuid4().hex[:5]}"
        r = client.post("/api/admin/staff", json={"username": name, "password": "Staff!Pass12345", "role": role}, headers=staff_token)
        assert r.status_code == 200, r.text
        d = client.post("/api/staff/login", json={"username": name, "password": "Staff!Pass12345"}).json()
        v = client.post("/api/staff/login/verify", json={"ticket": d["ticket"], "code": pyotp.TOTP(d["secret"]).now()}).json()
        return {"Authorization": f"Bearer {v['token']}"}

    auditor, helpdesk = staff("auditor"), staff("helpdesk")
    app = _create(client, staff_token, did).json()
    assert client.get("/api/admin/ldap-apps", headers=auditor).status_code == 200
    assert client.get("/api/admin/ldap-proxy/status", headers=auditor).status_code == 200
    assert client.post("/api/admin/ldap-apps", json=_body(did), headers=auditor).status_code == 403
    assert client.patch(f"/api/admin/ldap-apps/{app['id']}", json={"enabled": False}, headers=auditor).status_code == 403
    assert client.delete(f"/api/admin/ldap-apps/{app['id']}", headers=auditor).status_code == 403
    assert client.get("/api/admin/ldap-apps", headers=helpdesk).status_code == 403
    assert client.post("/api/admin/ldap-apps", json=_body(did), headers=helpdesk).status_code == 403
    assert client.get("/api/admin/ldap-apps").status_code == 401
    assert client.get("/api/admin/ldap-proxy/status").status_code == 401


def test_proxy_status_endpoint(client, staff_token):
    with SessionLocal() as db:
        row = db.get(m.Setting, service.STATUS_KEY)
        if row:
            db.delete(row)
            db.commit()
    assert client.get("/api/admin/ldap-proxy/status", headers=staff_token).json() == {"online": False}
    fresh = {"updated_at": m.utcnow().isoformat(timespec="seconds"), "version": "9.9.9", "host": "proxy-1", "ldap_port": 1389, "ldaps_port": 1636,
             "starttls": True, "cert_expires": "2027-06-01T00:00:00", "cert_fingerprint": "AB:CD", "connections": 3}
    with SessionLocal() as db:
        service.write_status(db, fresh)
    got = client.get("/api/admin/ldap-proxy/status", headers=staff_token).json()
    assert got == {"online": True, **fresh}
    stale = {**fresh, "updated_at": (m.utcnow() - timedelta(seconds=service.STATUS_STALE_SECONDS + 30)).isoformat(timespec="seconds")}
    with SessionLocal() as db:
        service.write_status(db, stale)
    got = client.get("/api/admin/ldap-proxy/status", headers=staff_token).json()
    assert got["online"] is False and got["host"] == "proxy-1"
    with SessionLocal() as db:
        db.delete(db.get(m.Setting, service.STATUS_KEY))
        db.commit()


def test_status_row_is_not_an_admin_setting(client, staff_token):
    from app.services import settings_store

    assert service.STATUS_KEY not in settings_store.DEFAULTS


def test_dashboard_counts_ldap_binds_and_apps(client, staff_token, did):
    def today(d):
        return next(x for x in d["daily"] if x["date"] == m.utcnow().date().isoformat())

    before = client.get("/api/admin/dashboard", headers=staff_token).json()
    _create(client, staff_token, did)
    with SessionLocal() as db:
        audit.record(db, "auth", "ldap_bind", result="success", actor_type="ldap", method="totp", client="dash-app", username="dash-user")
        audit.record(db, "auth", "ldap_bind", result="failure", actor_type="ldap", client="dash-app", username="dash-user")
        db.commit()
    after = client.get("/api/admin/dashboard", headers=staff_token).json()
    assert after["ldap_apps"] == before["ldap_apps"] + 1
    assert today(after)["success"] == today(before)["success"] + 1 and today(after)["failure"] == today(before)["failure"] + 1
    assert after["methods"].get("totp", 0) == before["methods"].get("totp", 0) + 1
