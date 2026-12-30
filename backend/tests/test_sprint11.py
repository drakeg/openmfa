"""Sprint 11: nested directory groups, unknown RADIUS devices, go-live check, server commands."""
import struct
import time
from datetime import timedelta

import pytest
from conftest import RADIUS
from ldap_fake import FakeLdap
from sqlalchemy import delete, select
from test_migration_0010 import _alembic, _tables, _version
from test_sprint10 import empty_server  # noqa: F401 - fixture

from app import cli
from app import models as m
from app.config import get_settings
from app.db import SessionLocal
from app.security import encrypt, verify_password
from app.services import attempts, authflow, directory, readiness, settings_store

# ---------------- nested groups ----------------

BASE = "dc=nest,dc=test"
OU = f"ou=People,{BASE}"  # the base DN is only an OU: groups are outside it


def gdn(name: str) -> str:
    return f"CN={name},OU=Groups,{BASE}"


def sid(rid: int) -> bytes:
    return b"\x01\x02\x00\x00\x00\x00\x00\x05" + struct.pack("<II", 21, rid)


@pytest.fixture
def nested():
    uid = f"nst{time.time_ns() % 10_000_000_000}"
    dn = f"cn={uid},{OU}"
    user = {"objectClass": ["user"], "sAMAccountName": [uid], "mail": [""], "displayName": [uid], "memberOf": [gdn("Support")],
            "objectSid": [sid(1105).decode()], "primaryGroupID": ["513"]}
    entries = {
        dn: user,
        gdn("Support"): {"objectClass": ["group"], "memberOf": [gdn("IT")]},
        gdn("IT"): {"objectClass": ["group"], "memberOf": [gdn("VPN"), gdn("Support")]},  # Support and IT contain each other
        gdn("VPN"): {"objectClass": ["group"]},
        gdn("Domain Users"): {"objectClass": ["group"], "objectSid": [sid(513).decode()], "memberOf": [gdn("Everybody")]},
        gdn("Everybody"): {"objectClass": ["group"]},
    }
    fake = FakeLdap(entries, {dn: "Dir-Pass-1", f"cn=svc,{BASE}": "svc"})
    port = fake.start()
    with SessionLocal() as db:
        d = m.Directory(name=f"dir-{uid}", kind="ad", url=f"ldap://127.0.0.1:{port}", bind_dn=f"cn=svc,{BASE}", bind_password_enc=encrypt("svc"),
                        base_dn=OU, sync_filter="(objectClass=user)", user_filter="(sAMAccountName={username})", priority=1, nested_groups=True)
        db.add(d)
        db.commit()
        did = d.id
    groups: list[int] = []

    def map_to(name: str) -> int:
        with SessionLocal() as db:
            g = m.Group(name=f"{name}-{uid}", ldap_group_dn=gdn(name).upper())
            db.add(g)
            db.commit()
            groups.append(g.id)
            return g.id

    class N:
        pass

    n = N()
    n.uid, n.dn, n.did, n.user, n.entries, n.fake, n.map_to = uid, dn, did, user, entries, fake, map_to
    yield n
    fake.stop()
    with SessionLocal() as db:
        for u in db.scalars(select(m.User).where(m.User.directory_id == did)).all():
            db.delete(u)
        db.flush()
        for g in groups:
            db.delete(db.get(m.Group, g))
        db.delete(db.get(m.Directory, did))
        db.commit()


def sign_in(n) -> tuple[bool, int | None]:
    with SessionLocal() as db:
        u, ok = authflow.check_first_factor(db, n.uid, "Dir-Pass-1")
        db.commit()
        return ok, u.group_id if u else None


def configure(n, **values) -> None:
    with SessionLocal() as db:
        for k, v in values.items():
            setattr(db.get(m.Directory, n.did), k, v)
        db.commit()


def sync(n) -> dict:
    with SessionLocal() as db:
        r = directory.sync(db, db.get(m.Directory, n.did))
        db.commit()
        return r


@pytest.mark.parametrize("name", ["VPN", "Domain Users", "Everybody"])
def test_groups_inside_groups_and_the_primary_group(client, nested, name):
    gid = nested.map_to(name)
    assert sign_in(nested) == (True, gid)
    assert sync(nested)["ok"] and sign_in(nested) == (True, gid)
    nested.user["memberOf"], nested.user["primaryGroupID"] = [], ["514"]
    assert sync(nested)["ok"]
    with SessionLocal() as db:
        assert db.scalar(select(m.User.group_id).where(m.User.username == nested.uid)) is None


def test_nested_groups_are_off_unless_asked_for(client, nested):
    configure(nested, nested_groups=False)
    nested.map_to("VPN")
    assert sign_in(nested) == (True, None)
    assert {s["base"] for s in nested.fake.search_log} == {OU}  # and cost nothing
    configure(nested, required_group_dn=gdn("VPN"))
    assert not sign_in(nested)[0]


def test_a_direct_membership_wins_over_a_nested_one(client, nested):
    nested.map_to("VPN")  # the lower id
    direct = nested.map_to("Support")
    assert sign_in(nested) == (True, direct)


def test_required_group_through_nesting(client, nested):
    configure(nested, required_group_dn=gdn("VPN").lower().replace(",", " , "))
    assert sign_in(nested)[0]
    assert sync(nested)["updated"] == 1
    nested.entries[gdn("IT")]["memberOf"] = [gdn("Support")]
    assert not sign_in(nested)[0]


@pytest.mark.parametrize("code", [51, 52, 1])
def test_a_partial_answer_refuses_instead_of_dropping_groups(client, nested, code):
    gid = nested.map_to("VPN")
    assert sign_in(nested) == (True, gid)
    nested.fake.fail_base[gdn("IT")] = code
    assert sign_in(nested) == (False, gid)
    assert directory.last_unavailable()  # not counted as a wrong password over LDAP
    r = sync(nested)
    assert not r["ok"] and "error" in r["message"]
    for _ in range(50):
        if not nested.fake._writers:
            break
        time.sleep(0.05)
    assert not nested.fake._writers  # a failed sync closes its connections too
    with SessionLocal() as db:
        assert db.scalar(select(m.User.group_id).where(m.User.username == nested.uid)) == gid


@pytest.mark.parametrize("code", [32, 10])
def test_a_group_that_is_elsewhere_is_skipped(client, nested, code):
    nested.fake.fail_base[gdn("Support")] = code
    gid = nested.map_to("Everybody")
    assert sign_in(nested) == (True, gid)


def test_too_many_groups_is_refused(client, nested, monkeypatch):
    monkeypatch.setattr(directory, "MAX_GROUPS", 3)
    assert not sign_in(nested)[0]


@pytest.mark.parametrize(("object_sid", "group", "want"), [
    (sid(1105), b"513", sid(513)), ([sid(1105)], ["513"], sid(513)), (b"", b"513", b""), (sid(1105), None, b""), (sid(1105)[:-1], b"513", b""),
    (sid(1105), b"-1", b""), (sid(1105), str(1 << 32).encode(), b"")])
def test_primary_group_sid(object_sid, group, want):
    assert directory._primary_group_sid(object_sid, group) == want


def test_directory_test_shows_nested_groups(client, staff_token, nested):
    r = client.post(f"/api/admin/directories/{nested.did}/test", json={"username": nested.uid}, headers=staff_token).json()
    assert r["ok"] and gdn("VPN") in r["user"]["nested_groups"] and "primary_group_sid" not in r["user"]
    configure(nested, required_group_dn=gdn("Nobody"))
    assert "sign-in is refused" in client.post(f"/api/admin/directories/{nested.did}/test", json={"username": nested.uid}, headers=staff_token).json()["message"]


# ---------------- unknown RADIUS devices ----------------

@pytest.fixture
def no_unknown(client):
    def clear():
        with SessionLocal() as db:
            db.execute(delete(m.UnknownRadiusClient))
            db.commit()
    clear()
    yield
    clear()


def report(client, *addresses):
    r = client.post("/api/radius/unknown-clients", json={"addresses": list(addresses)}, headers=RADIUS)
    assert r.status_code == 200, r.text
    return r.json()["recorded"]


def unknown(client, staff_token) -> list[str]:
    return [x["address"] for x in client.get("/api/admin/radius-clients/unknown", headers=staff_token).json()]


def test_unknown_devices_are_listed_until_registered(client, staff_token, no_unknown):
    assert report(client, "203.0.113.9", "203.0.113.9", "::ffff:203.0.113.10", "2001:db8::5", "x; drop", "", "fe80::1%" + "e" * 60) == 3
    report(client, "203.0.113.9")
    assert set(unknown(client, staff_token)) == {"203.0.113.9", "203.0.113.10", "2001:db8::5"}
    with SessionLocal() as db:
        seen = db.scalars(select(m.AuditEvent).where(m.AuditEvent.action == "radius_unknown_client", m.AuditEvent.source_ip == "203.0.113.9")).all()
    assert len(seen) == 1
    c = client.post("/api/admin/radius-clients", json={"name": f"dev{time.time_ns()}", "address": "203.0.113.8/29", "secret": "s" * 24}, headers=staff_token).json()
    try:
        assert unknown(client, staff_token) == ["2001:db8::5"]
        assert report(client, "203.0.113.9") == 0  # a late report about a device that is registered now
    finally:
        client.delete(f"/api/admin/radius-clients/{c['id']}", headers=staff_token)
    assert client.delete("/api/admin/radius-clients/unknown/2001:db8::5", headers=staff_token).status_code == 200
    assert client.delete("/api/admin/radius-clients/unknown/2001:db8::5", headers=staff_token).status_code == 404


def test_unknown_devices_are_limited(client, no_unknown, monkeypatch):
    assert report(client, *(f"198.51.100.{i}" for i in range(80))) == readiness.MAX_REPORT
    monkeypatch.setattr(readiness, "MAX_UNKNOWN", readiness.MAX_REPORT)
    assert report(client, "192.0.2.1", "198.51.100.1") == 1  # only the one that is known already


def test_unknown_devices_need_the_key(client):
    assert client.post("/api/radius/unknown-clients", json={"addresses": ["192.0.2.1"]}).status_code == 401
    assert client.get("/api/admin/radius-clients/unknown").status_code == 401
    assert client.get("/api/admin/readiness").status_code == 401


def test_old_unknown_devices_are_cleaned_up(client, no_unknown):
    from app.services import scheduler

    report(client, "192.0.2.1", "192.0.2.2")
    with SessionLocal() as db:
        db.get(m.UnknownRadiusClient, "192.0.2.1").last_seen_at = m.utcnow() - timedelta(days=8)
        db.commit()
        assert scheduler.cleanup(db)["unknown_radius_clients"] == 1
        db.commit()


# ---------------- go-live check ----------------

def status(db) -> dict[str, str]:
    return {c["key"]: c["status"] for c in readiness.report(db)["checks"]}


@pytest.fixture
def fresh(empty_server):  # noqa: F811
    with empty_server() as db:
        authflow.default_policy(db)
        db.commit()
        yield db


def test_a_new_server_is_not_ready(client, fresh):
    r = readiness.report(fresh)
    assert not r["ready"] and sum(r["counts"].values()) == len(r["checks"])
    got = status(fresh)
    assert {k: got[k] for k in ("https", "backup", "superadmins", "alerts", "clients", "freeradius", "texts")} == {
        "https": "fail", "backup": "fail", "superadmins": "fail", "alerts": "warn", "clients": "warn", "freeradius": "warn", "texts": "warn"}


def test_one_super_admin_is_not_enough(client, fresh):
    fresh.add(m.StaffUser(username="only", password_hash="x", role="superadmin", mfa_enrolled=True))
    fresh.flush()
    assert status(fresh)["superadmins"] == "warn"


def test_a_finished_server_is_ready(client, fresh, monkeypatch):
    db = fresh
    monkeypatch.setattr(get_settings(), "public_url", "https://mfa.example.com")
    for n in ("a", "b"):
        db.add(m.StaffUser(username=n, password_hash="x", role="superadmin", mfa_enrolled=True))
    u = m.User(username="u")
    db.add(u)
    db.flush()
    db.add(m.Credential(user_id=u.id, type="totp", serial="T1", secret_enc=encrypt("s")))
    db.add(m.Directory(name="AD", url="LDAPS://dc1", base_dn=BASE))
    db.add(m.RadiusClient(name="main vpn", address="192.0.2.1", secret_enc=encrypt("s" * 24)))
    db.add(m.AuditEvent(category="auth", action="radius_auth", result="success", client="main_vpn"))
    settings_store.put(db, "alerts", {"webhook_url": "https://chat.example.com/x"})
    settings_store.put(db, "sms", {"provider": "webhook"})
    for k in (readiness.FREERADIUS, readiness.BACKUP, readiness.RESTORE_TEST):
        readiness.stamp(db, k)
    r = readiness.report(db)
    assert [c for c in r["checks"] if c["status"] != "ok"] == [] and r["ready"]

    def change(key, want, undo=None, **kw):
        assert status(db)[key] == want, key
        db.rollback()

    d = db.scalar(select(m.Directory))
    for values, want in (({"verify_tls": False}, "warn"), ({"url": "ldap://dc1"}, "fail"), ({"url": "ldap://dc1", "start_tls": True}, "ok"),
                         ({"last_sync_result": "error: x"}, "fail"), ({"url": "ldap://dc1", "enabled": False}, "ok")):
        for k, v in values.items():
            setattr(d, k, v)
        db.flush()
        change("directories", want)
    c = db.scalar(select(m.RadiusClient))
    for values, want in (({"secret_enc": encrypt("short")}, "warn"), ({"address": "10.0.0.0/8"}, "warn"), ({"address": "10.0.0.0/24"}, "ok"),
                         ({"address": "2001:db8::/64"}, "ok"), ({"address": "2001:db8::/32"}, "warn")):
        for k, v in values.items():
            setattr(c, k, v)
        db.flush()
        change("clients", want)
    p = db.scalar(select(m.Policy))
    for values, want in (({"lockout_threshold": 0}, "fail"), ({"no_credential_action": "allow"}, "warn"),
                         ({"no_credential_action": "allow_until", "grace_until": m.utcnow() - timedelta(days=1)}, "ok")):
        for k, v in values.items():
            setattr(p, k, v)
        db.flush()
        change("policies", want)
    for key, name, age, want in ((readiness.FREERADIUS, "freeradius", timedelta(minutes=5), "fail"), (readiness.BACKUP, "backup", timedelta(days=9), "warn")):
        db.get(m.Setting, key).value = {"at": (m.utcnow() - age).isoformat()}
        db.flush()
        change(name, want)
    db.get(m.RadiusClient, c.id).secret_enc = "saved with another key"
    db.flush()
    change("secrets", "fail")


def test_freeradius_asking_for_clients_counts_as_connected(client, staff_token):
    assert client.get("/api/radius/clients.conf", headers=RADIUS).status_code == 200
    r = client.get("/api/admin/readiness", headers=staff_token).json()
    assert {c["key"]: c["status"] for c in r["checks"]}["freeradius"] == "ok"


def test_status_rows_cannot_be_set_in_the_settings(client, staff_token):
    client.put(f"/api/admin/settings/{readiness.BACKUP}", json={"at": "2099-01-01T00:00:00"}, headers=staff_token)
    with SessionLocal() as db:
        assert readiness.last_seen(db, readiness.BACKUP) is None


# ---------------- server commands ----------------

def test_reset_admin(client, capsys):
    name = f"lost{time.time_ns()}"
    with SessionLocal() as db:
        db.add(m.StaffUser(username=name, password_hash="x", role="admin", mfa_enrolled=True, totp_secret_enc=encrypt("old"), passkeys=[{"id": "k"}],
                           failed_attempts=10, active=False))
        db.commit()
    assert cli.main(["reset-admin", "nobody"]) == 1
    assert cli.main(["reset-admin", name]) == 0
    password = capsys.readouterr().out.split(": ", 1)[1].splitlines()[0]
    with SessionLocal() as db:
        s = db.scalar(select(m.StaffUser).where(m.StaffUser.username == name))
        assert verify_password(password, s.password_hash) and s.must_change_password and s.active
        assert (s.mfa_enrolled, s.totp_secret_enc, s.passkeys, s.failed_attempts, s.role) == (False, "", [], 0, "admin")
        ev = db.scalar(select(m.AuditEvent).where(m.AuditEvent.action == "staff_reset_from_server", m.AuditEvent.username == name))
        assert ev and password not in ev.detail
    r = client.post("/api/staff/login", json={"username": name, "password": password})
    assert r.status_code == 200 and r.json()["enroll_required"]
    assert cli.main(["admins"]) == 0 and name in capsys.readouterr().out


def test_check_verify_key_and_mark(client, capsys):
    assert cli.main(["check"]) == 1  # no https here
    assert "FAIL  HTTPS" in capsys.readouterr().out
    assert cli.main(["mark", "backup"]) == 0
    with SessionLocal() as db:
        assert readiness.last_seen(db, readiness.BACKUP)
        db.execute(delete(m.Setting).where(m.Setting.key == readiness.BACKUP))
        c = m.RadiusClient(name=f"k{time.time_ns()}", address="192.0.2.77", secret_enc=encrypt("x" * 20))
        db.add(c)
        db.commit()
        ok = cli.main(["verify-key"])
        c.secret_enc = "not readable"
        db.commit()
        bad = cli.main(["verify-key"])
        db.delete(c)
        db.commit()
    assert (ok, bad) == (0, 1)


# ---------------- migration ----------------

def test_migration_0012(tmp_path):
    import sqlite3

    db = tmp_path / "scratch.db"
    _alembic(db, "upgrade", "0011")
    with sqlite3.connect(db) as c:
        need = [r[1] for r in c.execute("pragma table_info(directories)") if r[3] and r[4] is None and not r[5]]
        c.execute(f"insert into directories ({', '.join(need)}) values ({', '.join('1' for _ in need)})")
    _alembic(db, "upgrade", "0012")
    assert "unknown_radius_clients" in _tables(db) and _version(db) == "0012"
    with sqlite3.connect(db) as c:
        col = next(r for r in c.execute("pragma table_info(directories)") if r[1] == "nested_groups")
        assert col[3] == 1
        assert c.execute("select nested_groups from directories").fetchall() == [(0,)]  # off for directories that exist already
    _alembic(db, "downgrade", "0011")
    assert "unknown_radius_clients" not in _tables(db)
    _alembic(db, "upgrade", "head")
    assert _version(db) == "0013"


def test_slot_keys_match_the_portal(client):
    assert attempts.ip_key("login", "1" * 300) == ("ip:login:" + "1" * 300)[:200]
