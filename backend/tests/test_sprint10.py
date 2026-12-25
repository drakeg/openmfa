"""Sprint 10: first-run administrator setup, HTTP gateway for text messages and calls, directory group mapping."""
import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pyotp
import pytest
from ldap_fake import FakeLdap
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

from app import models as m
from app.db import Base, SessionLocal, get_db
from app.main import app
from app.security import encrypt
from app.services import authflow, directory, providers, settings_store

GOOD = {"username": "first", "password": "Correct-horse-9", "email": "first@example.com"}


# ---------------- first-run setup ----------------

@pytest.fixture
def empty_server(client, tmp_path):
    """The API on a database without any staff account. On PostgreSQL that is a schema of its own."""
    url = os.environ.get("OPENMFA_TEST_DATABASE_URL")
    if url:
        admin = create_engine(url)
        with admin.begin() as c:
            c.execute(text("drop schema if exists setup_test cascade"))
            c.execute(text("create schema setup_test"))
        engine = create_engine(url, connect_args={"options": "-csearch_path=setup_test"})
    else:
        engine = create_engine(f"sqlite:///{tmp_path}/setup.db", connect_args={"check_same_thread": False, "timeout": 30})
    Base.metadata.create_all(engine)
    make = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def db():
        with make() as s:
            yield s

    app.dependency_overrides[get_db] = db
    yield make
    app.dependency_overrides.pop(get_db)
    engine.dispose()
    if url:
        with admin.begin() as c:
            c.execute(text("drop schema setup_test cascade"))
        admin.dispose()


def test_setup_creates_the_administrator_and_signs_in(client, empty_server):
    assert client.get("/api/staff/setup").json() == {"needed": True}
    r = client.post("/api/staff/setup", json=GOOD)
    assert r.status_code == 200, r.text
    step = r.json()
    assert step["enroll_required"] and step["qr"]
    assert client.get("/api/staff/setup").json() == {"needed": False}
    v = client.post("/api/staff/login/verify", json={"ticket": step["ticket"], "code": pyotp.TOTP(step["secret"]).now()})
    assert v.status_code == 200, v.text
    assert v.json()["staff"] | {"id": 0} == {"id": 0, "username": "first", "display_name": "first", "role": "superadmin",
                                             "email": "first@example.com", "must_change_password": False}
    assert client.get("/api/admin/staff", headers={"Authorization": f"Bearer {v.json()['token']}"}).status_code == 200
    with empty_server() as db:
        assert db.scalar(select(m.AuditEvent.actor).where(m.AuditEvent.action == "staff_setup")) == "first"
        assert db.scalar(select(func.count()).select_from(m.Setting)) == 0  # the lock row is gone


def test_setup_works_only_once(client, empty_server):
    first = client.post("/api/staff/setup", json=GOOD).json()
    r = client.post("/api/staff/setup", json={**GOOD, "username": "second"})
    assert r.status_code == 409
    # leaving before the authenticator step is fine: the normal sign-in continues with the same key
    again = client.post("/api/staff/login", json=GOOD).json()
    assert again["enroll_required"] and again["secret"] == first["secret"]


@pytest.mark.parametrize("change", [{"password": "short"}, {"username": "  "}, {"username": "x" * 151}, {"email": "nonsense"}])
def test_setup_checks_its_input(client, empty_server, change):
    assert client.post("/api/staff/setup", json={**GOOD, **change}).status_code == 400
    assert client.get("/api/staff/setup").json() == {"needed": True}


def test_parallel_setups_create_one_administrator(client, empty_server):
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda i: client.post("/api/staff/setup", json={**GOOD, "username": f"admin{i}"}).status_code, range(8)))
    assert sorted(codes) == [200] + [409] * 7
    with empty_server() as db:
        assert db.scalar(select(func.count(m.StaffUser.id))) == 1


def test_setup_is_closed_when_staff_exist(client, staff_token):
    assert client.get("/api/staff/setup").json() == {"needed": False}
    assert client.post("/api/staff/setup", json=GOOD).status_code == 409


@pytest.mark.parametrize("password,count", [("", 0), ("From-the-environment-1", 1)])
def test_bootstrap_account_needs_a_password(tmp_path, password, count):
    env = {k: v for k, v in os.environ.items() if not k.startswith("OPENMFA_")}
    env |= {"OPENMFA_DATABASE_URL": f"sqlite:///{tmp_path}/b.db", "OPENMFA_ADMIN_PASSWORD": password}
    out = subprocess.run([sys.executable, "-c", "from app.main import bootstrap; bootstrap()\nfrom app.db import SessionLocal; from app import models as m\n"
                          "with SessionLocal() as db: print('staff:', db.query(m.StaffUser).count())"],
                         cwd=Path(__file__).parent.parent, env=env, capture_output=True, text=True, timeout=60)
    assert f"staff: {count}" in out.stdout, out.stderr


# ---------------- HTTP gateway ----------------

@pytest.fixture
def gateway():
    got, status = [], [200]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            got.append((self.headers.get("Authorization"), json.loads(body)))
            self.send_response(status[0])
            if status[0] == 302:
                self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with SessionLocal() as db:
        row = db.get(m.Setting, "sms")
        before = dict(row.value) if row else None
        settings_store.put(db, "sms", {"provider": "webhook", "webhook_url": f"http://127.0.0.1:{srv.server_port}/send", "webhook_token": "tok"})
        db.commit()
    yield got, status
    srv.shutdown()
    srv.server_close()
    with SessionLocal() as db:
        row = db.get(m.Setting, "sms")
        if before is None:
            db.delete(row)
        else:
            row.value = before
        db.commit()


def test_gateway_gets_messages_and_calls(client, gateway):
    got, _ = gateway
    with SessionLocal() as db:
        providers.send_sms(db, "+15550001111", "123456")
        providers.send_voice(db, "+15550001111", "987654")
    assert [g[0] for g in got] == ["Bearer tok"] * 2
    sms, voice = got[0][1], got[1][1]
    assert (sms["type"], sms["to"], sms["code"]) == ("sms", "+15550001111", "123456") and "123456" in sms["message"]
    assert (voice["type"], voice["code"]) == ("voice", "987654") and "9, 8, 7" in voice["message"]


@pytest.mark.parametrize("code", [302, 401, 500])
def test_gateway_refusals_are_delivery_errors(client, gateway, code):
    gateway[1][0] = code
    with SessionLocal() as db, pytest.raises(providers.DeliveryError, match=str(code)):
        providers.send_sms(db, "+15550001111", "123456")


@pytest.mark.parametrize("url", ["", "ftp://x/y", "http://127.0.0.1:1/x", "http://[bad"])
def test_gateway_address_problems_are_delivery_errors(client, gateway, url):
    with SessionLocal() as db:
        settings_store.put(db, "sms", {"webhook_url": url})
        db.commit()
        with pytest.raises(providers.DeliveryError):
            providers.send_sms(db, "+15550001111", "123456")


def test_gateway_token_is_encrypted_and_never_shown(client, staff_token, gateway):
    assert client.get("/api/admin/settings", headers=staff_token).json()["sms"]["webhook_token"] == "********"
    with SessionLocal() as db:
        assert "tok" != db.get(m.Setting, "sms").value["webhook_token"]


# ---------------- what FreeRADIUS sends ----------------

NOISE = bytes(range(1, 32)) + bytes(range(127, 256)) + b'"\\'  # a binary attribute such as Message-Authenticator


def rlm_rest(values: dict[str, bytes], signed_char: bool) -> bytes:
    """A request body written the way FreeRADIUS 3.2 writes it. signed_char: Intel/AMD. Otherwise ARM."""
    def enc(raw: bytes) -> bytes:
        out = b""
        for b in raw:
            if b in b'"\\':
                out += b"\\" + bytes([b])
            elif b < 0x20 or (b >= 0x80 and signed_char):
                out += b"\\u%04X" % b
            else:
                out += bytes([b])
        return out
    return b"{" + b",".join(b'"%s":{"type":"string","value":["%s"]}' % (k.encode(), enc(v)) for k, v in values.items()) + b"}"


@pytest.mark.parametrize("signed_char", [True, False], ids=["intel", "arm"])
@pytest.mark.parametrize("password", ["Plain-Pass-1", "P\u00e4ssw\u00f6rt-\u20ac\U0001f600", '\\u00C3\\"\\'])
def test_radius_reads_every_byte_freeradius_sends(client, make_user, password, signed_char):
    _, name = make_user(password=password)
    def answer(pw: str) -> dict:
        body = rlm_rest({"User-Name": name.encode(), "User-Password": pw.encode(), "Message-Authenticator": NOISE, "Tmp-String-9": b"radius-test-key"}, signed_char)
        r = client.post("/api/radius/authenticate", content=body, headers={"User-Agent": "FreeRADIUS 3.2.8", "Content-Type": "application/json"})
        assert r.status_code == 200, r.text
        return r.json()
    # the user has no sign-in method, so the answer tells whether the password was understood
    assert "No sign-in method" in answer(password)["reply:Reply-Message"]
    assert answer(password + "x")["reply:Reply-Message"] == "Authentication failed"


def test_radius_other_clients_send_ordinary_json(client, make_user):
    _, name = make_user(password="P\u00e4ss-\u00c3\u00a4-1")
    r = client.post("/api/radius/authenticate", json={"username": name, "password": "P\u00e4ss-\u00c3\u00a4-1", "api_key": "radius-test-key"})
    assert "No sign-in method" in r.json()["reply:Reply-Message"]


@pytest.mark.parametrize("body", [b"", b"[]", b"{", b'"x"'])
def test_radius_refuses_a_body_that_is_not_an_object(client, body):
    ua = {"User-Agent": "FreeRADIUS 3.2.8"}
    assert client.post("/api/radius/authenticate", content=body, headers=ua).status_code == 401
    assert client.post("/api/radius/authenticate", content=body, headers=ua | {"X-API-Key": "radius-test-key"}).status_code == 400


# ---------------- directory groups ----------------

BASE = "dc=map,dc=test"
STAFF_DN, VPN_DN = f"CN=Staff,OU=Groups,{BASE}", f"CN=VPN Users,OU=Groups,{BASE}"


@pytest.fixture
def mapped():
    uid = f"map{int(time.time() * 1000) % 10_000_000}"
    dn = f"cn={uid},{BASE}"
    entry = {"objectClass": ["user"], "sAMAccountName": [uid], "mail": [f"{uid}@map.test"], "displayName": [uid], "memberOf": [VPN_DN]}
    fake = FakeLdap({dn: entry}, {dn: "Dir-Pass-1", f"cn=svc,{BASE}": "svc"})
    port = fake.start()
    with SessionLocal() as db:
        d = m.Directory(name=f"dir-{uid}", kind="ad", url=f"ldap://127.0.0.1:{port}", bind_dn=f"cn=svc,{BASE}", bind_password_enc=encrypt("svc"),
                        base_dn=BASE, sync_filter="(objectClass=user)", user_filter="(sAMAccountName={username})", priority=1)
        # written differently from the directory's own spelling on purpose
        vpn = m.Group(name=f"vpn-{uid}", ldap_group_dn=VPN_DN.lower().replace(",", ", "))
        staff = m.Group(name=f"staff-{uid}", ldap_group_dn=STAFF_DN)
        manual = m.Group(name=f"manual-{uid}")
        db.add_all([d, vpn, staff, manual])
        db.commit()
        ids = {"dir": d.id, "vpn": vpn.id, "staff": staff.id, "manual": manual.id}
    yield uid, entry, ids
    fake.stop()
    with SessionLocal() as db:
        for u in db.scalars(select(m.User).where(m.User.directory_id == ids["dir"])).all():
            db.delete(u)
        db.flush()
        for g in (ids["vpn"], ids["staff"], ids["manual"]):
            db.delete(db.get(m.Group, g))
        db.delete(db.get(m.Directory, ids["dir"]))
        db.commit()


def sign_in(uid: str) -> int | None:
    with SessionLocal() as db:
        u, ok = authflow.check_first_factor(db, uid, "Dir-Pass-1")
        assert ok
        assert (u.group.id if u.group else None) == u.group_id  # the policy lookup uses u.group
        db.commit()
        return u.group_id


def test_sign_in_follows_the_directory_group(client, mapped):
    uid, entry, ids = mapped
    assert sign_in(uid) == ids["vpn"]  # also when the account is created by this sign-in
    entry["memberOf"] = [STAFF_DN]
    assert sign_in(uid) == ids["staff"]
    entry["memberOf"] = []
    assert sign_in(uid) is None
    with SessionLocal() as db:
        details = db.scalars(select(m.AuditEvent.detail).where(m.AuditEvent.username == uid, m.AuditEvent.action == "user_group_mapped")).all()
    assert len(details) == 3


def test_sync_follows_the_directory_group(client, mapped):
    uid, entry, ids = mapped
    for member_of, want in (([VPN_DN], ids["vpn"]), ([], None)):
        entry["memberOf"] = member_of
        with SessionLocal() as db:
            assert directory.sync(db, db.get(m.Directory, ids["dir"]))["ok"]
            db.commit()
            assert db.scalar(select(m.User.group_id).where(m.User.username == uid)) == want


def test_a_group_assigned_by_hand_stays(client, mapped):
    uid, entry, ids = mapped
    entry["memberOf"] = []
    sign_in(uid)
    with SessionLocal() as db:
        db.scalar(select(m.User).where(m.User.username == uid)).group_id = ids["manual"]
        db.commit()
    assert sign_in(uid) == ids["manual"]
    entry["memberOf"] = [VPN_DN]
    assert sign_in(uid) == ids["vpn"]


def test_wrong_password_does_not_change_the_group(client, mapped):
    uid, entry, ids = mapped
    sign_in(uid)
    entry["memberOf"] = []
    with SessionLocal() as db:
        _, ok = authflow.check_first_factor(db, uid, "wrong")
        db.commit()
        assert not ok
        assert db.scalar(select(m.User.group_id).where(m.User.username == uid)) == ids["vpn"]
