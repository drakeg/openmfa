import os
import sys
import tempfile
import time
from pathlib import Path

_tmp = tempfile.mkdtemp()
# CI also runs the sign-in tests on PostgreSQL (an empty database), which is what Docker Compose uses
os.environ["OPENMFA_DATABASE_URL"] = os.environ.get("OPENMFA_TEST_DATABASE_URL") or f"sqlite:///{_tmp}/test.db"
os.environ["OPENMFA_SECRET_KEY"] = "test-secret-key-for-unit-tests-only-1234"
os.environ["OPENMFA_RADIUS_API_KEY"] = "radius-test-key"
os.environ["OPENMFA_ADMIN_PASSWORD"] = "Bootstrap!Pass123"
os.environ["OPENMFA_TRUSTED_PROXIES"] = "*"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pyotp  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import inspect, update  # noqa: E402

from app import models as m  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.security import hash_password  # noqa: E402

RADIUS = {"X-API-Key": "radius-test-key"}


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def staff_token(client):
    r = client.post("/api/staff/login", json={"username": "admin", "password": "Bootstrap!Pass123"})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["enroll_required"]
    code = pyotp.TOTP(data["secret"]).now()
    r = client.post("/api/staff/login/verify", json={"ticket": data["ticket"], "code": code})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


@pytest.fixture(scope="module", autouse=True)
def _disable_leftover_directories():
    """Directories a test module leaves enabled would be contacted (and time out) on every unknown sign-in in later modules."""
    yield
    with SessionLocal() as db:
        if inspect(db.get_bind()).has_table("directories"):
            db.execute(update(m.Directory).values(enabled=False))
            db.commit()


_n = [0]


@pytest.fixture
def make_user():
    def _make(password="Passw0rd!", **kw):
        _n[0] += 1
        with SessionLocal() as db:
            u = m.User(username=kw.pop("username", f"user{_n[0]}_{int(time.time()*1000)%100000}"), password_hash=hash_password(password),
                       email="u@example.com", phone="+15550001111", **kw)
            db.add(u)
            db.commit()
            return u.id, u.username
    return _make


def portal_login(client, username, password="Passw0rd!"):
    r = client.post("/api/portal/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def enroll_totp(client, username, password="Passw0rd!"):
    """Log in (no creds -> enroll session), add TOTP. Returns (headers, pyotp.TOTP)."""
    data = portal_login(client, username, password)
    assert not data["mfa_required"]
    h = {"Authorization": f"Bearer {data['token']}"}
    r = client.post("/api/portal/credentials", json={"type": "totp", "name": "Phone"}, headers=h)
    assert r.status_code == 200, r.text
    res = r.json()
    totp = pyotp.TOTP(res["secret"])
    r = client.post(f"/api/portal/credentials/{res['credential']['id']}/confirm", json={"code": totp.now()}, headers=h)
    assert r.status_code == 200, r.text
    return h, totp, res["credential"]["id"]
