"""OIDC back-channel logout: sid, logout tokens, session-ending paths, outbox delivery and retries."""
import threading
import time
from datetime import timedelta
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
import test_saml_slo as slo
from sqlalchemy import delete, select
from test_sprint4 import REDIRECT, _authorize, _full_token, _pkce

from app import models as m
from app.db import SessionLocal
from app.services import backchannel as bc
from app.services import oidc as oidc_svc
from app.services import scheduler

URI = "https://rp.example.com/backchannel-logout"
_REAL_KICK = bc.kick
_n = [0]


class Fake:
    def __init__(self):
        self.calls: list[tuple[str, str]] = []
        self.kicks = 0
        self.result: tuple[bool, bool, str] = (True, False, "")
        self.exc: Exception | None = None
        self.delay = 0.0

    def send(self, uri, token):
        if self.delay:
            time.sleep(self.delay)
        self.calls.append((uri, token))
        if self.exc:
            raise self.exc
        return self.result

    def kick(self):
        self.kicks += 1


@pytest.fixture(autouse=True)
def fake(monkeypatch):
    f = Fake()
    monkeypatch.setattr(bc, "_send", f.send)
    monkeypatch.setattr(bc, "kick", f.kick)
    with SessionLocal() as db:  # start every test with an empty outbox
        db.execute(delete(m.OidcLogoutDelivery))
        db.commit()
    return f


def _bapp(client, staff_token, uri=URI, **kw):
    _n[0] += 1
    body = {"name": f"BCL{_n[0]}", "redirect_uris": [REDIRECT], "backchannel_logout_uri": uri, **kw}
    r = client.post("/api/admin/sso/apps", json=body, headers=staff_token)
    assert r.status_code == 200, r.text
    return r.json()


def _login(client, app, h, scope="openid profile offline_access"):
    verifier, challenge = _pkce()
    loc = _authorize(client, app, challenge, scope=scope)
    req = parse_qs(urlparse(loc).query)["req"][0]
    r = client.post("/api/oidc/authorize/complete", json={"req": req}, headers=h)
    assert r.status_code == 200, r.text
    code = parse_qs(urlparse(r.json()["redirect"]).query)["code"][0]
    t = client.post("/api/oidc/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                             "code_verifier": verifier}, auth=(app["client_id"], app["client_secret"]))
    assert t.status_code == 200, t.text
    return t.json()


def _claims(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def _portal_sid(h) -> str:
    return _claims(h["Authorization"].split()[1])["sid"]


def _rows(app) -> list[m.OidcLogoutDelivery]:
    with SessionLocal() as db:
        return list(db.scalars(select(m.OidcLogoutDelivery).where(m.OidcLogoutDelivery.client_id == app["client_id"])
                               .order_by(m.OidcLogoutDelivery.id)))


def _refresh(client, app, rt):
    return client.post("/api/oidc/token", data={"grant_type": "refresh_token", "refresh_token": rt},
                       auth=(app["client_id"], app["client_secret"]))


def _deliver(now=None) -> dict:
    with SessionLocal() as db:
        return bc.deliver_due(db, now)


def _logout(client, tok, **extra):
    return client.get("/api/oidc/logout", params={"id_token_hint": tok["id_token"], **extra}, follow_redirects=False)


def test_discovery_flags(client):
    d = client.get("/.well-known/openid-configuration").json()
    assert d["backchannel_logout_supported"] is True and d["backchannel_logout_session_supported"] is True
    assert "sid" in d["claims_supported"]


def test_sid_in_id_token_for_code_and_refresh(client, staff_token, make_user):
    app = _bapp(client, staff_token, allow_refresh=True)
    _, h = _full_token(client, make_user)
    tok = _login(client, app, h)
    sid = _portal_sid(h)
    assert _claims(tok["id_token"])["sid"] == sid
    r = _refresh(client, app, tok["refresh_token"])
    assert r.status_code == 200, r.text
    assert _claims(r.json()["id_token"])["sid"] == sid


def test_logout_token_claims_and_signature(client, staff_token, make_user, fake):
    app = _bapp(client, staff_token)
    _, h = _full_token(client, make_user)
    tok = _login(client, app, h)
    assert client.post("/api/saml/logout", headers=h).status_code == 200
    assert fake.calls == []  # nothing is sent inside the request
    assert _deliver()["delivered"] == 1
    uri, token = fake.calls[-1]
    assert uri == URI
    jwk = jwt.PyJWKSet.from_dict(client.get("/api/oidc/jwks").json()).keys[0]
    hdr = jwt.get_unverified_header(token)
    assert hdr["typ"] == "logout+jwt" and hdr["alg"] == "RS256" and hdr["kid"] == jwk.key_id
    c = jwt.decode(token, jwk.key, algorithms=["RS256"], audience=app["client_id"], issuer=oidc_svc.issuer())
    assert c["exp"] - c["iat"] == 120 and c["jti"]
    assert c["events"] == {bc.EVENT: {}}
    assert c["sub"] == _claims(tok["id_token"])["sub"] and c["sid"] == _portal_sid(h)
    assert "nonce" not in c
    with SessionLocal() as db:  # every token minted is unique
        assert _claims(bc.logout_token(db, app["client_id"], c["sub"], c["sid"]))["jti"] != c["jti"]


def test_rp_logout_notifies_other_apps_not_initiator(client, staff_token, make_user, fake):
    a, b = _bapp(client, staff_token), _bapp(client, staff_token)
    _, h = _full_token(client, make_user)
    ta, _tb = _login(client, a, h), _login(client, b, h)
    r = _logout(client, ta)
    assert r.status_code == 302
    assert _rows(a) == [] and len(_rows(b)) == 1
    assert _rows(b)[0].reason == "rp_logout" and _rows(b)[0].sid == _portal_sid(h)
    assert fake.calls == [] and fake.kicks >= 1


def test_rp_logout_blocks_sid_reuse(client, staff_token, make_user):
    a = _bapp(client, staff_token)
    _, h = _full_token(client, make_user)
    ta = _login(client, a, h)
    assert _logout(client, ta).status_code == 302
    verifier, challenge = _pkce()
    req = parse_qs(urlparse(_authorize(client, a, challenge)).query)["req"][0]
    r = client.post("/api/oidc/authorize/complete", json={"req": req}, headers=h)
    assert r.status_code == 401 and r.json()["detail"] == "You signed out. Please sign in again."


def test_legacy_hint_without_sid(client, staff_token, make_user):
    a, b = _bapp(client, staff_token), _bapp(client, staff_token)
    _, h = _full_token(client, make_user)
    ta, _ = _login(client, a, h), _login(client, b, h)
    claims = _claims(ta["id_token"])
    claims.pop("sid")
    with SessionLocal() as db:
        hint = oidc_svc.sign(db, claims)
        db.commit()
    r = client.get("/api/oidc/logout", params={"id_token_hint": hint}, follow_redirects=False)
    assert r.status_code == 302
    assert _rows(b) == []  # without a sid only the initiating app's own sessions end
    with SessionLocal() as db:
        s = db.scalar(select(m.OidcSession).where(m.OidcSession.client_id == a["client_id"]))
        assert s.ended_at is not None and s.end_reason == "rp_logout"


def test_revoke_endpoint_no_notice(client, staff_token, make_user):
    app = _bapp(client, staff_token, allow_refresh=True)
    _, h = _full_token(client, make_user)
    tok = _login(client, app, h)
    r = client.post("/api/oidc/revoke", data={"token": tok["refresh_token"]}, auth=(app["client_id"], app["client_secret"]))
    assert r.status_code == 200
    assert _rows(app) == []
    assert _refresh(client, app, tok["refresh_token"]).status_code == 400


def test_refresh_reuse_notifies(client, staff_token, make_user):
    app = _bapp(client, staff_token, allow_refresh=True)
    _, h = _full_token(client, make_user)
    tok = _login(client, app, h)
    rt2 = _refresh(client, app, tok["refresh_token"]).json()["refresh_token"]
    assert _refresh(client, app, tok["refresh_token"]).status_code == 400
    rows = _rows(app)
    assert len(rows) == 1 and rows[0].reason == "refresh_reuse" and rows[0].sid == _portal_sid(h)
    assert _refresh(client, app, rt2).status_code == 400


def test_disabled_user_refresh_notifies(client, staff_token, make_user):
    app = _bapp(client, staff_token, allow_refresh=True)
    _, h = _full_token(client, make_user)
    tok = _login(client, app, h)
    uid = int(_claims(tok["id_token"])["sub"])
    with SessionLocal() as db:
        db.get(m.User, uid).status = "disabled"
        db.commit()
    assert _refresh(client, app, tok["refresh_token"]).status_code == 400
    rows = _rows(app)
    assert len(rows) == 1 and rows[0].reason == "access_removed"


def test_portal_disconnect_notifies(client, staff_token, make_user):
    a, b = _bapp(client, staff_token, allow_refresh=True), _bapp(client, staff_token, allow_refresh=True)
    _, h = _full_token(client, make_user)
    _login(client, a, h)
    _login(client, b, h)
    assert client.delete(f"/api/portal/apps/{a['client_id']}", headers=h).status_code == 200
    assert [r.reason for r in _rows(a)] == ["disconnect"] and _rows(b) == []
    names = [x["client_id"] for x in client.get("/api/portal/apps", headers=h).json()["apps"] if x["signed_in"]]
    assert names == [b["client_id"]]


def test_portal_sign_out_all_includes_oidc(client, staff_token, make_user):
    a, b = _bapp(client, staff_token), _bapp(client, staff_token)
    _, h = _full_token(client, make_user)
    _login(client, a, h)
    _login(client, b, h)
    apps = client.get("/api/portal/apps", headers=h).json()["apps"]
    assert {x["client_id"] for x in apps if x["signed_in"] and not x["keeps_signed_in"]} == {a["client_id"], b["client_id"]}
    r = client.post("/api/saml/logout", headers=h)
    assert r.status_code == 200 and r.json()["next"].startswith("/signed-out")
    assert len(_rows(a)) == 1 and len(_rows(b)) == 1
    assert not any(x["signed_in"] for x in client.get("/api/portal/apps", headers=h).json()["apps"])


def test_saml_slo_ends_oidc_sessions(client, staff_token, make_user):
    oapp = _bapp(client, staff_token)
    sapp = slo._app(client, staff_token)
    _, h = _full_token(client, make_user)
    _login(client, oapp, h)
    name_id, index = slo._signin(client, sapp, h)
    slo._idp_cert_cache[:] = [slo._idp_cert(client)]
    qs = slo._sign_redirect("SAMLRequest", slo._logout_request(sapp["entity_id"], name_id, [index], rid=f"_bcl-{_n[0]}"), slo.SP_KEY)
    assert client.get("/api/saml/slo?" + qs, follow_redirects=False).status_code == 302
    rows = _rows(oapp)
    assert len(rows) == 1 and rows[0].reason == "saml_slo"


def test_mfa_reset_notifies(client, staff_token, make_user):
    app = _bapp(client, staff_token)
    _, h = _full_token(client, make_user)
    tok = _login(client, app, h)
    uid = int(_claims(tok["id_token"])["sub"])
    assert client.post("/api/helpdesk/users/reset-mfa", json={"ids": [uid]}, headers=staff_token).json() == {"count": 1}
    rows = _rows(app)
    assert len(rows) == 1 and rows[0].reason == "mfa_reset"


def test_admin_disable_and_delete_user_notifies(client, staff_token, make_user):
    app = _bapp(client, staff_token)
    _, h1 = _full_token(client, make_user)
    _, h2 = _full_token(client, make_user)
    u1 = int(_claims(_login(client, app, h1)["id_token"])["sub"])
    u2 = int(_claims(_login(client, app, h2)["id_token"])["sub"])
    assert client.patch(f"/api/admin/users/{u1}", json={"status": "disabled"}, headers=staff_token).status_code == 200
    assert client.patch(f"/api/admin/users/{u1}", json={"status": "disabled"}, headers=staff_token).status_code == 200  # no second notice
    assert [(r.sub, r.reason) for r in _rows(app)] == [(str(u1), "user_disabled")]
    assert client.delete(f"/api/admin/users/{u2}", headers=staff_token).status_code == 200
    assert [(r.sub, r.reason) for r in _rows(app)][1:] == [(str(u2), "user_deleted")]
    assert _rows(app)[1].username  # snapshot survives the deletion


def test_directory_sync_disable_notifies(client, staff_token, make_user, monkeypatch):
    from app.services import directory

    app = _bapp(client, staff_token)
    _, h = _full_token(client, make_user)
    uid = int(_claims(_login(client, app, h)["id_token"])["sub"])
    _n[0] += 1
    with SessionLocal() as db:
        d = m.Directory(name=f"syncdir{_n[0]}-{time.time()}", kind="ad", url="ldaps://dc.example.test", base_dn="dc=example,dc=test")
        db.add(d)
        db.flush()
        u = db.get(m.User, uid)
        u.source, u.directory_id = "directory", d.id
        uname = u.username
        db.commit()
        did = d.id

    uac = ["512"]

    class Conn:
        class extend:  # noqa: N801
            class standard:  # noqa: N801
                @staticmethod
                def paged_search(*a, **k):
                    yield {"type": "searchResEntry", "attributes": {"sAMAccountName": uname, "userAccountControl": uac[0]}}

        def unbind(self):
            pass

    monkeypatch.setattr(directory, "_bind", lambda d, *a, **k: Conn())

    def run():
        with SessionLocal() as db:
            assert directory.sync(db, db.get(m.Directory, did))["ok"] is True
            db.commit()

    run()  # still enabled: no notice
    assert _rows(app) == []
    uac[0] = "514"  # ACCOUNTDISABLE
    run()
    run()  # already disabled: no second notice
    assert [(r.sub, r.reason) for r in _rows(app)] == [(str(uid), "user_disabled")]
    with SessionLocal() as db:
        assert db.get(m.User, uid).status == "disabled"
    uac[0] = "512"  # re-enabled by the directory: no notice, status follows
    run()
    with SessionLocal() as db:
        assert db.get(m.User, uid).status == "active"
    assert len(_rows(app)) == 1
    uac[0] = "514"  # disabled again: a fresh session would be ended again (none left here, so still one row)
    run()
    with SessionLocal() as db:
        assert db.get(m.User, uid).status == "disabled"
    assert len(_rows(app)) == 1


def _put(client, staff_token, app, **kw):
    body = {"name": app["name"], "redirect_uris": [REDIRECT], "backchannel_logout_uri": URI, **kw}
    return client.put(f"/api/admin/sso/apps/{app['id']}", json=body, headers=staff_token)


def test_admin_disable_and_delete_app_notifies(client, staff_token, make_user):
    app = _bapp(client, staff_token)
    _, h1 = _full_token(client, make_user)
    _, h2 = _full_token(client, make_user)
    _login(client, app, h1)
    _login(client, app, h2)
    assert _put(client, staff_token, app, enabled=False).status_code == 200
    assert sorted(r.reason for r in _rows(app)) == ["app_disabled", "app_disabled"]
    app2 = _bapp(client, staff_token)
    _login(client, app2, h1)
    assert client.delete(f"/api/admin/sso/apps/{app2['id']}", headers=staff_token).status_code == 200
    rows = _rows(app2)
    assert [r.reason for r in rows] == ["app_deleted"] and rows[0].uri == URI


def test_session_required_without_sid_skipped(client, staff_token, make_user):
    strict = _bapp(client, staff_token, backchannel_logout_session_required=True)
    lax = _bapp(client, staff_token)
    uid, _ = make_user()
    with SessionLocal() as db:
        for app in (strict, lax):  # refresh tokens created before back-channel logout existed (no sid)
            db.add(m.OidcRefreshToken(token_hash=f"legacy-{app['client_id']}", family=f"f-{app['client_id']}", client_id=app["client_id"],
                                      user_id=uid, expires_at=m.utcnow() + timedelta(days=1)))
        db.commit()
        assert bc.end_sessions(db, user_id=uid, reason="mfa_reset") == 1
        db.commit()
        skipped = [e.detail for e in db.scalars(select(m.AuditEvent).where(m.AuditEvent.action == "sso_backchannel_logout",
                                                                              m.AuditEvent.client == strict["name"]))]
    assert _rows(strict) == [] and skipped and skipped[0].startswith("skipped:")
    assert [r.sid for r in _rows(lax)] == [""]
    with SessionLocal() as db:
        assert "sid" not in _claims(bc.logout_token(db, lax["client_id"], str(uid), ""))


def test_no_uri_no_notice(client, staff_token, make_user):
    app = _bapp(client, staff_token, uri="")
    _, h = _full_token(client, make_user)
    _login(client, app, h)
    assert client.post("/api/saml/logout", headers=h).status_code == 200
    assert _rows(app) == []
    assert not any(x["signed_in"] for x in client.get("/api/portal/apps", headers=h).json()["apps"])


def test_dedupe_pending():
    with SessionLocal() as db:
        c = m.OidcClient(name="Dedupe", client_id=f"dd-{time.time_ns()}", redirect_uris=[REDIRECT], backchannel_logout_uri=URI)
        db.add(c)
        db.flush()
        assert bc.enqueue(db, c, "5", "s1", "u", "x") is True
        assert bc.enqueue(db, c, "5", "s1", "u", "x") is False
        assert bc.enqueue(db, c, "5", "s2", "u", "x") is True
        db.commit()


def _enqueue_one(client, staff_token, **kw):
    app = _bapp(client, staff_token, **kw)
    with SessionLocal() as db:
        c = db.scalar(select(m.OidcClient).where(m.OidcClient.client_id == app["client_id"]))
        bc.enqueue(db, c, "42", "sid-1", "someone", "portal_logout")
        db.commit()
    return app


def _audit(app) -> list[m.AuditEvent]:
    with SessionLocal() as db:
        return list(db.scalars(select(m.AuditEvent).where(m.AuditEvent.action == "sso_backchannel_logout", m.AuditEvent.client == app["name"])))


def test_delivery_success_audit(client, staff_token, fake):
    app = _enqueue_one(client, staff_token)
    assert _deliver() == {"delivered": 1, "retry": 0, "failed": 0}
    row = _rows(app)[0]
    assert row.status == "delivered" and row.attempts == 1 and row.finished_at is not None
    ev = _audit(app)
    assert len(ev) == 1 and ev[0].result == "success" and ev[0].username == "someone" and ev[0].actor_type == "system"
    assert _deliver() == {"delivered": 0, "retry": 0, "failed": 0}  # finished rows are not sent again


def test_delivery_retry_backoff_then_fail(client, staff_token, fake):
    app = _enqueue_one(client, staff_token)
    fake.result = (False, True, "HTTP 503")
    t = m.utcnow() + timedelta(seconds=1)
    assert _deliver(t)["retry"] == 1
    assert _rows(app)[0].next_attempt_at == t + timedelta(seconds=30)
    assert _deliver(t + timedelta(seconds=29)) == {"delivered": 0, "retry": 0, "failed": 0}  # not due yet
    for i in range(1, 4):
        t = t + timedelta(seconds=bc.BACKOFF[i - 1])
        assert _deliver(t)["retry"] == 1
        assert _rows(app)[0].next_attempt_at == t + timedelta(seconds=bc.BACKOFF[i])
    t = t + timedelta(seconds=bc.BACKOFF[3])
    assert _deliver(t)["failed"] == 1
    row = _rows(app)[0]
    assert row.status == "failed" and row.attempts == bc.MAX_ATTEMPTS and row.last_error == "HTTP 503"
    ev = _audit(app)
    assert len(ev) == 1 and ev[0].result == "failure" and "not delivered after 5 attempt(s)" in ev[0].detail
    assert len(fake.calls) == 5


@pytest.mark.parametrize("err", ["HTTP 400", "HTTP 302 (redirects are not followed)"])
def test_delivery_4xx_and_3xx_permanent(client, staff_token, fake, err):
    app = _enqueue_one(client, staff_token)
    fake.result = (False, False, err)
    assert _deliver(m.utcnow() + timedelta(seconds=1))["failed"] == 1
    row = _rows(app)[0]
    assert row.status == "failed" and row.attempts == 1 and row.last_error == err


def test_send_exception_is_retryable(client, staff_token, fake):
    app = _enqueue_one(client, staff_token)
    fake.exc = RuntimeError("boom")
    assert _deliver(m.utcnow() + timedelta(seconds=1)) == {"delivered": 0, "retry": 1, "failed": 0}
    row = _rows(app)[0]
    assert row.status == "pending" and row.last_error == "error: RuntimeError"


def test_logout_not_blocked_by_slow_rp(client, staff_token, make_user, fake):
    a, b = _bapp(client, staff_token), _bapp(client, staff_token)
    _, h = _full_token(client, make_user)
    ta = _login(client, a, h)
    _login(client, b, h)
    fake.delay = 3.0
    start = time.monotonic()
    r = _logout(client, ta, client_id=a["client_id"])
    assert r.status_code == 302 and r.headers["location"].startswith("/signed-out")
    assert time.monotonic() - start < 2.0
    assert fake.calls == []  # delivery happens later, outside the request


def test_kick_runs_in_thread(client, staff_token, make_user, fake, monkeypatch):
    monkeypatch.setattr(bc, "kick", _REAL_KICK)
    app = _bapp(client, staff_token)
    _, h = _full_token(client, make_user)
    _login(client, app, h)
    assert client.post("/api/saml/logout", headers=h).status_code == 200  # the commit starts the delivery thread
    for t in threading.enumerate():
        if t.name == "openmfa-backchannel":
            t.join(10)
    assert [r.status for r in _rows(app)] == ["delivered"]
    assert len(fake.calls) >= 1


def test_after_rollback_clears_flag(fake):
    with SessionLocal() as db:
        db.execute(select(1))
        db.info["backchannel_kick"] = True
        db.rollback()
        assert "backchannel_kick" not in db.info
        db.info["backchannel_kick"] = True
        db.execute(select(1))
        db.commit()
    assert fake.kicks == 1


def test_cleanup_new_tables(make_user):
    uid, _ = make_user()
    old = m.utcnow() - timedelta(days=10)
    with SessionLocal() as db:
        db.add_all([
            m.OidcLogoutDelivery(client_id="cl-old", uri=URI, sub="1", status="delivered", finished_at=old),
            m.OidcLogoutDelivery(client_id="cl-fresh", uri=URI, sub="1", status="delivered", finished_at=m.utcnow()),
            m.OidcLogoutDelivery(client_id="cl-pending", uri=URI, sub="1", status="pending", created_at=old),
            m.OidcSession(sid="old-sid", client_id="cl", user_id=uid, expires_at=old),
            m.OidcSession(sid="new-sid", client_id="cl", user_id=uid, expires_at=m.utcnow() + timedelta(days=1)),
        ])
        db.commit()
        res = scheduler.cleanup(db)
        db.commit()
        assert res["oidc_logout_deliveries"] >= 1 and res["oidc_sessions"] >= 1
        left = {r.client_id for r in db.scalars(select(m.OidcLogoutDelivery))}
        assert "cl-old" not in left and {"cl-fresh", "cl-pending"} <= left
        sids = {r.sid for r in db.scalars(select(m.OidcSession))}
        assert "old-sid" not in sids and "new-sid" in sids


def test_connected_apps_shows_session_only_apps(client, staff_token, make_user):
    app = _bapp(client, staff_token)
    _, h = _full_token(client, make_user)
    _login(client, app, h, scope="openid profile")
    item = next(x for x in client.get("/api/portal/apps", headers=h).json()["apps"] if x["client_id"] == app["client_id"])
    assert item["signed_in"] is True and item["keeps_signed_in"] is False


def test_admin_oidc_fields_round_trip(client, staff_token):
    app = _bapp(client, staff_token, backchannel_logout_session_required=True)
    assert app["backchannel_logout_uri"] == URI and app["backchannel_logout_session_required"] is True
    r = _put(client, staff_token, app, backchannel_logout_uri="")
    assert r.status_code == 200 and r.json()["backchannel_logout_uri"] == ""
