from urllib.parse import parse_qs, urlparse

from test_sprint4 import REDIRECT, _app, _authorize, _full_token, _pkce

LOGOUT = "https://app.example.com/bye"


def _code(client, app, make_user, scope="openid profile offline_access", consent=None):
    verifier, challenge = _pkce()
    loc = _authorize(client, app, challenge, scope=scope)
    req = parse_qs(urlparse(loc).query)["req"][0]
    username, h = _full_token(client, make_user)
    r = client.post("/api/oidc/authorize/complete", json={"req": req, **(consent or {})}, headers=h)
    assert r.status_code == 200, r.text
    return username, h, req, r.json(), verifier


def _exchange(client, app, out, verifier):
    code = parse_qs(urlparse(out["redirect"]).query)["code"][0]
    r = client.post("/api/oidc/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                             "code_verifier": verifier}, auth=(app["client_id"], app["client_secret"]))
    assert r.status_code == 200, r.text
    return r.json()


def _refresh(client, app, rt):
    return client.post("/api/oidc/token", data={"grant_type": "refresh_token", "refresh_token": rt},
                       auth=(app["client_id"], app["client_secret"]))


def test_discovery_advertises_refresh_and_logout(client):
    d = client.get("/.well-known/openid-configuration").json()
    assert "refresh_token" in d["grant_types_supported"] and d["end_session_endpoint"].endswith("/api/oidc/logout")
    assert "offline_access" in d["scopes_supported"]


def test_no_refresh_unless_enabled(client, staff_token, make_user):
    app = _app(client, staff_token)
    _, _, _, out, v = _code(client, app, make_user)
    tok = _exchange(client, app, out, v)
    assert "refresh_token" not in tok and "offline_access" not in tok["scope"]


def test_refresh_rotation_and_reuse_detection(client, staff_token, make_user):
    app = _app(client, staff_token, allow_refresh=True)
    _, _, _, out, v = _code(client, app, make_user)
    rt1 = _exchange(client, app, out, v)["refresh_token"]
    r = _refresh(client, app, rt1)
    assert r.status_code == 200, r.text
    rt2 = r.json()["refresh_token"]
    assert rt2 != rt1 and r.json()["id_token"]
    # reuse of rt1 revokes the whole family, including rt2
    assert _refresh(client, app, rt1).status_code == 400
    assert _refresh(client, app, rt2).status_code == 400


def test_refresh_cannot_widen_scope_and_wrong_client(client, staff_token, make_user):
    app = _app(client, staff_token, allow_refresh=True)
    other = _app(client, staff_token, allow_refresh=True)
    _, _, _, out, v = _code(client, app, make_user)
    rt = _exchange(client, app, out, v)["refresh_token"]
    assert _refresh(client, other, rt).status_code == 400
    r = client.post("/api/oidc/token", data={"grant_type": "refresh_token", "refresh_token": rt, "scope": "openid email"},
                    auth=(app["client_id"], app["client_secret"]))
    assert r.json()["error"] == "invalid_scope"


def test_revoke_and_portal_disconnect(client, staff_token, make_user):
    app = _app(client, staff_token, allow_refresh=True)
    _, h, _, out, v = _code(client, app, make_user)
    rt = _exchange(client, app, out, v)["refresh_token"]
    apps = client.get("/api/portal/apps", headers=h).json()["apps"]
    assert apps[0]["name"] == "Wiki" and apps[0]["signed_in"]
    assert client.delete(f"/api/portal/apps/{app['client_id']}", headers=h).status_code == 200
    assert _refresh(client, app, rt).status_code == 400
    # RFC 7009: unknown token is fine
    assert client.post("/api/oidc/revoke", data={"token": "nope"}, auth=(app["client_id"], app["client_secret"])).status_code == 200


def test_rp_logout(client, staff_token, make_user):
    app = _app(client, staff_token, allow_refresh=True, post_logout_uris=[LOGOUT])
    _, _, _, out, v = _code(client, app, make_user)
    tok = _exchange(client, app, out, v)
    r = client.get("/api/oidc/logout", params={"id_token_hint": tok["id_token"], "post_logout_redirect_uri": LOGOUT, "state": "s1"},
                   follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == LOGOUT + "?state=s1"
    assert _refresh(client, app, tok["refresh_token"]).status_code == 400
    # unregistered return address goes to our own signed-out page
    r = client.get("/api/oidc/logout", params={"client_id": app["client_id"], "post_logout_redirect_uri": "https://evil.example/"},
                   follow_redirects=False)
    assert r.headers["location"].startswith("/signed-out")


def test_consent_screen(client, staff_token, make_user):
    app = _app(client, staff_token, require_consent=True)
    _, h, req, out, _ = _code(client, app, make_user, scope="openid email")
    assert out["consent"]["app"] == "Wiki" and "Your email address" in out["consent"]["scopes"]
    r = client.post("/api/oidc/authorize/complete", json={"req": req, "deny": True}, headers=h)
    assert "error=access_denied" in r.json()["redirect"]
    r = client.post("/api/oidc/authorize/complete", json={"req": req, "consent": True}, headers=h)
    assert "code=" in r.json()["redirect"]
    # remembered next time
    r = client.post("/api/oidc/authorize/complete", json={"req": req}, headers=h)
    assert "code=" in r.json()["redirect"]


def test_bad_refresh_lifetime(client, staff_token):
    r = client.post("/api/admin/sso/apps", json={"name": "X", "redirect_uris": [REDIRECT], "refresh_days": 0}, headers=staff_token)
    assert r.status_code == 400
