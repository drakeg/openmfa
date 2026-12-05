import base64
import hashlib
import time
from urllib.parse import parse_qs, urlparse

import jwt
from conftest import enroll_totp, portal_login

REDIRECT = "https://app.example.com/callback"


def _pkce():
    verifier = "v" * 50
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


def _app(client, staff_token, **kw):
    r = client.post("/api/admin/sso/apps", json={"name": "Wiki", "redirect_uris": [REDIRECT], **kw}, headers=staff_token)
    assert r.status_code == 200, r.text
    return r.json()




def _full_token(client, make_user):
    _, username = make_user()
    _, totp, _ = enroll_totp(client, username)
    data = portal_login(client, username)
    r = client.post("/api/portal/login/verify", json={"ticket": data["ticket"], "code": totp.at(time.time() + 30)})
    assert r.status_code == 200, r.text
    return username, {"Authorization": f"Bearer {r.json()['token']}"}


def _authorize(client, app, challenge, **extra):
    params = {"client_id": app["client_id"], "redirect_uri": REDIRECT, "response_type": "code", "scope": "openid profile email",
              "state": "xyz", "nonce": "n-1", "code_challenge": challenge, "code_challenge_method": "S256", **extra}
    r = client.get("/api/oidc/authorize", params=params, follow_redirects=False)
    assert r.status_code == 302, r.text
    return r.headers["location"]


def test_discovery_and_jwks(client):
    d = client.get("/.well-known/openid-configuration").json()
    assert d["code_challenge_methods_supported"] == ["S256"]
    keys = client.get("/api/oidc/jwks").json()["keys"]
    assert keys[0]["kty"] == "RSA" and keys[0]["alg"] == "RS256"


def test_full_code_flow_confidential(client, staff_token, make_user):
    app = _app(client, staff_token)
    verifier, challenge = _pkce()
    loc = _authorize(client, app, challenge)
    assert loc.startswith("/sso?req=")
    req = parse_qs(urlparse(loc).query)["req"][0]
    assert client.get("/api/oidc/request", params={"req": req}).json()["app"] == "Wiki"
    username, h = _full_token(client, make_user)
    r = client.post("/api/oidc/authorize/complete", json={"req": req}, headers=h)
    assert r.status_code == 200, r.text
    q = parse_qs(urlparse(r.json()["redirect"]).query)
    assert q["state"] == ["xyz"]
    code = q["code"][0]
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "code_verifier": verifier}
    # wrong secret
    bad = client.post("/api/oidc/token", data={**form, "client_id": app["client_id"], "client_secret": "nope"})
    assert bad.status_code == 401
    r = client.post("/api/oidc/token", data=form, auth=(app["client_id"], app["client_secret"]))
    assert r.status_code == 200, r.text
    tok = r.json()
    keys = client.get("/api/oidc/jwks").json()["keys"]
    pub = jwt.PyJWK(keys[0]).key
    idt = jwt.decode(tok["id_token"], pub, algorithms=["RS256"], audience=app["client_id"])
    assert idt["preferred_username"] == username and idt["nonce"] == "n-1" and "mfa" in idt["amr"]
    ui = client.get("/api/oidc/userinfo", headers={"Authorization": f"Bearer {tok['access_token']}"}).json()
    assert ui["preferred_username"] == username
    # code replay is refused
    assert client.post("/api/oidc/token", data=form, auth=(app["client_id"], app["client_secret"])).status_code == 400


def test_public_client_requires_pkce(client, staff_token, make_user):
    app = _app(client, staff_token, public=True)
    assert app["client_secret"] == ""
    r = client.get("/api/oidc/authorize", params={"client_id": app["client_id"], "redirect_uri": REDIRECT, "response_type": "code",
                                                  "scope": "openid"}, follow_redirects=False)
    assert "error=invalid_request" in r.headers["location"]
    verifier, challenge = _pkce()
    req = parse_qs(urlparse(_authorize(client, app, challenge)).query)["req"][0]
    _, h = _full_token(client, make_user)
    code = parse_qs(urlparse(client.post("/api/oidc/authorize/complete", json={"req": req}, headers=h).json()["redirect"]).query)["code"][0]
    base = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": app["client_id"]}
    assert client.post("/api/oidc/token", data={**base, "code_verifier": "wrong" * 10}).status_code == 400
    # failed verifier doesn't burn the code
    assert client.post("/api/oidc/token", data={**base, "code_verifier": verifier}).status_code == 200


def test_bad_redirect_and_enroll_only_session(client, staff_token, make_user):
    app = _app(client, staff_token)
    r = client.get("/api/oidc/authorize", params={"client_id": app["client_id"], "redirect_uri": "https://evil.example/cb",
                                                  "response_type": "code", "scope": "openid"}, follow_redirects=False)
    assert r.status_code == 400
    _, challenge = _pkce()
    req = parse_qs(urlparse(_authorize(client, app, challenge)).query)["req"][0]
    _, username = make_user()
    enroll = portal_login(client, username)  # no methods yet -> enroll-only session
    r = client.post("/api/oidc/authorize/complete", json={"req": req}, headers={"Authorization": f"Bearer {enroll['token']}"})
    assert r.status_code == 403


def test_group_restriction(client, staff_token, make_user):
    g = client.post("/api/admin/groups", json={"name": "sso-only"}, headers=staff_token)
    assert g.status_code == 200, g.text
    app = _app(client, staff_token, group_ids=[g.json()["id"]])
    _, challenge = _pkce()
    req = parse_qs(urlparse(_authorize(client, app, challenge)).query)["req"][0]
    _, h = _full_token(client, make_user)
    r = client.post("/api/oidc/authorize/complete", json={"req": req}, headers=h)
    assert r.status_code == 403 and "access" in r.json()["detail"]
