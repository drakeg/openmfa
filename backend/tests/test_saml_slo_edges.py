"""Edge cases for URL validation, LogoutRequest freshness/replay (supplements test_saml_slo.py)."""
from test_saml_slo import SP_CERT, SP_KEY, SessionLocal, _app, _full_token, _logout_request, _now_str, _sign_redirect, _signin, m, svc

BAD_HTTP = ("http://127.0.0.1.evil.com/x", "http://user@localhost/x", "http://user:pw@localhost/x", "http://localhost:8080@evil.com/x",
            "http://[::1]/x", "http://[::1]:8080/x", "http://localhost:notaport/x", "http://localhost.:80@evil/x",
            "http://LOCALHOST.evil.com/x")
OTHER_BAD = ("http:///x", "http://", "ftp://localhost/x", "javascript:alert(1)", "localhost/x", "")


def test_secure_url_unit():
    from app.routers.admin import _secure_url
    for bad in BAD_HTTP + OTHER_BAD:
        assert not _secure_url(bad), bad
    for good in ("http://localhost/x", "http://localhost:8080/x", "http://127.0.0.1:9/x", "http://LocalHost/x",
                 "https://sp.example.com/x", "https://sp.example.com:8443/x"):
        assert _secure_url(good), good
    assert not _secure_url("https://")
    assert not _secure_url("https://user@sp.example.com/x")


def test_oidc_redirect_uri_hostname_exact(client, staff_token):
    for bad in BAD_HTTP:
        r = client.post("/api/admin/sso/apps", json={"name": "o", "redirect_uris": [bad]}, headers=staff_token)
        assert r.status_code == 400, bad
    for good in ("http://localhost:8080/cb", "http://127.0.0.1/cb", "https://app.example.com/cb"):
        r = client.post("/api/admin/sso/apps", json={"name": "o", "redirect_uris": [good]}, headers=staff_token)
        assert r.status_code == 200, good


def test_saml_acs_and_slo_url_edge_cases(client, staff_token):
    for i, bad in enumerate(BAD_HTTP):
        body = {"name": "x", "entity_id": f"https://sp.example/e{i}", "acs_url": bad, "nameid_format": "email"}
        assert client.post("/api/admin/saml/apps", json=body, headers=staff_token).status_code == 400, bad
        ok = {**body, "acs_url": "https://sp.example/acs", "sp_cert": SP_CERT, "slo_url": bad}
        assert client.post("/api/admin/saml/apps", json=ok, headers=staff_token).status_code == 400, bad
    for i, good in enumerate(("http://localhost:8080/slo", "http://127.0.0.1/slo")):
        body = {"name": "x", "entity_id": f"https://sp.example/g{i}", "acs_url": "https://sp.example/acs",
                "nameid_format": "email", "sp_cert": SP_CERT, "slo_url": good}
        assert client.post("/api/admin/saml/apps", json=body, headers=staff_token).status_code == 200, good


def test_logout_issue_instant_edges(client, staff_token, make_user):
    app = _app(client, staff_token)
    _, h = _full_token(client, make_user)
    name_id, index = _signin(client, app, h)
    ent = app["entity_id"]

    def get(xml):
        return client.get("/api/saml/slo?" + _sign_redirect("SAMLRequest", xml, SP_KEY), follow_redirects=False)

    def active():
        with SessionLocal() as db:
            return db.query(m.SamlSession).filter_by(session_index=index).one().ended_at is None

    assert get(_logout_request(ent, name_id, rid="_far", issued="2099-01-01T00:00:00Z")).status_code == 400
    assert get(_logout_request(ent, name_id, rid="_g1", issued="garbage")).status_code == 400
    assert get(_logout_request(ent, name_id, rid="_old2", issued=_now_str(-(svc.VALID_SECONDS + svc.SKEW + 30)))).status_code == 400
    assert active()
    assert get(_logout_request(ent, name_id, rid="_skew", issued=_now_str(svc.SKEW - 20))).status_code == 302
    assert not active()


def test_logout_request_id_replay_is_per_app(client, staff_token, make_user):
    a, b = _app(client, staff_token), _app(client, staff_token)
    _, h = _full_token(client, make_user)
    na, _ = _signin(client, a, h)
    nb, _ = _signin(client, b, h)
    qa = "/api/saml/slo?" + _sign_redirect("SAMLRequest", _logout_request(a["entity_id"], na, rid="_same"), SP_KEY)
    assert client.get(qa, follow_redirects=False).status_code == 302
    qb = "/api/saml/slo?" + _sign_redirect("SAMLRequest", _logout_request(b["entity_id"], nb, rid="_same"), SP_KEY)
    assert client.get(qb, follow_redirects=False).status_code == 302
