PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def test_logo_upload_serve_and_remove(client, staff_token):
    assert client.get("/api/public/branding").json()["logo_url"] == ""
    r = client.post("/api/admin/settings/branding/logo", files={"file": ("logo.png", PNG, "image/png")}, headers=staff_token)
    assert r.status_code == 200, r.text
    url = r.json()["logo_url"]
    assert url.startswith("/api/public/logo?v=")
    assert client.get("/api/public/branding").json()["logo_url"] == url
    img = client.get(url)
    assert img.status_code == 200 and img.content == PNG
    assert img.headers["content-type"] == "image/png" and img.headers["x-content-type-options"] == "nosniff"
    # The generic settings PUT can't overwrite it.
    client.put("/api/admin/settings/branding", json={"logo": "x"}, headers=staff_token)
    assert client.get(url).content == PNG
    assert client.delete("/api/admin/settings/branding/logo", headers=staff_token).status_code == 200
    assert client.get("/api/public/logo").status_code == 404
    actions = [e["action"] for e in client.get("/api/admin/audit", headers=staff_token).json()["items"]]
    assert "logo_updated" in actions and "logo_removed" in actions


def test_logo_rejects_svg_and_oversize(client, staff_token):
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    r = client.post("/api/admin/settings/branding/logo", files={"file": ("l.svg", svg, "image/svg+xml")}, headers=staff_token)
    assert r.status_code == 400
    big = PNG + b"\x00" * (256 * 1024)
    r = client.post("/api/admin/settings/branding/logo", files={"file": ("l.png", big, "image/png")}, headers=staff_token)
    assert r.status_code == 413


def test_logo_requires_admin(client):
    r = client.post("/api/admin/settings/branding/logo", files={"file": ("logo.png", PNG, "image/png")})
    assert r.status_code in (401, 403)
