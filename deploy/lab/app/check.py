"""Automatic check of the running lab: real sign-ins through FreeRADIUS, the LDAP proxy, OIDC and SAML, against the lab's directory.

    ./deploy/lab/lab.sh check

Uses its own directory users (chk-*), whose OpenMFA records are reset at the start of every run. Exit code 1 if anything fails."""
import argparse
import base64
import os
import re
import sys
import threading
import time
import traceback
from urllib.parse import parse_qs, urlsplit

import httpx
import lablib
import pyotp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from sqlalchemy import select

from app import models as m
from app.db import SessionLocal
from app.services import directory

if os.environ.get("OPENMFA_LAB") != "1":
    sys.exit("check.py: this is not a lab container. Refusing to run.")

PW = "Lab-Pass-2026!"
PUBLIC = os.environ["OPENMFA_PUBLIC_URL"].rstrip("/")
api = httpx.Client(base_url="http://127.0.0.1:8000", timeout=60)
apps = httpx.Client(base_url="http://lab-apps:9000", timeout=60)
mail = httpx.Client(base_url="http://mailpit:8025", timeout=10)
results: list[tuple[str, bool, str]] = []


def check(title: str):
    def wrap(fn):
        try:
            fn()
            ok, why = True, ""
        except AssertionError as err:
            ok, why = False, str(err) or traceback.format_exc(limit=1).strip().splitlines()[-2].strip()
        except Exception as err:  # noqa: BLE001  one broken part must not hide the others
            ok, why = False, f"{type(err).__name__}: {err}"
        results.append((title, ok, why))
        print(f"{'PASS' if ok else 'FAIL'}  {title}" + (f"\n        {why}" if why else ""), flush=True)
        return fn
    return wrap


def expect(got, want, what: str = "") -> None:
    assert got == want, f"{what + ': ' if what else ''}expected {want!r}, got {got!r}"


def refused(r: "lablib.RadiusReply", message: str) -> None:
    """Refused for the right reason: when OpenMFA cannot be reached, everybody is refused, which proves nothing."""
    expect(r.result, "Access-Reject")
    assert message in r.message, f"refused, but with {r.message!r} instead of {message!r}"


def reset() -> None:
    with SessionLocal() as db:
        for u in db.scalars(select(m.User).where(m.User.username.like("chk-%"))).all():
            db.delete(u)
        db.commit()


def login(user: str, password: str = PW) -> dict:
    r = api.post("/api/portal/login", json={"username": user, "password": password})
    assert r.status_code == 200, f"portal sign-in of {user}: {r.status_code} {r.text}"
    return r.json()


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


class Totp:
    """An authenticator app. Enrolls with the current code, so the next sign-in uses the following one (a code works once)."""

    def __init__(self, user: str) -> None:
        self.headers = bearer(login(user)["token"])
        r = api.post("/api/portal/credentials", json={"type": "totp"}, headers=self.headers).json()
        self._totp, self._step = pyotp.TOTP(r["secret"]), 0
        c = api.post(f"/api/portal/credentials/{r['credential']['id']}/confirm", json={"code": self.code()}, headers=self.headers)
        assert c.status_code == 200, c.text

    def code(self) -> str:
        step = max(int(time.time() // 30), self._step + 1)
        while step > int(time.time() // 30) + 1:  # the server accepts one step ahead
            time.sleep(1)
        self._step = step
        return self._totp.generate_otp(step)


def wait_mail(to: str, since: float, text: str = "") -> str:
    """The newest message to this address that arrived after `since`."""
    for _ in range(40):
        for x in mail.get("/api/v1/messages", params={"limit": 50}).json()["messages"]:
            if any(t["Address"] == to for t in x["To"]) and _ts(x["Created"]) >= since - 1:
                body = mail.get(f"/api/v1/message/{x['ID']}").json()["Text"]
                if text in x["Subject"] + body:
                    return body
        time.sleep(0.5)
    raise AssertionError(f"no message to {to} in the inbox")


def _ts(iso: str) -> float:
    from datetime import datetime

    return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", iso)).timestamp()


def full_session(user: str, t: Totp) -> str:
    r = api.post("/api/portal/login/verify", json={"ticket": login(user)["ticket"], "code": t.code()})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def sso_request(path: str, param: str) -> tuple[str, dict]:
    """Start a sign-in at a sample app and follow its redirect to OpenMFA. Returns the request token and the app's cookies."""
    r = apps.get(path)
    expect(r.status_code, 302, "sample app")
    where = urlsplit(r.headers["location"])
    assert r.headers["location"].startswith(PUBLIC + "/api/"), "the app does not send users to OpenMFA"
    r2 = api.get(f"{where.path}?{where.query}")
    assert r2.status_code == 302, f"OpenMFA refused the app's request: {r2.text}"
    return parse_qs(urlsplit(r2.headers["location"]).query)[param][0], dict(r.cookies)


class Phone:
    """The Authenticator app: pairs, then answers push requests with its own key."""

    def __init__(self, headers: dict) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        pair = api.post("/api/portal/credentials", json={"type": "push"}, headers=headers).json()
        pub = self.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        r = api.post("/api/device/pair", json={"token": pair["pair_token"], "public_key": base64.b64encode(pub).decode(), "device_name": "Lab phone"})
        assert r.status_code == 200, r.text
        self.cid = r.json()["credential_id"]

    def _sign(self, msg: str) -> str:
        r, s = decode_dss_signature(self.key.sign(msg.encode(), ec.ECDSA(hashes.SHA256())))
        return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()

    def answer(self, decision: str) -> None:
        for _ in range(40):
            ts = int(time.time())
            r = api.post("/api/device/pending", json={"credential_id": self.cid, "ts": ts, "signature": self._sign(f"pending|{self.cid}|{ts}")})
            r.raise_for_status()
            if r.json()["requests"]:
                q = r.json()["requests"][0]
                api.post("/api/device/respond", json={"credential_id": self.cid, "ts": ts, "push_id": q["id"], "decision": decision,
                                                      "signature": self._sign(f"{q['id']}|{decision}|{ts}")}).raise_for_status()
                return
            time.sleep(0.25)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--first-run", action="store_true", help="also create the first administrator (only on a lab nobody uses, e.g. in CI)")
    args = ap.parse_args()
    reset()
    begin = time.time()

    if args.first_run:
        @check("First run: the setup page creates one administrator, once")
        def _():
            expect(api.get("/api/staff/setup").json(), {"needed": True})
            body = {"username": "lab-admin", "password": base64.urlsafe_b64encode(os.urandom(18)).decode()}
            r = api.post("/api/staff/setup", json=body)
            assert r.status_code == 200, r.text
            v = api.post("/api/staff/login/verify", json={"ticket": r.json()["ticket"], "code": pyotp.TOTP(r.json()["secret"]).now()})
            assert v.status_code == 200, v.text
            expect(v.json()["staff"]["role"], "superadmin")
            expect(api.post("/api/staff/setup", json={**body, "username": "second"}).status_code, 409, "second administrator")

    @check("Directory: service account signs in and the user sync works")
    def _():
        with SessionLocal() as db:
            d = db.scalar(select(m.Directory).where(m.Directory.name == "Lab AD"))
            t = directory.test(d, "alice")
            assert t["ok"] and t.get("user"), t["message"]
            s = directory.sync(db, d)
            db.commit()
            assert s["ok"], s["message"]
            users = {u.username: u for u in db.scalars(select(m.User)).all()}
            expect(users["carol"].status, "disabled", "carol")
            expect(users["chk-group"].group.name if users["chk-group"].group else None, "VPN admins", "mapped group of chk-group")
            expect(users["chk-radius"].group, None, "group of chk-radius")
            expect(users["chk-nested"].group.name if users["chk-nested"].group else None, "VPN admins", "group of chk-nested, through two other groups")
            info = directory.lookup(d, "chk-radius", nested=True)
            assert any(g.lower().startswith("cn=domain users,") for g in info["nested_groups"]), f"no primary group: {info['nested_groups']}"

    @check("VPN: wrong password is refused")
    def _():
        refused(lablib.radius("chk-radius", "wrong"), "Authentication failed")

    @check("VPN: right password, then a wrong code, then the right code")
    def _():
        t = Totp("chk-radius")
        r = lablib.radius("chk-radius", PW)
        expect(r.result, "Access-Challenge", "password")
        r2 = lablib.radius("chk-radius", "000000", r.state)
        expect(r2.result, "Access-Challenge", "wrong code")
        code = t.code()
        r3 = lablib.radius("chk-radius", code, r2.state)
        assert r3.accepted, f"right code: {r3.result} {r3.message}"
        expect(r3.attributes, {}, "attributes of a regular user")
        refused(lablib.radius("chk-radius", PW + code), "Invalid security code")

    @check("VPN: password and code in one field, and the group's attributes are returned")
    def _():
        r = lablib.radius("chk-group", PW + Totp("chk-group").code())
        assert r.accepted, f"{r.result} {r.message}"
        expect(r.attributes, {"Class": "vpn-admins", "Filter-Id": "full-access"})

    @check("VPN: a member through nested groups gets the group's attributes")
    def _():
        r = lablib.radius("chk-nested", PW + Totp("chk-nested").code())
        assert r.accepted, f"{r.result} {r.message}"
        expect(r.attributes, {"Class": "vpn-admins", "Filter-Id": "full-access"})

    @check("VPN: a user without a sign-in method is refused")
    def _():
        refused(lablib.radius("chk-none", PW), "No sign-in method enrolled")

    @check("VPN: a user disabled in the directory is refused")
    def _():
        refused(lablib.radius("carol", PW), "disabled")

    @check("VPN: a password with accented letters works")
    def _():
        refused(lablib.radius("chk-accent", "Pässwört-€-2026"), "No sign-in method enrolled")  # the password was right
        refused(lablib.radius("chk-accent", "Passwort-€-2026"), "Authentication failed")

    @check("VPN: accounting is recorded")
    def _():
        session = f"lab-{os.urandom(6).hex()}"
        assert lablib.accounting("chk-radius", session), "no Accounting-Response"
        for _ in range(20):
            with SessionLocal() as db:
                if db.scalar(select(m.AuditEvent.id).where(m.AuditEvent.action == "radius_accounting", m.AuditEvent.detail.contains(session))):
                    return
            time.sleep(0.25)
        raise AssertionError("answered, but not in the audit log")

    @check("Push: approve signs in, deny does not")
    def _():
        t = Totp("chk-push")
        phone = Phone(t.headers)
        for decision, want in (("approve", "Access-Accept"), ("deny", "Access-Reject")):
            r = lablib.radius("chk-push", PW)
            expect(r.result, "Access-Challenge")
            th = threading.Thread(target=phone.answer, args=(decision,))
            th.start()
            got = lablib.radius("chk-push", "1", r.state)
            th.join()
            expect(got.result, want, decision)

    @check("Text message: the code arrives in the inbox and signs in")
    def _():
        now = time.time()
        h = bearer(login("chk-sms")["token"])
        c = api.post("/api/portal/credentials", json={"type": "sms", "phone": "+15550100099"}, headers=h)
        assert c.status_code == 200, c.text
        first = re.search(r"\b\d{6}\b", wait_mail("15550100099@sms.lab.openmfa.test", now)).group()
        r = api.post(f"/api/portal/credentials/{c.json()['credential']['id']}/confirm", json={"code": first}, headers=h)
        assert r.status_code == 200, r.text
        ch = lablib.radius("chk-sms", PW)
        ch = lablib.radius("chk-sms", "2", ch.state)
        expect(ch.result, "Access-Challenge", "asking for a text message")
        code = first
        for _ in range(20):
            code = re.search(r"\b\d{6}\b", wait_mail("15550100099@sms.lab.openmfa.test", now)).group()
            if code != first:
                break
            time.sleep(0.5)
        r2 = lablib.radius("chk-sms", code, ch.state)
        assert r2.accepted, f"{r2.result} {r2.message}"

    @check("LDAP app: needs TLS and the code")
    def _():
        t = Totp("chk-ldap")
        expect(lablib.ldap_sign_in("chk-ldap", PW, tls=False)[0], False, "without TLS")
        expect(lablib.ldap_sign_in("chk-ldap", PW)[0], False, "password only")
        ok, msg = lablib.ldap_sign_in("chk-ldap", PW + t.code())
        assert ok, f"password and code: {msg}"

    @check("OIDC app: sign-in with MFA, and the callback works once")
    def _():
        t = Totp("chk-oidc")
        req, cookies = sso_request("/oidc/login", "req")
        enroll_only = api.post("/api/oidc/authorize/complete", json={"req": req}, headers=t.headers)
        expect(enroll_only.status_code, 403, "a session without MFA")
        done = api.post("/api/oidc/authorize/complete", json={"req": req}, headers=bearer(full_session("chk-oidc", t)))
        assert done.status_code == 200, done.text
        back = urlsplit(done.json()["redirect"])
        r = apps.get(f"{back.path}?{back.query}", cookies=cookies)
        assert r.status_code == 200 and "Signed in as chk-oidc" in r.text, re.sub(r"<[^>]+>", " ", r.text)[-300:]
        expect(apps.get(f"{back.path}?{back.query}", cookies=cookies).status_code, 400, "same callback again")

    @check("SAML app: sign-in with MFA, and a changed or repeated answer is refused")
    def _():
        t = Totp("chk-saml")
        req, _ = sso_request("/saml/login", "saml")
        done = api.post("/api/saml/complete", json={"req": req}, headers=bearer(full_session("chk-saml", t)))
        assert done.status_code == 200, done.text
        path, answer = urlsplit(done.json()["acs"]).path, done.json()["saml_response"]
        forged = base64.b64encode(base64.b64decode(answer).replace(b"chk-saml", b"alice")).decode()
        expect(apps.post(path, data={"SAMLResponse": forged}).status_code, 400, "changed answer")
        r = apps.post(path, data={"SAMLResponse": answer})
        assert r.status_code == 200 and "Signed in as chk-saml" in r.text, re.sub(r"<[^>]+>", " ", r.text)[-300:]
        expect(apps.post(path, data={"SAMLResponse": answer}).status_code, 400, "same answer again")

    @check("Lockout: five wrong passwords lock the account and send an alert")
    def _():
        t = Totp("chk-lock")
        for _ in range(5):
            refused(lablib.radius("chk-lock", "wrong"), "Authentication failed")
        refused(lablib.radius("chk-lock", PW + t.code()), "locked")
        wait_mail("admins@lab.openmfa.test", begin, "chk-lock")

    @check("VPN: too many guesses at made-up usernames shut out that caller, and only that one")
    def _():
        t = Totp("chk-radius")
        bad, good = (f"2001:db8:{os.urandom(2).hex()}::{n}" for n in (1, 2))
        for i in range(20):
            refused(lablib.radius(f"chk-ghost{i}", "wrong", caller=bad), "Authentication failed")
        refused(lablib.radius("chk-radius", PW + t.code(), caller=bad), "Too many failed sign-ins")
        r = lablib.radius("chk-radius", PW + t.code(), caller=good)
        assert r.accepted, f"another caller: {r.result} {r.message}"

    @check("Audit log has the sign-ins")
    def _():
        since = m.utcnow().timestamp() - (time.time() - begin) - 1
        with SessionLocal() as db:
            ev = [x for x in db.scalars(select(m.AuditEvent).where(m.AuditEvent.username.like("chk-%"))).all() if x.ts.timestamp() >= since]
        ok = {(x.action, x.username) for x in ev if x.result == "success"}
        for want in (("radius_auth", "chk-radius"), ("ldap_bind", "chk-ldap"), ("sso_login", "chk-oidc"), ("sso_login", "chk-saml")):
            assert want in ok, f"missing: {want}"

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)} of {len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
