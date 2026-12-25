"""Sample applications for the OpenMFA test lab: a VPN sign-in (RADIUS), an OIDC app, a SAML app and an LDAP app, plus the hook that puts
OpenMFA's text messages and voice calls in the lab inbox. For testing only."""
import base64
import hashlib
import html
import os
import secrets
import smtplib
import zlib
from collections import OrderedDict
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlencode

import httpx
import jwt
import lablib
from defusedxml import ElementTree as SafeET
from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from lxml import etree
from signxml import XMLVerifier

INTERNAL = "http://openmfa:8000"  # how this container reaches OpenMFA; browsers use PUBLIC
PUBLIC = os.environ["LAB_PUBLIC_URL"].rstrip("/")
SELF = os.environ["LAB_APPS_URL"].rstrip("/")
MAIL = os.environ["LAB_MAIL_URL"].rstrip("/")
SAML_ENTITY = "urn:openmfa:lab:saml"
NS = {"p": "urn:oasis:names:tc:SAML:2.0:protocol", "a": "urn:oasis:names:tc:SAML:2.0:assertion", "md": "urn:oasis:names:tc:SAML:2.0:metadata",
      "ds": "http://www.w3.org/2000/09/xmldsig#"}
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
_pending: "OrderedDict[str, dict]" = OrderedDict()  # sign-ins that were started here, by state (OIDC) or request ID (SAML)
e = html.escape

CSS = """:root{color-scheme:light dark}body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}
a{color:#2f6fed}input{font:inherit;padding:.5rem;width:100%;box-sizing:border-box;margin:.2rem 0 .8rem}button{font:inherit;padding:.5rem 1.1rem}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #8884;vertical-align:top;overflow-wrap:anywhere}
.box{border:1px solid #8886;border-left:6px solid #888;padding:.6rem 1rem;margin:1rem 0}.ok{border-left-color:#1a9c4b}.bad{border-left-color:#d33}
.wait{border-left-color:#d90}code{font-size:.92em}"""


def page(title: str, body: str, status: int = 200) -> HTMLResponse:
    nav = "" if title == "OpenMFA test lab" else '<p><a href="/">Back to the lab</a></p>'
    return HTMLResponse(f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
                        f"<title>{e(title)}</title><style>{CSS}</style><h1>{e(title)}</h1>{body}{nav}</html>", status)


def box(kind: str, title: str, text: str = "") -> str:
    return f'<div class="box {kind}"><b>{e(title)}</b><br>{e(text)}</div>'


def table(rows: dict) -> str:
    return "<table>" + "".join(f"<tr><th>{e(str(k))}</th><td>{e(str(v))}</td></tr>" for k, v in rows.items()) + "</table>"


def start(key: str, value: dict) -> None:
    _pending[key] = value
    while len(_pending) > 500:
        _pending.popitem(last=False)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def home():
    return page("OpenMFA test lab", f"""
<p>Everything here is throwaway. The demo users have a published password, so keep this lab off the internet.</p>
<h2>1. Set up</h2><ol>
<li><a href="{e(PUBLIC)}/admin">Admin console</a>: create the administrator (first time only)</li>
<li><a href="{e(PUBLIC)}/">User portal</a>: sign in as a demo user and add your phone</li></ol>
<h2>2. Sign in to something</h2><ul>
<li><a href="/vpn">VPN</a> (RADIUS)</li><li><a href="/oidc/login">Web app</a> (OIDC)</li><li><a href="/saml/login">Web app</a> (SAML)</li>
<li><a href="/intranet">Intranet</a> (LDAP)</li></ul>
<h2>3. See what happened</h2><ul>
<li><a href="{e(MAIL)}">Inbox</a>: email, text messages, voice calls and alerts</li>
<li><a href="{e(PUBLIC)}/admin/audit">Audit log</a></li></ul>
<h2>Demo users</h2><p>Password for all: <code>Lab-Pass-2026!</code></p>
{table({"alice": "Member of VPN Admins: gets the VPN attributes Class and Filter-Id", "bob": "Regular user", "carol": "Disabled in the directory: must be refused",
        "dave": "Leave without a sign-in method: the VPN must refuse him"})}""")


# ---------------- VPN (RADIUS) ----------------

@app.get("/vpn")
def vpn_form():
    return page("Sample VPN", """<form method="post"><label>Username<input name="username" autofocus required></label>
<label>Password<input name="password" type="password" required></label><button>Connect</button></form>
<p>You can also type the password followed directly by your code.</p>""")


@app.post("/vpn")
def vpn(request: Request, username: str = Form(...), password: str = Form(""), state: str = Form("")):
    try:
        raw = bytes.fromhex(state)
    except ValueError as err:
        raise HTTPException(400, "Bad state") from err
    r = lablib.radius(username, password, raw, request.client.host if request.client else "")
    if r.result == "Access-Challenge":
        return page("Sample VPN", box("wait", "One more step", r.message) + f"""<form method="post"><input type="hidden" name="username" value="{e(username)}">
<input type="hidden" name="state" value="{r.state.hex()}"><label>Answer<input name="password" autofocus autocomplete="one-time-code"></label><button>Continue</button></form>""")
    if r.accepted:
        return page("Sample VPN", box("ok", "Connected", r.message) + table({"User": username, "RADIUS answer": r.result, **r.attributes}))
    return page("Sample VPN", box("bad", "Refused", r.message) + table({"User": username, "RADIUS answer": r.result}) + '<p><a href="/vpn">Try again</a></p>')


# ---------------- LDAP ----------------

@app.get("/intranet")
def intranet_form():
    return page("Sample intranet", """<form method="post"><label>Username<input name="username" autofocus required></label>
<label>Password, followed directly by your code<input name="password" type="password" required></label><button>Sign in</button></form>
<p>With push set up, type the password alone and approve on your phone.</p>""")


@app.post("/intranet")
def intranet(username: str = Form(...), password: str = Form(...)):
    ok, msg = lablib.ldap_sign_in(username, password)
    return page("Sample intranet", box("ok", f"Signed in as {username}") if ok else box("bad", "Refused", msg) + '<p><a href="/intranet">Try again</a></p>')


# ---------------- OIDC ----------------

@app.get("/oidc/login")
def oidc_login():
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    start(state, {"nonce": nonce, "verifier": verifier})
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    r = RedirectResponse(f"{PUBLIC}/api/oidc/authorize?" + urlencode({
        "client_id": "lab-oidc", "redirect_uri": f"{SELF}/oidc/callback", "response_type": "code", "scope": "openid profile email groups",
        "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}), 302)
    r.set_cookie("lab_oidc", state, httponly=True, samesite="lax")
    return r


@app.get("/oidc/callback")
def oidc_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    started = _pending.pop(state, None) if state and state == request.cookies.get("lab_oidc") else None
    if started is None or "verifier" not in started:
        return page("Sample OIDC app", box("bad", "Refused", "This sign-in was not started here, or was already used."), 400)
    if error or not code:
        return page("Sample OIDC app", box("bad", "Refused", error or "no code"), 400)
    try:
        t = httpx.post(f"{INTERNAL}/api/oidc/token", data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": f"{SELF}/oidc/callback", "client_id": "lab-oidc",
            "client_secret": os.environ["LAB_OIDC_SECRET"], "code_verifier": started["verifier"]}, timeout=10)
        t.raise_for_status()
        token = t.json()["id_token"]
        kid = jwt.get_unverified_header(token)["kid"]
        keys = httpx.get(f"{INTERNAL}/api/oidc/jwks", timeout=10).json()["keys"]
        key = jwt.PyJWK(next(k for k in keys if k["kid"] == kid)).key
        claims = jwt.decode(token, key, algorithms=["RS256"], audience="lab-oidc", issuer=PUBLIC)
        if claims.get("nonce") != started["nonce"]:
            raise ValueError("wrong nonce")
    except (httpx.HTTPError, jwt.PyJWTError, KeyError, StopIteration, ValueError) as err:
        return page("Sample OIDC app", box("bad", "Refused", f"{type(err).__name__}: {err}"), 400)
    name = claims.get("preferred_username") or claims.get("email") or claims["sub"]
    return page("Sample OIDC app", box("ok", f"Signed in as {name}", "The ID token's signature, issuer, audience and nonce are valid.") + table(claims))


# ---------------- SAML ----------------

@app.get("/saml/login")
def saml_login():
    rid = "_" + secrets.token_hex(16)
    start(rid, {"saml": True})
    xml = (f'<samlp:AuthnRequest xmlns:samlp="{NS["p"]}" xmlns:saml="{NS["a"]}" ID="{rid}" Version="2.0" '
           f'IssueInstant="{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}" Destination="{e(PUBLIC)}/api/saml/sso" '
           f'AssertionConsumerServiceURL="{e(SELF)}/saml/acs"><saml:Issuer>{SAML_ENTITY}</saml:Issuer></samlp:AuthnRequest>')
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    msg = base64.b64encode(c.compress(xml.encode()) + c.flush()).decode()
    return RedirectResponse(f"{PUBLIC}/api/saml/sso?" + urlencode({"SAMLRequest": msg}), 302)


def _idp_cert() -> tuple[str, str]:
    md = SafeET.fromstring(httpx.get(f"{INTERNAL}/api/saml/metadata", timeout=10).content)
    return md.attrib["entityID"], "".join(md.find(".//md:IDPSSODescriptor//ds:X509Certificate", NS).text.split())


def verify_saml(response_b64: str) -> dict:
    """The checks a real app must make. Reads only from the element whose signature was verified."""
    raw = base64.b64decode(response_b64, validate=True)
    SafeET.fromstring(raw)  # refuses entities and DTDs
    root = etree.fromstring(raw, etree.XMLParser(resolve_entities=False, no_network=True))
    idp, cert = _idp_cert()
    signed = XMLVerifier().verify(root, x509_cert=cert, expect_references=1).signed_xml
    if signed is None or signed.tag != f"{{{NS['p']}}}Response":
        raise ValueError("the Response is not signed")
    if signed.get("Destination") != f"{SELF}/saml/acs":
        raise ValueError("wrong Destination")
    if not signed.find("p:Status/p:StatusCode", NS).get("Value").endswith(":Success"):
        raise ValueError("sign-in failed")
    a = signed.find("a:Assertion", NS)
    cond, conf = a.find("a:Conditions", NS), a.find("a:Subject/a:SubjectConfirmation/a:SubjectConfirmationData", NS)
    now = datetime.now(timezone.utc)
    if a.findtext("a:Issuer", namespaces=NS) != idp:
        raise ValueError("wrong issuer")
    if a.findtext("a:Conditions/a:AudienceRestriction/a:Audience", namespaces=NS) != SAML_ENTITY:
        raise ValueError("wrong audience")
    if not datetime.fromisoformat(cond.get("NotBefore")) <= now < datetime.fromisoformat(cond.get("NotOnOrAfter")):
        raise ValueError("expired")
    if conf.get("Recipient") != f"{SELF}/saml/acs":
        raise ValueError("wrong recipient")
    if "saml" not in (_pending.pop(conf.get("InResponseTo") or "", None) or {}):
        raise ValueError("this sign-in was not started here, or was already used")
    attrs = {x.get("Name"): ", ".join(v.text or "" for v in x.findall("a:AttributeValue", NS)) for x in a.findall("a:AttributeStatement/a:Attribute", NS)}
    return {"NameID": a.findtext("a:Subject/a:NameID", namespaces=NS), **attrs}


@app.post("/saml/acs")
def saml_acs(SAMLResponse: str = Form(...)):  # noqa: N803  SAML parameter name
    try:
        who = verify_saml(SAMLResponse)
    except Exception as err:  # noqa: BLE001  anything unexpected is a refusal
        return page("Sample SAML app", box("bad", "Refused", f"{type(err).__name__}: {err}"), 400)
    return page("Sample SAML app", box("ok", f"Signed in as {who['NameID']}", "The signature, audience, recipient and request ID are valid.") + table(who))


# ---------------- text messages and voice calls go to the inbox ----------------

@app.post("/hooks/message")
async def message(request: Request, authorization: str = Header(default="")):
    if not secrets.compare_digest(authorization.encode(), f"Bearer {os.environ['LAB_HOOK_TOKEN']}".encode()):
        raise HTTPException(401, "Wrong token")
    b = await request.json()
    phone = "".join(c for c in str(b["to"]) if c.isdigit())
    msg = EmailMessage()
    msg["From"], msg["To"] = "phone@lab.openmfa.test", f"{phone}@{'voice' if b['type'] == 'voice' else 'sms'}.lab.openmfa.test"
    msg["Subject"] = f"{'Voice call' if b['type'] == 'voice' else 'Text message'} to +{phone}"
    msg.set_content(str(b["message"]))
    with smtplib.SMTP("mailpit", 1025, timeout=10) as s:
        s.send_message(msg)
    return {"ok": True}
