"""Endpoints called by FreeRADIUS rlm_rest.

Response contract: always HTTP 200 with rlm_rest JSON attributes.
  * Accept:    reply attributes only (no Response-Packet-Type)
  * Challenge: control:Response-Packet-Type = Access-Challenge + reply:State + reply:Reply-Message
  * Reject:    control:Response-Packet-Type = Access-Reject + reply:Reply-Message
The unlang in deploy/freeradius/sites-available/openmfa maps these to handled/reject/ok.
"""
import ipaddress
from datetime import timedelta

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..db import get_db
from ..security import ct_equal, decrypt, lookup_hash, random_token
from ..services import audit, authflow, emergency
from ..services.otp import verify_any

router = APIRouter(prefix="/api/radius", tags=["radius"])

PUSH_WORDS = {"1", "push", "p"}
SMS_WORDS = {"2", "sms", "text", "s"}
VOICE_WORDS = {"3", "voice", "call", "v"}
MAX_ROUNDS = 5


async def require_radius_key(request: Request, db: Session = Depends(get_db), x_api_key: str = Header(default="")) -> None:
    """API key from the X-API-Key header, or from the Tmp-String-9 attribute that the
    FreeRADIUS virtual server adds to the JSON body (rlm_rest 3.2 can't set custom headers)."""
    key = x_api_key
    if not key and request.method == "POST":
        try:
            key = _val(await request.json(), "Tmp-String-9", "api_key")
        except ValueError:
            key = ""
    if key and ct_equal(key, get_settings().radius_api_key):
        return
    if key:
        k = db.scalar(select(m.ApiKey).where(m.ApiKey.key_hash == lookup_hash(key), m.ApiKey.revoked.is_(False)))
        if k and ("radius" in k.scopes or "*" in k.scopes):
            k.last_used_at = m.utcnow()
            db.commit()
            return
    raise HTTPException(401, "invalid API key")


def _val(body: dict, *names: str) -> str:
    """Read an attribute from rlm_rest JSON ({"Attr": {"type":..,"value":[..]}}) or flat JSON."""
    for n in names:
        v = body.get(n)
        if v is None:
            continue
        if isinstance(v, dict):
            v = v.get("value")
        if isinstance(v, list):
            v = v[0] if v else ""
        return str(v)
    return ""


def _decode_state(raw: str) -> str:
    if raw.startswith("0x"):
        try:
            return bytes.fromhex(raw[2:]).decode()
        except (ValueError, UnicodeDecodeError):
            return ""
    return raw


def accept(msg: str = "") -> dict:
    d = {"control:Response-Packet-Type": "Access-Accept"}
    if msg:
        d["reply:Reply-Message"] = msg
    return d


SAFE_ATTR = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-")


def accept_for(user: m.User, msg: str = "") -> dict:
    """Access-Accept plus the user's group reply attributes (Class, Filter-Id, VLAN, ...)."""
    d = accept(msg)
    attrs = (user.group.reply_attributes if user.group else None) or {}
    for k, v in attrs.items():
        if k and set(k) <= SAFE_ATTR and k not in ("Response-Packet-Type", "Auth-Type", "State"):
            d[f"reply:{k}"] = v
    return d


def reject(msg: str = "Authentication failed") -> dict:
    return {"control:Response-Packet-Type": "Access-Reject", "reply:Reply-Message": msg}


def challenge(state_id: str, msg: str) -> dict:
    return {
        "control:Response-Packet-Type": "Access-Challenge",
        "reply:State": "0x" + state_id.encode().hex(),
        "reply:Reply-Message": msg,
    }


def find_client(db: Session, shortname: str, ip: str) -> m.RadiusClient | None:
    if shortname:
        c = db.scalar(select(m.RadiusClient).where(m.RadiusClient.name == shortname))
        if c:
            return c
    if ip:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for c in db.scalars(select(m.RadiusClient).where(m.RadiusClient.enabled.is_(True))):
            try:
                if addr in ipaddress.ip_network(c.address, strict=False):
                    return c
            except ValueError:
                continue
    return None


def prompt_for(user: m.User, policy: m.Policy) -> str:
    creds = authflow.active_creds(user, policy)
    types = {c.type for c in creds}
    parts = []
    if types & {m.CRED_TOTP, m.CRED_HARDWARE, m.CRED_BACKUP} or not types:
        parts.append("Enter your security code")
    else:
        parts.append("Enter the code you receive")
    opts = []
    if m.CRED_PUSH in types:
        opts.append("1 for a push notification")
    if m.CRED_SMS in types:
        opts.append("2 for a text message")
    if m.CRED_VOICE in types:
        opts.append("3 for a voice call")
    if opts:
        parts.append("or type " + ", ".join(opts))
    return ", ".join(parts) + ":"


class Ctx:
    def __init__(self, ip: str, client_name: str, calling: str):
        self.ip, self.client, self.calling = ip, client_name, calling

    def kw(self) -> dict:
        return {"source_ip": self.calling or self.ip, "client": self.client, "actor_type": "radius", "actor": self.client or "radius"}


def push_ctx(ctx: Ctx) -> dict:
    return {"app": ctx.client or "RADIUS", "ip": ctx.calling or ctx.ip, "type": "radius"}


def finish_push(db: Session, user: m.User, policy: m.Policy, ctx: Ctx, push_id: str, timeout: int) -> dict:
    status = authflow.wait_push(push_id, max(1, timeout))
    db.expire_all()
    if status == "approved":
        authflow.register_success(user)
        audit.record(db, "auth", "radius_auth", username=user.username, method="push", **ctx.kw())
        db.commit()
        return accept_for(user, "Push approved")
    authflow.register_failure(db, user, policy, **ctx.kw())
    audit.record(db, "auth", "radius_auth", result="failure", username=user.username, method="push", detail=f"push {status}", **ctx.kw())
    db.commit()
    return reject("Push was denied or timed out")


def second_factor(db: Session, user: m.User, policy: m.Policy, response: str, ctx: Ctx, state: m.RadiusState | None) -> dict:
    word = response.strip().lower()
    # second round of a number-matching push: wait for the phone
    if state and state.push_id:
        pr = db.get(m.PushRequest, state.push_id)
        remaining = int((pr.expires_at - m.utcnow()).total_seconds()) if pr else 0
        return finish_push(db, user, policy, ctx, state.push_id, remaining)
    if word in PUSH_WORDS and authflow.active_creds(user, policy, [m.CRED_PUSH]):
        pr = authflow.create_push(db, user, push_ctx(ctx), policy.push_timeout, number_match=policy.push_number_match)
        if pr.number is not None:
            st = state or new_state(db, user)
            st.push_id = pr.id
            st.expires_at = pr.expires_at
            db.commit()
            return challenge(st.id, f"Push sent. In the Authenticator tap {pr.number}, then press Enter here.")
        db.commit()
        return finish_push(db, user, policy, ctx, pr.id, policy.push_timeout)
    for words, typ in ((SMS_WORDS, m.CRED_SMS), (VOICE_WORDS, m.CRED_VOICE)):
        if word in words:
            creds = authflow.active_creds(user, policy, [typ])
            if not creds:
                break
            authflow.send_oob(db, user, creds[0])
            audit.record(db, "auth", "oob_code_sent", result="info", username=user.username, method=typ, **ctx.kw())
            st = state or new_state(db, user)
            st.rounds += 1
            db.commit()
            return challenge(st.id, "A code was sent. Enter it now:" if typ == m.CRED_SMS else "You will receive a call. Enter the code:")

    ok, method, _ = verify_any(db, user, response, policy.allowed_methods)
    if ok:
        authflow.register_success(user)
        audit.record(db, "auth", "radius_auth", username=user.username, method=method, **ctx.kw())
        db.commit()
        return accept_for(user)
    authflow.register_failure(db, user, policy, **ctx.kw())
    audit.record(db, "auth", "radius_auth", result="failure", username=user.username, detail="invalid security code", **ctx.kw())
    if state and state.rounds < MAX_ROUNDS and not user.locked:
        state.rounds += 1
        db.commit()
        return challenge(state.id, "Invalid code. " + prompt_for(user, policy))
    db.commit()
    return reject("Invalid security code")


def new_state(db: Session, user: m.User, client: m.RadiusClient | None = None) -> m.RadiusState:
    st = m.RadiusState(id=random_token(18), user_id=user.id, client_id=client.id if client else None, expires_at=m.utcnow() + timedelta(minutes=3))
    db.add(st)
    return st


def authenticate(db: Session, body: dict) -> dict:
    username = _val(body, "User-Name", "username").strip()
    password = _val(body, "User-Password", "password")
    state_raw = _val(body, "State", "state")
    ctx = Ctx(
        ip=_val(body, "FreeRADIUS-Client-IP-Address", "NAS-IP-Address", "client_ip"),
        client_name=_val(body, "FreeRADIUS-Client-Shortname", "client"),
        calling=_val(body, "Calling-Station-Id", "calling_station"),
    )
    client = find_client(db, ctx.client, ctx.ip)
    if client and not ctx.client:
        ctx.client = client.name
    if not username:
        return reject()

    # ---- continuing an Access-Challenge ----
    if state_raw:
        st = db.get(m.RadiusState, _decode_state(state_raw))
        if not st or st.expires_at < m.utcnow():
            return reject("Session expired, please try again")
        user = db.get(m.User, st.user_id)
        if not user or user.username != username:
            return reject()
        policy = authflow.resolve_policy(db, user, client)
        if user.status != "active" or authflow.is_locked(user):
            return reject("Account locked")
        return second_factor(db, user, policy, password, ctx, st)

    user = authflow.find_user(db, username)
    policy = authflow.resolve_policy(db, user, client)

    # ---- OTP-only mode: first factor validated elsewhere ----
    if policy.first_factor == "none":
        if not user:
            audit.record(db, "auth", "radius_auth", result="failure", username=username, detail="unknown user", **ctx.kw())
            db.commit()
            return reject()
        if user.status != "active" or authflow.is_locked(user):
            audit.record(db, "auth", "radius_auth", result="failure", username=username, detail="locked or disabled", **ctx.kw())
            db.commit()
            return reject("Account locked or disabled")
        return second_factor(db, user, policy, password, ctx, None)

    # ---- first factor ----
    if user and (user.status != "active" or authflow.is_locked(user)):
        audit.record(db, "auth", "radius_auth", result="failure", username=username, detail="locked or disabled", **ctx.kw())
        db.commit()
        return reject("Account locked or disabled")

    user, ok = authflow.check_first_factor(db, username, password)
    appended_code = None
    if not ok and user and policy.radius_mode in ("append", "both"):
        for n in sorted({c.digits for c in authflow.active_creds(user, policy)} | {6}, reverse=True):
            if len(password) > n and password[-n:].isdigit():
                _, ok2 = authflow.check_first_factor(db, username, password[:-n])
                if ok2:
                    ok, appended_code = True, password[-n:]
                    break
    if user:
        policy = authflow.resolve_policy(db, user, client)
    if not user or not ok:
        if user:
            authflow.register_failure(db, user, policy, **ctx.kw())
        audit.record(db, "auth", "radius_auth", result="failure", username=username, detail="invalid first factor", **ctx.kw())
        db.commit()
        return reject()

    # ---- emergency mode: password verified above; second factor skipped while an admin's break-glass is on ----
    em = emergency.applies(db, user, client)
    if em:
        authflow.register_success(user)
        audit.record(db, "auth", "radius_auth", username=user.username, method="emergency",
                     detail=f"second factor skipped: emergency mode ({em['reason']})", **ctx.kw())
        db.commit()
        return accept_for(user)

    if not authflow.has_usable_credential(user, policy, radius=True):
        if authflow.grace_allows(policy):
            authflow.register_success(user)
            audit.record(db, "auth", "radius_auth", username=user.username, method="grace", detail="no credential; allowed by policy", **ctx.kw())
            db.commit()
            return accept_for(user, "Please enroll a sign-in method in the self-service portal")
        audit.record(db, "auth", "radius_auth", result="failure", username=user.username, detail="no credential enrolled", **ctx.kw())
        db.commit()
        return reject("No sign-in method enrolled. Contact the help desk.")

    if appended_code:
        return second_factor(db, user, policy, appended_code, ctx, None)
    if policy.radius_mode == "append":
        if policy.auto_push and authflow.active_creds(user, policy, [m.CRED_PUSH]):
            return second_factor(db, user, policy, "push", ctx, None)
        authflow.register_failure(db, user, policy, **ctx.kw())
        audit.record(db, "auth", "radius_auth", result="failure", username=user.username, detail="security code missing", **ctx.kw())
        db.commit()
        return reject("Append your security code to your password")
    if policy.auto_push and authflow.active_creds(user, policy, [m.CRED_PUSH]):
        return second_factor(db, user, policy, "push", ctx, None)
    st = new_state(db, user, client)
    db.commit()
    return challenge(st.id, prompt_for(user, policy))


@router.post("/authenticate", dependencies=[Depends(require_radius_key)])
async def radius_authenticate(request: Request, db: Session = Depends(get_db)):
    body = await request.json()
    from starlette.concurrency import run_in_threadpool

    return await run_in_threadpool(authenticate, db, body)


@router.post("/accounting", dependencies=[Depends(require_radius_key)])
async def radius_accounting(request: Request, db: Session = Depends(get_db)):
    body = await request.json()
    audit.record(
        db, "auth", "radius_accounting", result="info", actor_type="radius",
        username=_val(body, "User-Name"), client=_val(body, "FreeRADIUS-Client-Shortname"),
        source_ip=_val(body, "Calling-Station-Id", "Framed-IP-Address"),
        detail=f"{_val(body, 'Acct-Status-Type')} session={_val(body, 'Acct-Session-Id')}",
    )
    db.commit()
    return {}


@router.get("/clients.conf", response_class=PlainTextResponse, dependencies=[Depends(require_radius_key)])
def clients_conf(db: Session = Depends(get_db)):
    """Rendered FreeRADIUS clients file, pulled by the FreeRADIUS container's sync loop."""
    out = ["# Generated by OpenMFA - do not edit; manage clients in the admin console", ""]
    for c in db.scalars(select(m.RadiusClient).where(m.RadiusClient.enabled.is_(True)).order_by(m.RadiusClient.name)):
        secret = decrypt(c.secret_enc).replace("\\", "\\\\").replace('"', '\\"')
        name = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in c.name)
        out += [f"client {name} {{", f"\tipaddr = {c.address}", f'\tsecret = "{secret}"', f"\tshortname = {name}", f"\tnas_type = {c.nas_type or 'other'}", "\trequire_message_authenticator = auto", "}", ""]
    return "\n".join(out)
