"""Endpoints called by FreeRADIUS rlm_rest.

Response contract: always HTTP 200 with rlm_rest JSON attributes.
  * Accept:    reply attributes only (no Response-Packet-Type)
  * Challenge: control:Response-Packet-Type = Access-Challenge + reply:State + reply:Reply-Message
  * Reject:    control:Response-Packet-Type = Access-Reject + reply:Reply-Message
The unlang in deploy/freeradius/sites-available/openmfa maps these to handled/reject/ok.
"""
import ipaddress
import json
import re
from collections.abc import Callable
from datetime import timedelta

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..db import get_db
from ..deps import RATE_WINDOW_MIN, recent_ip_failures
from ..security import ct_equal, decrypt, lookup_hash, random_token
from ..services import attempts, audit, authflow, directory, emergency, providers, radius_trace, readiness
from ..services.otp import already_used, verify_any

router = APIRouter(prefix="/api/radius", tags=["radius"])

PUSH_WORDS = {"1", "push", "p"}
SMS_WORDS = {"2", "sms", "text", "s"}
VOICE_WORDS = {"3", "voice", "call", "v"}
MAX_ROUNDS = 5
BAD_PASSWORD, BAD_CODE, UNKNOWN_USER, UNREACHABLE = "invalid first factor", "invalid security code", "unknown user", "directory unreachable"
USED_CODE = "security code already used"
GUESSES = (BAD_PASSWORD, BAD_CODE, USED_CODE, UNKNOWN_USER)  # what counts toward the limit per caller
CALLER_LIMIT = "too many failed sign-ins from this caller"


_BYTE_ESCAPE = re.compile(rb"\\(?:u00([89A-Fa-f][0-9A-Fa-f])|.)", re.DOTALL)


async def read_body(request: Request) -> dict:
    """The JSON body. Raises ValueError if it is not a JSON object.

    FreeRADIUS writes attribute values byte by byte, and what comes out depends on the processor. On Intel/AMD every byte from 0x80 becomes
    an escape of its own, so one accented letter arrives as two characters. On ARM such bytes are sent as they are, which is not even valid
    JSON for binary attributes such as Message-Authenticator. Turn both back into the original bytes and read those as UTF-8."""
    raw = await request.body()
    if request.headers.get("user-agent", "").startswith("FreeRADIUS"):
        raw = _BYTE_ESCAPE.sub(lambda x: bytes([int(x[1], 16)]) if x[1] else x[0], raw)
        body = json.loads(raw.decode("utf-8", "replace"), strict=False)
    else:
        body = json.loads(raw)
    if not isinstance(body, dict):
        raise ValueError("not a JSON object")
    return body


async def json_body(request: Request) -> dict:
    try:
        return await read_body(request)
    except ValueError as e:
        raise HTTPException(400, "The request body must be a JSON object") from e


async def require_radius_key(request: Request, db: Session = Depends(get_db), x_api_key: str = Header(default="")) -> None:
    """API key from the X-API-Key header, or from the Tmp-String-9 attribute that the
    FreeRADIUS virtual server adds to the JSON body (rlm_rest 3.2 can't set custom headers)."""
    key = x_api_key
    if not key and request.method == "POST":
        try:
            key = _val(await read_body(request), "Tmp-String-9", "api_key")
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


_WITH_PORT = re.compile(r"(\d+\.\d+\.\d+\.\d+):\d+|\[([0-9A-Fa-f:.]+)\](?::\d+)?")


def clean_caller(raw: str) -> str:
    """Calling-Station-Id as it is recorded and limited: an address is written in one way and without a port (a new port for every connection
    would get around the limit), anything else, such as a MAC address, stays as it is. Fits the audit log's column."""
    s = raw.replace("\0", "").strip()
    if found := _WITH_PORT.fullmatch(s):
        s = found[1] or found[2]
    try:
        ip = ipaddress.ip_address(s)
        return str(getattr(ip, "ipv4_mapped", None) or ip)[:64]
    except ValueError:
        return s[:64]


class Ctx:
    def __init__(self, ip: str, client_name: str, calling: str, trace: radius_trace.Trace | None = None):
        self.ip, self.client, self.calling = ip, client_name, clean_caller(calling)
        self.trace = trace or radius_trace.Trace()

    def kw(self) -> dict:
        return {"source_ip": self.calling or self.ip, "client": self.client, "actor_type": "radius", "actor": self.client or "radius"}


def note(db: Session, ctx: Ctx, *, result: str = "success", username: str = "", method: str = "", detail: str = "") -> None:
    """Record a sign-in event in the audit log, and its reason in the trace of this request."""
    ctx.trace.method, ctx.trace.reason = method, detail
    audit.record(db, "auth", "radius_auth", result=result, username=username, method=method, detail=detail, **ctx.kw())


def push_ctx(ctx: Ctx) -> dict:
    return {"app": ctx.client or "RADIUS", "ip": ctx.calling or ctx.ip, "type": "radius"}


def finish(db: Session, user: m.User, ctx: Ctx, method: str, msg: str = "", detail: str = "", state_id: str | None = None) -> dict:
    """The only way to an Access-Accept. Refuses if the account was locked or disabled while the attempt was being checked."""
    if state_id:
        db.execute(delete(m.RadiusState).where(m.RadiusState.id == state_id).execution_options(synchronize_session=False))  # signs in once
    if not authflow.claim_success(db, user):
        note(db, ctx, result="failure", username=user.username, method=method, detail="locked or disabled")
        db.commit()
        return reject("Account locked or disabled")
    note(db, ctx, username=user.username, method=method, detail=detail)
    db.commit()
    return accept_for(user, msg)


def finish_push(db: Session, user: m.User, policy: m.Policy, ctx: Ctx, push_id: str, timeout: int, slot: attempts.Slot, state_id: str | None) -> dict:
    slot.release()  # nothing left to guess, and waiting for a person must not hold up other sign-ins
    ctx.trace.waited = True
    status = authflow.wait_push(push_id, max(1, timeout))
    db.expire_all()
    if status == "approved":
        return finish(db, user, ctx, "push", "Push approved", state_id=state_id)
    if status != "consumed":  # approved, but already used by another request: refused, not a failed attempt
        authflow.register_failure(db, user, policy, **ctx.kw())
    note(db, ctx, result="failure", username=user.username, method="push", detail=f"push {status}")
    db.commit()
    return reject("Push was denied or timed out")


def next_round(db: Session, state: m.RadiusState) -> bool:
    """Count one more answer to this challenge. Counted in the database, so parallel answers cannot get extra rounds."""
    return db.execute(update(m.RadiusState).where(m.RadiusState.id == state.id, m.RadiusState.rounds < MAX_ROUNDS)
                      .values(rounds=m.RadiusState.rounds + 1).execution_options(synchronize_session=False)).rowcount == 1


def cannot_send(db: Session, user: m.User, policy: m.Policy, ctx: Ctx, state: m.RadiusState | None, method: str, detail: str, msg: str) -> dict:
    """A push or code was not sent. Offer the other methods if this NAS can show a challenge; never a failed attempt."""
    note(db, ctx, result="failure", username=user.username, method=method, detail=detail)
    if policy.radius_mode == "append" and not state:
        db.commit()
        return reject(msg)
    st = state or new_state(db, user)
    db.flush()
    more = next_round(db, st)
    db.commit()
    return challenge(st.id, f"{msg} {prompt_for(user, policy)}") if more else reject(msg)


def second_factor(db: Session, user: m.User, policy: m.Policy, response: str, ctx: Ctx, state: m.RadiusState | None, slot: attempts.Slot) -> dict:
    word = response.strip().lower()
    # second round of a number-matching push: wait for the phone
    if state and state.push_id:
        pr = db.get(m.PushRequest, state.push_id)
        remaining = int((pr.expires_at - m.utcnow()).total_seconds()) if pr else 0
        db.commit()
        return finish_push(db, user, policy, ctx, state.push_id, remaining, slot, state.id)
    if word in PUSH_WORDS and authflow.active_creds(user, policy, [m.CRED_PUSH]):
        try:
            pr = authflow.create_push(db, user, push_ctx(ctx), policy.push_timeout, number_match=policy.push_number_match)
        except authflow.TooManyPrompts:
            return cannot_send(db, user, policy, ctx, state, "push", "too many push requests", "Too many push requests.")
        if pr.number is not None:
            st = state or new_state(db, user)
            st.push_id = pr.id
            st.expires_at = pr.expires_at
            db.commit()
            return challenge(st.id, f"Push sent. In the Authenticator tap {pr.number}, then press Enter here.")
        db.commit()
        return finish_push(db, user, policy, ctx, pr.id, policy.push_timeout, slot, state.id if state else None)
    for words, typ in ((SMS_WORDS, m.CRED_SMS), (VOICE_WORDS, m.CRED_VOICE)):
        if word in words:
            creds = authflow.active_creds(user, policy, [typ])
            if not creds:
                break
            try:
                authflow.send_oob(db, user, creds[0])
            except authflow.TooManyPrompts:
                return cannot_send(db, user, policy, ctx, state, typ, "too many codes sent", "Too many codes were sent.")
            except providers.DeliveryError:
                return cannot_send(db, user, policy, ctx, state, typ, "code could not be delivered", "The code could not be sent.")
            audit.record(db, "auth", "oob_code_sent", result="info", username=user.username, method=typ, **ctx.kw())
            st = state or new_state(db, user)
            db.commit()
            return challenge(st.id, "A code was sent. Enter it now:" if typ == m.CRED_SMS else "You will receive a call. Enter the code:")

    ok, method, _ = verify_any(db, user, response, policy.allowed_methods)
    if ok:
        return finish(db, user, ctx, method, state_id=state.id if state else None)
    reused = already_used(user, response, policy.allowed_methods)
    authflow.register_failure(db, user, policy, **ctx.kw())
    note(db, ctx, result="failure", username=user.username, detail=USED_CODE if reused else BAD_CODE)
    again = bool(state) and not user.locked and next_round(db, state)
    db.commit()
    return challenge(state.id, "Invalid code. " + prompt_for(user, policy)) if again else reject("Invalid security code")


def new_state(db: Session, user: m.User, client: m.RadiusClient | None = None) -> m.RadiusState:
    st = m.RadiusState(id=random_token(18), user_id=user.id, client_id=client.id if client else None, expires_at=m.utcnow() + timedelta(minutes=3))
    db.add(st)
    return st


def enter_caller(db: Session, client: m.RadiusClient | None, ctx: Ctx) -> attempts.Slot:
    """A slot for one guess by this caller of this device. Usernames that do not exist have no account to lock, and to OpenMFA every
    request comes from the VPN, so the caller is all there is to limit. Raises attempts.LimitReached or attempts.Busy.

    No limit without a caller: a device that leaves it out, or sends its own address, would shut out all of its users at once."""
    limit = get_settings().radius_max_failures_per_caller
    if limit <= 0 or not ctx.calling or ctx.calling in (clean_caller(ctx.ip), "0.0.0.0", "::") or (client and not client.limit_callers):
        return attempts.Slot()
    return attempts.enter(db, attempts.caller_key(ctx.client, ctx.calling),
                          lambda: recent_ip_failures(db, ctx.calling, ("radius_auth",), only_details=GUESSES, client=ctx.client), limit)


def authenticate(db: Session, body: dict, trace: radius_trace.Trace | None = None) -> dict:
    username = _val(body, "User-Name", "username").strip()
    password = "" if radius_trace.NO_PASSWORD in body else _val(body, "User-Password", "password")
    state_raw = _val(body, "State", "state")
    ctx = Ctx(
        ip=_val(body, "FreeRADIUS-Client-IP-Address", "NAS-IP-Address", "client_ip"),
        client_name=_val(body, "FreeRADIUS-Client-Shortname", "client"),
        calling=_val(body, "Calling-Station-Id", "calling_station"),
        trace=trace,
    )
    client = find_client(db, ctx.client, ctx.ip)
    if client and not ctx.client:
        ctx.client = client.name
    ctx.trace.client, ctx.trace.username, ctx.trace.caller = ctx.client, username, ctx.calling
    if not username or len(username) > 150:  # longer than any we can have
        ctx.trace.reason = "username missing or too long"
        return reject()
    if not state_raw and (kind := radius_trace.password_kind(body)) != radius_trace.PAP:
        # MS-CHAPv2 and the like send a proof instead of the password, and no code can be checked with it. Nothing was guessed.
        note(db, ctx, result="failure", username=username, detail=f"no readable password ({kind}): the device must use PAP")
        db.commit()
        return reject()

    st = None
    if state_raw:
        st = db.get(m.RadiusState, _decode_state(state_raw))
        if not st or st.expires_at < m.utcnow():
            ctx.trace.reason = radius_trace.EXPIRED
            return reject("Session expired, please try again")
    if st and st.push_id:  # waits for the phone; the answer is not a guess
        return check_attempt(db, username, password, st, client, ctx, attempts.Slot())
    try:
        caller = enter_caller(db, client, ctx)
    except (attempts.LimitReached, attempts.Busy) as e:
        full = isinstance(e, attempts.LimitReached)
        note(db, ctx, result="failure", username=username, detail=CALLER_LIMIT if full else attempts.BUSY)
        db.commit()
        return reject(f"Too many failed sign-ins. Try again in {RATE_WINDOW_MIN} minutes." if full else "Too many sign-ins at once, please try again")
    with caller:
        return check_attempt(db, username, password, st, client, ctx, caller)


def check_attempt(db: Session, username: str, password: str, st: m.RadiusState | None, client: m.RadiusClient | None, ctx: Ctx, caller: attempts.Slot) -> dict:
    # ---- continuing an Access-Challenge ----
    if st:
        user = db.get(m.User, st.user_id)
        if not user or user.username != username:
            return reject()
        policy = authflow.resolve_policy(db, user, client)
        if user.status != "active" or authflow.is_locked(user):
            return reject("Account locked")
        if st.push_id:  # waits for the phone; the answer is not a guess
            return second_factor(db, user, policy, password, ctx, st, caller)
        return with_slot(db, user, policy, username, ctx, caller, lambda slot: second_factor(db, user, policy, password, ctx, st, slot))

    user = authflow.find_user(db, username)
    policy = authflow.resolve_policy(db, user, client)

    # ---- OTP-only mode: first factor validated elsewhere ----
    if policy.first_factor == "none":
        if not user:
            note(db, ctx, result="failure", username=username, detail=UNKNOWN_USER)
            db.commit()
            return reject()
        if user.status != "active" or authflow.is_locked(user):
            note(db, ctx, result="failure", username=username, detail="locked or disabled")
            db.commit()
            return reject("Account locked or disabled")
        return with_slot(db, user, policy, username, ctx, caller, lambda slot: second_factor(db, user, policy, password, ctx, None, slot))

    # ---- first factor ----
    if user and (user.status != "active" or authflow.is_locked(user)):
        note(db, ctx, result="failure", username=username, detail="locked or disabled")
        db.commit()
        return reject("Account locked or disabled")

    if user:
        return with_slot(db, user, policy, username, ctx, caller, lambda slot: password_and_code(db, user, policy, client, username, password, ctx, slot))
    return password_and_code(db, None, policy, client, username, password, ctx, caller)


def with_slot(db: Session, user: m.User, policy: m.Policy, username: str, ctx: Ctx, caller: attempts.Slot,
              check: Callable[[attempts.Slot], dict]) -> dict:
    """Run one guess while holding an attempt slot, so parallel guesses cannot pass the lockout threshold. The check gets it together with
    the caller's slot, and may release both early."""
    def refuse(detail: str, msg: str) -> dict:
        note(db, ctx, result="failure", username=username, detail=detail)
        db.commit()
        return reject(msg)

    try:
        slot = attempts.Stacked(caller, attempts.enter_user(db, user, policy))
    except attempts.Busy:
        return refuse(attempts.BUSY, "Too many sign-ins at once, please try again")
    with slot:
        if user.status != "active" or authflow.is_locked(user):  # locked by an attempt that finished while this one waited
            return refuse("locked or disabled", "Account locked or disabled")
        return check(slot)


def password_and_code(db: Session, user: m.User | None, policy: m.Policy, client: m.RadiusClient | None, username: str, password: str, ctx: Ctx,
                      slot: attempts.Slot) -> dict:
    directory.reset_unavailable()
    user, ok = authflow.check_first_factor(db, username, password)
    unreachable = directory.last_unavailable()  # stays true only if no try got an answer
    appended_code = None
    if not ok and user and policy.radius_mode in ("append", "both"):
        for n in sorted({c.digits for c in authflow.active_creds(user, policy)} | {6}, reverse=True):
            if len(password) > n and password[-n:].isdigit():
                directory.reset_unavailable()
                _, ok2 = authflow.check_first_factor(db, username, password[:-n])
                unreachable = unreachable and directory.last_unavailable()
                if ok2:
                    ok, appended_code = True, password[-n:]
                    break
    if user:
        policy = authflow.resolve_policy(db, user, client)
    if not user or not ok:
        # An outage of the directory is not a guess. Only for users we know: an unknown one may have been checked in another directory.
        unreachable = unreachable and user is not None
        if user and not unreachable:
            authflow.register_failure(db, user, policy, **ctx.kw())
        note(db, ctx, result="failure", username=username, detail=UNREACHABLE if unreachable else BAD_PASSWORD)
        db.commit()
        return reject()

    # ---- emergency mode: password verified above; second factor skipped while an admin's break-glass is on ----
    em = emergency.applies(db, user, client)
    if em:
        return finish(db, user, ctx, "emergency", detail=f"second factor skipped: emergency mode ({em['reason']})")

    if not authflow.has_usable_credential(user, policy, radius=True):
        if authflow.grace_allows(policy):
            return finish(db, user, ctx, "grace", "Please enroll a sign-in method in the self-service portal", "no credential; allowed by policy")
        note(db, ctx, result="failure", username=user.username, detail="no credential enrolled")
        db.commit()
        return reject("No sign-in method enrolled. Contact the help desk.")

    if appended_code:
        return second_factor(db, user, policy, appended_code, ctx, None, slot)
    if policy.radius_mode == "append":
        if policy.auto_push and authflow.active_creds(user, policy, [m.CRED_PUSH]):
            return second_factor(db, user, policy, "push", ctx, None, slot)
        authflow.register_failure(db, user, policy, **ctx.kw())
        note(db, ctx, result="failure", username=user.username, detail="security code missing")
        db.commit()
        return reject("Append your security code to your password")
    if policy.auto_push and authflow.active_creds(user, policy, [m.CRED_PUSH]):
        return second_factor(db, user, policy, "push", ctx, None, slot)
    st = new_state(db, user, client)
    db.commit()
    return challenge(st.id, prompt_for(user, policy))


def traced(db: Session, body: dict) -> dict:
    """authenticate(), remembered for the pilot report. What is recorded never changes the answer."""
    trace = radius_trace.Trace(body)
    try:
        answer = authenticate(db, body, trace)
    except Exception:
        db.rollback()
        trace.save(db, None)
        raise
    trace.save(db, answer)
    return answer


@router.post("/authenticate", dependencies=[Depends(require_radius_key)])
async def radius_authenticate(request: Request, db: Session = Depends(get_db)):
    body = await json_body(request)
    from starlette.concurrency import run_in_threadpool

    return await run_in_threadpool(traced, db, body)


@router.post("/accounting", dependencies=[Depends(require_radius_key)])
async def radius_accounting(request: Request, db: Session = Depends(get_db)):
    body = await json_body(request)
    audit.record(
        db, "auth", "radius_accounting", result="info", actor_type="radius",
        username=_val(body, "User-Name"), client=_val(body, "FreeRADIUS-Client-Shortname"),
        source_ip=clean_caller(_val(body, "Calling-Station-Id", "Framed-IP-Address")),
        detail=f"{_val(body, 'Acct-Status-Type')} session={_val(body, 'Acct-Session-Id')}",
    )
    db.commit()
    return {}


@router.get("/clients.conf", response_class=PlainTextResponse, dependencies=[Depends(require_radius_key)])
def clients_conf(db: Session = Depends(get_db)):
    """Rendered FreeRADIUS clients file, pulled by the FreeRADIUS container's sync loop."""
    readiness.stamp(db, readiness.FREERADIUS, min_age=20)
    out = ["# Generated by OpenMFA - do not edit; manage clients in the admin console", ""]
    for c in db.scalars(select(m.RadiusClient).where(m.RadiusClient.enabled.is_(True)).order_by(m.RadiusClient.name)):
        secret = decrypt(c.secret_enc).replace("\\", "\\\\").replace('"', '\\"')
        name = readiness.shortname(c.name)
        out += [f"client {name} {{", f"\tipaddr = {c.address}", f'\tsecret = "{secret}"', f"\tshortname = {name}", f"\tnas_type = {c.nas_type or 'other'}", "\trequire_message_authenticator = auto", "}", ""]
    return "\n".join(out)


class UnknownClientsIn(BaseModel):
    addresses: list[str]


@router.post("/unknown-clients", dependencies=[Depends(require_radius_key)])
def unknown_clients(body: UnknownClientsIn, db: Session = Depends(get_db)):
    """Addresses FreeRADIUS ignored since the last report, because no client is registered for them. Sent by the container's sync loop."""
    return {"recorded": readiness.record_unknown(db, body.addresses)}


class RepeatsIn(BaseModel):
    clients: dict[str, int]


@router.post("/repeats", dependencies=[Depends(require_radius_key)])
def repeats(body: RepeatsIn, db: Session = Depends(get_db)):
    """Devices that sent a request again while OpenMFA was still working on it: FreeRADIUS drops those, so only its log has them."""
    return {"recorded": radius_trace.record_repeats(db, body.clients)}
