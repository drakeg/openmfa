"""Administrator console API."""
import csv
import io
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request, UploadFile
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings as get_app_settings
from ..db import get_db
from ..deps import client_ip, staff_user
from ..ldap_proxy import service as ldap_service
from ..ldap_proxy.protocol import normalize_bind_name, normalize_dn
from ..security import decrypt, encrypt, hash_password, lookup_hash, random_token
from ..services import audit, backchannel, directory, emergency, providers, pskc, radius_trace, readiness, settings_store, syslog
from ..services import credentials as cs
from ..services.otp import DIGESTS, normalize_secret
from .helpdesk import send_invite, user_summary

router = APIRouter(prefix="/api/admin", tags=["admin"])
admin = staff_user("admin")
super_admin = staff_user("superadmin")
reader = staff_user("admin", allow_auditor_read=True)
staff_any = staff_user("auditor")  # every console shows the emergency banner


def _log(db, s, request, action, detail="", username=""):
    audit.record(db, "admin", action, actor_type="staff", actor=s.username, username=username, source_ip=client_ip(request), detail=detail)


def _commit(db: Session):
    try:
        db.commit()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(409, "That name or identifier is already in use") from e


def _row(obj, fields: list[str]) -> dict:
    return {f: getattr(obj, f) for f in ["id", *fields]}


# ---------------- dashboard ----------------

@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db), s=Depends(reader)):
    now = m.utcnow()
    total_users = db.scalar(select(func.count(m.User.id))) or 0
    enrolled = db.scalar(select(func.count(func.distinct(m.Credential.user_id))).where(m.Credential.status == "active", m.Credential.user_id.is_not(None))) or 0
    locked = db.scalar(select(func.count(m.User.id)).where(m.User.locked.is_(True))) or 0
    by_type = dict(db.execute(select(m.Credential.type, func.count()).where(m.Credential.user_id.is_not(None), m.Credential.status == "active").group_by(m.Credential.type)).all())
    inv = db.scalar(select(func.count(m.Credential.id)).where(m.Credential.type == m.CRED_HARDWARE, m.Credential.user_id.is_(None))) or 0
    since = now - timedelta(days=14)
    rows = db.execute(
        select(m.AuditEvent.ts, m.AuditEvent.result, m.AuditEvent.method)
        .where(m.AuditEvent.ts >= since, m.AuditEvent.action.in_(["radius_auth", "login", "ldap_bind"]))
    ).all()
    days = {(since + timedelta(days=i + 1)).date().isoformat(): {"success": 0, "failure": 0} for i in range(14)}
    methods: dict[str, int] = {}
    s24 = f24 = 0
    for ts, result, method in rows:
        k = ts.date().isoformat()
        if k in days and result in ("success", "failure"):
            days[k][result] += 1
        if result == "success" and method and method != "enroll":
            methods[method] = methods.get(method, 0) + 1
        if ts >= now - timedelta(hours=24):
            s24 += result == "success"
            f24 += result == "failure"
    top_fail = db.execute(
        select(m.AuditEvent.username, func.count()).where(m.AuditEvent.ts >= now - timedelta(days=7), m.AuditEvent.result == "failure", m.AuditEvent.category == "auth")
        .group_by(m.AuditEvent.username).order_by(func.count().desc()).limit(5)
    ).all()
    fraud = db.scalar(select(func.count(m.AuditEvent.id)).where(m.AuditEvent.action == "push_denied", m.AuditEvent.ts >= now - timedelta(days=7))) or 0
    return {
        "users": total_users, "enrolled_users": enrolled, "locked_users": locked,
        "enrollment_rate": round(enrolled / total_users * 100, 1) if total_users else 0,
        "credentials_by_type": by_type, "hardware_in_stock": inv,
        "auth_24h": {"success": s24, "failure": f24},
        "daily": [{"date": k, **v} for k, v in days.items()],
        "methods": methods, "top_failures": [{"username": u, "count": c} for u, c in top_fail],
        "push_denied_7d": fraud,
        "radius_clients": db.scalar(select(func.count(m.RadiusClient.id))) or 0,
        "ldap_apps": db.scalar(select(func.count(m.LdapApp.id))) or 0,
    }


# ---------------- users ----------------

class UserIn(BaseModel):
    username: str | None = None
    email: str | None = None
    display_name: str | None = None
    phone: str | None = None
    password: str | None = None
    status: str | None = None
    group_id: int | None = None
    policy_id: int | None = None


@router.get("/users")
def list_users(q: str = "", status: str = "", enrolled: str = "", source: str = "", group_id: int | None = None,
               sort: str = "username", dir: str = "asc", offset: int = 0, limit: int = 100,
               db: Session = Depends(get_db), s=Depends(reader)):
    stmt = select(m.User)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(m.User.username.ilike(like), m.User.email.ilike(like), m.User.display_name.ilike(like)))
    if status == "locked":
        stmt = stmt.where(m.User.locked.is_(True))
    elif status in ("active", "disabled"):
        stmt = stmt.where(m.User.status == status)
    if enrolled in ("yes", "no"):
        has = select(m.Credential.id).where(m.Credential.user_id == m.User.id, m.Credential.status == "active").exists()
        stmt = stmt.where(has if enrolled == "yes" else ~has)
    if source:
        stmt = stmt.where(m.User.source == source)
    if group_id is not None:
        stmt = stmt.where(m.User.group_id == group_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    col = USER_SORT.get(sort, m.User.username)
    order = col.desc().nulls_last() if dir == "desc" else col.asc().nulls_first()
    users = db.scalars(stmt.order_by(order, m.User.id).offset(offset).limit(min(limit, 500))).all()
    return {"total": total, "items": [user_summary(u) for u in users]}


USER_SORT = {"username": m.User.username, "display_name": m.User.display_name, "status": m.User.status, "source": m.User.source,
             "last_auth_at": m.User.last_auth_at, "created_at": m.User.created_at,
             "credential_count": select(func.count(m.Credential.id)).where(m.Credential.user_id == m.User.id, m.Credential.status == "active")
             .correlate(m.User).scalar_subquery()}
USER_BULK = ("enable", "disable", "unlock", "invite", "delete")


class BulkIn(BaseModel):
    ids: list[int]
    action: str = ""


@router.post("/users/bulk")
def bulk_users(body: BulkIn, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    """Apply one action to many users. Each user gets its own audit event, as if done one at a time."""
    if body.action not in USER_BULK:
        raise HTTPException(400, "Unknown action")
    if not body.ids or len(body.ids) > 500:
        raise HTTPException(400, "Select between 1 and 500 users")
    done, emailed = 0, 0
    for u in db.scalars(select(m.User).where(m.User.id.in_(body.ids))).all():
        if body.action in ("enable", "disable"):
            was_disabled = u.status == "disabled"
            u.status = "active" if body.action == "enable" else "disabled"
            if u.status == "disabled" and not was_disabled:
                backchannel.end_sessions(db, user_id=u.id, reason="user_disabled")
            _log(db, s, request, "user_updated", "status (bulk)", u.username)
        elif body.action == "unlock":
            u.locked, u.locked_until, u.failed_attempts = False, None, 0
            _log(db, s, request, "user_unlocked", "bulk", u.username)
        elif body.action == "invite":
            r = send_invite(db, u)
            emailed += r["emailed"]
            _log(db, s, request, "enrollment_invite_sent", "bulk, " + ("emailed" if r["emailed"] else "no email address"), u.username)
        else:
            for c in list(u.credentials):
                cs.remove(db, u, c)
            backchannel.end_sessions(db, user_id=u.id, reason="user_deleted")
            _log(db, s, request, "user_deleted", "bulk", u.username)
            db.delete(u)
        done += 1
    db.commit()
    return {"ok": True, "count": done, "emailed": emailed}


@router.post("/users")
def create_user(body: UserIn, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    if not body.username:
        raise HTTPException(400, "Username is required")
    u = m.User(username=body.username.strip(), email=body.email or "", display_name=body.display_name or "", phone=body.phone or "",
               group_id=body.group_id, policy_id=body.policy_id, source="local",
               password_hash=hash_password(body.password) if body.password else "")
    db.add(u)
    _commit(db)
    _log(db, s, request, "user_created", username=u.username)
    db.commit()
    return user_summary(u)


@router.patch("/users/{uid}")
def update_user(uid: int, body: UserIn, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    u = db.get(m.User, uid) or _404()
    data = body.model_dump(exclude_unset=True)
    was_disabled = u.status == "disabled"
    for f in ("email", "display_name", "phone", "status", "group_id", "policy_id"):
        if f in data:
            setattr(u, f, data[f] if data[f] is not None or f in ("group_id", "policy_id") else "")
    if data.get("password"):
        if u.source != "local":
            raise HTTPException(400, "Directory users change their password in the directory")
        u.password_hash = hash_password(data["password"])
    if u.status == "disabled" and not was_disabled:
        backchannel.end_sessions(db, user_id=u.id, reason="user_disabled")
    _log(db, s, request, "user_updated", ",".join(k for k in data if k != "password") + (" password" if data.get("password") else ""), u.username)
    _commit(db)
    return user_summary(u)


@router.delete("/users/{uid}")
def delete_user(uid: int, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    u = db.get(m.User, uid) or _404()
    for c in list(u.credentials):
        cs.remove(db, u, c)
    backchannel.end_sessions(db, user_id=u.id, reason="user_deleted")
    _log(db, s, request, "user_deleted", username=u.username)
    db.delete(u)
    db.commit()
    return {"ok": True}


@router.post("/users/import")
async def import_users(file: UploadFile, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    """CSV columns: username,email,display_name,phone,group (header row required)."""
    text = (await file.read()).decode("utf-8-sig")
    groups = {g.name.lower(): g.id for g in db.scalars(select(m.Group))}
    created = skipped = 0
    errors = []
    for i, row in enumerate(csv.DictReader(io.StringIO(text)), start=2):
        uname = (row.get("username") or "").strip()
        if not uname:
            errors.append(f"line {i}: missing username")
            continue
        if db.scalar(select(m.User.id).where(m.User.username == uname)):
            skipped += 1
            continue
        db.add(m.User(username=uname, email=(row.get("email") or "").strip(), display_name=(row.get("display_name") or "").strip(),
                      phone=(row.get("phone") or "").strip(), group_id=groups.get((row.get("group") or "").strip().lower())))
        created += 1
    _log(db, s, request, "users_imported", f"created {created}, skipped {skipped}")
    db.commit()
    return {"created": created, "skipped": skipped, "errors": errors[:50]}


def _404():
    raise HTTPException(404, "Not found")


# ---------------- generic CRUD for config objects ----------------

def crud(path: str, model, fields: list[str], secret_map: dict[str, str] | None = None, guard=None):
    secret_map = secret_map or {}

    def out(o):
        d = _row(o, fields)
        for plain, enc in secret_map.items():
            d[plain] = "********" if getattr(o, enc) else ""
        return d

    @router.get(f"/{path}", name=f"list_{path}")
    def _list(db: Session = Depends(get_db), s=Depends(reader)):
        return [out(o) for o in db.scalars(select(model).order_by(model.id))]

    def apply(o, data):
        for k, v in data.items():
            if k in ("id", "created_at", "last_sync_at", "last_sync_result", "last_used_at"):
                continue
            if k in secret_map:
                if v and v != "********":
                    setattr(o, secret_map[k], encrypt(v))
            elif k in fields:
                setattr(o, k, v)

    @router.post(f"/{path}", name=f"create_{path}")
    def _create(data: dict, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
        o = model()
        for col in model.__table__.columns:
            if col.default is not None and getattr(o, col.key) is None:
                setattr(o, col.key, col.default.arg(None) if col.default.is_callable else col.default.arg)
        apply(o, data)
        if guard:
            guard(db, o, data, creating=True)
        db.add(o)
        _commit(db)
        _log(db, s, request, f"{path}_created", getattr(o, "name", str(o.id)))
        db.commit()
        return out(o)

    @router.patch(f"/{path}/{{oid}}", name=f"update_{path}")
    def _update(oid: int, data: dict, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
        o = db.get(model, oid) or _404()
        apply(o, data)
        if guard:
            guard(db, o, data, creating=False)
        _log(db, s, request, f"{path}_updated", getattr(o, "name", str(o.id)))
        _commit(db)
        return out(o)

    @router.delete(f"/{path}/{{oid}}", name=f"delete_{path}")
    def _delete(oid: int, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
        o = db.get(model, oid) or _404()
        if getattr(o, "is_default", False):
            raise HTTPException(400, "The default policy can't be deleted")
        _log(db, s, request, f"{path}_deleted", getattr(o, "name", str(o.id)))
        db.delete(o)
        _commit(db)
        return {"ok": True}


def _policy_guard(db: Session, p: m.Policy, data: dict, creating: bool):
    if p.grace_until and isinstance(p.grace_until, str):
        p.grace_until = datetime.fromisoformat(p.grace_until)
    bad = [x for x in (p.allowed_methods or []) if x not in m.CRED_TYPES]
    if bad:
        raise HTTPException(400, f"Unknown methods: {bad}")
    if p.radius_mode not in ("challenge", "append", "both") or p.first_factor not in ("directory", "none"):
        raise HTTPException(400, "Invalid RADIUS mode or first-factor setting")
    if data.get("is_default"):
        for other in db.scalars(select(m.Policy).where(m.Policy.id != (p.id or 0))):
            other.is_default = False


def _client_guard(db: Session, c: m.RadiusClient, data: dict, creating: bool):
    import ipaddress

    try:
        ipaddress.ip_network(c.address, strict=False)
    except ValueError as e:
        raise HTTPException(400, "Address must be an IP address or CIDR range") from e
    if creating and not c.secret_enc:
        raise HTTPException(400, "A shared secret is required")
    if not isinstance(c.limit_callers, bool):
        raise HTTPException(400, "limit_callers must be true or false")


POLICY_FIELDS = ["name", "description", "is_default", "allowed_methods", "first_factor", "radius_mode", "auto_push", "push_number_match", "push_timeout",
                 "enroll_requires_invite",
                 "no_credential_action", "grace_until", "lockout_threshold", "lockout_minutes", "allow_self_enroll", "max_credentials",
                 "remember_device_days", "temp_code_max_hours"]
crud("policies", m.Policy, POLICY_FIELDS, guard=_policy_guard)
def _group_guard(db: Session, g: m.Group, data: dict, creating: bool):
    attrs = g.reply_attributes or {}
    if not isinstance(attrs, dict) or not all(isinstance(k, str) and isinstance(v, (str, int)) for k, v in attrs.items()):
        raise HTTPException(400, "Reply attributes must be name/value pairs")
    from .radius import SAFE_ATTR

    bad = [k for k in attrs if not k or not set(k) <= SAFE_ATTR]
    if bad:
        raise HTTPException(400, f"Invalid attribute names: {bad}")


crud("groups", m.Group, ["name", "description", "policy_id", "ldap_group_dn", "reply_attributes"], guard=_group_guard)
crud("radius-clients", m.RadiusClient, ["name", "address", "nas_type", "description", "policy_id", "enabled", "limit_callers", "created_at"],
     {"secret": "secret_enc"}, guard=_client_guard)
LDAP_APP_FIELDS = ["name", "description", "enabled", "allowed_networks", "directory_id", "policy_id", "group_ids", "mfa_mode",
                   "service_account_dns", "require_tls", "allow_search", "allow_user_search", "search_base_dn",
                   "max_search_results", "created_at", "last_used_at"]


def _ldap_app_guard(db: Session, a: m.LdapApp, data: dict, creating: bool):
    import ipaddress

    def bad(msg: str):
        raise HTTPException(400, msg)

    name = a.name.strip() if isinstance(a.name, str) else ""
    if not 1 <= len(name) <= 100:
        bad("Name is required")
    a.name = name
    if not isinstance(a.description, str) or len(a.description) > 300:
        bad("Invalid value for description")

    nets = a.allowed_networks
    if not isinstance(nets, list) or not nets:
        bad("Add at least one client IP address or CIDR range")
    if len(nets) > 50:
        bad("Invalid network: at most 50 entries are allowed")
    cleaned = []
    for x in nets:
        try:
            if not isinstance(x, str):
                raise ValueError
            ipaddress.ip_network(x.strip(), strict=False)
        except ValueError:
            bad(f"Invalid network: {x}")
        cleaned.append(x.strip())
    a.allowed_networks = cleaned

    d = db.get(m.Directory, a.directory_id) if isinstance(a.directory_id, int) and not isinstance(a.directory_id, bool) else None
    if d is None or d.kind not in ("ad", "ldap"):
        bad("Choose an Active Directory or LDAP directory")
    if a.policy_id is not None and (not isinstance(a.policy_id, int) or isinstance(a.policy_id, bool) or db.get(m.Policy, a.policy_id) is None):
        bad("Unknown policy")

    gids = a.group_ids
    if not isinstance(gids, list) or any(not isinstance(g, int) or isinstance(g, bool) for g in gids):
        bad("Unknown group")
    gids = list(dict.fromkeys(gids))
    if gids and db.scalar(select(func.count(m.Group.id)).where(m.Group.id.in_(gids))) != len(gids):
        bad("Unknown group")
    a.group_ids = gids

    if a.mfa_mode not in m.LDAP_MFA_MODES:
        bad("Invalid second-factor mode")

    accounts = a.service_account_dns
    if not isinstance(accounts, list) or len(accounts) > 20:
        bad("Invalid service account: at most 20 entries are allowed")
    seen: dict[str, str] = {}
    for x in accounts:
        if not isinstance(x, str) or not 1 <= len(x.strip()) <= 500 or normalize_bind_name(x.strip()) is None:
            bad(f"Invalid service account: {x}")
        seen.setdefault(x.strip().lower(), x.strip())
    a.service_account_dns = list(seen.values())

    base = a.search_base_dn
    if not isinstance(base, str):
        bad("Search base must be a DN, e.g. ou=People,dc=example,dc=com")
    base = base.strip()
    if base and normalize_dn(base) is None:
        bad("Search base must be a DN, e.g. ou=People,dc=example,dc=com")
    a.search_base_dn = base

    n = a.max_search_results
    if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= 10000:
        bad("Max search results must be between 1 and 10000")

    for f in ("enabled", "require_tls", "allow_search", "allow_user_search"):
        if not isinstance(getattr(a, f), bool):
            bad(f"Invalid value for {f}")


crud("ldap-apps", m.LdapApp, LDAP_APP_FIELDS, guard=_ldap_app_guard)


@router.get("/ldap-proxy/status")
def ldap_proxy_status(db: Session = Depends(get_db), s=Depends(reader)):
    return ldap_service.read_status(db)


crud("directories", m.Directory, ["name", "kind", "url", "start_tls", "verify_tls", "bind_dn", "base_dn", "user_filter", "sync_filter",
                                  "username_attr", "email_attr", "phone_attr", "display_attr", "required_group_dn", "nested_groups", "auto_provision",
                                  "enabled", "priority", "sync_interval_minutes", "last_sync_at", "last_sync_result"], {"bind_password": "bind_password_enc"})


@router.get("/readiness")
def go_live_check(db: Session = Depends(get_db), s=Depends(reader)):
    """What still has to be done before real users depend on this installation."""
    return readiness.report(db)


@router.get("/pilot")
def pilot(db: Session = Depends(get_db), s=Depends(reader)):
    """For each VPN: pilot steps seen, and settings of the device that look wrong."""
    return readiness.pilot(db)


@router.get("/pilot/report.txt")
def pilot_report(db: Session = Depends(get_db), s=Depends(reader)):
    text = f"OpenMFA pilot report, {m.utcnow():%Y-%m-%d %H:%M} UTC\n\n{radius_trace.as_text(db, readiness.pilot(db), 50)}"
    return Response(text, media_type="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=openmfa-pilot.txt"})


@router.get("/pilot/{client_id}/sign-ins")
def pilot_sign_ins(client_id: int, problems: bool = False, db: Session = Depends(get_db), s=Depends(reader)):
    c = db.get(m.RadiusClient, client_id) or _404()
    return radius_trace.sign_ins(db, readiness.shortname(c.name), 50, problems)


@router.get("/radius-clients/unknown")
def unknown_radius_clients(db: Session = Depends(get_db), s=Depends(reader)):
    return [{"address": x.address, "first_seen_at": x.first_seen_at, "last_seen_at": x.last_seen_at} for x in readiness.unknown(db)]


@router.delete("/radius-clients/unknown/{address}")
def dismiss_unknown_radius_client(address: str, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    row = db.get(m.UnknownRadiusClient, address) or _404()
    db.delete(row)
    _log(db, s, request, "radius_unknown_client_dismissed", address)
    db.commit()
    return {"ok": True}


@router.post("/radius-clients/{oid}/reveal-secret")
def reveal_secret(oid: int, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    c = db.get(m.RadiusClient, oid) or _404()
    _log(db, s, request, "radius_secret_revealed", c.name)
    db.commit()
    return {"secret": decrypt(c.secret_enc)}


@router.get("/radius-clients/generate-secret")
def gen_secret(s=Depends(admin)):
    return {"secret": random_token(24)}


class DirTestIn(BaseModel):
    username: str = ""


@router.post("/directories/{oid}/test")
def test_directory(oid: int, body: DirTestIn, db: Session = Depends(get_db), s=Depends(admin)):
    d = db.get(m.Directory, oid) or _404()
    return directory.test(d, body.username)


@router.post("/directories/{oid}/sync")
def sync_directory(oid: int, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    d = db.get(m.Directory, oid) or _404()
    res = directory.sync(db, d)
    _log(db, s, request, "directory_synced", f"{d.name}: {res['message']}")
    db.commit()
    return res


# ---------------- hardware token inventory ----------------

@router.get("/tokens")
def tokens(state: str = "all", q: str = "", db: Session = Depends(get_db), s=Depends(reader)):
    stmt = select(m.Credential).where(m.Credential.type == m.CRED_HARDWARE)
    if state == "unassigned":
        stmt = stmt.where(m.Credential.user_id.is_(None))
    elif state == "assigned":
        stmt = stmt.where(m.Credential.user_id.is_not(None))
    if q:
        stmt = stmt.where(m.Credential.serial.ilike(f"%{q}%"))
    out = []
    for c in db.scalars(stmt.order_by(m.Credential.serial).limit(1000)):
        d = cs.serialize(c)
        d["username"] = c.user.username if c.user else None
        d["user_id"] = c.user_id
        d["model"] = c.data.get("model", "")
        out.append(d)
    return out


@router.post("/tokens/import")
async def import_tokens(file: UploadFile, request: Request, psk: str = Form(""), db: Session = Depends(get_db), s=Depends(admin)):
    """PSKC (RFC 6030) XML, plain or pre-shared-key encrypted, or
    CSV: serial,secret[,format(hex|base32)][,type(hotp|totp)][,digits][,period][,algorithm][,model]"""
    raw = await file.read()
    created, errors = 0, []
    if raw.lstrip()[:1] == b"<":
        try:
            keys = pskc.parse(raw, psk)
        except (pskc.PskcError, ValueError) as e:
            raise HTTPException(400, str(e)) from e
        for k in keys:
            try:
                sp = db.begin_nested()
                db.add(m.Credential(type=m.CRED_HARDWARE, serial=k["serial"], name=k["model"] or "Hardware token", status="active",
                                    secret_enc=encrypt(normalize_secret(k["secret_hex"], "hex")), digits=k["digits"],
                                    period=0 if k["type"] == "hotp" else k["period"], counter=k["counter"] if k["type"] == "hotp" else 0,
                                    data={"model": k["model"]}))
                sp.commit()
                created += 1
            except IntegrityError:
                sp.rollback()
                errors.append(f"{k['serial']}: already exists")
        _log(db, s, request, "tokens_imported", f"{created} tokens (PSKC)")
        db.commit()
        return {"created": created, "errors": errors[:50]}
    text = raw.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text)))
    if rows and rows[0] and rows[0][0].strip().lower() == "serial":
        rows = rows[1:]
    for i, r in enumerate(rows, start=1):
        if not r or not r[0].strip():
            continue
        try:
            sp = db.begin_nested()
            r = [x.strip() for x in r] + [""] * 8
            ser, secret, fmt, typ, digits, period, alg, model = r[:8]
            alg = (alg or "SHA1").upper()
            if alg not in DIGESTS:
                raise ValueError("bad algorithm")
            typ = (typ or "totp").lower()
            c = m.Credential(type=m.CRED_HARDWARE, serial=ser.upper(), name=model or "Hardware token", status="active",
                             secret_enc=encrypt(normalize_secret(secret, fmt or "auto")), algorithm=alg, digits=int(digits or 6),
                             period=0 if typ == "hotp" else int(period or 30), data={"model": model})
            db.add(c)
            sp.commit()
            created += 1
        except Exception as e:  # noqa: BLE001
            sp.rollback()
            errors.append(f"row {i}: {e.__class__.__name__}: {str(e)[:80]}")
    _log(db, s, request, "tokens_imported", f"{created} tokens")
    db.commit()
    return {"created": created, "errors": errors[:50]}


class IdsIn(BaseModel):
    ids: list[int]


@router.post("/tokens/bulk-delete")
def bulk_delete_tokens(body: IdsIn, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    """Delete unassigned hardware tokens. Assigned tokens are skipped, not an error."""
    if not body.ids or len(body.ids) > 1000:
        raise HTTPException(400, "Select between 1 and 1000 tokens")
    deleted, skipped = 0, 0
    for c in db.scalars(select(m.Credential).where(m.Credential.id.in_(body.ids), m.Credential.type == m.CRED_HARDWARE)).all():
        if c.user_id:
            skipped += 1
            continue
        _log(db, s, request, "token_deleted", f"{c.serial} (bulk)")
        db.delete(c)
        deleted += 1
    db.commit()
    return {"deleted": deleted, "skipped": skipped}


@router.delete("/tokens/{cid}")
def delete_token(cid: int, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    c = db.get(m.Credential, cid) or _404()
    if c.type != m.CRED_HARDWARE or c.user_id:
        raise HTTPException(400, "Unassign the token from its user first")
    _log(db, s, request, "token_deleted", c.serial)
    db.delete(c)
    db.commit()
    return {"ok": True}


# ---------------- staff accounts ----------------

class StaffIn(BaseModel):
    username: str | None = None
    display_name: str | None = None
    email: str | None = None
    role: str | None = None
    password: str | None = None
    active: bool | None = None


def _staff_out(x: m.StaffUser) -> dict:
    return {"id": x.id, "username": x.username, "display_name": x.display_name, "email": x.email, "role": x.role, "active": x.active,
            "mfa_enrolled": x.mfa_enrolled, "passkeys": len(x.passkeys or []), "last_login_at": x.last_login_at, "created_at": x.created_at}


@router.get("/staff")
def list_staff(db: Session = Depends(get_db), s=Depends(admin)):
    return [_staff_out(x) for x in db.scalars(select(m.StaffUser).order_by(m.StaffUser.username))]


@router.post("/staff")
def create_staff(body: StaffIn, request: Request, db: Session = Depends(get_db), s=Depends(super_admin)):
    if not body.username or not body.password or len(body.password) < 12:
        raise HTTPException(400, "Username and a password of at least 12 characters are required")
    if body.role not in m.ROLES:
        raise HTTPException(400, "Invalid role")
    x = m.StaffUser(username=body.username.strip(), display_name=body.display_name or "", email=body.email or "", role=body.role,
                    password_hash=hash_password(body.password), must_change_password=True)
    db.add(x)
    _commit(db)
    _log(db, s, request, "staff_created", f"{x.username} ({x.role})")
    db.commit()
    return _staff_out(x)


@router.patch("/staff/{sid}")
def update_staff(sid: int, body: StaffIn, request: Request, db: Session = Depends(get_db), s=Depends(super_admin)):
    x = db.get(m.StaffUser, sid) or _404()
    data = body.model_dump(exclude_unset=True)
    if "role" in data and data["role"] not in m.ROLES:
        raise HTTPException(400, "Invalid role")
    if x.id == s.id and (data.get("active") is False or data.get("role", "superadmin") != "superadmin"):
        raise HTTPException(400, "You can't demote or disable your own account")
    for f in ("display_name", "email", "role", "active"):
        if f in data and data[f] is not None:
            setattr(x, f, data[f])
    if data.get("password"):
        x.password_hash = hash_password(data["password"])
        x.must_change_password = True
        x.failed_attempts = 0
    _log(db, s, request, "staff_updated", x.username)
    db.commit()
    return _staff_out(x)


@router.post("/staff/{sid}/reset-mfa")
def reset_staff_mfa(sid: int, request: Request, db: Session = Depends(get_db), s=Depends(super_admin)):
    x = db.get(m.StaffUser, sid) or _404()
    x.mfa_enrolled, x.totp_secret_enc, x.totp_last_step, x.passkeys = False, "", 0, []
    _log(db, s, request, "staff_mfa_reset", x.username)
    db.commit()
    return _staff_out(x)


@router.delete("/staff/{sid}")
def delete_staff(sid: int, request: Request, db: Session = Depends(get_db), s=Depends(super_admin)):
    x = db.get(m.StaffUser, sid) or _404()
    if x.id == s.id:
        raise HTTPException(400, "You can't delete yourself")
    _log(db, s, request, "staff_deleted", x.username)
    db.delete(x)
    db.commit()
    return {"ok": True}


# ---------------- API keys ----------------

class KeyIn(BaseModel):
    name: str
    scopes: list[str] = ["radius"]


@router.get("/api-keys")
def list_keys(db: Session = Depends(get_db), s=Depends(admin)):
    return [{"id": k.id, "name": k.name, "prefix": k.prefix, "scopes": k.scopes, "created_by": k.created_by, "created_at": k.created_at,
             "last_used_at": k.last_used_at, "revoked": k.revoked} for k in db.scalars(select(m.ApiKey).order_by(m.ApiKey.id))]


@router.post("/api-keys")
def create_key(body: KeyIn, request: Request, db: Session = Depends(get_db), s=Depends(super_admin)):
    key = "omfa_" + random_token(30)
    k = m.ApiKey(name=body.name, prefix=key[:12], key_hash=lookup_hash(key), scopes=body.scopes, created_by=s.username)
    db.add(k)
    _log(db, s, request, "api_key_created", body.name)
    db.commit()
    return {"id": k.id, "key": key}


@router.post("/api-keys/{kid}/revoke")
def revoke_key(kid: int, request: Request, db: Session = Depends(get_db), s=Depends(super_admin)):
    k = db.get(m.ApiKey, kid) or _404()
    k.revoked = True
    _log(db, s, request, "api_key_revoked", k.name)
    db.commit()
    return {"ok": True}


# ---------------- single sign-on apps (OIDC) ----------------

class OidcClientIn(BaseModel):
    name: str
    redirect_uris: list[str]
    public: bool = False
    group_ids: list[int] = []
    enabled: bool = True
    post_logout_uris: list[str] = []
    allow_refresh: bool = False
    refresh_days: int = 30
    require_consent: bool = False
    backchannel_logout_uri: str = ""
    backchannel_logout_session_required: bool = False


def _oidc_dict(c: m.OidcClient) -> dict:
    return {"id": c.id, "name": c.name, "client_id": c.client_id, "public": c.public, "redirect_uris": c.redirect_uris,
            "group_ids": c.group_ids, "enabled": c.enabled, "created_at": c.created_at, "last_used_at": c.last_used_at,
            "post_logout_uris": c.post_logout_uris or [], "allow_refresh": c.allow_refresh, "refresh_days": c.refresh_days,
            "require_consent": c.require_consent, "backchannel_logout_uri": c.backchannel_logout_uri or "",
            "backchannel_logout_session_required": c.backchannel_logout_session_required}


def _oidc_opts(c: m.OidcClient, body: "OidcClientIn") -> None:
    c.post_logout_uris = _check_uris(body.post_logout_uris, required=False)
    if not 1 <= body.refresh_days <= 365:
        raise HTTPException(400, "Refresh token lifetime must be 1–365 days")
    c.allow_refresh, c.refresh_days, c.require_consent = body.allow_refresh, body.refresh_days, body.require_consent
    uri = body.backchannel_logout_uri.strip()
    if uri:
        try:
            uri = backchannel.validate_uri(uri)
        except backchannel.BackchannelError as e:
            raise HTTPException(400, f"Back-channel logout URI: {e}") from e
    c.backchannel_logout_uri = uri
    c.backchannel_logout_session_required = body.backchannel_logout_session_required


def _check_uris(uris: list[str], required: bool = True) -> list[str]:
    out = [u.strip() for u in uris if u.strip()]
    if not out and required:
        raise HTTPException(400, "Add at least one redirect URI")
    for u in out:
        if not _secure_url(u) or "#" in u:
            raise HTTPException(400, f"Redirect URI must use https (or http://localhost for testing) and have no #fragment: {u}")
    return out


@router.get("/sso/apps")
def list_oidc(db: Session = Depends(get_db), s=Depends(reader)):
    from ..services import oidc
    return {"issuer": oidc.issuer(), "apps": [_oidc_dict(c) for c in db.scalars(select(m.OidcClient).order_by(m.OidcClient.name))]}


@router.post("/sso/apps")
def create_oidc(body: OidcClientIn, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    secret = "" if body.public else random_token(32)
    c = m.OidcClient(name=body.name.strip() or "App", client_id="omfa-" + random_token(12).lower().replace("_", "").replace("-", "")[:16],
                     secret_hash=lookup_hash(secret) if secret else "", public=body.public, redirect_uris=_check_uris(body.redirect_uris),
                     group_ids=body.group_ids, enabled=body.enabled)
    _oidc_opts(c, body)
    db.add(c)
    _log(db, s, request, "sso_app_created", c.name)
    db.commit()
    return {**_oidc_dict(c), "client_secret": secret}


@router.put("/sso/apps/{cid}")
def update_oidc(cid: int, body: OidcClientIn, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    c = db.get(m.OidcClient, cid) or _404()
    was_enabled = c.enabled
    c.name, c.redirect_uris, c.group_ids, c.enabled = body.name.strip() or c.name, _check_uris(body.redirect_uris), body.group_ids, body.enabled
    _oidc_opts(c, body)
    if was_enabled and not c.enabled:
        backchannel.end_client_sessions(db, c, "app_disabled")
    if not c.allow_refresh or not c.enabled:
        db.execute(m.OidcRefreshToken.__table__.update().where(m.OidcRefreshToken.client_id == c.client_id).values(revoked=True))
    _log(db, s, request, "sso_app_updated", c.name)
    db.commit()
    return _oidc_dict(c)


@router.post("/sso/apps/{cid}/secret")
def rotate_oidc_secret(cid: int, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    c = db.get(m.OidcClient, cid) or _404()
    if c.public:
        raise HTTPException(400, "Public apps use PKCE and have no secret")
    secret = random_token(32)
    c.secret_hash = lookup_hash(secret)
    _log(db, s, request, "sso_app_secret_rotated", c.name)
    db.commit()
    return {"client_secret": secret}


@router.delete("/sso/apps/{cid}")
def delete_oidc(cid: int, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    c = db.get(m.OidcClient, cid) or _404()
    backchannel.end_client_sessions(db, c, "app_deleted")
    db.execute(m.OidcSession.__table__.delete().where(m.OidcSession.client_id == c.client_id))
    db.execute(m.OidcCode.__table__.delete().where(m.OidcCode.client_id == c.client_id))
    db.execute(m.OidcRefreshToken.__table__.delete().where(m.OidcRefreshToken.client_id == c.client_id))
    db.execute(m.OidcConsent.__table__.delete().where(m.OidcConsent.client_id == c.client_id))
    db.delete(c)
    _log(db, s, request, "sso_app_deleted", c.name)
    db.commit()
    return {"ok": True}


# ---------------- single sign-on apps (SAML) ----------------

class SamlAppIn(BaseModel):
    name: str
    entity_id: str
    acs_url: str
    nameid_format: str = "email"
    sign_response: bool = True
    group_ids: list[int] = []
    enabled: bool = True
    sp_cert: str = ""
    require_signed_requests: bool = False
    slo_url: str = ""
    slo_binding: str = "redirect"
    encrypt_assertions: bool = False
    sp_encryption_cert: str = ""


class SamlMetadataIn(BaseModel):
    xml: str


def _saml_dict(a: m.SamlApp) -> dict:
    from ..services import saml
    def safe_info(pem: str | None) -> tuple[dict, bool]:
        if not pem:
            return {}, False
        try:
            return saml.cert_info(pem), False
        except Exception:  # noqa: BLE001 - a corrupt stored cert must not break the whole list
            return {}, True
    info, _ = safe_info(a.sp_cert)
    enc_info, enc_invalid = safe_info(a.sp_encryption_cert)
    return {"encrypt_assertions": a.encrypt_assertions, "sp_encryption_cert": a.sp_encryption_cert or "",
            "sp_encryption_cert_invalid": enc_invalid,
            "sp_encryption_cert_fingerprint": enc_info.get("fingerprint", ""), "sp_encryption_cert_expires": enc_info.get("not_after"),
            "sp_cert": a.sp_cert or "", "sp_cert_fingerprint": info.get("fingerprint", ""), "sp_cert_expires": info.get("not_after"),
            "require_signed_requests": a.require_signed_requests, "slo_url": a.slo_url or "", "slo_binding": a.slo_binding or "redirect",
            "id": a.id, "name": a.name, "entity_id": a.entity_id, "acs_url": a.acs_url, "nameid_format": a.nameid_format,
            "sign_response": a.sign_response, "group_ids": a.group_ids, "enabled": a.enabled, "created_at": a.created_at,
            "last_used_at": a.last_used_at}


def _secure_url(u: str) -> bool:
    """https with a host, or plain http only to exactly localhost / 127.0.0.1 (not look-alike hosts)."""
    from urllib.parse import urlparse
    try:
        p = urlparse(u)
        host = p.hostname
        p.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError:
        return False
    if not host or p.username is not None or p.password is not None:
        return False
    return p.scheme == "https" or (p.scheme == "http" and host in ("localhost", "127.0.0.1"))


def _saml_apply(db: Session, a: m.SamlApp, body: SamlAppIn) -> None:
    acs, ent = body.acs_url.strip(), body.entity_id.strip()
    if not ent:
        raise HTTPException(400, "Enter the app's entity ID (also called Audience or SP identifier)")
    if not _secure_url(acs):
        raise HTTPException(400, "ACS URL must use https (or http://localhost for testing)")
    if body.nameid_format not in ("email", "username", "persistent"):
        raise HTTPException(400, "NameID format must be email, username or persistent")
    other = db.scalar(select(m.SamlApp).where(m.SamlApp.entity_id == ent, m.SamlApp.id != (a.id or 0)))
    if other:
        raise HTTPException(409, f"{other.name} already uses that entity ID")
    from ..services import saml
    cert = body.sp_cert.strip()
    if cert:
        try:
            cert = saml.load_cert(cert)
        except saml.SamlError as e:
            msg = str(e)
            if "RSA" in msg or "EC" in msg:
                raise HTTPException(400, msg) from e
            raise HTTPException(400, "The app's certificate could not be read. Paste the PEM (-----BEGIN CERTIFICATE-----) or base64 certificate.") from e
    if body.require_signed_requests and not cert:
        raise HTTPException(400, "Add the app's signing certificate to require signed sign-in requests")
    slo = body.slo_url.strip()
    if slo:
        if not _secure_url(slo):
            raise HTTPException(400, "Single logout URL must use https (or http://localhost for testing)")
        if not cert:
            raise HTTPException(400, "Add the app's signing certificate to use single logout")
    if body.slo_binding not in ("redirect", "post"):
        raise HTTPException(400, "Single logout binding must be redirect or post")
    enc = body.sp_encryption_cert.strip()
    if enc:
        try:
            enc = saml.load_encryption_cert(enc)
        except saml.SamlError as e:
            raise HTTPException(400, str(e)) from e
    if body.encrypt_assertions and not enc:
        try:
            saml.load_encryption_cert(cert)  # raises the "add a certificate" message when empty
        except saml.SamlError as e:
            raise HTTPException(400, str(e)) from e
    a.encrypt_assertions, a.sp_encryption_cert = body.encrypt_assertions, enc
    a.sp_cert, a.require_signed_requests, a.slo_url, a.slo_binding = cert, body.require_signed_requests, slo, body.slo_binding
    a.name, a.entity_id, a.acs_url = body.name.strip() or a.name or "App", ent, acs
    a.nameid_format, a.sign_response, a.group_ids, a.enabled = body.nameid_format, body.sign_response, body.group_ids, body.enabled


@router.get("/saml/apps")
def list_saml(db: Session = Depends(get_db), s=Depends(reader)):
    from ..services import saml
    idp = {"entity_id": saml.entity_id(), "sso_url": saml.sso_url(), "metadata_url": saml.entity_id(),
           "certificate": saml.cert_b64(db), "fingerprint": saml.fingerprint(db), "slo_url": saml.slo_url()}
    db.commit()
    return {"idp": idp, "apps": [_saml_dict(a) for a in db.scalars(select(m.SamlApp).order_by(m.SamlApp.name))]}


@router.post("/saml/parse-metadata")
def parse_saml_metadata(body: SamlMetadataIn, s=Depends(admin)):
    from ..services import saml
    try:
        return saml.parse_sp_metadata(body.xml)
    except saml.SamlError as e:
        raise HTTPException(400, str(e)) from e


@router.post("/saml/apps")
def create_saml(body: SamlAppIn, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    a = m.SamlApp()
    _saml_apply(db, a, body)
    db.add(a)
    _log(db, s, request, "sso_app_created", a.name + (" (encrypted assertions)" if a.encrypt_assertions else ""))
    db.commit()
    return _saml_dict(a)


@router.put("/saml/apps/{aid}")
def update_saml(aid: int, body: SamlAppIn, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    a = db.get(m.SamlApp, aid) or _404()
    _saml_apply(db, a, body)
    _log(db, s, request, "sso_app_updated", a.name + (" (encrypted assertions)" if a.encrypt_assertions else ""))
    db.commit()
    return _saml_dict(a)


@router.delete("/saml/apps/{aid}")
def delete_saml(aid: int, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    a = db.get(m.SamlApp, aid) or _404()
    db.execute(m.SamlSession.__table__.delete().where(m.SamlSession.app_id == a.id))
    db.delete(a)
    _log(db, s, request, "sso_app_deleted", a.name)
    db.commit()
    return {"ok": True}


# ---------------- settings ----------------

@router.get("/portal-qr")
def portal_qr(s=Depends(reader)):
    """QR code for posters, onboarding emails and badges: opens the self-service portal."""
    url = get_app_settings().public_url.rstrip("/") + "/"
    return {"url": url, "qr": cs.qr(url)}


@router.get("/settings")
def get_settings_all(db: Session = Depends(get_db), s=Depends(admin)):
    return {k: settings_store.get(db, k, reveal=False) for k in settings_store.DEFAULTS}


@router.put("/settings/{key}")
def put_setting(key: str, value: dict, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    if key not in settings_store.DEFAULTS:
        raise HTTPException(404, "Unknown settings section")
    res = settings_store.put(db, key, value)
    _log(db, s, request, "settings_updated", key)
    db.commit()
    if key == "syslog":
        syslog.apply(db)
    return res


class EmergencyIn(BaseModel):
    reason: str
    minutes: int = 60
    client_ids: list[int] = []
    group_ids: list[int] = []


def _emergency_out(db: Session, v: dict | None) -> dict:
    if not v:
        return {"active": False}
    names = lambda model, ids: [x.name for x in db.scalars(select(model).where(model.id.in_(ids))).all()] if ids else []  # noqa: E731
    return {"active": True, **v, "clients": names(m.RadiusClient, v["client_ids"]), "groups": names(m.Group, v["group_ids"])}


@router.get("/emergency")
def emergency_status(db: Session = Depends(get_db), s=Depends(staff_any)):
    out = _emergency_out(db, emergency.status(db))
    db.commit()  # persists a lazy expiry
    return out


@router.post("/emergency")
def emergency_start(body: EmergencyIn, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    if len(body.reason.strip()) < 5:
        raise HTTPException(400, "Give a reason (at least 5 characters)")
    if not 15 <= body.minutes <= emergency.MAX_MINUTES:
        raise HTTPException(400, "Duration must be between 15 minutes and 12 hours")
    v = emergency.start(db, s.username, body.reason, body.minutes, body.client_ids, body.group_ids)
    out = _emergency_out(db, v)
    scope = ", ".join(out["clients"] + out["groups"]) or "all RADIUS clients and users"
    _log(db, s, request, "emergency_mode_enabled", f"{body.minutes} min; scope: {scope}; reason: {v['reason']}")
    db.commit()
    return out


@router.delete("/emergency")
def emergency_stop(request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    if emergency.stop(db, s.username):
        _log(db, s, request, "emergency_mode_disabled")
    db.commit()
    return {"active": False}


LOGO_MAX = 256 * 1024
_LOGO_MAGIC = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff": "image/jpeg"}


def _logo_type(data: bytes) -> str | None:
    for magic, mime in _LOGO_MAGIC.items():
        if data.startswith(magic):
            return mime
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


@router.post("/settings/branding/logo")
async def upload_logo(file: UploadFile, request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    """Organization logo shown on every sign-in page and console. PNG, JPEG or WebP only (no SVG: it can carry script)."""
    data = await file.read(LOGO_MAX + 1)
    if len(data) > LOGO_MAX:
        raise HTTPException(413, "Logo must be 256 KB or smaller")
    mime = _logo_type(data)
    if not mime:
        raise HTTPException(400, "Logo must be a PNG, JPEG or WebP image")
    settings_store.set_logo(db, mime, data)
    _log(db, s, request, "logo_updated", f"{mime}, {len(data)} bytes")
    db.commit()
    return {"logo_url": settings_store.logo_url(db)}


@router.delete("/settings/branding/logo")
def delete_logo(request: Request, db: Session = Depends(get_db), s=Depends(admin)):
    settings_store.set_logo(db, "", b"")
    _log(db, s, request, "logo_removed")
    db.commit()
    return {"logo_url": ""}


class TestMsgIn(BaseModel):
    to: str


@router.post("/settings/test/{kind}")
def test_delivery(kind: str, body: TestMsgIn, db: Session = Depends(get_db), s=Depends(admin)):
    try:
        if kind == "sms":
            providers.send_sms(db, body.to, "123456")
        elif kind == "voice":
            providers.send_voice(db, body.to, "123456")
        elif kind == "email":
            providers.send_email(db, body.to, "OpenMFA test message", "Email delivery from OpenMFA is working.")
        elif kind == "alert":
            cfg = settings_store.get(db, "alerts")
            if cfg.get("webhook_url"):
                import httpx

                r = httpx.post(cfg["webhook_url"], json={"text": "*OpenMFA test alert*\nAlerts are working.", "event": "test"}, timeout=8)
                if r.status_code >= 300:
                    return {"ok": False, "message": f"Webhook returned {r.status_code}"}
            for to in [x.strip() for x in (cfg.get("emails") or "").split(",") if x.strip()]:
                providers.send_email(db, to, "OpenMFA test alert", "Alerts are working.")
        elif kind == "syslog":
            audit.record(db, "system", "syslog_test", result="info", actor=s.username, detail="Test message from OpenMFA")
            db.commit()
        else:
            raise HTTPException(404)
    except providers.DeliveryError as e:
        return {"ok": False, "message": str(e)}
    return {"ok": True, "message": "Sent"}


# ---------------- audit / reports ----------------

AUDIT_SORT = {"ts": m.AuditEvent.ts, "action": m.AuditEvent.action, "username": m.AuditEvent.username, "result": m.AuditEvent.result,
              "actor": m.AuditEvent.actor, "source_ip": m.AuditEvent.source_ip}


def _audit_query(q: str, category: str, result: str, username: str, days: int, sort: str = "ts", dir: str = "desc"):
    stmt = select(m.AuditEvent).where(m.AuditEvent.ts >= m.utcnow() - timedelta(days=days))
    if category:
        stmt = stmt.where(m.AuditEvent.category == category)
    if result:
        stmt = stmt.where(m.AuditEvent.result == result)
    if username:
        stmt = stmt.where(m.AuditEvent.username == username)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(m.AuditEvent.action.ilike(like), m.AuditEvent.username.ilike(like), m.AuditEvent.actor.ilike(like),
                              m.AuditEvent.detail.ilike(like), m.AuditEvent.source_ip.ilike(like), m.AuditEvent.client.ilike(like)))
    col = AUDIT_SORT.get(sort, m.AuditEvent.ts)
    return stmt.order_by(col.asc() if dir == "asc" else col.desc(), m.AuditEvent.id.desc())


AUDIT_COLS = ["ts", "category", "action", "result", "actor_type", "actor", "username", "method", "source_ip", "client", "detail"]


@router.get("/audit")
def audit_log(q: str = "", category: str = "", result: str = "", username: str = "", days: int = 30, offset: int = 0, limit: int = 100,
              sort: str = "ts", dir: str = "desc", db: Session = Depends(get_db), s=Depends(reader)):
    stmt = _audit_query(q, category, result, username, days, sort, dir)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.offset(offset).limit(min(limit, 500))).all()
    return {"total": total, "items": [{c: getattr(e, c) for c in ["id", *AUDIT_COLS]} for e in items]}


@router.get("/audit/export.csv")
def audit_export(q: str = "", category: str = "", result: str = "", username: str = "", days: int = 30, db: Session = Depends(get_db), s=Depends(reader)):
    stmt = _audit_query(q, category, result, username, days).limit(100000)

    def gen():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(AUDIT_COLS)
        yield buf.getvalue()
        for e in db.scalars(stmt):
            buf.seek(0)
            buf.truncate()
            w.writerow([getattr(e, c) for c in AUDIT_COLS])
            yield buf.getvalue()

    return StreamingResponse(gen(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=openmfa-audit.csv"})


@router.get("/reports/users.csv")
def users_report(db: Session = Depends(get_db), s=Depends(reader)):
    """Credential inventory per user."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["username", "display_name", "email", "status", "locked", "source", "credential_types", "credential_serials", "last_auth_at"])
    for u in db.scalars(select(m.User).order_by(m.User.username)):
        act = [c for c in u.credentials if c.status == "active"]
        w.writerow([u.username, u.display_name, u.email, u.status, u.locked, u.source, " ".join(sorted({c.type for c in act})),
                    " ".join(c.serial for c in act), u.last_auth_at or ""])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=openmfa-users.csv"})

