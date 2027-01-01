"""Is this installation ready for real users? The checks behind Admin → Go-live check, and the facts they need that nothing else records:
when FreeRADIUS, a backup and a restore test were last seen, and which devices FreeRADIUS ignored."""
import ipaddress
import logging
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..security import decrypt
from . import audit, authflow, emergency, radius_trace, settings_store

log = logging.getLogger("openmfa.readiness")

FREERADIUS, BACKUP, RESTORE_TEST = "status_freeradius", "status_backup", "status_restore_test"  # m.Setting rows; not in DEFAULTS, so not editable
FREERADIUS_STALE = timedelta(minutes=3)
BACKUP_STALE = timedelta(days=7)
MAX_UNKNOWN = 200  # anybody can send packets from made-up addresses
MAX_REPORT = 50


# ---------------- facts ----------------

def stamp(db: Session, key: str, min_age: int = 0) -> None:
    """Remember that this happened now. min_age: seconds before the stored time is written again."""
    last = last_seen(db, key)
    if last and (m.utcnow() - last).total_seconds() < min_age:
        return
    value = {"at": m.utcnow().isoformat()}
    row = db.get(m.Setting, key)
    if row:
        row.value = value
    else:
        db.add(m.Setting(key=key, value=value))
    try:
        db.commit()
    except IntegrityError:  # another process was first
        db.rollback()


def last_seen(db: Session, key: str) -> datetime | None:
    row = db.get(m.Setting, key)
    try:
        return datetime.fromisoformat(str(row.value.get("at"))) if row else None
    except (AttributeError, ValueError):
        return None


def shortname(name: str) -> str:
    """The name FreeRADIUS knows a client by, which is also what the audit log has."""
    return "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in name)


def _networks(db: Session) -> list:
    out = []
    for address in db.scalars(select(m.RadiusClient.address).where(m.RadiusClient.enabled.is_(True))):
        try:
            out.append(ipaddress.ip_network(address, strict=False))
        except ValueError:
            continue
    return out


def record_unknown(db: Session, addresses: list[str]) -> int:
    networks, now, n = _networks(db), m.utcnow(), 0
    for text in list(dict.fromkeys(addresses))[:MAX_REPORT]:
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            continue
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if getattr(ip, "scope_id", None):  # fe80::1%eth0: means nothing on another machine
            continue
        if any(ip in net for net in networks):  # registered since the packet was ignored
            continue
        row = db.get(m.UnknownRadiusClient, str(ip))
        if row:
            row.last_seen_at = now
        elif (db.scalar(select(func.count(m.UnknownRadiusClient.address))) or 0) >= MAX_UNKNOWN:
            continue
        else:
            db.add(m.UnknownRadiusClient(address=str(ip), first_seen_at=now, last_seen_at=now))
            audit.record(db, "system", "radius_unknown_client", result="info", source_ip=str(ip), detail="ignored: no RADIUS client has this address")
        try:
            db.commit()
        except IntegrityError:  # another FreeRADIUS reported it at the same moment
            db.rollback()
        n += 1
    return n


def unknown(db: Session) -> list[m.UnknownRadiusClient]:
    """Ignored devices that still have no client, latest first."""
    networks = _networks(db)
    rows = db.scalars(select(m.UnknownRadiusClient).order_by(m.UnknownRadiusClient.last_seen_at.desc(), m.UnknownRadiusClient.address)).all()
    return [r for r in rows if not any(ipaddress.ip_address(r.address) in net for net in networks)]


def undecryptable(db: Session) -> tuple[int, int]:
    """(stored secrets looked at, how many the current OPENMFA_SECRET_KEY cannot read). After a restore with another key that is all."""
    looked = bad = 0
    for col in (m.RadiusClient.secret_enc, m.Credential.secret_enc, m.StaffUser.totp_secret_enc, m.Directory.bind_password_enc):
        for value in db.scalars(select(col).where(col.is_not(None), col != "").limit(5)):
            looked += 1
            bad += not decrypt(value)
    return looked, bad


# ---------------- what the devices send ----------------

PILOT_DAYS = 30
SHARED_CALLER_USERS = 3  # this many users with one caller address between them: probably not their own


def callers(db: Session, c: m.RadiusClient) -> str:
    """What this device puts in Calling-Station-Id. "own": something else than its own address, "none", "shared": the same for everybody,
    "": no sign-in to tell from."""
    events = (m.AuditEvent.action == "radius_auth", m.AuditEvent.client == shortname(c.name), m.AuditEvent.source_ip != "",
              m.AuditEvent.ts >= m.utcnow() - timedelta(days=PILOT_DAYS))
    seen = db.scalars(select(m.AuditEvent.source_ip).where(*events).distinct().limit(100)).all()
    if not seen:
        return ""
    network = ipaddress.ip_network(c.address, strict=False)

    def device(text: str) -> bool:  # without a caller, the audit log has the device's address
        try:
            return ipaddress.ip_address(text) in network
        except ValueError:
            return False

    if all(device(s) for s in seen):
        return "none"
    if len(seen) == 1:
        users = db.scalar(select(func.count(func.distinct(m.AuditEvent.username))).where(*events, m.AuditEvent.result == "success")) or 0
        if users >= SHARED_CALLER_USERS:
            return "shared"
    return "own"


def _callers(db: Session, clients: list[m.RadiusClient], add) -> None:
    title, where = ("callers", "Limit per caller"), "/admin/radius"
    sends = {c.name: callers(db, c) for c in clients}
    shared = [c.name for c in clients if sends[c.name] == "shared" and c.limit_callers]
    none = [c.name for c in clients if sends[c.name] == "none"]
    off = [c.name for c in clients if not c.limit_callers]
    if get_settings().radius_max_failures_per_caller <= 0:
        add("VPN and network devices", *title, "warn", "Turned off, so guesses at made-up usernames are not limited. Set OPENMFA_RADIUS_MAX_FAILURES_PER_CALLER.", where)
    elif shared:
        add("VPN and network devices", *title, "warn", f"{_names(shared)}: all users have the same caller address, so one person's mistakes can shut out everybody. "
            "Have the device send the user's address, or turn off its limit.", where)
    elif none:
        add("VPN and network devices", *title, "warn", f"{_names(none)}: the caller's address is not sent (Calling-Station-Id), so guesses at made-up usernames "
            "are not limited. Turn it on in the device if it can.", where)
    elif off:
        add("VPN and network devices", *title, "warn", f"Turned off for {_names(off)}, so guesses at made-up usernames are not limited there.", where)
    elif any(sends.values()):
        add("VPN and network devices", *title, "ok", "Devices send the caller's address, and too many wrong guesses from one are refused.", where)


def pilot(db: Session) -> list[dict]:
    """For each device, which steps of the pilot (docs/PILOT.md) the audit log has seen in the last PILOT_DAYS. Steps that not every device
    can do are optional."""
    since, out = m.utcnow() - timedelta(days=PILOT_DAYS), []
    for c in db.scalars(select(m.RadiusClient).where(m.RadiusClient.enabled.is_(True)).order_by(m.RadiusClient.name)):
        def last(action: str, *where, name: str = shortname(c.name)) -> datetime | None:
            return db.scalar(select(func.max(m.AuditEvent.ts)).where(m.AuditEvent.action == action, m.AuditEvent.client == name,
                                                                    m.AuditEvent.ts >= since, *where))
        good, bad = m.AuditEvent.result == "success", m.AuditEvent.result == "failure"
        sends = callers(db, c)
        steps = [
            ("Signed in with a code", last("radius_auth", good, m.AuditEvent.method.not_in(("", "push", "grace", "emergency"))), True),
            ("Signed in with a push approval", last("radius_auth", good, m.AuditEvent.method == "push"), True),
            ("Wrong password refused", last("radius_auth", bad, m.AuditEvent.detail == "invalid first factor"), True),
            ("Wrong code refused", last("radius_auth", bad, m.AuditEvent.detail == "invalid security code"), True),
            ("Used code refused the second time", last("radius_auth", bad, m.AuditEvent.detail == "security code already used"), True),
            ("Push denied on the phone", last("radius_auth", bad, m.AuditEvent.detail == "push denied"), True),
            ("Push without an answer refused", last("radius_auth", bad, m.AuditEvent.detail == "push expired"), True),
            ("Accounting received", last("radius_accounting"), False),
        ]
        rows = [{"step": s, "done": bool(at), "required": need, "detail": _ago(at) if at else ""} for s, at, need in steps]
        said = {"own": "", "none": "not sent", "shared": "the same for all users", "": ""}[sends]
        rows.append({"step": "Caller's address received", "done": sends == "own", "required": False, "detail": said})
        found = radius_trace.findings(db, shortname(c.name))
        out.append({"id": c.id, "device": c.name, "shortname": shortname(c.name), "address": c.address, "description": c.description, "steps": rows,
                    "findings": found, "complete": all(r["done"] for r in rows if r["required"]) and not any(f["status"] == "fail" for f in found)})
    return out


# ---------------- checks ----------------

def _ago(t: datetime) -> str:
    s = max(0, int((m.utcnow() - t).total_seconds()))
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if s >= size:
            return f"{s // size} {unit}{'' if s // size == 1 else 's'} ago"
    return "just now"


def _names(names: list[str]) -> str:
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def report(db: Session) -> dict:
    """Checks in the order to work through them. status: ok, warn (works, but look at it) or fail (not safe or not working)."""
    s, now, checks = get_settings(), m.utcnow(), []

    def add(section: str, key: str, title: str, status: str, detail: str, link: str = "") -> None:
        checks.append({"section": section, "key": key, "title": title, "status": status, "detail": detail, "link": link})

    # --- server
    default_keys = s.secret_key.startswith("change-me") or s.radius_api_key.startswith("change-me")
    looked, bad = undecryptable(db)
    if default_keys:
        add("Server", "secrets", "Secret keys", "fail", "OPENMFA_SECRET_KEY or OPENMFA_RADIUS_API_KEY still has its published default. Set both in .env.")
    elif bad:
        add("Server", "secrets", "Secret keys", "fail",
            f"{bad} of {looked} stored secrets cannot be read with this OPENMFA_SECRET_KEY. Put back the key that was in use when they were saved.")
    else:
        add("Server", "secrets", "Secret keys", "ok", "Set, and stored secrets can be read.")
    url = urlsplit(s.public_url)
    if url.scheme == "https":
        add("Server", "https", "HTTPS", "ok", f"Users reach OpenMFA at {s.public_url}.")
    else:
        add("Server", "https", "HTTPS", "fail", f"OPENMFA_PUBLIC_URL is {s.public_url}. Passwords cross the network unencrypted, and phones cannot approve sign-ins.")
    backup, tested = last_seen(db, BACKUP), last_seen(db, RESTORE_TEST)
    if not backup:
        add("Server", "backup", "Backup", "fail", "No backup yet. Run deploy/backup.sh, and schedule it daily.")
    elif now - backup > BACKUP_STALE:
        add("Server", "backup", "Backup", "warn", f"The last backup was {_ago(backup)}. Schedule deploy/backup.sh daily.")
    elif not tested:
        add("Server", "backup", "Backup", "warn", f"Last backup {_ago(backup)}, never tested. Run deploy/restore.sh --test with the newest file.")
    else:
        add("Server", "backup", "Backup", "ok", f"Last backup {_ago(backup)}, last restore test {_ago(tested)}. Keep OPENMFA_SECRET_KEY with your backups.")

    # --- people
    supers = db.scalars(select(m.StaffUser).where(m.StaffUser.role == "superadmin", m.StaffUser.active.is_(True), m.StaffUser.mfa_enrolled.is_(True))).all()
    if not supers:
        add("People", "superadmins", "Super admins", "fail", "No super admin has finished setting up. Open /admin and sign in.", "/admin/staff")
    elif len(supers) == 1:
        add("People", "superadmins", "Super admins", "warn", "Only one can sign in. If they lose their phone, somebody needs access to the server.", "/admin/staff")
    else:
        add("People", "superadmins", "Super admins", "ok", f"{len(supers)} can sign in.", "/admin/staff")
    alerts = settings_store.get(db, "alerts")
    mail_works = settings_store.get(db, "email")["provider"] != "console"
    if alerts["webhook_url"] or (alerts["emails"] and mail_works):
        add("People", "alerts", "Alerts", "ok", "Lockouts and denied push requests are sent to you.", "/admin/settings")
    else:
        add("People", "alerts", "Alerts", "warn", "Alerts have email addresses, but email is not set up." if alerts["emails"] else
            "Nobody is told about lockouts and denied push requests.", "/admin/settings")
    users = db.scalar(select(func.count(m.User.id)).where(m.User.status == "active")) or 0
    enrolled = db.scalar(select(func.count(func.distinct(m.Credential.user_id))).join(m.User, m.User.id == m.Credential.user_id)
                         .where(m.Credential.status == "active", m.User.status == "active")) or 0
    add("People", "enrolled", "Enrolled users", "ok" if users and enrolled == users else "warn",
        f"{enrolled} of {users} active users have a sign-in method." if users else "There are no users yet.", "/admin/reports")

    # --- passwords and rules
    dirs = db.scalars(select(m.Directory).where(m.Directory.enabled.is_(True)).order_by(m.Directory.priority)).all()
    ldap = [d for d in dirs if d.kind != "radius"]
    plain = [d.name for d in ldap if not d.url.lower().startswith("ldaps://") and not d.start_tls]
    unverified = [d.name for d in ldap if not d.verify_tls and d.name not in plain]
    failing = [d.name for d in dirs if (d.last_sync_result or "").startswith("error")]
    if not dirs:
        add("Sign-in rules", "directories", "Directories", "ok", "None connected: passwords are kept in OpenMFA.", "/admin/directories")
    elif plain:
        add("Sign-in rules", "directories", "Directories", "fail", f"Passwords go to {_names(plain)} unencrypted. Use ldaps:// or StartTLS.", "/admin/directories")
    elif failing:
        add("Sign-in rules", "directories", "Directories", "fail", f"The last sync failed: {_names(failing)}.", "/admin/directories")
    elif unverified:
        add("Sign-in rules", "directories", "Directories", "warn",
            f"The certificate of {_names(unverified)} is not verified, so another server could pose as it and collect passwords.", "/admin/directories")
    else:
        add("Sign-in rules", "directories", "Directories", "ok", f"{_names([d.name for d in dirs])}: encrypted.", "/admin/directories")
    policies = db.scalars(select(m.Policy).order_by(m.Policy.id)).all()
    no_lock = [p.name for p in policies if not p.lockout_threshold]
    grace = [p.name for p in policies if authflow.grace_allows(p)]
    if no_lock:
        add("Sign-in rules", "policies", "Policies", "fail", f"No lockout, so passwords and codes can be guessed without limit: {_names(no_lock)}.", "/admin/policies")
    elif grace:
        add("Sign-in rules", "policies", "Policies", "warn", f"Users without a sign-in method get in with only a password: {_names(grace)}. Fine during the rollout.",
            "/admin/policies")
    else:
        add("Sign-in rules", "policies", "Policies", "ok", "Every policy asks for a second factor and locks after failed attempts.", "/admin/policies")
    texts = settings_store.get(db, "sms")["provider"] == "console"
    using = [p.name for p in policies if {m.CRED_SMS, m.CRED_VOICE} & set(p.allowed_methods or [])]
    if texts and using:
        add("Sign-in rules", "texts", "Text messages and calls", "warn",
            f"Allowed by {_names(using)}, but no provider is set up, so codes only go to the server's log. Set one up or take the methods out.", "/admin/settings")
    else:
        add("Sign-in rules", "texts", "Text messages and calls", "ok", "Not used." if not using else "A provider is set up.", "/admin/settings")
    if emergency.status(db):
        add("Sign-in rules", "emergency", "Emergency mode", "fail", "On: VPN sign-ins in its scope need only a password.", "/admin")

    # --- VPN
    clients = db.scalars(select(m.RadiusClient).where(m.RadiusClient.enabled.is_(True)).order_by(m.RadiusClient.name)).all()
    seen = last_seen(db, FREERADIUS)
    if seen and now - seen <= FREERADIUS_STALE:
        add("VPN and network devices", "freeradius", "FreeRADIUS", "ok", "Connected.")
    else:
        add("VPN and network devices", "freeradius", "FreeRADIUS", "fail" if clients else "warn",
            f"Last heard from {_ago(seen)}. Look at: docker compose logs freeradius" if seen else "Never connected. Start it with: docker compose up -d freeradius")
    if not clients:
        add("VPN and network devices", "clients", "RADIUS clients", "warn", "No device is registered yet.", "/admin/radius")
    else:
        weak = [c.name for c in clients if len(decrypt(c.secret_enc)) < 16]
        wide = [c.name for c in clients if (n := ipaddress.ip_network(c.address, strict=False)).num_addresses > (256 if n.version == 4 else 1 << 64)]
        if weak:
            add("VPN and network devices", "clients", "RADIUS clients", "warn", f"Shared secret shorter than 16 characters: {_names(weak)}.", "/admin/radius")
        elif wide:
            add("VPN and network devices", "clients", "RADIUS clients", "warn", f"Open to a very large network: {_names(wide)}. Use the device's own address.",
                "/admin/radius")
        else:
            add("VPN and network devices", "clients", "RADIUS clients", "ok", f"{len(clients)} registered.", "/admin/radius")
        used = set(db.scalars(select(m.AuditEvent.client).where(m.AuditEvent.action == "radius_auth", m.AuditEvent.result == "success",
                                                              m.AuditEvent.ts >= now - timedelta(days=30)).distinct()))
        quiet = [c.name for c in clients if shortname(c.name) not in used]
        add("VPN and network devices", "tried", "Real sign-ins", "warn" if quiet else "ok",
            f"Nobody has signed in through {_names(quiet)} in the last 30 days. Try it with a pilot user." if quiet else "Users sign in through every device.",
            "/admin/audit")
        _callers(db, clients, add)
    ignored = [r.address for r in unknown(db)]
    if ignored:
        add("VPN and network devices", "unknown", "Unknown devices", "warn", f"FreeRADIUS ignores requests from {_names(ignored)}. Add them if they are yours.",
            "/admin/radius")
    counts = {k: sum(c["status"] == k for c in checks) for k in ("ok", "warn", "fail")}
    return {"ready": counts["fail"] == 0, "counts": counts, "checks": checks}
