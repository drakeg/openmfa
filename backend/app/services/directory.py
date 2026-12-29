"""LDAP / Active Directory integration (first-factor validation, lookup and user sync)."""
import logging
import re
import ssl
import struct
import threading
from dataclasses import dataclass, field

from ldap3 import ALL_ATTRIBUTES, BASE, NONE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPCommunicationError, LDAPException
from ldap3.utils.conv import escape_bytes, escape_filter_chars
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models as m
from ..security import decrypt
from . import audit, backchannel

log = logging.getLogger("openmfa.directory")

# Per-thread record of whether the last lookup/authenticate could not reach the directory (as opposed to a wrong password),
# so callers such as the LDAP proxy can answer "unavailable" instead of counting a lockout failure.
_last = threading.local()


def last_unavailable() -> bool:
    return bool(getattr(_last, "unavailable", False))


def reset_unavailable() -> None:
    _last.unavailable = False


class DirectoryError(Exception):
    pass


# OpenLDAP keeps memberOf as an operational attribute, which "*" does not return, so it has to be asked for by name.
USER_ATTRIBUTES = [ALL_ATTRIBUTES, "memberOf"]


def _server(d: m.Directory) -> Server:
    tls = Tls(validate=ssl.CERT_REQUIRED if d.verify_tls else ssl.CERT_NONE)
    return Server(d.url, use_ssl=d.url.lower().startswith("ldaps://"), tls=tls, get_info=NONE, connect_timeout=5)


def _bind(d: m.Directory, dn: str | None = None, pw: str | None = None) -> Connection:
    conn = Connection(
        _server(d),
        user=dn if dn is not None else (d.bind_dn or None),
        password=pw if pw is not None else (decrypt(d.bind_password_enc) or None),
        receive_timeout=10,
        raise_exceptions=False,
    )
    if d.start_tls and not d.url.lower().startswith("ldaps://"):
        conn.open()
        conn.start_tls()
    if not conn.bind():
        raise DirectoryError(f"bind failed: {conn.result.get('description')}")
    return conn


def _attrs(d: m.Directory, entry) -> dict:
    a = entry.entry_attributes_as_dict

    def first(name):
        v = a.get(name) or []
        return str(v[0]) if v else ""

    raw = entry.entry_raw_attributes
    return {
        "dn": entry.entry_dn,
        "username": first(d.username_attr),
        "email": first(d.email_attr),
        "phone": first(d.phone_attr),
        "display_name": first(d.display_attr),
        "groups": [str(g) for g in a.get("memberOf", [])],
        "nested_groups": [],  # only filled in by lookup(nested=True), and when the directory has the option turned on
        "primary_group_sid": _primary_group_sid(raw.get("objectSid"), raw.get("primaryGroupID")),
        "disabled": _ad_disabled(first("userAccountControl")),
    }


def _raw_first(v) -> bytes:
    if isinstance(v, (list, tuple)):
        v = v[0] if v else b""
    return v if isinstance(v, bytes) else str(v or "").encode()


def _primary_group_sid(object_sid, primary_group_id) -> bytes:
    """Active Directory leaves the primary group out of memberOf. Its SID is the user's own with the last part replaced."""
    sid, rid = _raw_first(object_sid), _raw_first(primary_group_id)
    if len(sid) < 12 or len(sid) != 8 + 4 * sid[1] or not rid.isdigit() or int(rid) >= 1 << 32:
        return b""
    return sid[:-4] + struct.pack("<I", int(rid))


MAX_GROUPS = 2000  # groups one user can be in, counting inherited ones, before the directory's answer is not trusted
_FOUND_OR_ABSENT = {0, 10, 32}  # success, referral (a group in another domain), noSuchObject
_NOT_READABLE = 50


@dataclass
class GroupCache:
    """What groups are themselves members of. Kept for one sign-in or one sync, so a removal is seen the next time."""
    parents: dict[str, list[str]] = field(default_factory=dict)
    by_sid: dict[bytes, str] = field(default_factory=dict)


def _checked(conn: Connection, what: str) -> None:
    code = conn.result.get("result")
    if code == _NOT_READABLE:
        log.warning("the service account may not read %s: nested groups above it are not seen", what)
    elif code not in _FOUND_OR_ABSENT:
        # A partial answer would take the user out of a group, and with it out of a stricter policy
        raise DirectoryError(f"could not read {what}: {conn.result.get('description')}")


def _domain_dn(dn: str) -> str:
    """The part of a DN that names the AD domain: the base DN may be an OU that does not hold the groups."""
    found = re.search(r"(?:^|,)\s*(dc\s*=.*)$", dn, re.IGNORECASE)
    return found[1] if found else ""


def _group_by_sid(conn: Connection, sid: bytes, user_dn: str, cache: GroupCache) -> str:
    if sid not in cache.by_sid:
        base = _domain_dn(user_dn)
        dn = ""
        if base:
            conn.search(base, f"(objectSid={escape_bytes(sid)})", SUBTREE, attributes=["cn"], size_limit=2)
            _checked(conn, "the primary group")
            if len(conn.entries) == 1:
                dn = conn.entries[0].entry_dn
        cache.by_sid[sid] = dn
    return cache.by_sid[sid]


def inherited_groups(conn: Connection, user_dn: str, member_of: list[str], primary_sid: bytes, cache: GroupCache) -> list[str]:
    """Groups the user is in only through other groups, plus the AD primary group. Walks up memberOf, which works for Active Directory,
    Samba and OpenLDAP with the memberof overlay. Safe with groups that contain each other. Raises DirectoryError on a partial answer."""
    conn.auto_referrals = False  # a group in another domain is skipped, instead of asking a server nobody set up
    seen = {_norm_dn(g) for g in member_of}
    out: list[str] = []
    todo = list(member_of)
    if primary_sid:
        primary = _group_by_sid(conn, primary_sid, user_dn, cache)
        if primary and _norm_dn(primary) not in seen:
            seen.add(_norm_dn(primary))
            out.append(primary)
            todo.append(primary)
    while todo:
        dn = todo.pop()
        key = _norm_dn(dn)
        if key not in cache.parents:
            conn.search(dn, "(objectClass=*)", BASE, attributes=["memberOf"])
            _checked(conn, f"group {dn}")
            cache.parents[key] = [str(g) for e in conn.entries for g in e.entry_attributes_as_dict.get("memberOf", [])]
        for parent in cache.parents[key]:
            if _norm_dn(parent) in seen:
                continue
            if len(seen) >= MAX_GROUPS:
                raise DirectoryError(f"{user_dn} is in more than {MAX_GROUPS} groups")
            seen.add(_norm_dn(parent))
            out.append(parent)
            todo.append(parent)
    return out


def _in_required_group(d: m.Directory, groups: list[str], nested: list[str]) -> bool:
    return not d.required_group_dn.strip() or _norm_dn(d.required_group_dn) in {_norm_dn(g) for g in [*groups, *nested]}


def _ad_disabled(uac: str) -> bool:
    try:
        return bool(int(uac) & 2)
    except ValueError:
        return False


def _search_user(conn: Connection, d: m.Directory, username: str, nested: bool = False) -> dict | None:
    flt = d.user_filter.replace("{username}", escape_filter_chars(username))
    conn.search(d.base_dn, flt, SUBTREE, attributes=USER_ATTRIBUTES, size_limit=2)
    if len(conn.entries) != 1:
        return None
    info = _attrs(d, conn.entries[0])
    primary = info.pop("primary_group_sid")
    if nested and d.nested_groups:
        info["nested_groups"] = inherited_groups(conn, info["dn"], info["groups"], primary, GroupCache())
    return info


def _norm_dn(dn: str) -> str:
    return re.sub(r"\s*([,=])\s*", r"\1", dn.strip()).lower()


def mapped_groups(db: Session, d: m.Directory) -> list[m.Group]:
    if d.kind == "radius":
        return []  # a RADIUS server does not tell us about groups
    groups = db.scalars(select(m.Group).where(m.Group.ldap_group_dn != "").order_by(m.Group.id)).all()
    return [g for g in groups if g.ldap_group_dn.strip()]


def map_group(db: Session, d: m.Directory, user: m.User, member_of: list[str], nested: list[str] | None = None,
              mapped: list[m.Group] | None = None) -> None:
    """Put a directory user in the OpenMFA group whose "LDAP group DN" they are a member of: a direct membership wins over one through
    another group (nested), then the first one by id.

    A user who no longer matches leaves a mapped group, so removing someone in the directory takes effect at the next sign-in or sync.
    Groups without a DN are assigned by hand and never touched, unless the user matches a mapped group."""
    if mapped is None:
        mapped = mapped_groups(db, d)
    if not mapped:
        return
    match = None
    for memberships in (member_of, nested or []):
        have = {_norm_dn(g) for g in memberships}
        match = match or next((g for g in mapped if _norm_dn(g.ldap_group_dn) in have), None)
    old = user.group
    if match is None and (old is None or not old.ldap_group_dn.strip()):
        return
    if match is not None and old is not None and match.id == old.id:
        return
    user.group = match
    user.group_id = match.id if match else None
    audit.record(db, "system", "user_group_mapped", username=user.username,
                 detail=f"{old.name if old else 'no group'} -> {match.name if match else 'no group'} (directory {d.name})")


def lookup(d: m.Directory, username: str, nested: bool = False) -> dict | None:
    """nested: also read the groups inside groups, if the directory has that turned on (one more question per group)."""
    try:
        conn = _bind(d)
        try:
            return _search_user(conn, d, username, nested)
        finally:
            conn.unbind()
    except (LDAPException, DirectoryError) as e:
        _last.unavailable = True
        log.error("directory %s lookup failed: %s", d.name, e)
        return None


def lookup_dn(d: m.Directory, dn: str) -> dict | None:
    """Read one entry by DN (scope BASE) using the directory's service account. Returns the same attributes as lookup(), without nested
    groups, or None."""
    if d.kind == "radius":
        return None
    try:
        conn = _bind(d)
        try:
            conn.search(dn, "(objectClass=*)", BASE, attributes=USER_ATTRIBUTES, size_limit=2)
            if len(conn.entries) != 1:
                return None
            info = _attrs(d, conn.entries[0])
            del info["primary_group_sid"]
            return info
        finally:
            conn.unbind()
    except (LDAPException, DirectoryError) as e:
        _last.unavailable = True
        log.error("directory %s DN lookup failed: %s", d.name, e)
        return None


def authenticate(d: m.Directory, username: str, password: str) -> dict | None:
    """Validate the user's directory password. Returns attributes on success."""
    _last.unavailable = False
    if d.kind == "radius":
        from . import upstream_radius

        return upstream_radius.authenticate(d, username, password)
    if not password:
        return None
    info = lookup(d, username, nested=True)
    if not info or info["disabled"]:
        return None
    if not _in_required_group(d, info["groups"], info["nested_groups"]):
        return None
    try:
        conn = _bind(d, info["dn"], password)
        conn.unbind()
        return info
    except (LDAPException, DirectoryError) as e:
        if isinstance(e, LDAPCommunicationError):
            _last.unavailable = True
        return None


def test(d: m.Directory, username: str = "") -> dict:
    if d.kind == "radius":
        from . import upstream_radius

        return upstream_radius.test(d, username)
    try:
        conn = _bind(d)
        res = {"ok": True, "message": "Service account bind succeeded."}
        if username:
            u = _search_user(conn, d, username, nested=True)
            res["user"] = u
            res["message"] += " User found." if u else " User NOT found with the user filter."
            if u and not _in_required_group(d, u["groups"], u["nested_groups"]):
                res["message"] += " But not a member of the required group, so sign-in is refused."
        conn.unbind()
        return res
    except (LDAPException, DirectoryError) as e:
        return {"ok": False, "message": str(e)}


def sync(db: Session, d: m.Directory) -> dict:
    """Import / update users from the directory."""
    created = updated = 0
    if d.kind == "radius":
        return {"ok": False, "created": 0, "updated": 0, "message": "RADIUS servers can't list users; they're created at first sign-in."}
    open_conns: list[Connection] = []
    try:
        mapped = mapped_groups(db, d)
        conn = _bind(d)
        open_conns.append(conn)
        # Group lookups need their own connection: this one is in the middle of a paged search
        groups_conn = _bind(d) if d.nested_groups else None
        if groups_conn is not None:
            open_conns.append(groups_conn)
        cache = GroupCache()
        entries = conn.extend.standard.paged_search(
            d.base_dn, d.sync_filter, SUBTREE, attributes=USER_ATTRIBUTES, paged_size=500, generator=True
        )
        for e in entries:
            if e.get("type") != "searchResEntry":
                continue
            attrs = e["attributes"]

            def first(n, attrs=attrs):
                v = attrs.get(n)
                if isinstance(v, list):
                    v = v[0] if v else ""
                return str(v or "")

            member_of = attrs.get("memberOf") or []
            groups = [str(g) for g in (member_of if isinstance(member_of, list) else [member_of])]
            uname = first(d.username_attr)
            if not uname:
                continue
            nested: list[str] = []
            if groups_conn is not None:
                raw = e.get("raw_attributes") or {}
                nested = inherited_groups(groups_conn, e["dn"], groups, _primary_group_sid(raw.get("objectSid"), raw.get("primaryGroupID")), cache)
            if not _in_required_group(d, groups, nested):
                continue
            u = db.scalar(select(m.User).where(m.User.username == uname))
            if not u:
                u = m.User(username=uname, source="directory", directory_id=d.id)
                db.add(u)
                created += 1
            elif u.source == "directory":
                updated += 1
            else:
                continue
            u.email = first(d.email_attr)
            u.display_name = first(d.display_attr)
            u.phone = first(d.phone_attr) or u.phone
            map_group(db, d, u, groups, nested, mapped)
            was_disabled = u.status == "disabled"
            u.status = "disabled" if _ad_disabled(first("userAccountControl")) else "active"
            if u.status == "disabled" and not was_disabled and u.id is not None:
                backchannel.end_sessions(db, user_id=u.id, reason="user_disabled")
        result = f"created {created}, updated {updated}"
        ok = True
    except (LDAPException, DirectoryError) as e:
        result, ok = f"error: {e}", False
    finally:
        for c in open_conns:
            try:
                c.unbind()
            except LDAPException:  # already closed by the directory
                log.debug("directory %s: connection was already closed", d.name)
    d.last_sync_at = m.utcnow()
    d.last_sync_result = result
    return {"ok": ok, "created": created, "updated": updated, "message": result}
