"""LDAP / Active Directory integration (first-factor validation, lookup and user sync)."""
import logging
import re
import ssl
import threading

from ldap3 import ALL_ATTRIBUTES, BASE, NONE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPCommunicationError, LDAPException
from ldap3.utils.conv import escape_filter_chars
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

    return {
        "dn": entry.entry_dn,
        "username": first(d.username_attr),
        "email": first(d.email_attr),
        "phone": first(d.phone_attr),
        "display_name": first(d.display_attr),
        "groups": [str(g) for g in a.get("memberOf", [])],
        "disabled": _ad_disabled(first("userAccountControl")),
    }


def _ad_disabled(uac: str) -> bool:
    try:
        return bool(int(uac) & 2)
    except ValueError:
        return False


def _search_user(conn: Connection, d: m.Directory, username: str) -> dict | None:
    flt = d.user_filter.replace("{username}", escape_filter_chars(username))
    conn.search(d.base_dn, flt, SUBTREE, attributes=USER_ATTRIBUTES, size_limit=2)
    if len(conn.entries) != 1:
        return None
    return _attrs(d, conn.entries[0])


def _norm_dn(dn: str) -> str:
    return re.sub(r"\s*([,=])\s*", r"\1", dn.strip()).lower()


def mapped_groups(db: Session, d: m.Directory) -> list[m.Group]:
    if d.kind == "radius":
        return []  # a RADIUS server does not tell us about groups
    groups = db.scalars(select(m.Group).where(m.Group.ldap_group_dn != "").order_by(m.Group.id)).all()
    return [g for g in groups if g.ldap_group_dn.strip()]


def map_group(db: Session, d: m.Directory, user: m.User, member_of: list[str], mapped: list[m.Group] | None = None) -> None:
    """Put a directory user in the OpenMFA group whose "LDAP group DN" they are a direct member of (the first one, by id).

    A user who no longer matches leaves a mapped group, so removing someone in the directory takes effect at the next sign-in or sync.
    Groups without a DN are assigned by hand and never touched, unless the user matches a mapped group."""
    if mapped is None:
        mapped = mapped_groups(db, d)
    if not mapped:
        return
    have = {_norm_dn(g) for g in member_of}
    match = next((g for g in mapped if _norm_dn(g.ldap_group_dn) in have), None)
    old = user.group
    if match is None and (old is None or not old.ldap_group_dn.strip()):
        return
    if match is not None and old is not None and match.id == old.id:
        return
    user.group = match
    user.group_id = match.id if match else None
    audit.record(db, "system", "user_group_mapped", username=user.username,
                 detail=f"{old.name if old else 'no group'} -> {match.name if match else 'no group'} (directory {d.name})")


def lookup(d: m.Directory, username: str) -> dict | None:
    try:
        conn = _bind(d)
        try:
            return _search_user(conn, d, username)
        finally:
            conn.unbind()
    except (LDAPException, DirectoryError) as e:
        _last.unavailable = True
        log.error("directory %s lookup failed: %s", d.name, e)
        return None


def lookup_dn(d: m.Directory, dn: str) -> dict | None:
    """Read one entry by DN (scope BASE) using the directory's service account. Returns the same attributes as lookup() or None."""
    if d.kind == "radius":
        return None
    try:
        conn = _bind(d)
        try:
            conn.search(dn, "(objectClass=*)", BASE, attributes=USER_ATTRIBUTES, size_limit=2)
            if len(conn.entries) != 1:
                return None
            return _attrs(d, conn.entries[0])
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
    info = lookup(d, username)
    if not info or info["disabled"]:
        return None
    if d.required_group_dn and d.required_group_dn.lower() not in [g.lower() for g in info["groups"]]:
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
            u = _search_user(conn, d, username)
            res["user"] = u
            res["message"] += " User found." if u else " User NOT found with the user filter."
        conn.unbind()
        return res
    except (LDAPException, DirectoryError) as e:
        return {"ok": False, "message": str(e)}


def sync(db: Session, d: m.Directory) -> dict:
    """Import / update users from the directory."""
    created = updated = 0
    if d.kind == "radius":
        return {"ok": False, "created": 0, "updated": 0, "message": "RADIUS servers can't list users; they're created at first sign-in."}
    try:
        mapped = mapped_groups(db, d)
        conn = _bind(d)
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
            if d.required_group_dn and d.required_group_dn.lower() not in [g.lower() for g in groups]:
                continue
            uname = first(d.username_attr)
            if not uname:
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
            map_group(db, d, u, groups, mapped)
            was_disabled = u.status == "disabled"
            u.status = "disabled" if _ad_disabled(first("userAccountControl")) else "active"
            if u.status == "disabled" and not was_disabled and u.id is not None:
                backchannel.end_sessions(db, user_id=u.id, reason="user_disabled")
        conn.unbind()
        result = f"created {created}, updated {updated}"
        ok = True
    except (LDAPException, DirectoryError) as e:
        result, ok = f"error: {e}", False
    d.last_sync_at = m.utcnow()
    d.last_sync_result = result
    return {"ok": ok, "created": created, "updated": updated, "message": result}
