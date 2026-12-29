"""Connect OpenMFA to the lab: the directory, a RADIUS client, the sample apps and the inbox. Safe to run again.

What you change in the admin console is kept, except the addresses and secrets that must match the lab's containers."""
import os
import socket
import struct
import sys

from sqlalchemy import select

from app import models as m
from app.db import SessionLocal
from app.security import encrypt, lookup_hash
from app.services import audit, authflow, settings_store

if os.environ.get("OPENMFA_LAB") != "1":
    sys.exit("seed.py: this is not a lab container. Refusing to run.")

BASE = "DC=lab,DC=openmfa,DC=test"
APPS = os.environ["LAB_APPS_URL"].rstrip("/")


def lab_network() -> str:
    """The Docker network this container is on: every lab container and Docker's gateway are inside it."""
    with open("/proc/net/route") as f:
        for line in f.readlines()[1:]:
            _, dest, _, _, _, _, _, mask = line.split()[:8]
            if mask != "00000000":
                net = socket.inet_ntoa(struct.pack("<L", int(dest, 16)))
                return f"{net}/{bin(int(mask, 16)).count('1')}"
    sys.exit("seed.py: could not find the lab network")


def upsert(db, model, key: str, value: str, always: dict, first: dict):
    o = db.scalar(select(model).where(getattr(model, key) == value))
    if o is None:
        o = model(**{key: value}, **first)
        db.add(o)
    for k, v in always.items():
        setattr(o, k, v)
    db.flush()
    return o


with SessionLocal() as db:
    authflow.default_policy(db)
    net = lab_network()
    d = upsert(db, m.Directory, "name", "Lab AD", {
        "url": "ldaps://ad:636", "bind_dn": "svc-openmfa@lab.openmfa.test", "bind_password_enc": encrypt(os.environ["LAB_AD_BIND_PASSWORD"]),
        "nested_groups": True,  # also in a lab that was made before this option existed
    }, {"kind": "ad", "base_dn": BASE, "verify_tls": False})  # the lab controller makes its own certificate
    upsert(db, m.Group, "name", "VPN admins", {}, {
        "description": "Mapped from the VPN Admins group in the lab directory", "ldap_group_dn": f"CN=VPN Admins,CN=Users,{BASE}",
        "reply_attributes": {"Class": "vpn-admins", "Filter-Id": "full-access"}})
    upsert(db, m.RadiusClient, "name", "lab-vpn", {"address": net, "secret_enc": encrypt(os.environ["LAB_RADIUS_SECRET"])},
           {"description": "Sample VPN of the test lab", "nas_type": "other"})
    upsert(db, m.LdapApp, "name", "Lab intranet", {"allowed_networks": [net], "directory_id": d.id},
           {"description": "Sample LDAP application of the test lab", "service_account_dns": ["svc-openmfa@lab.openmfa.test"]})
    upsert(db, m.OidcClient, "client_id", "lab-oidc", {"redirect_uris": [f"{APPS}/oidc/callback"], "secret_hash": lookup_hash(os.environ["LAB_OIDC_SECRET"])},
           {"name": "Lab OIDC app"})
    upsert(db, m.SamlApp, "entity_id", "urn:openmfa:lab:saml", {"acs_url": f"{APPS}/saml/acs"}, {"name": "Lab SAML app", "nameid_format": "username"})
    if db.get(m.Setting, "sms") is None:
        settings_store.put(db, "sms", {"provider": "webhook", "webhook_url": "http://lab-apps:9000/hooks/message"})
        db.flush()
    settings_store.put(db, "sms", {"webhook_token": os.environ["LAB_HOOK_TOKEN"]})
    if db.get(m.Setting, "email") is None:
        settings_store.put(db, "email", {"provider": "smtp", "host": "mailpit", "port": 1025, "starttls": False, "from_addr": "openmfa@lab.openmfa.test"})
    if db.get(m.Setting, "alerts") is None:
        settings_store.put(db, "alerts", {"emails": "admins@lab.openmfa.test"})
    if db.get(m.Setting, "branding") is None:
        settings_store.put(db, "branding", {"org_name": "OpenMFA Lab"})
    audit.record(db, "system", "lab_seeded", result="info", detail=f"lab network {net}")
    db.commit()
print(f"Lab connected (network {net})")
