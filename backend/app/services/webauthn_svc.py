"""Passkeys / security keys (WebAuthn) for the self-service portal and the staff consoles."""
import base64
import json
from urllib.parse import urlparse

from fastapi import HTTPException
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, ResidentKeyRequirement, UserVerificationRequirement

from .. import models as m
from ..config import get_settings
from ..security import make_session, read_session


def rp() -> tuple[str, str]:
    s = get_settings()
    origin = s.public_url.rstrip("/")
    return (s.webauthn_rp_id or urlparse(origin).hostname or "localhost"), origin


def _creds(user: m.User) -> list[m.Credential]:
    return [c for c in user.credentials if c.type == m.CRED_WEBAUTHN and c.status == "active"]


# ---- core, shared by portal users and staff (records are dicts with credential_id / public_key / sign_count) ----

def _reg_options(sub: str, aud: str, name: str, display: str, org: str, existing: list[dict]) -> dict:
    rp_id, _ = rp()
    opts = generate_registration_options(
        rp_id=rp_id, rp_name=org or "OpenMFA", user_id=sub.encode(), user_name=name, user_display_name=display or name,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(d["credential_id"])) for d in existing],
        authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.PREFERRED, user_verification=UserVerificationRequirement.PREFERRED),
    )
    ticket = make_session(sub, aud + "-reg", {"ch": bytes_to_base64url(opts.challenge)}, minutes=5)
    return {"options": json.loads(options_to_json(opts)), "wa_ticket": ticket}


def _verify_reg(sub: str, aud: str, wa_ticket: str, credential: dict) -> dict:
    claims = read_session(wa_ticket, aud + "-reg")
    if not claims or claims["sub"] != sub:
        raise HTTPException(400, "Registration expired. Try again.")
    rp_id, origin = rp()
    try:
        v = verify_registration_response(credential=credential, expected_challenge=base64url_to_bytes(claims["ch"]), expected_rp_id=rp_id, expected_origin=origin)
    except InvalidRegistrationResponse as e:
        raise HTTPException(400, f"Security key registration failed: {e}") from e
    return {"credential_id": bytes_to_base64url(v.credential_id), "public_key": base64.b64encode(v.credential_public_key).decode(),
            "sign_count": v.sign_count, "transports": credential.get("response", {}).get("transports", [])}


def _auth_options(sub: str, aud: str, existing: list[dict]) -> dict:
    if not existing:
        raise HTTPException(400, "No passkey registered")
    rp_id, _ = rp()
    opts = generate_authentication_options(rp_id=rp_id, allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(d["credential_id"])) for d in existing],
                                           user_verification=UserVerificationRequirement.PREFERRED)
    ticket = make_session(sub, aud + "-auth", {"ch": bytes_to_base64url(opts.challenge)}, minutes=5)
    return {"options": json.loads(options_to_json(opts)), "wa_ticket": ticket}


def _verify_auth(sub: str, aud: str, wa_ticket: str, credential: dict, existing: list[dict]) -> tuple[dict, int] | None:
    """Returns (matching record, new sign count) or None."""
    claims = read_session(wa_ticket, aud + "-auth")
    if not claims or claims["sub"] != sub:
        return None
    rec = next((d for d in existing if d["credential_id"] == credential.get("id")), None)
    if not rec:
        return None
    rp_id, origin = rp()
    try:
        v = verify_authentication_response(credential=credential, expected_challenge=base64url_to_bytes(claims["ch"]), expected_rp_id=rp_id,
                                           expected_origin=origin, credential_public_key=base64.b64decode(rec["public_key"]),
                                           credential_current_sign_count=rec.get("sign_count", 0))
    except InvalidAuthenticationResponse:
        return None
    return rec, v.new_sign_count


# ---- portal users (credentials table) ----

def registration_options(user: m.User, org: str) -> dict:
    return _reg_options(str(user.id), "wa", user.username, user.display_name, org, [c.data for c in _creds(user)])


def verify_registration(user: m.User, wa_ticket: str, credential: dict) -> dict:
    return _verify_reg(str(user.id), "wa", wa_ticket, credential)


def authentication_options(user: m.User) -> dict:
    return _auth_options(str(user.id), "wa", [c.data for c in _creds(user)])


def verify_authentication(user: m.User, wa_ticket: str, credential: dict) -> m.Credential | None:
    creds = _creds(user)
    res = _verify_auth(str(user.id), "wa", wa_ticket, credential, [c.data for c in creds])
    if not res:
        return None
    cred = next(c for c in creds if c.data["credential_id"] == res[0]["credential_id"])
    cred.data = {**cred.data, "sign_count": res[1]}
    cred.last_used_at = m.utcnow()
    return cred


# ---- staff (StaffUser.passkeys JSON list) ----

def staff_registration_options(s: m.StaffUser, org: str) -> dict:
    return _reg_options(f"staff-{s.id}", "swa", s.username, s.display_name, f"{org or 'OpenMFA'} consoles", s.passkeys or [])


def staff_verify_registration(s: m.StaffUser, wa_ticket: str, credential: dict) -> dict:
    return _verify_reg(f"staff-{s.id}", "swa", wa_ticket, credential)


def staff_authentication_options(s: m.StaffUser) -> dict:
    return _auth_options(f"staff-{s.id}", "swa", s.passkeys or [])


def staff_verify_authentication(s: m.StaffUser, wa_ticket: str, credential: dict) -> bool:
    res = _verify_auth(f"staff-{s.id}", "swa", wa_ticket, credential, s.passkeys or [])
    if not res:
        return False
    s.passkeys = [{**d, "sign_count": res[1], "last_used_at": m.utcnow().isoformat()} if d["credential_id"] == res[0]["credential_id"] else d
                  for d in s.passkeys]
    return True
