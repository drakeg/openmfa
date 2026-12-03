"""Passkeys / security keys (WebAuthn) for the self-service portal."""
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


def registration_options(user: m.User, org: str) -> dict:
    rp_id, _ = rp()
    opts = generate_registration_options(
        rp_id=rp_id, rp_name=org or "OpenMFA", user_id=str(user.id).encode(), user_name=user.username,
        user_display_name=user.display_name or user.username,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.data["credential_id"])) for c in _creds(user)],
        authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.PREFERRED, user_verification=UserVerificationRequirement.PREFERRED),
    )
    ticket = make_session(str(user.id), "wa-reg", {"ch": bytes_to_base64url(opts.challenge)}, minutes=5)
    return {"options": json.loads(options_to_json(opts)), "wa_ticket": ticket}


def verify_registration(user: m.User, wa_ticket: str, credential: dict) -> dict:
    claims = read_session(wa_ticket, "wa-reg")
    if not claims or int(claims["sub"]) != user.id:
        raise HTTPException(400, "Registration expired. Try again.")
    rp_id, origin = rp()
    try:
        v = verify_registration_response(credential=credential, expected_challenge=base64url_to_bytes(claims["ch"]), expected_rp_id=rp_id, expected_origin=origin)
    except InvalidRegistrationResponse as e:
        raise HTTPException(400, f"Security key registration failed: {e}") from e
    return {"credential_id": bytes_to_base64url(v.credential_id), "public_key": base64.b64encode(v.credential_public_key).decode(),
            "sign_count": v.sign_count, "transports": credential.get("response", {}).get("transports", [])}


def authentication_options(user: m.User) -> dict:
    creds = _creds(user)
    if not creds:
        raise HTTPException(400, "No passkey registered")
    rp_id, _ = rp()
    opts = generate_authentication_options(rp_id=rp_id, allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.data["credential_id"])) for c in creds],
                                           user_verification=UserVerificationRequirement.PREFERRED)
    ticket = make_session(str(user.id), "wa-auth", {"ch": bytes_to_base64url(opts.challenge)}, minutes=5)
    return {"options": json.loads(options_to_json(opts)), "wa_ticket": ticket}


def verify_authentication(user: m.User, wa_ticket: str, credential: dict) -> m.Credential | None:
    claims = read_session(wa_ticket, "wa-auth")
    if not claims or int(claims["sub"]) != user.id:
        return None
    cred = next((c for c in _creds(user) if c.data["credential_id"] == credential.get("id")), None)
    if not cred:
        return None
    rp_id, origin = rp()
    try:
        v = verify_authentication_response(credential=credential, expected_challenge=base64url_to_bytes(claims["ch"]), expected_rp_id=rp_id,
                                           expected_origin=origin, credential_public_key=base64.b64decode(cred.data["public_key"]),
                                           credential_current_sign_count=cred.data.get("sign_count", 0))
    except InvalidAuthenticationResponse:
        return None
    cred.data = {**cred.data, "sign_count": v.new_sign_count}
    cred.last_used_at = m.utcnow()
    return cred
