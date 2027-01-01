"""Database models. Secrets (OTP seeds, LDAP bind passwords, RADIUS secrets) are stored encrypted."""
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# Credential types
CRED_TOTP = "totp"  # authenticator app (software token)
CRED_HARDWARE = "hardware"  # OATH HOTP/TOTP key fob / card
CRED_SMS = "sms"
CRED_VOICE = "voice"
CRED_PUSH = "push"  # OpenMFA Authenticator (PWA) with signed approvals
CRED_BACKUP = "backup_codes"
CRED_WEBAUTHN = "webauthn"  # passkey / security key (web portals only, not RADIUS)
CRED_TYPES = [CRED_TOTP, CRED_HARDWARE, CRED_SMS, CRED_VOICE, CRED_PUSH, CRED_BACKUP, CRED_WEBAUTHN]
RADIUS_TYPES = [CRED_TOTP, CRED_HARDWARE, CRED_SMS, CRED_VOICE, CRED_PUSH, CRED_BACKUP]

LDAP_TYPES = [CRED_TOTP, CRED_HARDWARE, CRED_PUSH, CRED_BACKUP]  # methods usable over an LDAP bind
LDAP_MFA_MODES = ("append_or_push", "append", "push")

ROLES = ["superadmin", "admin", "helpdesk", "auditor"]


class Policy(Base):
    __tablename__ = "policies"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    description: Mapped[str] = mapped_column(String(500), default="")
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    allowed_methods: Mapped[list] = mapped_column(JSON, default=lambda: [CRED_TOTP, CRED_HARDWARE, CRED_PUSH, CRED_SMS, CRED_VOICE, CRED_BACKUP, CRED_WEBAUTHN])
    # first factor: "directory" (LDAP/AD or local password) or "none" (OTP-only, first factor done elsewhere)
    first_factor: Mapped[str] = mapped_column(String(20), default="directory")
    # RADIUS second-factor mode: "challenge" (Access-Challenge), "append" (password+code), "both"
    radius_mode: Mapped[str] = mapped_column(String(20), default="both")
    auto_push: Mapped[bool] = mapped_column(Boolean, default=False)  # send push immediately if user has one
    push_number_match: Mapped[bool] = mapped_column(Boolean, default=False)  # user must pick the number shown at sign-in
    enroll_requires_invite: Mapped[bool] = mapped_column(Boolean, default=False)  # no password-only self-enrollment
    push_timeout: Mapped[int] = mapped_column(Integer, default=25)
    # What to do with valid users who have no credential: "reject" | "allow" (grace) | "allow_until"
    no_credential_action: Mapped[str] = mapped_column(String(20), default="reject")
    grace_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    lockout_threshold: Mapped[int] = mapped_column(Integer, default=5)
    lockout_minutes: Mapped[int] = mapped_column(Integer, default=15)  # 0 = until unlocked by help desk
    allow_self_enroll: Mapped[bool] = mapped_column(Boolean, default=True)
    max_credentials: Mapped[int] = mapped_column(Integer, default=5)
    remember_device_days: Mapped[int] = mapped_column(Integer, default=0)  # portal only
    temp_code_max_hours: Mapped[int] = mapped_column(Integer, default=24)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Group(Base):
    __tablename__ = "groups"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    description: Mapped[str] = mapped_column(String(500), default="")
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("policies.id"), nullable=True)
    ldap_group_dn: Mapped[str] = mapped_column(String(500), default="")
    # RADIUS attributes added to Access-Accept for members, e.g. {"Class": "vpn-admins", "Filter-Id": "full"}
    reply_attributes: Mapped[dict] = mapped_column(JSON, default=dict)


class Directory(Base):
    __tablename__ = "directories"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    kind: Mapped[str] = mapped_column(String(20), default="ad")  # ad | ldap | radius (url = host:port, bind password = shared secret)
    url: Mapped[str] = mapped_column(String(300))  # ldaps://dc1.corp.local:636
    start_tls: Mapped[bool] = mapped_column(Boolean, default=False)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    bind_dn: Mapped[str] = mapped_column(String(300), default="")
    bind_password_enc: Mapped[str] = mapped_column(Text, default="")
    base_dn: Mapped[str] = mapped_column(String(300))
    user_filter: Mapped[str] = mapped_column(String(500), default="(&(objectClass=user)(sAMAccountName={username}))")
    sync_filter: Mapped[str] = mapped_column(String(500), default="(&(objectClass=user)(objectCategory=person))")
    username_attr: Mapped[str] = mapped_column(String(50), default="sAMAccountName")
    email_attr: Mapped[str] = mapped_column(String(50), default="mail")
    phone_attr: Mapped[str] = mapped_column(String(50), default="mobile")
    display_attr: Mapped[str] = mapped_column(String(50), default="displayName")
    required_group_dn: Mapped[str] = mapped_column(String(500), default="")
    nested_groups: Mapped[bool] = mapped_column(Boolean, default=False)  # also count groups inside groups and the AD primary group
    auto_provision: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    priority: Mapped[int] = mapped_column(Integer, default=10)
    sync_interval_minutes: Mapped[int] = mapped_column(Integer, default=0)  # 0 = manual only
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_sync_result: Mapped[str] = mapped_column(String(500), default="")


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(150), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(255), default="")
    display_name: Mapped[str] = mapped_column(String(255), default="")
    phone: Mapped[str] = mapped_column(String(40), default="")
    source: Mapped[str] = mapped_column(String(20), default="local")  # local | directory
    directory_id: Mapped[int | None] = mapped_column(ForeignKey("directories.id"), nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | disabled
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked: Mapped[bool] = mapped_column(Boolean, default=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id"), nullable=True)
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("policies.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_auth_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    remember_revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # invalidates remembered devices
    notes: Mapped[str] = mapped_column(Text, default="")

    credentials: Mapped[list["Credential"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    group: Mapped[Group | None] = relationship()


class Credential(Base):
    __tablename__ = "credentials"
    id: Mapped[int] = mapped_column(primary_key=True)
    # user_id NULL = unassigned hardware token in inventory
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    type: Mapped[str] = mapped_column(String(20))
    serial: Mapped[str] = mapped_column(String(64), unique=True, index=True)  # credential ID shown to users and staff
    name: Mapped[str] = mapped_column(String(100), default="")
    status: Mapped[str] = mapped_column(String(20), default="active")  # pending | active | disabled
    secret_enc: Mapped[str] = mapped_column(Text, default="")
    algorithm: Mapped[str] = mapped_column(String(10), default="SHA1")
    digits: Mapped[int] = mapped_column(Integer, default=6)
    period: Mapped[int] = mapped_column(Integer, default=30)  # 0 = HOTP (event based)
    counter: Mapped[int] = mapped_column(Integer, default=0)  # HOTP next counter / TOTP last used step
    drift: Mapped[int] = mapped_column(Integer, default=0)  # TOTP drift in steps (hardware resync)
    phone: Mapped[str] = mapped_column(String(40), default="")
    data: Mapped[dict] = mapped_column(JSON, default=dict)  # push pubkey, backup code hashes, etc
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    user: Mapped[User | None] = relationship(back_populates="credentials")


class TempCode(Base):
    """Temporary security code issued by the help desk."""

    __tablename__ = "temp_codes"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    code_hash: Mapped[str] = mapped_column(String(255))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    uses_remaining: Mapped[int] = mapped_column(Integer, default=1)
    issued_by: Mapped[str] = mapped_column(String(150))
    reason: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class OtpChallenge(Base):
    """Out-of-band one-time code sent by SMS / voice / email."""

    __tablename__ = "otp_challenges"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    credential_id: Mapped[int | None] = mapped_column(ForeignKey("credentials.id", ondelete="CASCADE"), nullable=True)
    code_hash: Mapped[str] = mapped_column(String(255))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0)


class PushRequest(Base):
    __tablename__ = "push_requests"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|approved|denied|expired
    context: Mapped[dict] = mapped_column(JSON, default=dict)
    number: Mapped[int | None] = mapped_column(Integer, nullable=True)  # number matching: correct answer
    choices: Mapped[list] = mapped_column(JSON, default=list)  # number matching: options shown on the phone
    responded_credential_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    responded_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AuthAttempt(Base):
    """A sign-in attempt that is being checked right now (see services/attempts.py)."""

    __tablename__ = "auth_attempts"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(200), index=True)  # what is limited: "user:<id>", "staff:<id>", "ip:<action>:<address>", "caller:<hash>"
    expires_at: Mapped[datetime] = mapped_column(DateTime)


class RadiusState(Base):
    """Server-side state for RADIUS Access-Challenge round trips."""

    __tablename__ = "radius_states"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    client_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    rounds: Mapped[int] = mapped_column(Integer, default=0)
    push_id: Mapped[str | None] = mapped_column(String(40), nullable=True)  # number-match push awaiting approval


class RadiusClient(Base):
    __tablename__ = "radius_clients"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)  # shortname
    address: Mapped[str] = mapped_column(String(100))  # IP or CIDR
    secret_enc: Mapped[str] = mapped_column(Text)
    nas_type: Mapped[str] = mapped_column(String(50), default="other")
    description: Mapped[str] = mapped_column(String(300), default="")
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("policies.id"), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    limit_callers: Mapped[bool] = mapped_column(Boolean, default=True)  # off for a device that sends the same Calling-Station-Id for everybody
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class UnknownRadiusClient(Base):
    """An address FreeRADIUS ignored because no RADIUS client is registered for it."""

    __tablename__ = "unknown_radius_clients"
    address: Mapped[str] = mapped_column(String(45), primary_key=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RadiusExchange(Base):
    """One request from a RADIUS device and the answer it got, for the pilot report. Never a password or a code. Kept for a few days."""

    __tablename__ = "radius_exchanges"
    id: Mapped[int] = mapped_column(primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    ms: Mapped[int] = mapped_column(Integer, default=0)  # how long the device waited for the answer
    client: Mapped[str] = mapped_column(String(100), default="", index=True)  # shortname, as in the audit log
    username: Mapped[str] = mapped_column(String(150), default="")
    caller: Mapped[str] = mapped_column(String(64), default="")
    password_kind: Mapped[str] = mapped_column(String(20), default="")  # PAP, MS-CHAPv2, ...
    continues: Mapped[bool] = mapped_column(Boolean, default=False)  # answers a challenge (the request had a State)
    flow: Mapped[str] = mapped_column(String(64), default="", index=True)  # hash of the State, the same for all rounds of one sign-in
    waited: Mapped[bool] = mapped_column(Boolean, default=False)  # for a push approval
    answer: Mapped[str] = mapped_column(String(20), default="")  # accept | challenge | reject | error | repeat
    method: Mapped[str] = mapped_column(String(20), default="")
    reason: Mapped[str] = mapped_column(String(300), default="")
    message: Mapped[str] = mapped_column(String(300), default="")  # what the user was shown


class LdapApp(Base):
    """An application that signs users in with an LDAP simple bind through the OpenMFA LDAP proxy."""
    __tablename__ = "ldap_apps"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    description: Mapped[str] = mapped_column(String(300), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    allowed_networks: Mapped[list] = mapped_column(JSON, default=list)  # ["10.0.0.5", "10.1.0.0/24"]
    directory_id: Mapped[int | None] = mapped_column(ForeignKey("directories.id", ondelete="SET NULL"), nullable=True)
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("policies.id", ondelete="SET NULL"), nullable=True)
    group_ids: Mapped[list] = mapped_column(JSON, default=list)  # empty = every user
    mfa_mode: Mapped[str] = mapped_column(String(20), default="append_or_push")
    service_account_dns: Mapped[list] = mapped_column(JSON, default=list)  # DNs or UPNs that skip MFA
    require_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    allow_search: Mapped[bool] = mapped_column(Boolean, default=True)  # service accounts may search
    allow_user_search: Mapped[bool] = mapped_column(Boolean, default=False)  # MFA-bound users may search
    search_base_dn: Mapped[str] = mapped_column(String(500), default="")  # "" = directory base_dn
    max_search_results: Mapped[int] = mapped_column(Integer, default=1000)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class StaffUser(Base):
    __tablename__ = "staff_users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(150), unique=True)
    display_name: Mapped[str] = mapped_column(String(255), default="")
    email: Mapped[str] = mapped_column(String(255), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="helpdesk")
    totp_secret_enc: Mapped[str] = mapped_column(Text, default="")
    mfa_enrolled: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_last_step: Mapped[int] = mapped_column(Integer, default=0)
    passkeys: Mapped[list] = mapped_column(JSON, default=list)  # WebAuthn credentials: id, name, credential_id, public_key, sign_count…
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    prefix: Mapped[str] = mapped_column(String(16), index=True)
    key_hash: Mapped[str] = mapped_column(String(128))
    scopes: Mapped[list] = mapped_column(JSON, default=list)  # e.g. ["auth", "users:read"]
    created_by: Mapped[str] = mapped_column(String(150))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)


class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    purpose: Mapped[str] = mapped_column(String(20))  # invite | push_pair
    token_hash: Mapped[str] = mapped_column(String(128), unique=True)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used: Mapped[bool] = mapped_column(Boolean, default=False)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    category: Mapped[str] = mapped_column(String(20), index=True)  # auth | admin | helpdesk | portal | system
    action: Mapped[str] = mapped_column(String(60), index=True)
    result: Mapped[str] = mapped_column(String(20), default="success")  # success | failure | info
    actor: Mapped[str] = mapped_column(String(150), default="")
    actor_type: Mapped[str] = mapped_column(String(20), default="system")  # user|staff|radius|api|system
    username: Mapped[str] = mapped_column(String(150), default="", index=True)  # subject user
    method: Mapped[str] = mapped_column(String(20), default="")
    source_ip: Mapped[str] = mapped_column(String(64), default="")
    client: Mapped[str] = mapped_column(String(100), default="")  # RADIUS client / app
    detail: Mapped[str] = mapped_column(String(1000), default="")


class OidcClient(Base):
    """An application that signs users in through OpenMFA (OpenID Connect relying party)."""
    __tablename__ = "oidc_clients"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150))
    client_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    secret_hash: Mapped[str] = mapped_column(String(128), default="")  # empty for public (PKCE-only) clients
    public: Mapped[bool] = mapped_column(Boolean, default=False)
    redirect_uris: Mapped[list] = mapped_column(JSON, default=list)
    group_ids: Mapped[list] = mapped_column(JSON, default=list)  # empty = every user may sign in
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    post_logout_uris: Mapped[list] = mapped_column(JSON, default=list)
    allow_refresh: Mapped[bool] = mapped_column(Boolean, default=False)  # issue refresh tokens for the offline_access scope
    refresh_days: Mapped[int] = mapped_column(Integer, default=30)
    require_consent: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    backchannel_logout_uri: Mapped[str] = mapped_column(String(1000), default="")  # "" = off
    backchannel_logout_session_required: Mapped[bool] = mapped_column(Boolean, default=False)


class OidcRefreshToken(Base):
    """Rotating refresh token. Reusing a rotated token revokes the whole family."""
    __tablename__ = "oidc_refresh_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    family: Mapped[str] = mapped_column(String(64), index=True)
    client_id: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    scope: Mapped[str] = mapped_column(String(500), default="openid")
    auth_time: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    rotated: Mapped[bool] = mapped_column(Boolean, default=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    sid: Mapped[str] = mapped_column(String(64), default="", index=True)


class OidcConsent(Base):
    __tablename__ = "oidc_consents"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(String(64))
    scopes: Mapped[list] = mapped_column(JSON, default=list)
    granted_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class OidcCode(Base):
    __tablename__ = "oidc_codes"
    id: Mapped[int] = mapped_column(primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(128), unique=True)
    client_id: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    redirect_uri: Mapped[str] = mapped_column(String(1000))
    scope: Mapped[str] = mapped_column(String(500), default="openid")
    nonce: Mapped[str] = mapped_column(String(500), default="")
    code_challenge: Mapped[str] = mapped_column(String(128), default="")
    auth_time: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    sid: Mapped[str] = mapped_column(String(64), default="")


class OidcSession(Base):
    """One app's sign-in within an OpenMFA sign-in session (sid). Used for back-channel logout."""
    __tablename__ = "oidc_sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    sid: Mapped[str] = mapped_column(String(64), index=True)
    client_id: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    end_reason: Mapped[str] = mapped_column(String(30), default="")


class OidcLogoutDelivery(Base):
    """Outbox of back-channel logout notices. The logout token itself is minted at send time, never stored."""
    __tablename__ = "oidc_logout_deliveries"
    id: Mapped[int] = mapped_column(primary_key=True)
    client_id: Mapped[str] = mapped_column(String(64), index=True)
    client_name: Mapped[str] = mapped_column(String(150), default="")
    uri: Mapped[str] = mapped_column(String(1000))  # snapshot at enqueue time
    sub: Mapped[str] = mapped_column(String(64))
    sid: Mapped[str] = mapped_column(String(64), default="")  # "" = sub-only notice (sessions created before Sprint 6)
    username: Mapped[str] = mapped_column(String(150), default="")  # for audit only
    reason: Mapped[str] = mapped_column(String(30), default="")
    status: Mapped[str] = mapped_column(String(12), default="pending", index=True)  # pending | delivered | failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    last_error: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class SamlApp(Base):
    """An application that signs users in through OpenMFA (SAML 2.0 service provider)."""
    __tablename__ = "saml_apps"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150))
    entity_id: Mapped[str] = mapped_column(String(500), unique=True, index=True)
    acs_url: Mapped[str] = mapped_column(String(1000))
    nameid_format: Mapped[str] = mapped_column(String(20), default="email")  # email | username | persistent
    sign_response: Mapped[bool] = mapped_column(Boolean, default=True)  # sign the whole Response as well as the Assertion
    group_ids: Mapped[list] = mapped_column(JSON, default=list)  # empty = every user may sign in
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    sp_cert: Mapped[str] = mapped_column(Text, default="")  # SP signing certificate, PEM ("" = none)
    require_signed_requests: Mapped[bool] = mapped_column(Boolean, default=False)
    slo_url: Mapped[str] = mapped_column(String(1000), default="")  # SP SingleLogoutService ("" = SLO off)
    slo_binding: Mapped[str] = mapped_column(String(10), default="redirect")  # redirect | post
    encrypt_assertions: Mapped[bool] = mapped_column(Boolean, default=False)
    sp_encryption_cert: Mapped[str] = mapped_column(Text, default="")  # PEM; "" = use sp_cert


class SamlSession(Base):
    """One SAML sign-in to an app (one issued assertion). Used by single logout."""
    __tablename__ = "saml_sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("saml_apps.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name_id: Mapped[str] = mapped_column(String(500))
    nameid_format: Mapped[str] = mapped_column(String(20))  # key of NAMEID dict
    session_index: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class SamlLogoutFlow(Base):
    """Server-side state of one single-logout round trip across apps."""
    __tablename__ = "saml_logout_flows"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)  # lookup_hash(flow token)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    origin_app_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # None = IdP-initiated
    origin_request_id: Mapped[str] = mapped_column(String(200), default="")
    origin_relay_state: Mapped[str] = mapped_column(String(1024), default="")
    pending: Mapped[list] = mapped_column(JSON, default=list)  # [{"app_id", "name_id", "format", "sessions": [str]}]
    current_app_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    current_request_id: Mapped[str] = mapped_column(String(100), default="", index=True)
    notified: Mapped[list] = mapped_column(JSON, default=list)  # app names that confirmed
    failed: Mapped[list] = mapped_column(JSON, default=list)  # app names that did not confirm
    partial: Mapped[bool] = mapped_column(Boolean, default=False)
    done: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
