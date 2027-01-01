from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OPENMFA_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./openmfa.db"
    # Used to sign sessions and (via HKDF) to encrypt token secrets at rest. Change it.
    secret_key: str = "change-me-in-production-please-32-bytes-min"
    # Shared key FreeRADIUS sends in X-API-Key for /api/radius/*
    radius_api_key: str = "change-me-radius-key"
    # Leave the password empty (the default) to create the first administrator in the browser: /admin shows a setup page while no staff
    # account exists. With a password, that account is created on first start instead (for unattended installs).
    admin_user: str = "admin"
    admin_password: str = ""
    public_url: str = "http://localhost:8080"
    session_minutes: int = 60
    issuer: str = "OpenMFA"
    # WebAuthn relying party ID; defaults to the host of public_url
    webauthn_rp_id: str = ""
    log_otp_to_console: bool = True
    # Comma-separated IPs/CIDRs allowed to set X-Forwarded-For ("*" = any; only behind a firewall)
    trusted_proxies: str = "127.0.0.1,::1"  # console SMS/voice/email provider prints codes (dev only)
    # Per user in 10 minutes, so nobody with a stolen password can flood a phone. 0 = no limit.
    max_push_prompts: int = 5  # push requests that were not approved
    max_codes_sent: int = 5  # codes sent by text message or voice call
    # Wrong passwords and codes from one caller (Calling-Station-Id) of one RADIUS device in 10 minutes. 0 = no limit.
    radius_max_failures_per_caller: int = 20
    # Days to keep what each RADIUS device asked and was answered, for the pilot report (no passwords or codes). 0 = do not record.
    radius_trace_days: int = 7
    # Allow OIDC back-channel logout to private-network (RFC 1918, ULA, CGNAT) and loopback addresses.
    # Link-local (incl. cloud metadata 169.254.169.254), multicast and unspecified addresses are always refused.
    backchannel_allow_private: bool = False
    # Extra CA certificates (PEM file) trusted for back-channel logout, in addition to the public roots.
    backchannel_ca_file: str = ""
    # LDAP proxy (python -m app.ldap_proxy). Ports are inside the container; 0 = listener off.
    ldap_listen: str = "0.0.0.0"
    ldap_port: int = 1389
    ldaps_port: int = 0
    ldap_tls_cert: str = ""  # PEM path; enables StartTLS on ldap_port and is required for ldaps_port
    ldap_tls_key: str = ""  # PEM path (never stored in the database)
    ldap_max_connections: int = 200
    ldap_max_connections_per_ip: int = 20
    ldap_idle_timeout: int = 120  # seconds a client has to send its next complete request
    ldap_write_timeout: int = 60  # seconds one response may spend waiting for a client that reads slowly
    ldap_max_message_bytes: int = 262144
    ldap_max_failures_per_ip: int = 20  # failed binds from one address in 10 minutes before it is refused (an app server is one address)


@lru_cache
def get_settings() -> Settings:
    return Settings()
