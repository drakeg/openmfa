from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OPENMFA_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./openmfa.db"
    # Used to sign sessions and (via HKDF) to encrypt token secrets at rest. Change it.
    secret_key: str = "change-me-in-production-please-32-bytes-min"
    # Shared key FreeRADIUS sends in X-API-Key for /api/radius/*
    radius_api_key: str = "change-me-radius-key"
    # Bootstrap super-admin created on first start if no staff accounts exist
    admin_user: str = "admin"
    admin_password: str = "ChangeMe!2026"
    public_url: str = "http://localhost:8080"
    session_minutes: int = 60
    issuer: str = "OpenMFA"
    # WebAuthn relying party ID; defaults to the host of public_url
    webauthn_rp_id: str = ""
    log_otp_to_console: bool = True
    # Comma-separated IPs/CIDRs allowed to set X-Forwarded-For ("*" = any; only behind a firewall)
    trusted_proxies: str = "127.0.0.1,::1"  # console SMS/voice/email provider prints codes (dev only)
    # Allow OIDC back-channel logout to private-network (RFC 1918, ULA, CGNAT) and loopback addresses.
    # Link-local (incl. cloud metadata 169.254.169.254), multicast and unspecified addresses are always refused.
    backchannel_allow_private: bool = False


@lru_cache
def get_settings() -> Settings:
    return Settings()
