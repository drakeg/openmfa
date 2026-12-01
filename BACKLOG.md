# Backlog

Priority order. P1 = needed before a paying customer; P2 = parity / differentiators; P3 = later.

| # | Item | Priority | Notes |
|---|---|---|---|
| 1 | Web Push (VAPID) for Authenticator notifications | P1 | Today the app must be open (polls every 2.5 s) |
| 2 | Push number matching (show number at sign-in, enter on phone) | P1 | MFA-fatigue protection |
| 3 | Rate limiting per IP for /api/portal/login and /api/staff/login | P1 | Lockout covers per-user only |
| 4 | Alembic migrations | P1 | Currently `create_all` |
| 5 | Choose license (open-core vs commercial) | P1 | Business decision for Greg |
| 6 | HTTPS reverse proxy in compose (Caddy profile) | P1 | |
| 7 | FIDO2 / WebAuthn for portals | P2 | |
| 8 | SAML / OIDC IdP (VIP Login equivalent) | P2 | |
| 9 | Upstream RADIUS first factor (proxy password to existing RADIUS/NPS) | P2 | VIP EG "RADIUS proxy" mode |
| 10 | LDAP proxy validation server | P2 | VIP EG LDAP server mode |
| 11 | Reply attributes per group (Class, Filter-Id, VLAN) | P2 | |
| 12 | Remember device (portal) | P2 | policy field exists |
| 13 | Scheduled directory sync | P2 | manual "Sync now" today |
| 14 | Email/Slack alerts on push denials ("fraud") and lockouts | P2 | |
| 15 | Windows logon credential provider | P3 | |
| 16 | Native mobile apps | P3 | PWA today |
| 17 | Multi-tenant (MSP) mode | P3 | Strong SMB/MSP sales angle |
| 18 | Syslog/SIEM forwarding | P2 | |
| 19 | PSKC seed file import | P2 | CSV today |
| 20 | Policy option: require an invite link (not password alone) to enroll when a user has no active methods | P1 | Today matches VIP default: password-only users can self-enroll if the policy allows it |
| 21 | Periodic cleanup of expired RADIUS states, push requests and OOB codes | P2 | Cleanup runs at startup only |
