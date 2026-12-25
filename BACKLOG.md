# Backlog

Priority order. P1 = needed before a paying customer; P2 = parity / differentiators; P3 = later.

| # | Item | Priority | Notes |
|---|---|---|---|
| 19 | LDAP proxy test against a live Active Directory | P2 | OpenLDAP is covered in CI |
| 20 | Per-address attempt slots shared by several LDAP proxies | P3 | The per-account limit is shared since Sprint 9; the per-address limit still counts parallel binds per proxy process |
| 15 | Windows logon credential provider | P3 | |
| 16 | Native mobile apps | P3 | PWA today |
| 17 | Multi-tenant (MSP) mode | P3 | Strong SMB/MSP sales angle |

Done in Sprint 9: attempt slots for the portal, RADIUS and staff consoles (18), one-time use under parallel requests, prompt limits.
Done in Sprint 8: LDAP proxy hardening, OpenLDAP and PostgreSQL tests in CI.
Done in Sprint 7: LDAP proxy validation server, browser tests.
Done in Sprint 6: SAML encrypted assertions, OIDC back-channel logout.
Done in Sprint 3: passkeys (portal), remember device, upstream RADIUS/NPS first factor.
Done in Sprint 2: Web Push, number matching, IP rate limiting, migrations, HTTPS profile, reply attributes, scheduled sync, alerts, syslog, PSKC import, invite-only enrollment, cleanup.
