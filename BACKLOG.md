# Backlog

Priority order. P1 = needed before a paying customer; P2 = parity / differentiators; P3 = later.

| # | Item | Priority | Notes |
|---|---|---|---|
| 19 | Test against Microsoft Active Directory | P2 | OpenLDAP and Samba (AD-compatible) are covered in CI, with nested groups. Still open: a Windows domain controller, groups in other domains of a forest |
| 21 | First live pilot: a real VPN device with the lab on Linux, push on a real phone over HTTPS | P1 | Steps in docs/TEST_LAB.md; Admin → Go-live check shows what is left. Needs the hardware |
| 22 | Limit guesses over RADIUS per caller (Calling-Station-Id) | P2 | Unknown usernames have no account to lock, and every request comes from the VPN's address |
| 15 | Windows logon credential provider | P3 | |
| 16 | Native mobile apps | P3 | PWA today |
| 17 | Multi-tenant (MSP) mode | P3 | Strong SMB/MSP sales angle |

Done in Sprint 11: nested directory groups, per-address limit shared by several LDAP proxies (20), go-live check, unknown RADIUS devices, backup and restore, server commands.
Done in Sprint 10: test lab, first-run administrator setup, HTTP message gateway, directory group mapping.
Done in Sprint 9: attempt slots for the portal, RADIUS and staff consoles (18), one-time use under parallel requests, prompt limits.
Done in Sprint 8: LDAP proxy hardening, OpenLDAP and PostgreSQL tests in CI.
Done in Sprint 7: LDAP proxy validation server, browser tests.
Done in Sprint 6: SAML encrypted assertions, OIDC back-channel logout.
Done in Sprint 3: passkeys (portal), remember device, upstream RADIUS/NPS first factor.
Done in Sprint 2: Web Push, number matching, IP rate limiting, migrations, HTTPS profile, reply attributes, scheduled sync, alerts, syslog, PSKC import, invite-only enrollment, cleanup.
