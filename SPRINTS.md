# Sprints

## Sprint 1 — MVP (2026-11-30) ✅
Goal: a working, deployable Symantec VIP replacement that an SMB can pilot on one VPN.

Delivered
- FreeRADIUS 3.2 + rlm_rest integration: challenge, append, auto-push, OTP-only, accounting, fail-closed, client sync
- Credential engine: TOTP, HOTP/TOTP hardware tokens (import, assign, resync), SMS, voice, push (signed PWA), backup codes, temporary codes
- Self-service portal, help desk console, admin console, Authenticator PWA
- AD/LDAP first factor, auto-provisioning, sync
- Policies, groups, lockout, staff roles with mandatory TOTP, API keys, settings, audit log + CSV exports, dashboard
- Docker Compose (Postgres, API/UI, FreeRADIUS), CI (lint, tests, UI build, real FreeRADIUS E2E, image builds)

Verified
- 12 API tests; 7-step FreeRADIUS radclient E2E; browser push E2E (WebCrypto pairing → RADIUS challenge → Approve → Access-Accept); client-sync restart

## Sprint 2 — Pilot hardening (next)
- Web Push (VAPID) notifications for the Authenticator so users don't need the app open
- Push number matching
- Per-IP rate limiting on portal and staff sign-in
- Alembic migrations
- First live Docker Compose deployment on the LAN test host; NAS interop (pfSense, FortiGate, GlobalProtect)
