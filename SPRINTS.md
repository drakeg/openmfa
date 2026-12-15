# Sprints

## Sprint 1 — MVP (2026-11-30) ✅
Goal: a working, deployable RADIUS MFA server that an SMB can pilot on one VPN.

Delivered
- FreeRADIUS 3.2 + rlm_rest integration: challenge, append, auto-push, OTP-only, accounting, fail-closed, client sync
- Credential engine: TOTP, HOTP/TOTP hardware tokens (import, assign, resync), SMS, voice, push (signed PWA), backup codes, temporary codes
- Self-service portal, help desk console, admin console, Authenticator PWA
- AD/LDAP first factor, auto-provisioning, sync
- Policies, groups, lockout, staff roles with mandatory TOTP, API keys, settings, audit log + CSV exports, dashboard
- Docker Compose (Postgres, API/UI, FreeRADIUS), CI (lint, tests, UI build, real FreeRADIUS E2E, image builds)

Verified
- 12 API tests; 7-step FreeRADIUS radclient E2E; browser push E2E (WebCrypto pairing → RADIUS challenge → Approve → Access-Accept); client-sync restart

## Sprint 2 — Pilot hardening (2026-12-02) ✅
Delivered
- Phone notifications for push (Web Push / VAPID) with an "enable notifications" flow in the Authenticator
- Push number matching (RADIUS two-step challenge, portal, help desk identity checks); wrong number = denied + alert
- Per-IP rate limiting on portal and staff sign-in (works across workers); `X-Forwarded-For` only from trusted proxies
- Alembic migrations, auto-applied at startup; pre-migration databases are adopted automatically
- HTTPS via an optional Caddy profile (Let's Encrypt or private CA)
- Per-group RADIUS reply attributes (Class, Filter-Id, VLAN…)
- Scheduled directory sync and automatic cleanup of expired data
- Alerts by email and Slack/Teams webhook; syslog/SIEM forwarding
- PSKC (RFC 6030) token import, plain or pre-shared-key encrypted
- Policy option: enrollment link required when a user has no methods

Verified
- 22 API tests; 9-step FreeRADIUS E2E (adds reply attributes and number-matching push); browser number-match flow

## Sprint 3 — Passkeys and more first-factor options (2026-12-03) ✅
Delivered
- Passkeys / security keys (WebAuthn) in the self-service portal: enroll, sign in, manage
- "Remember this device" for N days (policy), with "forget devices" for users and the help desk
- Existing RADIUS servers (Windows NPS, FreeRADIUS…) as a password source, alongside AD/LDAP
- Web UI on React 19, Vite 8, TypeScript 7

Verified
- 26 API tests (software authenticator for WebAuthn), FreeRADIUS E2E 9/9
- Chrome virtual authenticator: passkey enrollment and sign-in through the real UI
- Upstream RADIUS against a separate RADIUS server: right/wrong password, wrong secret

## Sprint 4 — Single sign-on + professional polish (in progress)
Single sign-on
- ✅ OIDC identity provider: authorization code + PKCE, discovery, JWKS, MFA at sign-in, per-app client registration in the admin console
- ✅ SAML 2.0 IdP: metadata, signed assertions/responses, HTTP-Redirect/POST + IdP-initiated, per-app SP config with metadata import
- ✅ Passkeys for staff consoles (authenticator app stays as the backup; reset MFA clears passkeys)

Design polish (all three interfaces: admin, help desk, user portal + Authenticator)
- ✅ Logo upload in branding; dark mode
- ✅ Tables: sorting, column filters, bulk actions (users, tokens, audit)
- ✅ Empty states, skeleton loading, consistent toasts/confirm dialogs (no browser confirm/alert)
- ✅ Responsive help desk for tablets/phones
- ✅ Screenshot review of every screen against a short style guide
Help desk and operations
- ✅ Emergency mode: admin break-glass that skips the second factor for RADIUS (password still required), with a reason, auto-off (15 min–12 h), optional client/group scope, banner in every console, admin alert, audit of every sign-in it lets through
- ✅ Reports page: enrollment summary, enrollment status (filter, sort, CSV), stale enrollments, help desk activity by agent, temporary codes issued, recent enrollments
- ✅ Bulk MFA reset (removes sign-in methods, keeps accounts) from Reports and Users
- ✅ Help-desk-assisted authenticator setup (keep or replace the current one); email a temporary code to the user
- ✅ Audit log quick filters; user page shows last sign-in and a "today only" activity filter
- ✅ Portal: status summary at the top (MFA active or not, enrolled since) before the list of methods
- ✅ Portal: clearer authenticator actions — "Replace phone" (new secret, old codes stop working at once) vs "Add another device" (enroll a second authenticator), each saying what happens

Then: first live deployment on the test host; NAS interop (pfSense, FortiGate, GlobalProtect)

## Sprint 5 — OIDC sessions (in progress)
- ✅ Rotating refresh tokens for `offline_access` with reuse detection, per-app lifetime; refresh re-checks status, lock and group
- ✅ RP-initiated logout (`end_session_endpoint`) with registered return addresses; RFC 7009 revocation endpoint
- ✅ Per-app consent screen, remembered per user; portal **Connected apps** with Disconnect
- ✅ Bulk MFA reset and app changes revoke refresh tokens; expired ones cleaned up

- ✅ SAML signed AuthnRequests (per-app certificate, optional "require signed") and front-channel single logout (app-initiated and portal "Sign out of all apps")

Verified: 88 backend tests (25 new, incl. `test_saml_slo.py`), ruff clean, frontend build passes. Migration 0008 downgrade was not exercised.

Next: SAML encrypted assertions (#8); first live deployment on the test host; NAS interop (pfSense, FortiGate, GlobalProtect)
