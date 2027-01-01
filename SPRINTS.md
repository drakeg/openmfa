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

Verified: 93 backend tests (30 new, incl. `test_saml_slo.py`), ruff clean, frontend build passes. Migration 0008 downgrade was not exercised.

Next: first live deployment on the test host; NAS interop (pfSense, FortiGate, GlobalProtect)

## Sprint 6 — Encrypted assertions and back-channel logout (2026-12-22)

Delivered
- ✅ SAML encrypted assertions per app: sign, encrypt (AES-256-GCM, RSA-OAEP SHA-256), sign the Response; separate encryption certificate; RSA 2048+ and validity enforced; fail closed with audit
- ✅ OIDC back-channel logout per app: `sid` in ID tokens, signed `logout+jwt` tokens, persistent outbox with background delivery, timeouts and retries, SSRF-safe addresses
- ✅ Sign-out paths now end app sessions and notify apps: RP logout, refresh reuse, access removed, portal disconnect and sign-out-all, SAML logout, MFA reset, user and app disable/delete
- ✅ Admin console fields and badges; portal Connected apps lists apps signed in without refresh tokens

Verified: `ruff check` clean, `pytest -q` 211 passed, frontend build passes. Migration 0009 upgrade, downgrade to 0008 and re-upgrade were exercised on a scratch SQLite database.

Covered by Playwright browser tests (`frontend/e2e/`), light/dark/390 px, run in CI.

## Sprint 7 — LDAP proxy and browser tests

Delivered
- ✅ LDAP proxy validation server (`python -m app.ldap_proxy`, compose profile `ldap`): apps that sign users in with an LDAP bind get password check against the directory, then the second factor (password+code, or push). Read-only: Bind, Search, StartTLS, WhoAmI. Fails closed
- ✅ Per-app settings in the admin console (**LDAP apps**): client networks, directory, policy, groups, second-factor mode, service accounts, search limits, TLS requirement; proxy status card
- ✅ Playwright browser tests for every Sprint 6 manual QA item, in light, dark and 390 px light and dark, in a new CI job
- ✅ `OPENMFA_BACKCHANNEL_CA_FILE` for apps with an internal CA, and a loopback TLS test of back-channel delivery

Verified: `ruff check` clean, `pytest -q` 427 passed, 76 Playwright browser tests passed, frontend build passes. `deploy/test/e2e_radius.sh` runs in CI.

Limitations
- No live slapd or Active Directory test job: the proxy is tested against an in-process fake LDAP server with a real `ldap3` client (OpenLDAP added in Sprint 8)

## Sprint 8 — LDAP proxy hardening and OpenLDAP tests

Delivered: the five open review items from PR #42
- ✅ Secret attributes are recognised by OID as well as by name
- ✅ "TLS required" refusals no longer count toward the per-address limit (they do close the connection after 5)
- ✅ The directory connection is closed when the audit write fails after a service account bind
- ✅ Lockout and per-address limits hold under parallel binds: atomic counters, plus a slot for every attempt being checked
- ✅ The idle timeout covers a whole request, and a response has a total write timeout

Also delivered
- ✅ CI job `ldap-e2e`: stock LDAP clients → proxy process → real OpenLDAP, with verified TLS on both sides, on PostgreSQL
- ✅ Required group works with OpenLDAP (found by that test)
- ✅ Search filters on secret attributes are refused
- ✅ A lock or disable during a push wait wins over the approval

Verified: `ruff check` clean, `pytest -q` 506 passed on SQLite and again on PostgreSQL (74 new, 28 of them against real OpenLDAP), frontend build passes, `deploy/test/e2e_radius.sh` passes.

Limitations
- Not tested against a live Active Directory
- Attempt slots are per proxy process, and the portal and RADIUS do not have them yet (backlog 18)

## Sprint 9 — Parallel sign-ins (2026-12-25)

Delivered: backlog 18
- ✅ Attempt slots in the database (`services/attempts.py`), shared by all API workers and the LDAP proxy. Parallel guesses on the portal, RADIUS and LDAP together cannot pass the lockout threshold
- ✅ The portal's and staff consoles' per-address limit counts attempts that are still being checked
- ✅ Portal and RADIUS re-check lock and status when a sign-in succeeds, including push, passkey, remembered device, grace and emergency mode

Also delivered
- ✅ Staff consoles: same limits; the 10-failure lock now also covers the code and passkey step
- ✅ One-time codes (app, token, SMS, voice, backup, temporary, staff) and push approvals sign in once, also when used twice at the same moment
- ✅ RADIUS challenges end after a sign-in, and rounds are counted in the database
- ✅ Limits on push requests that were not approved and on codes sent, 5 per user in 10 minutes each (`OPENMFA_MAX_PUSH_PROMPTS`, `OPENMFA_MAX_CODES_SENT`)
- ✅ Wrong codes while enrolling a phone number are counted; undelivered codes are reported instead of failing with a server error

Verified: `ruff check` clean, `pytest -q` 542 passed on SQLite and again on PostgreSQL (36 new), frontend build passes, `deploy/test/e2e_radius.sh` passes. Migration 0011 upgrade, downgrade and re-upgrade are tested.

Limitations
- The LDAP proxy's per-address limit counts parallel binds per proxy process (backlog 20)
- Unknown usernames have no account to lock; only the per-address limit applies, and RADIUS has none

## Sprint 10 — Test lab and first run (2026-12-25)

Delivered
- ✅ Test lab (`deploy/lab/lab.sh`): OpenMFA, FreeRADIUS, the LDAP proxy, an Active Directory-compatible domain controller (Samba), sample VPN, OIDC, SAML and LDAP apps, and an inbox for email, texts, calls and alerts
- ✅ `lab.sh check`: 17 end-to-end checks against the running containers, also in CI on ARM
- ✅ Guide for testing by hand, with a phone, your own VPN and your own directory (`docs/TEST_LAB.md`)
- ✅ First run: create the administrator in the browser, no password in `.env`
- ✅ HTTP gateway for text messages and voice calls
- ✅ Groups with an LDAP group DN now follow the directory (the field existed but did nothing)

Fixed, found by the lab
- ✅ A new installation could not start: the database container refused its volume since the update to PostgreSQL 19
- ✅ RADIUS refused everybody when FreeRADIUS ran on an ARM server and the request had a Message-Authenticator
- ✅ Passwords with accented letters did not work over RADIUS on Intel servers
- ✅ FreeRADIUS logged refused and unknown clients only to a file inside its container

Limitations
- The lab's directory is Samba, not Microsoft's Active Directory (backlog 19)
- Docker Desktop hides the address of a real VPN device; test one with the lab on Linux
- Passkeys and push on a real phone are manual tests

## Sprint 11 — Pilot readiness (2026-12-28)

Goal: everything for the first live pilot (backlog 21) that does not need the VPN device itself.

Delivered
- ✅ Nested directory groups and the Active Directory primary group (backlog 19), per directory, for the required group and for mapped groups. A partial answer from the directory refuses the sign-in instead of moving the user to another policy
- ✅ The LDAP proxy's per-address limit is shared by all proxies on one database (backlog 20)
- ✅ Go-live check: admin page and `python -m app.cli check`
- ✅ Unknown RADIUS devices: reported by the FreeRADIUS container, listed with one-click add
- ✅ `deploy/backup.sh` and `deploy/restore.sh` with a restore test in a scratch database; both check the secret key
- ✅ `python -m app.cli reset-admin`, `admins`, `verify-key`
- ✅ `lab.sh check`: 19 checks (nested groups, unknown device, backup). CI also restores a backup over the running lab, and runs ShellCheck

Fixed on the way
- ✅ Group lookups no longer follow directory referrals to other servers, which could hang a sign-in
- ✅ A failed directory sync closes its connections
- ✅ Required group ignores spaces around the commas of the DN

Verified: `ruff check` clean, `pytest -q` 611 passed on PostgreSQL with real OpenLDAP, 100 Playwright browser tests passed, `lab.sh check` 19 of 19 on an Apple silicon Mac. There, a full restore, and one that fails half way, were tried by hand too.

Limitations
- Not tested against Microsoft's Active Directory (backlog 19); groups in other domains of a forest are skipped
- Guesses over RADIUS are limited per account only (backlog 22)
- Directories that existed before this sprint keep nested groups off until somebody turns it on

## Sprint 12 — Limit per RADIUS caller, pilot guide (2026-12-30)

Delivered
- ✅ Limit on wrong passwords and codes per caller (Calling-Station-Id) of each RADIUS device, also for usernames that do not exist (backlog 22). Holds under parallel requests, and a port or another notation of the same address does not get around it. Switch per device, and one setting for all
- ✅ Go-live check: devices that send no caller address, or the same one for everybody
- ✅ For the first live pilot (backlog 21): `docs/PILOT.md`, `python -m app.cli pilot` and `lab.sh pilot`
- ✅ `lab.sh check`: 20 checks (the limit per caller)

Fixed on the way
- ✅ A directory that cannot be reached no longer counts as a wrong password over RADIUS, so an outage does not lock accounts
- ✅ On PostgreSQL, a Calling-Station-Id longer than 64 characters or a username longer than 150 ended in a server error (the sign-in was refused, but nothing was recorded for the caller)

Not done
- The live pilot itself (backlog 21): it needs the VPN device and a phone

Limitations
- People behind one address share the limit
- A device that sends no caller address has no limit for made-up usernames
- An IPv6 caller is limited by its full address, not by its network

## Sprint 13 — VPN pilot page, and what the device does (2027-01-01)

Delivered
- ✅ Every RADIUS request is recorded for 7 days (time, duration, answer, reason; no passwords or codes)
- ✅ Findings for each VPN: not PAP, gives up during a push, repeats requests, cannot show a challenge, changes the State, late answers, errors, slow directory. They go away when a later sign-in shows that it is fixed
- ✅ Admin → VPN pilot: steps, what to change, sign-ins with their requests, report download. The same in `cli pilot` and `lab.sh pilot`
- ✅ Three more steps of docs/PILOT.md are recognized: used code, push denied, push without an answer

Fixed on the way
- ✅ Number matching over RADIUS: an empty answer without a password attribute was refused by rlm_rest
- ✅ The FreeRADIUS test did not notice, because radclient prints "Expected Access-Accept" when it gets a refusal. It now looks at the packet received, and runs FreeRADIUS with threads like the container does
- ✅ Devices that do not use PAP were refused without an entry in the audit log

Not done
- Fixes from the live pilot (backlog 21): its results are not in yet

Limitations
- Findings are conclusions from timing and attributes. "Gives up too early" can also be a user who tried again
- A device that gives up silently, without asking again, shows only as a sign-in that OpenMFA accepted
