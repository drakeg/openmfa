# Releases

## Unreleased — Sprint 13
- Fixed: with **number matching**, a VPN that sends nothing when the user presses Enter was refused by FreeRADIUS. **Update the FreeRADIUS container too** (`docker compose up -d --build`), or the site file if you run your own
- **VPN pilot** in the admin console: for each VPN the steps tried, what to change on the device (not PAP, timeout too short, cannot show a challenge, State changed, slow directory), every sign-in with its requests, and a report to download. Also in `python -m app.cli pilot`
- A device that uses CHAP, MS-CHAPv2 or EAP was refused without a trace. Now the audit log says that it must use PAP
- The audit log tells a code that was already used (`security code already used`) from a wrong one
- RADIUS requests are kept for 7 days, without passwords and codes: `OPENMFA_RADIUS_TRACE_DAYS`, 0 = off
- Database migration 0014 (applied at startup)

## Unreleased — Sprint 12
- **Limit per RADIUS caller**: 20 wrong passwords or codes in 10 minutes from one caller of a VPN, also for usernames that do not exist. **On for the devices you have.** If a device may send the same Calling-Station-Id for all users, upgrade with `OPENMFA_RADIUS_MAX_FAILURES_PER_CALLER=0`, look at the source addresses in the audit log, turn off **Limit wrong guesses per caller** for that device, then remove the setting
- The go-live check tells which devices send no caller address, or the same one for everybody
- `python -m app.cli pilot` and [docs/PILOT.md](docs/PILOT.md) for the first live pilot
- A directory that cannot be reached no longer counts as a wrong password over RADIUS, so an outage does not lock accounts
- Database migration 0013 (applied at startup)

## Unreleased — Sprint 11
- **Nested groups**: a directory can also count groups inside groups and Active Directory's primary group, for the required group and for groups with an LDAP group DN. On for new directories. **Off for the ones you have**: turn it on under Directories after a look at who is in those groups
- **Go-live check** in the admin console, and as `python -m app.cli check`: what is unsafe or unfinished
- **Unknown devices** under RADIUS clients: a VPN that gets no answer because it is not registered shows up with its address, ready to add. Update the FreeRADIUS container too (`docker compose up -d --build`)
- `deploy/backup.sh` and `deploy/restore.sh`, with a restore test that does not touch your data
- `python -m app.cli reset-admin NAME` for a lost administrator phone or password
- The LDAP proxy's limit on failed sign-ins per address now holds when you run several proxies
- **Required group** no longer depends on spaces around the commas of the DN
- Database migration 0012 (applied at startup)

## Unreleased — Sprint 10
- Fixed: a new Docker Compose installation could not start its database (PostgreSQL 19). **If your data was created with version 16, move it once: see "Upgrading PostgreSQL" in docs/OPERATIONS.md**
- Fixed: RADIUS sign-ins failed on ARM servers when the VPN sent a Message-Authenticator
- Fixed: passwords with accented letters or other non-English characters now work over RADIUS
- The first administrator is created in the browser at `/admin`. `OPENMFA_ADMIN_PASSWORD` is optional and has no default any more
- **LDAP group DN** on a group now works: directory users join and leave the group with their directory group, at sign-in and at each sync. Check these fields before you upgrade if you filled them in earlier, because the group decides the policy
- Text messages and voice calls can go through your own HTTP gateway
- FreeRADIUS logs to the container output, so `docker compose logs freeradius` shows unknown clients
- Test lab: `deploy/lab/lab.sh`, see docs/TEST_LAB.md

## Unreleased — Sprint 9
- Parallel sign-in attempts can no longer get past the account lockout in the portal, RADIUS and the staff consoles, or past the per-address limit in the portal and the consoles. The portal, RADIUS and the LDAP proxy share one limit per account
- A user locked or disabled while a sign-in is being checked is refused
- One-time codes and push approvals work once, even when used twice at the same moment. A RADIUS challenge cannot be reused after a sign-in
- At most 5 push requests that were not approved, and 5 codes by text or voice, per user in 10 minutes (new settings `OPENMFA_MAX_PUSH_PROMPTS` and `OPENMFA_MAX_CODES_SENT`; 0 turns a limit off). Help desk checks are not limited
- Staff accounts locked after 10 failures can no longer finish a sign-in that was already started
- Under a burst, a sign-in may wait up to 2 seconds and then be asked to try again
- Wrong codes while adding a phone number are now counted, so a code can be guessed at most 5 times
- Database migration 0011 (applied at startup)

## Unreleased — Sprint 8
- Fixed: **Required group** on a directory never matched with OpenLDAP, so every user was refused. It now works for sign-in and sync
- LDAP proxy: parallel sign-in attempts can no longer get past the account lockout or the per-address limit
- LDAP proxy: a user locked or disabled while a push is waiting is refused even if the push is approved
- LDAP proxy: password attributes are also removed when the directory names them by OID, more of them are covered, and searches that filter on them are refused
- LDAP proxy: binds refused because TLS is required no longer throttle the app's address
- LDAP proxy: clients that send or read very slowly are disconnected (new setting `OPENMFA_LDAP_WRITE_TIMEOUT`)
- LDAP proxy: directory connections are closed when a sign-in fails half way
- Failed sign-ins in the portal, RADIUS and LDAP are counted in the database, so simultaneous failures are all counted
- Docker Compose now passes the LDAP proxy's connection limits and timeouts from `.env`

## Unreleased — Sprint 7
- LDAP proxy: apps that can only sign users in with an LDAP bind now get MFA. The proxy checks the password with your Active Directory or LDAP server, then the second factor (password followed by the code, or password alone for a push). Start it with `docker compose --profile ldap up -d`; see docs/LDAP_PROXY.md
- New admin page **LDAP apps** to register apps by client address, with a proxy status card
- New setting `OPENMFA_BACKCHANNEL_CA_FILE` lets back-channel logout trust an internal certificate authority
- The openmfa container now has a health check
- The portal, SSO and SAML admin pages no longer scroll sideways on phones
- Docker Compose now passes `OPENMFA_BACKCHANNEL_ALLOW_PRIVATE` and `OPENMFA_BACKCHANNEL_CA_FILE` to the openmfa container

## Unreleased — Sprint 6
- SAML apps can receive encrypted assertions (opt-in per app; AES-256-GCM and RSA-OAEP-SHA-256), with an optional separate encryption certificate; sign-in is refused, not sent in the clear, if the certificate is invalid or expired
- OpenID Connect apps can be notified when a user signs out (back-channel logout): per-app address, session ID (`sid`) in ID tokens, background delivery with retries
- "Sign out of all apps" and app-initiated SAML logout now also sign users out of OpenID Connect apps
- Disabling or deleting a user, or disabling or deleting an app, now signs the user out of apps that support back-channel logout
- Connected apps in the portal also lists apps you are signed in to without a refresh token

## Unreleased — Sprint 5
- SAML apps can sign their sign-in requests: add the app's certificate, optionally require signed requests (RSA/ECDSA, no SHA-1)
- SAML single logout: apps can sign users out everywhere, and the portal has "Sign out of all apps" (front-channel, signed messages, partial sign-out reported)
- OpenID Connect apps can keep users signed in: rotating refresh tokens (`offline_access`), per-app lifetime, automatic revocation of the whole session if an old token is reused
- Sign-out from apps (RP-initiated logout) with registered return addresses, and a token revocation endpoint
- Optional consent screen per app, remembered per user
- Self-service portal: **Connected apps** list with Disconnect
- Resetting a user's MFA also signs them out of apps that keep them signed in

## Unreleased — Sprint 4
- Single sign-on for web apps with OpenID Connect: discovery, JWKS, authorization code with PKCE, userinfo
- MFA at every app sign-in; per-app access by group; admin console page to add apps and rotate secrets
- Single sign-on with SAML 2.0: IdP metadata, signed assertions and responses, HTTP-Redirect/POST and IdP-initiated sign-in, SP metadata import, NameID email/username/persistent
- Passkeys for staff consoles: add/remove from the sidebar, sign in with a passkey instead of the authenticator code; resetting staff MFA clears them
- Organization logo upload (PNG, JPEG or WebP) shown on sign-in pages, the user portal and the consoles
- Dark mode in every interface: follows the device setting, with a toggle that is remembered per browser
- In-app confirmation dialogs replace browser pop-ups; backup codes open in a dialog with a copy button
- Loading skeletons and clearer empty states across the consoles and portal
- Sortable tables for users, hardware tokens and the audit log; user filters by status, enrollment, source and group
- Bulk actions: enable, disable, unlock, send enrollment links or delete many users at once; delete many unassigned tokens; export or copy selected audit events
- Help desk works on tablets and phones: compact navigation, stacked sign-in methods and activity, full-width actions
- Escape now closes only the top dialog
- Emergency mode for outages: admins can let RADIUS sign-ins through on the password alone for a set time, optionally only for some RADIUS clients or groups; every console shows a banner and every such sign-in is audited
- Reports page for help desk and admins: enrollment summary, enrollment status with CSV, stale enrollments, help desk activity by agent, temporary codes and recent enrollments
- Reset MFA for many users at once
- Help desk can set up an authenticator with the user on the phone (for desktop apps or users who can't enroll themselves), and can email a temporary code
- Audit log quick filters
- Portal shows whether two-step verification is on, since when and when it was last used; authenticator and push methods get "Replace phone" (old one stops working once the new one is verified) and "Add another device"

## Unreleased — Sprint 3
- Passkeys and security keys (WebAuthn) in the self-service portal
- Remember this device (policy), forget devices (user and help desk)
- Existing RADIUS / NPS servers as a password source
- Web UI dependencies: React 19, Vite 8, TypeScript 7

## Unreleased — Sprint 2
- Phone notifications for push sign-in requests (Web Push)
- Push number matching (RADIUS, portal, help desk)
- Per-IP rate limiting; trusted-proxy handling for client IPs
- Database migrations (automatic at startup)
- Optional HTTPS with Caddy in Docker Compose
- Per-group RADIUS reply attributes
- Scheduled directory sync; automatic cleanup
- Email and Slack/Teams alerts; syslog/SIEM forwarding
- PSKC token import (plain and encrypted)
- Invite-only enrollment policy option

## Unreleased — v0.1.0 (MVP)
- FreeRADIUS 3.2 integration (challenge, append, auto-push, OTP-only, accounting, client sync)
- Push (Authenticator PWA), TOTP, hardware tokens, SMS, voice, backup codes, temporary codes
- Self-service portal, help desk console, admin console
- AD/LDAP integration, policies, groups, lockout, staff roles, API keys, audit log, reports
- Docker Compose deployment and CI
- Licensed under AGPL-3.0
