# Operations

## Before you go live
**Admin → Go-live check** lists what is unsafe or unfinished: HTTPS, secret keys, backups, a second super admin, alerts, enrollment, directories, policies, FreeRADIUS and each device. The same list on the server, with exit code 1 while something has to be fixed:

```bash
docker compose exec openmfa python -m app.cli check
```

## TLS
Phones need HTTPS to pair the Authenticator and receive notifications. The compose file includes a Caddy proxy:

```bash
# .env: OPENMFA_DOMAIN=mfa.example.com  OPENMFA_TLS=you@example.com  OPENMFA_PUBLIC_URL=https://mfa.example.com
docker compose --profile https up -d
```

Caddy gets a Let's Encrypt certificate automatically (ports 80 and 443 must reach it). `OPENMFA_TLS=internal` uses a private CA for LAN testing; phones must trust that CA.

Behind your own proxy or load balancer, add its address to `OPENMFA_TRUSTED_PROXIES` so client IPs (used for rate limiting and audit) come from `X-Forwarded-For`. Other clients can't spoof that header.

## Passkeys
Passkeys are bound to the portal's domain (the host in `OPENMFA_PUBLIC_URL`, or `OPENMFA_WEBAUTHN_RP_ID`). Changing the domain later invalidates existing passkeys, so set the final HTTPS URL before users enroll. Passkeys work in the web portals only; RADIUS users still need another method.

## Upgrades
Database migrations run automatically at startup (`alembic upgrade head`). Back up first:
```bash
docker compose pull && docker compose up -d --build
```

### Upgrading PostgreSQL
The compose file uses PostgreSQL 19. If your installation started with version 16, the `db` container stops with an error that begins with *in 18+, these Docker images are configured…*. Your data is still there, but it has to be moved once. Replace `openmfa_dbdata` with the name from `docker volume ls`:

```bash
docker compose down
# 1. Export with the old version
docker run -d --name old-db -v openmfa_dbdata:/var/lib/postgresql/data postgres:16-alpine && sleep 10
docker exec old-db pg_dump -U openmfa openmfa > openmfa.sql && tail -5 openmfa.sql   # must say "dump complete"
docker rm -f old-db
# 2. Keep a copy of the old volume, then empty it
docker run --rm -v openmfa_dbdata:/from -v openmfa_dbdata_pg16:/to alpine cp -a /from/. /to/
docker volume rm openmfa_dbdata
# 3. Import into the new version BEFORE starting OpenMFA
docker compose up -d --wait db
docker compose exec -T db psql -q -v ON_ERROR_STOP=1 -U openmfa openmfa < openmfa.sql
docker compose up -d
```

Import before starting OpenMFA: with an empty database it would offer to create a new administrator.

## Alerts and SIEM
* **Sign-in limits**: an account locks after the policy's lockout threshold, counted over the portal, RADIUS and LDAP together. Attempts that are still being checked count too: under a burst a sign-in waits up to 2 seconds (5 for LDAP) and is then refused with the audit detail `too many sign-ins at once`, which is not a failed attempt. If an API worker is killed in the middle of a sign-in, its slot frees itself after 3 minutes.
* **RADIUS requests** of the last 7 days are kept for **Admin → VPN pilot**: time, device, username, caller, how long the answer took, and the answer. Never a password or a code. `OPENMFA_RADIUS_TRACE_DAYS` changes the days, 0 = do not record. At most 50,000 are kept.
* **Limit per RADIUS caller**: 20 wrong passwords or codes in 10 minutes from one caller (`Calling-Station-Id`) of one device, also for usernames that do not exist; `OPENMFA_RADIUS_MAX_FAILURES_PER_CALLER`, 0 = off. Over the limit that caller is refused, even with the right password, with the audit detail `too many failed sign-ins from this caller`. Refused attempts do not extend it. Sign-ins to locked accounts, push requests that were not approved and directory outages do not count.
  * People behind one address (an office, a hotel) share the limit. Raise it if that is a problem.
  * A device that sends no caller, or its own address, is not limited, because that would shut out everybody at once. The go-live check says so.
  * A device that sends **one and the same** other address for everybody must have **Limit wrong guesses per caller** turned off under RADIUS clients. The go-live check warns when three users or more share the only address.
* **Prompt limits**: per user in 10 minutes, 5 push requests that were not approved (`OPENMFA_MAX_PUSH_PROMPTS`) and 5 codes by text or voice (`OPENMFA_MAX_CODES_SENT`); 0 turns a limit off. Over the limit, RADIUS asks for a code instead (or rejects if the policy only allows an appended code). Many `too many push requests` events for one user mean someone may have the password.
* **Admin → Settings → Alerts**: email addresses and/or a Slack/Teams webhook for push denials (possible attacker with the user's password), lockouts, failed staff sign-ins and temporary codes.
* **Admin → Settings → Syslog / SIEM**: forwards every audit event (UDP/TCP, RFC 5424 or 3164, facility auth).

## Text messages through your own gateway
**Settings → SMS / voice → HTTP gateway** sends each message as a JSON POST to an address you choose: `{"type": "sms" | "voice", "to": "+1555…", "message": "…", "code": "123456"}`, with an optional bearer token. Any 2xx answer means accepted; redirects are not followed. Use https, because the request contains the code.

## Groups from the directory
Give a group an **LDAP group DN** and members of that directory group join it at sign-in and at each sync, and leave it when they are removed there. With several matches a direct membership wins over a nested one, then the group that was created first. Groups without a DN are assigned by hand and stay as they are, until the user matches a group with a DN. 

**Include nested groups** on the directory also counts groups inside groups and Active Directory's primary group (usually Domain Users), for these groups and for **Only members of group DN**. It is on for directories you add now and off for the ones you had before Sprint 11, because it can let more people in. Try a username with **Test** first: it lists the nested groups. Good to know:
- It costs one question to the directory per group at each sign-in. If one of them cannot be answered, the sign-in is refused, because a partial list could put the user under a weaker policy.
- Groups in other domains of the forest are skipped.
- OpenLDAP needs the `memberof` overlay, and it must also cover groups that are members of groups.

## Housekeeping
Each API process runs a background task every minute: deletes expired RADIUS challenge state, old push requests, codes and enrollment links, and runs directory syncs that are due (**Directories → Automatic sync every N minutes**). On PostgreSQL only one process does the work per tick.

## Secrets
* `OPENMFA_SECRET_KEY` encrypts every OTP seed and secret. **Back it up with the database; losing it means every user re-enrolls.** Don't rotate it without a migration.
* `OPENMFA_RADIUS_API_KEY` is shared with FreeRADIUS.

## Backups
```bash
deploy/backup.sh /srv/backups                                # one file per run; for cron
deploy/restore.sh --test /srv/backups/openmfa-….sql.gz       # restores into a scratch database; users notice nothing
deploy/restore.sh /srv/backups/openmfa-….sql.gz              # replaces all current data
```

- Daily with cron, keeping the newest 30: `15 2 * * * OPENMFA_BACKUP_KEEP=30 /opt/openmfa/deploy/backup.sh /srv/backups`
- **Keep `OPENMFA_SECRET_KEY` with your backups, but not in the same place.** Both scripts check it: a backup without its key is useless.
- `restore.sh` asks first, saves the current data to `backups/`, stops sign-ins, and restores in one step: if it fails, the data from before is still there. A backup from an older version is upgraded when OpenMFA starts.
- With your own compose files, set `OPENMFA_COMPOSE`, for example `OPENMFA_COMPOSE="docker compose -p mfa -f a.yml"`.

## High availability
* Run two or more `openmfa` containers behind a load balancer against one PostgreSQL (all state, including pushes and RADIUS challenge state, is in the database).
* Run two FreeRADIUS containers and configure both as RADIUS servers on each NAS.

## Monitoring
* `GET /api/health` returns 200 when the API and database are up.
* Logs go to stdout; audit events are also logged under `openmfa.audit`.

## Emergency mode (outages)
When the second factor is broken for everyone (phone network or SMS outage, a time server failure), an admin can turn on **Emergency mode** from the admin Dashboard or the help desk search page.

- RADIUS sign-ins in scope are accepted with the password alone. The password/directory check still runs; disabled and locked users are still refused. Policies with no first factor (OTP-only) are never bypassed.
- A reason is required, and it always turns itself off (15 minutes to 12 hours). It can be limited to some RADIUS clients and/or groups.
- Every console shows a red banner while it's on. Admins get the "Emergency mode" alert (Settings → Alerts). Every sign-in it lets through is in the audit log with method `emergency`.
- Portal, single sign-on and staff console sign-ins are not affected.

## First administrator
While there is no staff account, `/admin` (and `/helpdesk`) shows a page to create the first administrator. Anyone who can reach the server can use it until then, so do it right after the first start. It closes for good once the account exists. For unattended installs set `OPENMFA_ADMIN_USER` and `OPENMFA_ADMIN_PASSWORD` instead: that account is then created on first start and has to change its password.

## Lost admin access
```bash
docker compose exec openmfa python -m app.cli admins              # who there is
docker compose exec openmfa python -m app.cli reset-admin NAME    # new temporary password, new authenticator app, unlocked
```

## A VPN device gets no answer
FreeRADIUS ignores devices it does not know. Their addresses appear under **Admin → RADIUS clients → Unknown devices** within 30 seconds, with a button to add them. Anybody can send packets from a made-up address, so check it on the device. If the device is not listed either, its packets do not arrive: look at firewalls and the port. A wrong shared secret looks different: the device is not listed here, and either `docker compose logs freeradius` complains about the Message-Authenticator or every password counts as wrong. Entries disappear after 7 days.

## Staff passkeys

Staff still enroll an authenticator app at first sign-in. After that, **Passkeys** in the console sidebar adds Touch ID, Face ID, Windows Hello or a security key, and the sign-in page offers **Use a passkey instead**. A super-admin's **Reset MFA** on a staff account also removes its passkeys. Passkeys are bound to the host in `OPENMFA_PUBLIC_URL` (or `OPENMFA_WEBAUTHN_RP_ID`).

## Single sign-on (OpenID Connect)

Admin console → **Apps (single sign-on)** → **Add app**. Enter the app's redirect URI and copy the client ID and secret (shown once).
In the app, use:

- Issuer / discovery: `OPENMFA_PUBLIC_URL/.well-known/openid-configuration`
- Scopes: `openid profile email groups`
- Client authentication: `client_secret_basic` or `client_secret_post`; public apps (SPA/mobile) use PKCE with no secret

Every app sign-in asks for the password and MFA (a remembered device counts, per policy). Restrict an app to groups to control who can use it.
`OPENMFA_PUBLIC_URL` must be the exact external URL, because it is the token issuer. The signing key is created on first use and stored encrypted.

Per-app options:

- **Keep users signed in**: the app may request `offline_access` and gets a refresh token (lifetime 1–365 days, default 30). Refresh tokens rotate on every use; if an old one is presented again, the whole session is revoked and an `sso_refresh_reuse` audit event is written. Refresh stops working when the user is disabled or locked, leaves the app's groups, has MFA reset, disconnects the app in the portal, the user or app is disabled or deleted, or the option is turned off.
- **Sign-out return addresses**: for RP-initiated logout at `/api/oidc/logout` (`id_token_hint`, `post_logout_redirect_uri`, `state`). Logout ends the app's refresh tokens for that user. If the ID token in `id_token_hint` carries a `sid`, logout ends every app session in that OpenMFA sign-in and notifies the other apps by back-channel logout (the initiating app is not notified). Anyone holding an old ID token can end its sessions this way; that is inherent to the unauthenticated logout endpoint and only signs people out. Unregistered return addresses go to OpenMFA's own signed-out page.
- **Ask users to approve**: shows a consent screen listing the requested information; approval is remembered until the user disconnects the app.
- **Back-channel logout** (OpenID Connect Back-Channel Logout 1.0): set **Back-channel logout URI** and, if the app needs it, **The app needs the session ID (sid) in logout notices**. When a user's session ends, OpenMFA POSTs `logout_token=<JWT>` (form-encoded) directly to that address, server to server, so the app can end its own session.
  - Every ID token carries a `sid` (the OpenMFA sign-in session). Discovery advertises `backchannel_logout_supported` and `backchannel_logout_session_supported`, and `sid` in `claims_supported`.
  - The logout token is a JWT signed with the same key as ID tokens (RS256, same `kid`), header `typ` `logout+jwt`, claims `iss`, `aud` (the client ID), `iat`, `exp` (2 minutes), `jti`, `sub`, `sid` and `events` (`http://schemas.openid.net/event/backchannel-logout`). It has no `nonce`. Tokens are minted at send time and never stored.
  - Notices are sent when: the app's user signs out of the app (RP-initiated logout, to the other apps), a rotated refresh token is reused, refresh is refused because the user is disabled, locked or no longer in the app's groups, the user disconnects the app or uses **Sign out of all apps** in the portal, an app-initiated SAML logout ends the user's sessions, the help desk resets the user's MFA, an admin disables or deletes the user, and an admin disables or deletes the app. Revoking a token at `/api/oidc/revoke` does not notify the app that asked for it.
  - Delivery runs in the background after the change is saved, so sign-out never waits for the app. Each request has a 5 second timeout (3 seconds to connect). A failed notice is retried after 30 seconds, 2 minutes, 10 minutes and 1 hour (5 attempts in about an hour); a 2xx answer counts as delivered, other 4xx answers and redirects are final failures. Results are in the audit log as `sso_backchannel_logout` (success or failure).
  - Safety rules: the address must be `https`, have no user name, password or #fragment, and resolve only to public addresses. The connection goes to the checked address (the host name is still used for TLS and the `Host` header), redirects are not followed and environment proxies are ignored. Link-local (including cloud metadata addresses), multicast and unspecified addresses are always refused. To reach an app on a private network (RFC 1918, ULA, carrier-grade NAT) or on localhost, set `OPENMFA_BACKCHANNEL_ALLOW_PRIVATE=true`.
  - Apps with a certificate from a private or internal certificate authority: set `OPENMFA_BACKCHANNEL_CA_FILE` to a PEM file holding that CA. It is trusted in addition to the public roots, and hostname checking stays on. With Docker Compose the path is inside the container, so mount the file as well. Certificates issued by that CA need an Authority Key Identifier extension (Python's strict checks refuse them otherwise). The file is re-read when it changes. If it is set but unreadable, delivery fails closed ("CA file could not be read", audited) until it is fixed; the error is logged once per file version.

Apps can revoke refresh tokens at `/api/oidc/revoke` (RFC 7009). Users see and disconnect apps under **Connected apps** in the self-service portal.

## Single sign-on (SAML 2.0)

Admin console → **Apps (single sign-on)** → **Add SAML app**. Paste the app's SP metadata to fill in the entity ID and ACS URL, or type them. Then give the app:

- IdP metadata URL: `OPENMFA_PUBLIC_URL/api/saml/metadata` (also the IdP entity ID / issuer)
- Single sign-on URL: `OPENMFA_PUBLIC_URL/api/saml/sso` (HTTP-Redirect or HTTP-POST)
- Signing certificate: download the metadata, or copy the certificate (PEM) from the admin page; a self-signed 10-year RSA-2048 certificate is created on first use

Assertions are always signed (RSA-SHA256, exclusive C14N); the whole response is signed too unless you turn that off for an app.
NameID is the user's email, username, or a persistent `omfa-<id>`. Attributes: `username`, `email`, `name`, `groups`.
IdP-initiated sign-in: **Copy sign-in link** (`/api/saml/idp/<app id>`) for bookmarks or an app launcher. Passive requests (`IsPassive`) get a `NoPassive` response, because every sign-in asks for MFA.

Signed sign-in requests: paste the app's signing certificate (PEM or base64; RSA 2048+ or EC) in the app's settings, or import it from its metadata. A request that carries a signature is then always checked, and a bad signature is refused. Tick **Require signed sign-in requests** to refuse unsigned requests too. Redirect requests are checked over the raw query string (`SigAlg` + `Signature`); POST requests need an enveloped XML signature on the `AuthnRequest`. Accepted algorithms: RSA-SHA256/384/512 and ECDSA-SHA256/384/512; SHA-1 and DSA are refused. OpenMFA does not enforce the certificate's expiry; the expiry date is shown in the admin console, so replace certificates before they lapse. Signature failures are audited as `sso_login` failures.

Single logout (front-channel, through the user's browser): set the app's **Single logout URL** and **binding** (Redirect or POST), which needs the app's certificate. Give the app the IdP single logout URL `OPENMFA_PUBLIC_URL/api/saml/slo` (also in the IdP metadata). Logout requests and responses from the app must be signed; everything OpenMFA sends is signed with the IdP key (Redirect: RSA-SHA256 query signature; POST: enveloped signature).
- App-initiated: OpenMFA ends the user's SAML sessions, asks every other app they signed in to (with single logout set up) to sign them out, one after another, then returns a LogoutResponse to the first app. If another app does not confirm, the first app gets `PartialLogout`.
- User-initiated: **Sign out of all apps** under Connected apps in the self-service portal.
- OpenMFA has no session of its own, so "the user's session" means all of that user's active SAML sign-ins (kept for 12 hours); a logout from one app signs the user out of all of them. App-initiated SAML logout and the portal's **Sign out of all apps** also end the user's OpenID Connect app sessions and send back-channel logout notices (see above).

**Encrypted assertions** (per app, off by default): tick **Encrypt assertions** so only the app can read the assertion. OpenMFA signs the Assertion, encrypts the signed Assertion into a `saml:EncryptedAssertion`, and then signs the whole Response (if response signing is on, which is recommended; the assertion signature is inside the ciphertext either way). Algorithms: AES-256-GCM for the data (`http://www.w3.org/2009/xmlenc11#aes256-gcm`) and RSA-OAEP with SHA-256 digest and MGF1-SHA-256 for the key (`http://www.w3.org/2009/xmlenc11#rsa-oaep`, `http://www.w3.org/2009/xmlenc11#mgf1sha256`), with a fresh key and IV for every response. The certificate used is the app's **encryption certificate** if set, otherwise its signing certificate (metadata import fills in a `use="encryption"` key when the app lists one). It must be an RSA certificate of 2048 bits or more, and unlike signing certificates its expiry is enforced: it must be inside its validity period. Apps that only support AES-CBC or RSA-OAEP with SHA-1, and EC certificates, cannot use this.
If encryption is on and the certificate is missing, unreadable, too weak, expired or not yet valid, OpenMFA fails closed: the user sees an error naming the app, no response is sent, no sign-in is recorded, and an `sso_login` failure ("assertion encryption: ...") is audited. There is never a plaintext fallback.

## LDAP proxy

For apps that can only sign users in with an LDAP bind. Full guide: [LDAP_PROXY.md](LDAP_PROXY.md).

- Start it with `docker compose --profile ldap up -d`. It needs a TLS certificate and key (`tls.crt`, `tls.key`) in `deploy/ldap-proxy/tls/` (or `OPENMFA_LDAP_TLS_DIR`). The Compose file always points the proxy at them, so it refuses to start if they cannot be read, even with `OPENMFA_LDAPS_PORT=0` (with 0 the certificate is used for StartTLS only). To run with no TLS at all, run the proxy outside Compose without `OPENMFA_LDAP_TLS_CERT` and `OPENMFA_LDAP_TLS_KEY`. Then neither LDAPS nor StartTLS is offered, and apps that require TLS cannot sign in.
- Register each app under **Admin console → LDAP apps** by its client address. The status card shows whether the proxy is online (it reports every 30 seconds and is shown offline after 90 seconds of silence), its ports and the certificate expiry.
- Monitor the container health check and the `ldap_bind` failures in the audit log. A burst of `ldap_connection_refused` rows means something is connecting from an address no app lists.
- The proxy and the web process must use the same database and the same `OPENMFA_SECRET_KEY`. Restart the proxy after renewing its certificate.
- Both containers run the same image. The proxy waits for the `ldap_apps` table, so start order after an upgrade does not matter.
