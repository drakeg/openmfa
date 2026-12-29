# Architecture

```
            ┌───────────────────────── OpenMFA image ──────────────────────────┐
 Browser ──▶│ React SPA (/ portal, /helpdesk, /admin, /authenticator)           │
            │ FastAPI  /api/portal  /api/helpdesk  /api/admin  /api/staff       │
            │          /api/device (signed)   /api/radius (API key)            │──▶ PostgreSQL
            └───────────────────────────────────────────────────────────────────┘──▶ AD / LDAP
 VPN/NAS ──▶ FreeRADIUS 3.2 (rlm_rest) ──▶ /api/radius/authenticate              ──▶ Twilio / SMTP
 LDAP app ─▶ ldap-proxy (same image, own process) ─▶ same database and auth flow ──▶ AD / LDAP (upstream)
```

## Components

| Path | Purpose |
|---|---|
| `backend/app/routers/radius.py` | The RADIUS decision engine called by rlm_rest. Returns `control:Response-Packet-Type` = Access-Accept / Access-Challenge / Access-Reject plus reply attributes. |
| `backend/app/services/otp.py` | TOTP/HOTP verification with replay protection and look-ahead, hardware resync, backup codes, out-of-band codes, temporary codes. |
| `backend/app/services/authflow.py` | Policy resolution (user → group → RADIUS client → default), first factor (local / directory with auto-provisioning), lockout, push lifecycle, device signature checks. |
| `backend/app/services/readiness.py` | Go-live check, and devices FreeRADIUS ignored. |
| `backend/app/cli.py` | Commands for whoever runs the server. |
| `backend/app/services/attempts.py` | Attempt slots: rows in `auth_attempts` that limit parallel guesses per account and address, across all processes. Take a slot, read the recorded failures, check, commit the result, release. |
| `backend/app/services/directory.py` | LDAP/AD bind-as-user, lookup, paged sync. |
| `backend/app/ldap_proxy/` | The LDAP proxy validation server (`python -m app.ldap_proxy`): `ber.py` and `protocol.py` (wire format), `upstream.py` (client to the real directory), `service.py` (authentication and audit, synchronous, database only), `server.py` (asyncio connections). See [LDAP_PROXY.md](LDAP_PROXY.md). |
| `backend/scripts/e2e_server.py`, `frontend/e2e` | Throwaway server and Playwright browser tests, see [TESTING.md](TESTING.md). |
| `backend/app/services/credentials.py` | Enrollment flows for every credential type. |
| `backend/app/routers/portal.py` | End-user portal: MFA sign-in, self-service. |
| `backend/app/routers/helpdesk.py` | Help desk operations. |
| `backend/app/routers/admin.py` | Admin CRUD, dashboard, reports, settings. |
| `backend/app/routers/device.py` | Authenticator API; every call signed by the device key. |
| `frontend/src` | One React app with four areas. |
| `deploy/freeradius` | rlm_rest module, virtual server, Dockerfile, client-sync entrypoint. |

## RADIUS state machine

1. **Access-Request** (no State): look up the user and policy. With `first_factor=directory`, check the password; if that fails and the policy allows `append`, try `password[:-n]` + `code[-n:]`.
2. No usable credential → reject, or accept under a grace policy (`allow` / `allow_until`).
3. Policy `auto_push` → send a push and wait up to `push_timeout`.
4. Otherwise answer **Access-Challenge** with a `State` that references a server-side `radius_states` row (3-minute life, 5 rounds).
5. The next Access-Request with that State carries the response: a code, `1`/`push`, `2`/`sms`, `3`/`voice`.

Every outcome is written to `audit_events`; failures count toward the user's lockout.

## LDAP bind state machine

Each connection starts anonymous and TLS or not. The app is found from the client address when it connects (no match: notice of disconnection, audit `ldap_connection_refused`).

1. **StartTLS** upgrades a plain connection, only before a bind. **Bind** while the app requires TLS and the connection is plain: `confidentialityRequired`.
2. **Bind**: rate limit by address (failed `ldap_bind` rows), then:
   - a name listed as a service account: bind to the directory with those credentials; success is `service_account`.
   - otherwise a user: find the user from the bind name, check lock and status, check the password with the app's directory (a code appended to the password is split off first), the group, then the second factor (code, or push for an empty code), with the same lockout as the portal. Writes one `ldap_bind` row.
   - Only the explicit success branch sets the connection's bound state. Any error, timeout or unexpected exception leaves it anonymous and answers `unavailable` or `invalidCredentials`.
3. **Search** needs a bound connection that may search, a base inside the app's search base, and runs upstream as the account that signed in. Secret attributes are stripped, results capped, referrals dropped.
4. **Unbind** or a closed socket ends it. A disabled app closes the connection on its next request.

## Security model

* OTP seeds, RADIUS secrets, LDAP bind and provider passwords are encrypted with a Fernet key derived (HKDF) from `OPENMFA_SECRET_KEY`. Tokens/API keys/codes are stored as keyed HMAC-SHA256 hashes.
* Staff sessions and user sessions are separate JWT audiences; staff must use TOTP.
* Push devices hold a non-extractable ECDSA P-256 key in the browser (WebCrypto + IndexedDB). The server verifies a signature on every list/approve/deny call with a ±120 s timestamp window.
* FreeRADIUS fails closed: anything except an explicit Access-Accept decision from the API is rejected. The LDAP proxy fails closed the same way: only the one branch that verified the password and second factor returns success, and it is read-only.
* SAML assertion encryption (AES-256-GCM, RSA-OAEP with SHA-256) is opt-in per app and fails closed: if the app's certificate is unusable no response is sent. OIDC back-channel logout is delivered from a persistent outbox in the background and is SSRF-hardened: https only, public addresses only, the connection is pinned to the checked address, redirects are not followed and proxies are ignored.
