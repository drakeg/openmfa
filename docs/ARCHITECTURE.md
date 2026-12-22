# Architecture

```
            ┌───────────────────────── OpenMFA image ──────────────────────────┐
 Browser ──▶│ React SPA (/ portal, /helpdesk, /admin, /authenticator)           │
            │ FastAPI  /api/portal  /api/helpdesk  /api/admin  /api/staff       │
            │          /api/device (signed)   /api/radius (API key)            │──▶ PostgreSQL
            └───────────────────────────────────────────────────────────────────┘──▶ AD / LDAP
 VPN/NAS ──▶ FreeRADIUS 3.2 (rlm_rest) ──▶ /api/radius/authenticate              ──▶ Twilio / SMTP
```

## Components

| Path | Purpose |
|---|---|
| `backend/app/routers/radius.py` | The RADIUS decision engine called by rlm_rest. Returns `control:Response-Packet-Type` = Access-Accept / Access-Challenge / Access-Reject plus reply attributes. |
| `backend/app/services/otp.py` | TOTP/HOTP verification with replay protection and look-ahead, hardware resync, backup codes, out-of-band codes, temporary codes. |
| `backend/app/services/authflow.py` | Policy resolution (user → group → RADIUS client → default), first factor (local / directory with auto-provisioning), lockout, push lifecycle, device signature checks. |
| `backend/app/services/directory.py` | LDAP/AD bind-as-user, lookup, paged sync. |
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

## Security model

* OTP seeds, RADIUS secrets, LDAP bind and provider passwords are encrypted with a Fernet key derived (HKDF) from `OPENMFA_SECRET_KEY`. Tokens/API keys/codes are stored as keyed HMAC-SHA256 hashes.
* Staff sessions and user sessions are separate JWT audiences; staff must use TOTP.
* Push devices hold a non-extractable ECDSA P-256 key in the browser (WebCrypto + IndexedDB). The server verifies a signature on every list/approve/deny call with a ±120 s timestamp window.
* FreeRADIUS fails closed: anything except an explicit Access-Accept decision from the API is rejected.
* SAML assertion encryption (AES-256-GCM, RSA-OAEP with SHA-256) is opt-in per app and fails closed: if the app's certificate is unusable no response is sent. OIDC back-channel logout is delivered from a persistent outbox in the background and is SSRF-hardened: https only, public addresses only, the connection is pinned to the checked address, redirects are not followed and proxies are ignored.
