# OpenMFA

[![CI](https://img.shields.io/github/actions/workflow/status/drakeg/openmfa/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/drakeg/openmfa/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/drakeg/openmfa?include_prereleases&sort=semver)](https://github.com/drakeg/openmfa/releases)
[![Last commit](https://img.shields.io/github/last-commit/drakeg/openmfa)](https://github.com/drakeg/openmfa/commits)
[![Open issues](https://img.shields.io/github/issues/drakeg/openmfa)](https://github.com/drakeg/openmfa/issues)
[![Python](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)](backend/requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)](frontend/package.json)
[![FreeRADIUS](https://img.shields.io/badge/FreeRADIUS-3.2-1f4fd1)](deploy/freeradius)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](docker-compose.yml)

**A self-hosted, drop-in replacement for Symantec VIP built on FreeRADIUS.** Point your VPNs, firewalls, Wi-Fi and gateways at OpenMFA instead of the VIP Enterprise Gateway and keep the same user experience: password + security code, push approval, text and voice codes, hardware tokens, a self-service portal, a help desk console and a full admin console.

## What's included

| Area | What you get |
|---|---|
| **RADIUS (FreeRADIUS 3.2 + rlm_rest)** | PAP with Access-Challenge *or* password+code appended, auto-push, OTP-only mode, per-client policies, accounting, fail-closed when the API is down, client list synced from the console |
| **Sign-in methods** | Push (OpenMFA Authenticator, ECDSA-signed approvals), authenticator apps (TOTP), OATH hardware tokens (HOTP/TOTP, seed import, resync), SMS, voice call, backup codes, help-desk temporary codes |
| **Self-service portal** | Sign in with password + MFA, enroll/test/rename/remove methods, backup codes, activity history, "report lost phone", enrollment invite links |
| **Help desk console** | Find users, verify caller identity (push / code), unlock, issue temporary codes, assign & resync tokens, disable/remove credentials, send enrollment links, notes, per-user activity |
| **Admin console** | Dashboard, users (CSV import, credential report), groups, policies, RADIUS clients, AD/LDAP directories (test, sync, auto-provision), hardware token inventory, staff accounts & roles, API keys, branding, SMS/voice/email providers, searchable audit log with CSV export |
| **Security** | Seeds and secrets encrypted at rest, replay protection, lockout policies, mandatory TOTP for staff, role-based access (super admin, admin, help desk, auditor), complete audit trail |

## Symantec VIP feature parity

| Symantec VIP | OpenMFA | Notes |
|---|---|---|
| VIP Enterprise Gateway RADIUS validation server | ✅ | FreeRADIUS + `rlm_rest` |
| First factor against AD/LDAP | ✅ | Bind-as-user; local passwords too |
| Access-Challenge & "password+code" modes | ✅ | Per policy: `challenge`, `append`, `both` |
| VIP Access push | ✅ (PWA) | Approve/deny with signed device keys. Background OS notifications on the backlog (Web Push) |
| VIP Access security codes / third-party TOTP apps | ✅ | Any RFC 6238 app |
| SMS and voice OTP | ✅ | Twilio provider (pluggable) |
| Hardware tokens | ✅ | Import vendor seed CSV (hex/base32, HOTP/TOTP), assign, resync |
| Temporary security codes | ✅ | Help desk issues time- and use-limited codes |
| Self-service portal (My VIP) | ✅ | |
| Help desk / VIP Manager user lookup | ✅ | |
| User lock/unlock, credential enable/disable | ✅ | |
| Reports & audit | ✅ | Dashboard, audit search, CSV exports |
| VIP Login (SAML/OIDC IdP) | 🔜 | Backlog |
| FIDO2 / WebAuthn | 🔜 | Backlog |
| Windows / macOS logon credential provider | 🔜 | Backlog |
| Risk-based / device fingerprinting | 🔜 | Backlog |

See [docs/MIGRATING-FROM-VIP.md](docs/MIGRATING-FROM-VIP.md) for a cut-over plan.

## Quick start (Docker Compose)

```bash
git clone https://github.com/drakeg/openmfa && cd openmfa
cp .env.example .env        # set the secrets: openssl rand -base64 36
docker compose up -d --build
```

* Admin console: `http://<host>:8080/admin` (sign in with `OPENMFA_ADMIN_USER` / `OPENMFA_ADMIN_PASSWORD`; you'll set up staff MFA and a new password)
* Help desk: `http://<host>:8080/helpdesk`
* Self-service portal: `http://<host>:8080/`
* Authenticator (push app): `http://<host>:8080/authenticator`
* RADIUS: UDP `1812`/`1813` on the host

Then: **Admin → RADIUS clients → Add** your VPN/firewall with a shared secret, add a **Directory** (or local users), and send users to the portal. Use HTTPS in front of port 8080 for production; phones require HTTPS to pair the Authenticator.

### Try it with demo data

```bash
docker compose exec openmfa python -m scripts.demo_seed   # 12 users, 3 RADIUS clients, tokens, 14 days of history
```

## How a VPN login works

```
VPN/NAS ──RADIUS PAP──▶ FreeRADIUS ──JSON (rlm_rest)──▶ OpenMFA API ──▶ AD/LDAP (password)
   ◀── Access-Challenge "Enter your security code, or type 1 for push…" ──
   ── code / "1" ──▶ … ──▶ push to phone, user taps Approve ──▶ Access-Accept
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/FREERADIUS.md](docs/FREERADIUS.md) · [docs/OPERATIONS.md](docs/OPERATIONS.md)

## Development

```bash
# API
cd backend && pip install -r requirements-dev.txt && uvicorn app.main:app --reload
pytest -q && ruff check app tests
# Web UI (proxies /api to :8000)
cd frontend && npm install && npm run dev
# Real FreeRADIUS end-to-end test (Ubuntu, needs freeradius freeradius-rest freeradius-utils)
sudo -E deploy/test/e2e_radius.sh
```

Project process: [SPRINTS.md](SPRINTS.md) · [BACKLOG.md](BACKLOG.md) · [RELEASES.md](RELEASES.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [AGENTS.md](AGENTS.md)

## License

Not yet chosen. See BACKLOG.md.
