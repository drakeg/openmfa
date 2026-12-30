# OpenMFA

[![CI](https://img.shields.io/github/actions/workflow/status/drakeg/openmfa/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/drakeg/openmfa/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/drakeg/openmfa?include_prereleases&sort=semver)](https://github.com/drakeg/openmfa/releases)
[![Last commit](https://img.shields.io/github/last-commit/drakeg/openmfa)](https://github.com/drakeg/openmfa/commits)
[![Open issues](https://img.shields.io/github/issues/drakeg/openmfa)](https://github.com/drakeg/openmfa/issues)
[![License](https://img.shields.io/github/license/drakeg/openmfa)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.15-3776AB?logo=python&logoColor=white)](backend/requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](frontend/package.json)
[![FreeRADIUS](https://img.shields.io/badge/FreeRADIUS-3.2-1f4fd1)](deploy/freeradius)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](docker-compose.yml)

**Self-hosted multi-factor authentication for VPNs, firewalls, Wi-Fi and gateways, built on FreeRADIUS.** Point your RADIUS clients at OpenMFA and give users password + security code, push approval, text and voice codes, hardware tokens, a self-service portal, a help desk console and a full admin console.

## What's included

| Area | What you get |
|---|---|
| **RADIUS (FreeRADIUS 3.2 + rlm_rest)** | PAP with Access-Challenge *or* password+code appended, auto-push, push number matching, OTP-only mode, per-client policies, per-group reply attributes (Class, Filter-Id, VLAN), accounting, fail-closed when the API is down, client list synced from the console |
| **Sign-in methods** | Passkeys and security keys (WebAuthn: Face ID, Touch ID, Windows Hello, YubiKey) for the portal; push with phone notifications (installable OpenMFA Authenticator, Web Push, ECDSA-signed approvals, number matching), authenticator apps (TOTP), OATH hardware tokens (HOTP/TOTP, PSKC or CSV seed import, resync), SMS, voice call, backup codes, help-desk temporary codes |
| **Self-service portal** | Sign in with password + MFA (optionally remember the device for N days), enroll/test/rename/remove methods, backup codes, activity history, "report lost phone", enrollment invite links |
| **Help desk console** | Find users, verify caller identity (push / code), unlock, issue temporary codes, assign & resync tokens, disable/remove credentials, send enrollment links, notes, per-user activity |
| **Admin console** | Dashboard, go-live check, unknown VPN devices with one-click add, users (CSV import, credential report), groups, policies, RADIUS clients, LDAP apps (LDAP proxy), AD/LDAP directories (nested groups, test, scheduled sync, auto-provision), existing RADIUS/NPS servers as a password source, hardware token inventory, staff accounts & roles, API keys, branding, SMS/voice/email providers, email & Slack/Teams alerts, syslog/SIEM forwarding, searchable audit log with CSV export |
| **Security** | Seeds and secrets encrypted at rest, replay protection, number matching, per-user lockout and per-IP rate limiting, optional invite-only enrollment, mandatory TOTP for staff, role-based access (super admin, admin, help desk, auditor), complete audit trail |
| **Operations** | Docker Compose with optional HTTPS (Caddy, automatic Let's Encrypt), database migrations applied at startup, backup and tested restore, automatic cleanup of expired data |

## Roadmap highlights

| Capability | Status |
|---|---|
| RADIUS with challenge and password+code modes | ✅ |
| Push approval with phone notifications and number matching | ✅ |
| Authenticator apps, SMS, voice, hardware tokens, backup and temporary codes | ✅ |
| Self-service portal, help desk console, admin console | ✅ |
| Single sign-on for web apps (OpenID Connect) | ✅ |
| Single sign-on for web apps (SAML 2.0) | ✅ |
| LDAP proxy: MFA for apps that sign in with an LDAP bind | ✅ |
| Passkeys / security keys (WebAuthn) in the portal | ✅ |
| Password check against an existing RADIUS / NPS server | ✅ |
| Windows / macOS logon integration | 🔜 |
| Risk-based authentication | 🔜 |

Moving from another MFA provider? See [docs/MIGRATING.md](docs/MIGRATING.md).

## Try it first: the test lab

One command starts OpenMFA with an Active Directory-compatible server, a sample VPN, sample OIDC, SAML and LDAP apps, and an inbox for texts and email. A second one runs real sign-ins against all of it. See [docs/TEST_LAB.md](docs/TEST_LAB.md).

```bash
./deploy/lab/lab.sh up && ./deploy/lab/lab.sh check
```

## Quick start (Docker Compose)

```bash
git clone https://github.com/drakeg/openmfa && cd openmfa
cp .env.example .env        # set the secrets: openssl rand -base64 36
docker compose up -d --build
```

* Admin console: `http://<host>:8080/admin` (open it right after the first start: it asks you to create the administrator and set up an authenticator app; afterwards you can add passkeys from **Passkeys** in the sidebar)
* Help desk: `http://<host>:8080/helpdesk`
* Self-service portal: `http://<host>:8080/`
* Authenticator (push app): `http://<host>:8080/authenticator`
* RADIUS: UDP `1812`/`1813` on the host

**HTTPS** (required for phones to pair the Authenticator): set `OPENMFA_DOMAIN`, `OPENMFA_TLS` (your email for Let's Encrypt) and `OPENMFA_PUBLIC_URL=https://<domain>` in `.env`, then `docker compose --profile https up -d`.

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

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/FREERADIUS.md](docs/FREERADIUS.md) · [docs/OPERATIONS.md](docs/OPERATIONS.md) · [docs/LDAP_PROXY.md](docs/LDAP_PROXY.md) · [docs/TESTING.md](docs/TESTING.md) · [docs/TEST_LAB.md](docs/TEST_LAB.md) · [docs/PILOT.md](docs/PILOT.md)

## Development

```bash
# API
cd backend && pip install -r requirements-dev.txt && uvicorn app.main:app --reload
pytest -q && ruff check app tests scripts
# Web UI (proxies /api to :8000)
cd frontend && npm install && npm run dev
# Browser tests (Playwright, headless Chromium; see docs/TESTING.md)
cd frontend && npm run test:e2e:install && npm run test:e2e
# Real FreeRADIUS end-to-end test (Ubuntu, needs freeradius freeradius-rest freeradius-utils)
sudo -E deploy/test/e2e_radius.sh
```

Project process: [SPRINTS.md](SPRINTS.md) · [BACKLOG.md](BACKLOG.md) · [RELEASES.md](RELEASES.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [AGENTS.md](AGENTS.md)

## License

[GNU AGPL-3.0](LICENSE). You can use, modify and self-host OpenMFA freely; if you offer a modified version as a network service, you must publish your changes under the same license.
