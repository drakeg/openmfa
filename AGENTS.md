# AGENTS.md — guidance for AI coding agents

Follow the Mad Mallard Development Standards (github.com/drakeg/madmallard-repository-standards) unless this file says otherwise.

## Layout
- `backend/` FastAPI app (`app/`), tests (`tests/`), demo seed (`scripts/`)
- `frontend/` React + Vite + TypeScript, one app: `/` portal, `/helpdesk`, `/admin`, `/authenticator`
- `backend/app/ldap_proxy/` LDAP proxy validation server (own process)
- `frontend/e2e/` Playwright browser tests; `backend/scripts/e2e_server.py` throwaway server for them
- `backend/app/cli.py` server commands; `deploy/backup.sh`, `deploy/restore.sh` (must work with bash 3.2, which macOS has)
- `deploy/lab/` test lab (`lab.sh`), see `docs/TEST_LAB.md`
- `deploy/freeradius/` FreeRADIUS image and config; `deploy/test/e2e_radius.sh` real RADIUS test

## Loop
Build → test → fix → repeat. Before a PR:
```
cd backend && ruff check app tests scripts && pytest -q
cd frontend && npm run build
cd frontend && npm run test:e2e         # browser tests (first: npm run test:e2e:install); when touching the UI, SSO or the LDAP proxy pages
cd backend && OPENMFA_REQUIRE_SLAPD=1 pytest -q tests/test_ldap_openldap.py   # needs slapd and ldap-utils; when touching the LDAP proxy or directory.py
sudo -E deploy/test/e2e_radius.sh     # when touching radius.py, authflow.py, otp.py or deploy/freeradius
deploy/lab/lab.sh up && deploy/lab/lab.sh check   # needs Docker; when touching compose files, images, directories or sign-in flows
```

## Rules
- The RADIUS path must fail closed. Only `control:Response-Packet-Type = Access-Accept` may accept.
- The LDAP proxy must fail closed too: only the explicit success branch of the bind may mark a connection as signed in; any error, timeout or exception leaves it anonymous.
- Sign-in attempt limits must hold under parallel requests: change `failed_attempts` with `authflow.register_failure` / `claim_success`, check a password or code only while holding a slot from `services/attempts.py`, and release it only after the result is committed.
- RADIUS guesses hold two slots, the caller's and the user's (`attempts.Stacked`). Only the audit details in `radius.GUESSES` count toward the limit per caller, so a new kind of failed guess must be added there.
- One-time things (codes, push approvals, challenges) are used up with a conditional UPDATE or under `otp.lock_user`, never by read-then-write.
- Never store secrets in plain text; use `security.encrypt` / `lookup_hash`.
- Read request bodies from FreeRADIUS with `radius.read_body`, never `request.json()`: they are not always valid JSON.
- Every state-changing endpoint writes an audit event.
- Keep PRs reviewable; update SPRINTS.md, BACKLOG.md and RELEASES.md with user-visible changes.
