# AGENTS.md — guidance for AI coding agents

Follow the Mad Mallard Development Standards (github.com/drakeg/madmallard-repository-standards) unless this file says otherwise.

## Layout
- `backend/` FastAPI app (`app/`), tests (`tests/`), demo seed (`scripts/`)
- `frontend/` React + Vite + TypeScript, one app: `/` portal, `/helpdesk`, `/admin`, `/authenticator`
- `deploy/freeradius/` FreeRADIUS image and config; `deploy/test/e2e_radius.sh` real RADIUS test

## Loop
Build → test → fix → repeat. Before a PR:
```
cd backend && ruff check app tests scripts && pytest -q
cd frontend && npm run build
sudo -E deploy/test/e2e_radius.sh     # when touching radius.py, authflow.py, otp.py or deploy/freeradius
```

## Rules
- The RADIUS path must fail closed. Only `control:Response-Packet-Type = Access-Accept` may accept.
- Never store secrets in plain text; use `security.encrypt` / `lookup_hash`.
- Every state-changing endpoint writes an audit event.
- Keep PRs reviewable; update SPRINTS.md, BACKLOG.md and RELEASES.md with user-visible changes.
