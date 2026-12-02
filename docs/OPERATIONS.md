# Operations

## TLS
Put a reverse proxy (Caddy, Traefik, nginx) in front of port 8080 and set `OPENMFA_PUBLIC_URL` to the HTTPS URL. The Authenticator needs HTTPS on phones (WebCrypto is only available in secure contexts).

Caddy example:
```
mfa.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

## Secrets
* `OPENMFA_SECRET_KEY` encrypts every OTP seed and secret. **Back it up with the database; losing it means every user re-enrolls.** Don't rotate it without a migration.
* `OPENMFA_RADIUS_API_KEY` is shared with FreeRADIUS.

## Backups
```bash
docker compose exec db pg_dump -U openmfa openmfa | gzip > openmfa-$(date +%F).sql.gz
```

## High availability
* Run two or more `openmfa` containers behind a load balancer against one PostgreSQL (all state, including pushes and RADIUS challenge state, is in the database).
* Run two FreeRADIUS containers and configure both as RADIUS servers on each NAS.

## Monitoring
* `GET /api/health` returns 200 when the API and database are up.
* Logs go to stdout; audit events are also logged under `openmfa.audit`.

## Lost admin access
```bash
docker compose exec openmfa python - <<'EOF'
from app.db import SessionLocal; from app import models as m
with SessionLocal() as db:
    s = db.query(m.StaffUser).filter_by(username="admin").one()
    s.mfa_enrolled = False; s.totp_secret_enc = ""; s.failed_attempts = 0; db.commit()
EOF
```
