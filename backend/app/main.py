import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from . import __version__, migrate
from . import models as m
from .config import get_settings
from .db import SessionLocal, get_db
from .routers import admin, device, helpdesk, oidc, portal, radius, saml, staff_auth
from .security import hash_password
from .services import authflow, notify, scheduler, settings_store, syslog

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("openmfa")


def bootstrap() -> None:
    migrate.upgrade()
    s = get_settings()
    with SessionLocal() as db:
        authflow.default_policy(db)
        if not db.scalar(select(m.StaffUser.id).limit(1)):
            if s.admin_password:
                db.add(m.StaffUser(username=s.admin_user, display_name="Administrator", role="superadmin",
                                   password_hash=hash_password(s.admin_password), must_change_password=True))
                log.warning("Created bootstrap super-admin '%s'. Sign in to /admin and change the password.", s.admin_user)
            else:
                log.warning("No administrator yet. Open %s/admin now to create one: until then, anyone who can reach it can.",
                            s.public_url.rstrip("/"))
        db.execute(delete(m.RadiusState).where(m.RadiusState.expires_at < m.utcnow()))
        db.commit()
    if s.secret_key.startswith("change-me") or s.radius_api_key.startswith("change-me"):
        log.warning("OPENMFA_SECRET_KEY / OPENMFA_RADIUS_API_KEY are using defaults. Set them before production use.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    bootstrap()
    with SessionLocal() as db:
        notify.ensure_vapid(db)
        syslog.apply(db)
        db.commit()
    scheduler.start()
    yield
    scheduler.stop()


app = FastAPI(title="OpenMFA", version=__version__, lifespan=lifespan, docs_url="/api/docs", openapi_url="/api/openapi.json")
for r in (radius.router, portal.router, device.router, staff_auth.router, helpdesk.router, admin.router, oidc.router, saml.router):
    app.include_router(r)


@app.get("/api/health")
def health(db: Session = Depends(get_db)):
    db.scalar(select(1))
    return {"status": "ok", "version": __version__}


@app.get("/api/public/branding")
def branding(db: Session = Depends(get_db)):
    b = settings_store.get(db, "branding")
    out = {k: b[k] for k in ("org_name", "product_name", "primary_color", "support_email", "support_phone", "portal_message")}
    out["logo_url"] = settings_store.logo_url(db)
    return out


@app.get("/api/public/logo", include_in_schema=False)
def logo(db: Session = Depends(get_db)):
    got = settings_store.get_logo(db)
    if not got:
        raise HTTPException(404, "No logo")
    mime, data = got
    return Response(data, media_type=mime, headers={
        "Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'"})


# Optional: serve the built web UI from the same process (single-container installs).
_dist = Path(__file__).resolve().parent.parent / "static"
if _dist.is_dir():
    app.mount("/assets", StaticFiles(directory=_dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        f = _dist / path
        if path and f.is_file() and _dist in f.resolve().parents:
            return FileResponse(f)
        return FileResponse(_dist / "index.html")
