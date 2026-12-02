from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from . import models as m
from .db import get_db
from .security import read_session

ROLE_RANK = {"auditor": 0, "helpdesk": 1, "admin": 2, "superadmin": 3}


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "")


def _bearer(authorization: str) -> str:
    if authorization.lower().startswith("bearer "):
        return authorization[7:]
    return ""


def staff_user(min_role: str = "auditor", allow_auditor_read: bool = False):
    def dep(db: Session = Depends(get_db), authorization: str = Header(default="")) -> m.StaffUser:
        claims = read_session(_bearer(authorization), "staff")
        if not claims:
            raise HTTPException(401, "Not signed in")
        su = db.get(m.StaffUser, int(claims["sub"]))
        if not su or not su.active:
            raise HTTPException(401, "Account disabled")
        if ROLE_RANK.get(su.role, -1) < ROLE_RANK[min_role] and not (allow_auditor_read and su.role == "auditor"):
            raise HTTPException(403, "Insufficient role")
        return su

    return dep


def portal_user(db: Session = Depends(get_db), authorization: str = Header(default="")) -> m.User:
    claims = read_session(_bearer(authorization), "user")
    if not claims:
        raise HTTPException(401, "Not signed in")
    u = db.get(m.User, int(claims["sub"]))
    if not u or u.status != "active":
        raise HTTPException(401, "Account disabled")
    return u
