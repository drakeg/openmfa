"""Commands for the person who runs the server.

    docker compose exec openmfa python -m app.cli reset-admin NAME   new temporary password, MFA set up again, unlocked
    docker compose exec openmfa python -m app.cli admins             who can sign in to the consoles
    docker compose exec openmfa python -m app.cli check              the go-live check (exit code 1 if something fails)
    docker compose exec openmfa python -m app.cli pilot              which pilot steps each VPN has been through (see docs/PILOT.md)
    docker compose exec openmfa python -m app.cli verify-key         can this OPENMFA_SECRET_KEY read the database?

backup.sh and restore.sh use "mark"."""
import argparse
import sys

from sqlalchemy import select

from . import models as m
from .db import SessionLocal
from .security import hash_password, random_token
from .services import audit, readiness

MARKS = {"backup": readiness.BACKUP, "restore-test": readiness.RESTORE_TEST}


def admins(db, args) -> int:
    for s in db.scalars(select(m.StaffUser).order_by(m.StaffUser.username)):
        state = "active" if s.active else "disabled"
        print(f"{s.username}\t{s.role}\t{state}\t{'MFA set up' if s.mfa_enrolled else 'no MFA yet'}")
    return 0


def reset_admin(db, args) -> int:
    s = db.scalar(select(m.StaffUser).where(m.StaffUser.username == args.username))
    if s is None:
        print(f"There is no staff account named {args.username!r}. List them with: python -m app.cli admins", file=sys.stderr)
        return 1
    password = random_token(12)
    s.password_hash, s.must_change_password = hash_password(password), True
    s.mfa_enrolled, s.totp_secret_enc, s.totp_last_step, s.passkeys = False, "", 0, []
    s.failed_attempts, s.active = 0, True
    audit.record(db, "admin", "staff_reset_from_server", actor_type="system", actor="command line", username=s.username,
                 detail="password and MFA reset, account unlocked")
    db.commit()
    print(f"Temporary password for {s.username}: {password}\nSign in now: it asks for a new authenticator app and a new password.")
    return 0


def check(db, args) -> int:
    r = readiness.report(db)
    for c in r["checks"]:
        print(f"{c['status'].upper():4}  {c['title']}: {c['detail']}")
    print(f"\n{r['counts']['ok']} OK, {r['counts']['warn']} to look at, {r['counts']['fail']} to fix before going live")
    return 0 if r["ready"] else 1


def pilot(db, args) -> int:
    devices = readiness.pilot(db)
    if not devices:
        print("No RADIUS client is registered yet. Add your VPN under Admin, RADIUS clients.")
        return 1
    for d in devices:
        print(f"{d['device']} ({d['address']})")
        for s in d["steps"]:
            state = "DONE" if s["done"] else "TODO" if s["required"] else "-"
            print(f"  {state:4}  {s['step']}{': ' + s['detail'] if s['detail'] else ''}{'' if s['required'] else ' (optional)'}")
    print("\nNot visible from here: that the VPN refuses everybody while OpenMFA is stopped. Try it by hand.")
    return 0 if all(d["complete"] for d in devices) else 1


def verify_key(db, args) -> int:
    looked, bad = readiness.undecryptable(db)
    if bad:
        print(f"{bad} of {looked} stored secrets cannot be read. OPENMFA_SECRET_KEY is not the one this data was saved with.", file=sys.stderr)
        return 1
    print(f"The secret key fits ({looked} stored secrets read)." if looked else "There are no stored secrets to check yet.")
    return 0


def mark(db, args) -> int:
    readiness.stamp(db, MARKS[args.what])
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.cli")
    sub = ap.add_subparsers(required=True, metavar="command")
    sub.add_parser("admins", help="list staff accounts").set_defaults(run=admins)
    p = sub.add_parser("reset-admin", help="new temporary password and MFA for a staff account")
    p.add_argument("username")
    p.set_defaults(run=reset_admin)
    sub.add_parser("check", help="go-live check").set_defaults(run=check)
    sub.add_parser("pilot", help="pilot steps seen for each VPN").set_defaults(run=pilot)
    sub.add_parser("verify-key", help="check OPENMFA_SECRET_KEY against the database").set_defaults(run=verify_key)
    p = sub.add_parser("mark", help="used by backup.sh and restore.sh")
    p.add_argument("what", choices=sorted(MARKS))
    p.set_defaults(run=mark)
    args = ap.parse_args(argv)
    with SessionLocal() as db:
        return args.run(db, args)


if __name__ == "__main__":
    sys.exit(main())
