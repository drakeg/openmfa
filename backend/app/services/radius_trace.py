"""What each RADIUS device asked and how it was answered, and what that says about the device's settings. For the first pilot with a real VPN
(docs/PILOT.md): most trouble there is a setting on the device, which the audit log alone does not show. Never holds a password or a code."""
import logging
import re
import time
from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .. import models as m
from ..config import get_settings
from ..security import lookup_hash

log = logging.getLogger("openmfa.radius")

PAP = "PAP"
KINDS = (("User-Password", PAP), ("password", PAP), ("MS-CHAP2-Response", "MS-CHAPv2"), ("MS-CHAP-Response", "MS-CHAP"), ("CHAP-Password", "CHAP"),
         ("EAP-Message", "EAP"))
NO_PASSWORD = "Tmp-String-8"  # set by our virtual server: the device sent no User-Password, the one in the request is only a placeholder
EXPIRED = "answer to a challenge that is not open"
MAX_ROWS = 50_000  # in the table: anybody who reaches the VPN can send sign-ins
LOOK_AT = 5_000  # newest requests of a device that the findings are based on
CHALLENGE_OPEN = timedelta(minutes=3)
SLOW_MS = 5_000
MAX_REPEATS = 50  # devices in one report


def password_kind(body: dict) -> str:
    """How the device sent the password."""
    marked = NO_PASSWORD in body
    return next((kind for name, kind in KINDS if name in body and not (marked and kind == PAP)), "none")


def _first(body: dict, *names: str) -> str:
    for n in names:
        v = body.get(n)
        v = v.get("value") if isinstance(v, dict) else v
        v = (v[0] if v else "") if isinstance(v, list) else v
        if v:
            return str(v)
    return ""


def _flow(state: str) -> str:
    """The same for the challenge we send (0x...) and the State the device returns (hex or text)."""
    if state.startswith("0x"):
        try:
            state = bytes.fromhex(state[2:]).decode()
        except (ValueError, UnicodeDecodeError):
            pass
    return lookup_hash(state) if state else ""


class Trace:
    """Filled in while one request is answered."""

    def __init__(self, body: dict | None = None):
        body = body or {}
        self.started_at, self._t0 = m.utcnow(), time.monotonic()
        self.client = self.username = self.caller = self.method = self.reason = ""
        self.waited = False
        self.kind, self.flow = password_kind(body), _flow(_first(body, "State", "state"))

    def save(self, db: Session, answer: dict | None) -> None:
        """answer None: the request ended in an error. Never raises: the answer to the device does not depend on this."""
        if get_settings().radius_trace_days <= 0:
            return
        kind = {"Access-Accept": "accept", "Access-Challenge": "challenge"}.get((answer or {}).get("control:Response-Packet-Type", ""), "reject")
        message = re.sub(r"\btap \d+", "tap ##", str((answer or {}).get("reply:Reply-Message", "")))  # the number is only for the user
        try:
            db.add(m.RadiusExchange(
                started_at=self.started_at, ms=int((time.monotonic() - self._t0) * 1000), client=_clean(self.client, 100), username=_clean(self.username, 150),
                caller=self.caller, password_kind=self.kind, continues=bool(self.flow), waited=self.waited, method=self.method,
                flow=self.flow or _flow((answer or {}).get("reply:State", "")), answer=kind if answer is not None else "error",
                reason=_clean(self.reason, 300), message=_clean(message, 300)))
            db.commit()
        except Exception:  # noqa: BLE001
            log.exception("could not record a RADIUS request for the pilot report")
            db.rollback()


def _clean(s: str, size: int) -> str:
    return s.replace("\0", "")[:size]


def record_repeats(db: Session, clients: dict[str, int]) -> int:
    if get_settings().radius_trace_days <= 0:
        return 0
    known, n = set(_shortnames(db)), 0
    for name, count in list(clients.items())[:MAX_REPEATS]:
        if name in known and count > 0:
            db.add(m.RadiusExchange(client=name, answer="repeat", reason=f"{min(count, 10**6)} times"))
            n += 1
    db.commit()
    return n


def cleanup(db: Session) -> int:
    days, x = max(0, get_settings().radius_trace_days), m.RadiusExchange
    newest = db.scalar(select(func.max(x.id))) or 0
    return db.execute(delete(x).where((x.started_at < m.utcnow() - timedelta(days=days)) | (x.id <= newest - MAX_ROWS))).rowcount


def _shortnames(db: Session) -> list[str]:
    from .readiness import shortname

    return [shortname(n) for n in db.scalars(select(m.RadiusClient.name).where(m.RadiusClient.enabled.is_(True)))]


def _rows(db: Session, client: str, limit: int) -> list[m.RadiusExchange]:
    """Newest requests of a device, oldest first."""
    x = m.RadiusExchange
    return sorted(db.scalars(select(x).where(x.client == client).order_by(x.id.desc()).limit(limit)), key=lambda r: (r.started_at, r.id))


# ---------------- what it says about the device ----------------

def _s(ms: float) -> str:
    return f"{max(1, round(ms / 1000))} s"


def _asked_again(rows: list[m.RadiusExchange]) -> list[tuple[m.RadiusExchange, int]]:
    """Requests that came while the same sign-in was still being answered, with the milliseconds the device had waited by then."""
    out, slow = [], []
    for r in rows:
        slow = [a for a in slow if a.started_at + timedelta(milliseconds=a.ms) > r.started_at]
        for a in slow:
            gap = (r.started_at - a.started_at).total_seconds() * 1000
            if a.username == r.username and a.caller == r.caller and a.continues == r.continues and (not r.continues or a.flow == r.flow) and gap >= 1000:
                out.append((r, int(gap)))
                break
        if r.ms >= 2000:
            slow.append(r)
    return out


def findings(db: Session, client: str) -> list[dict]:
    """Settings of this device that look wrong, worst first. status: fail (sign-ins cannot work) or warn.
    A problem is gone as soon as a later request shows that it was fixed, so the report is right again without waiting for old rows to go."""
    rows, out, now = _rows(db, client, LOOK_AT), [], m.utcnow()

    def add(key: str, status: str, title: str, detail: str, hits: list[m.RadiusExchange]) -> None:
        out.append({"key": key, "status": status, "title": title, "detail": detail, "count": len(hits), "last_at": max(h.started_at for h in hits)})

    def since_fixed(hits: list[m.RadiusExchange], works: list[m.RadiusExchange]) -> list[m.RadiusExchange]:
        fixed = max((w.started_at for w in works), default=datetime.min)
        return [h for h in hits if h.started_at > fixed]

    asked = [r for r in rows if r.answer != "repeat"]
    first = [r for r in asked if not r.continues]
    unreadable = since_fixed([r for r in first if r.password_kind != PAP], [r for r in first if r.password_kind == PAP])
    if unreadable:
        kinds = Counter(r.password_kind for r in unreadable if r.password_kind != "none")
        add("pap", "fail", "Passwords cannot be read",
            f"The device uses {' and '.join(sorted(kinds))}. Set its authentication protocol to PAP." if kinds else
            "The device sends no password. Set its authentication protocol to PAP.", unreadable)
    sent = [r for r in first if r.answer == "challenge"]
    ignored = [r for r in sent if r.started_at + CHALLENGE_OPEN < now]
    if len(ignored) >= 2 and not any(r.continues for r in asked):
        add("challenge", "fail", "Nobody gets to enter a code",
            "OpenMFA asked for a code each time, and no answer ever came back. The device probably cannot show the question: give it a policy with Appended code only, "
            "and auto-push if you use push.", ignored)
    late = [r for r in asked if r.reason == EXPIRED]
    issued = {r.flow for r in asked if r.answer == "challenge"}
    foreign = since_fixed([r for r in late if r.flow not in issued], [r for r in asked if r.continues and r.reason != EXPIRED])
    if foreign:
        add("state", "fail", "Answers do not match a question",
            "The device returned a State that OpenMFA did not send, so the code could not be checked. Something between them changes or cuts off that attribute.", foreign)
    if known := [r for r in late if r.flow in issued]:
        add("late", "warn", "Codes that came too late", "The question was answered after 3 minutes, or a second time after the sign-in was finished.", known)
    if errors := since_fixed([r for r in asked if r.answer == "error"], [r for r in asked if r.answer != "error"]):
        add("error", "fail", "Errors in OpenMFA", "These sign-ins were refused because of an error. Look at: docker compose logs openmfa", errors)
    again = _asked_again(asked)
    patient = max((g for _, g in again), default=0)  # a push that took longer than that and worked: the timeout was raised
    still = since_fixed([r for r, _ in again], [r for r in asked if r.waited and r.answer == "accept" and r.ms > patient])
    if again := [(r, g) for r, g in again if r in still]:
        add("timeout", "fail", "The device gives up too early",
            f"It sent a new request after {_s(min(g for _, g in again))} while the first one was still waiting. Set its RADIUS timeout to 60 seconds and retries to 1. "
            "(If it happened once, the user may just have tried again.)", [r for r, _ in again])
    if repeats := [r for r in rows if r.answer == "repeat"]:
        add("repeat", "warn", "The device repeats requests that are still being answered",
            "Its RADIUS timeout is shorter than a push approval can take. Set it to 60 seconds and retries to 1.", repeats)
    if slow := [r for r in asked if r.ms >= SLOW_MS and not r.waited]:
        add("slow", "warn", "Slow answers", f"Up to {_s(max(r.ms for r in slow))} without waiting for a phone. Usually a directory that is slow or cannot be reached.", slow)
    return sorted(out, key=lambda f: f["status"] != "fail")


# ---------------- sign-ins ----------------

def sign_ins(db: Session, client: str, limit: int = 50, problems: bool = False) -> list[dict]:
    """The requests of a device put together to sign-ins, newest first. outcome: accept, reject, error, open, or unfinished (a question nobody
    answered)."""
    flows: dict[str, list[m.RadiusExchange]] = {}
    for r in _rows(db, client, 1000):
        if r.answer != "repeat":
            flows.setdefault(r.flow or f"#{r.id}", []).append(r)
    out, now = [], m.utcnow()
    for rounds in flows.values():
        end = max(rounds, key=lambda r: (r.started_at + timedelta(milliseconds=r.ms), r.id))
        outcome = end.answer
        if outcome == "challenge":
            outcome = "unfinished" if end.started_at + CHALLENGE_OPEN < now else "open"
        if problems and outcome in ("accept", "open"):
            continue
        out.append({"started_at": rounds[0].started_at, "username": rounds[0].username, "caller": rounds[0].caller, "outcome": outcome,
                    "method": end.method, "reason": "no answer to the question" if outcome == "unfinished" else end.reason,
                    "rounds": [{"at": r.started_at, "ms": r.ms, "answer": r.answer, "password_kind": r.password_kind, "reason": r.reason, "message": r.message}
                               for r in rounds]})
    return sorted(out, key=lambda x: x["started_at"], reverse=True)[:limit]


def as_text(db: Session, devices: list[dict], limit: int = 15) -> str:
    """The pilot report as plain text, to read in a terminal or send to somebody. devices: readiness.pilot()."""
    lines = []
    for d in devices:
        lines.append(f"{d['device']} ({d['address']}){': ' + d['description'] if d['description'] else ''}")
        for s in d["steps"]:
            state = "DONE" if s["done"] else "TODO" if s["required"] else "-"
            lines.append(f"  {state:4}  {s['step']}{': ' + s['detail'] if s['detail'] else ''}{'' if s['required'] else ' (optional)'}")
        for f in d["findings"]:
            lines.append(f"  {'FIX' if f['status'] == 'fail' else 'LOOK':4}  {f['title']} ({f['count']}x, last {_utc(f['last_at'])}): {f['detail']}")
        if bad := sign_ins(db, d["shortname"], limit, problems=True):
            lines.append(f"\n  Sign-ins that did not succeed, newest first (at most {limit}, times in UTC):")
            for x in bad:
                lines.append(f"    {_utc(x['started_at'])}  {x['username'] or '(no username)'}  {x['outcome']}{': ' + x['reason'] if x['reason'] else ''}")
                for r in x["rounds"]:
                    lines.append(f"      {r['at']:%H:%M:%S}  {r['answer']} after {r['ms'] / 1000:.1f} s{': ' + chr(34) + r['message'] + chr(34) if r['message'] else ''}")
        lines.append("")
    return "\n".join(lines)


def _utc(t: datetime) -> str:
    return f"{t:%Y-%m-%d %H:%M:%S}"
