"""Attempt slots shared by every process that signs users in (API workers, LDAP proxies).

Failures are only recorded once an attempt has failed, so a burst of parallel guesses would all read the same "failures so far" and all
get through. Every attempt therefore takes a slot first, and may go ahead only while recorded failures + attempts already being checked
is below the limit. Slots are database rows because the API runs several worker processes.

Correctness depends on the order: take the slot, then read the recorded failures; commit the failure, then release the slot. That way an
earlier attempt is always visible as either a slot or a recorded failure.

A slot expires after LEASE, so a worker that dies does not block an account for long."""
import hashlib
import logging
import threading
import time
from collections.abc import Callable
from datetime import timedelta

from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from .. import models as m
from ..db import SessionLocal

log = logging.getLogger("openmfa.attempts")

LEASE = timedelta(minutes=3)  # longer than any password check (directory and RADIUS timeouts), push waits do not hold a slot
WAIT_SECONDS = 2.0  # how long an attempt waits for earlier ones when their failures could reach the limit
POLL_SECONDS = 0.1
MAX_QUEUE = 20  # with this many attempts in flight above the limit, refuse at once instead of tying up worker threads
BUSY = "too many sign-ins at once"


class Busy(Exception):
    """Earlier attempts are still being checked and could reach the limit. Not a failed attempt: nothing was verified."""


class Full(Busy):
    """One try found no free slot. position: attempts in flight before this one."""

    def __init__(self, position: int) -> None:
        super().__init__()
        self.position = position


class LimitReached(Exception):
    """The recorded failures alone reach the limit."""


class Slot:
    def __init__(self, db: Session | None = None, slot_id: int | None = None, position: int = 0) -> None:
        self._db = db
        self._id = slot_id
        self.position = position  # attempts with the same key that were already in flight

    def release(self) -> None:
        """Call after the result is committed. Safe to call twice; anything uncommitted (a failed request) is rolled back."""
        slot_id, self._id = self._id, None
        if slot_id is None or self._db is None:
            return
        try:
            if self._db.in_transaction():
                self._db.rollback()
            self._db.execute(delete(m.AuthAttempt).where(m.AuthAttempt.id == slot_id))
            self._db.commit()
        except Exception:  # noqa: BLE001  the result is already committed; the lease frees the slot
            log.exception("could not release an attempt slot")
            self._db.rollback()

    def detach(self) -> "DetachedSlot":
        """The same slot, for a caller that does not keep this session open."""
        slot_id, self._id = self._id, None
        return DetachedSlot(slot_id, self.position)

    def __enter__(self) -> "Slot":
        return self

    def __exit__(self, *exc) -> None:
        self.release()


class Stacked(Slot):
    """Two slots for one attempt, such as the caller's and the user's. Released together, the inner one first."""

    def __init__(self, outer: Slot, inner: Slot) -> None:
        super().__init__(position=inner.position)
        self._slots = (inner, outer)

    def release(self) -> None:
        for s in self._slots:
            s.release()


class DetachedSlot:
    """A slot that opens a session of its own to be released. Safe to release twice and from any thread."""

    def __init__(self, slot_id: int | None, position: int = 0) -> None:
        self._id = slot_id
        self._lock = threading.Lock()
        self.position = position

    @property
    def held(self) -> bool:
        return self._id is not None

    def release(self) -> None:
        with self._lock:
            slot_id, self._id = self._id, None
        if slot_id is None:
            return
        try:
            with SessionLocal() as db:
                db.execute(delete(m.AuthAttempt).where(m.AuthAttempt.id == slot_id))
                db.commit()
        except Exception:  # noqa: BLE001  the result is already committed; the lease frees the slot
            log.exception("could not release an attempt slot")


def _enter(db: Session, key: str) -> Slot:
    """Commits the session: the slot must be visible to other processes, and no transaction may stay open while waiting."""
    db.commit()
    if db.get_bind().dialect.name == "postgresql":  # SQLite allows one writer at a time anyway
        lock = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big", signed=True)
        db.execute(text("select pg_advisory_xact_lock(:k)"), {"k": lock})
    now = m.utcnow()
    db.execute(delete(m.AuthAttempt).where(m.AuthAttempt.key == key, m.AuthAttempt.expires_at <= now))
    row = m.AuthAttempt(key=key, expires_at=now + LEASE)
    db.add(row)
    db.flush()
    position = inflight(db, key) - 1
    slot_id = row.id
    db.commit()
    db.expunge(row)
    return Slot(db, slot_id, position)


def inflight(db: Session, key: str) -> int:
    return db.scalar(select(func.count(m.AuthAttempt.id)).where(m.AuthAttempt.key == key)) or 0


def ip_key(action: str, ip: str) -> str:
    return f"ip:{action}:{ip}"[:200]


def caller_key(client: str, caller: str) -> str:
    """Hashed: both parts come from outside and may contain anything."""
    return "caller:" + hashlib.sha256(f"{client}\0{caller}".encode()).hexdigest()


def user_key(user_id: int) -> str:
    return f"user:{user_id}"


def enter(db: Session, key: str, failures: Callable[[], int], limit: int, *, wait: float | None = None, first_always: bool = False) -> Slot:
    """Take a slot, waiting a moment for earlier attempts if needed. Raises LimitReached or Busy.

    first_always: an attempt with nothing else in flight goes ahead even if the failures already reach the limit."""
    deadline = time.monotonic() + (WAIT_SECONDS if wait is None else wait)
    while True:
        try:
            return try_enter(db, key, failures, limit, first_always=first_always)
        except Full as e:
            if e.position >= limit + MAX_QUEUE or time.monotonic() >= deadline:
                raise Busy() from e
        time.sleep(POLL_SECONDS)


def try_enter(db: Session, key: str, failures: Callable[[], int], limit: int, *, first_always: bool = False) -> Slot:
    """enter() without waiting. Raises LimitReached, or Full when earlier attempts could still reach the limit."""
    slot = _enter(db, key)
    try:
        failed = failures()
        if failed + slot.position < limit or (first_always and slot.position == 0):
            return slot
    except BaseException:
        slot.release()
        raise
    slot.release()
    if failed >= limit and not first_always:
        raise LimitReached()
    raise Full(slot.position)


def enter_user(db: Session, user: m.User, policy: m.Policy, wait: float | None = None) -> Slot:
    """A slot for one guess at this user's password or code. Reloads the user: check status and lock again afterwards.

    An unlocked user may have more failures than the threshold (an administrator lowered it), hence first_always."""
    if not policy.lockout_threshold:
        db.commit()
        db.refresh(user)
        return Slot()

    def failures() -> int:
        db.refresh(user)
        return user.failed_attempts

    return enter(db, user_key(user.id), failures, policy.lockout_threshold, wait=wait, first_always=True)
