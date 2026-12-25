"""Counts sign-in attempts from one address that are being checked right now, in this process. (Attempts on one account use
services/attempts.py, which is shared with the portal and RADIUS.)

Failed attempts are only written to the database once they have failed, so a burst of parallel guesses would all read the same
"attempts so far" and all get through. Every attempt therefore takes a slot first. slot.position is how many attempts with the same
key were already in flight, and an attempt may go ahead only while recorded failures + position is below the limit.

Correctness depends on the order: take the slot, then read the recorded failures; commit the failure, then release the slot. That way
an earlier attempt is always visible as either a slot or a recorded failure. Slots live in this process (one proxy process per host)."""
import threading


class Slot:
    def __init__(self, gate: "AttemptGate | None", key: object, position: int) -> None:
        self._gate = gate
        self._key = key
        self.position = position

    def release(self) -> None:
        """Safe to call more than once and from any thread."""
        gate, self._gate = self._gate, None
        if gate is not None:
            gate._leave(self._key)


class AttemptGate:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._inflight: dict[object, int] = {}

    def enter(self, key: object) -> Slot:
        with self._lock:
            n = self._inflight.get(key, 0)
            self._inflight[key] = n + 1
        return Slot(self, key, n)

    def _leave(self, key: object) -> None:
        with self._lock:
            n = self._inflight.get(key, 0) - 1
            if n > 0:
                self._inflight[key] = n
            else:
                self._inflight.pop(key, None)

    def inflight(self, key: object) -> int:
        with self._lock:
            return self._inflight.get(key, 0)
