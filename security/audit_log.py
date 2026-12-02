"""Append-only hash-chained audit journal with strict startup verification."""
from __future__ import annotations
import hashlib, hmac, json, os, threading, time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64

class AuditIntegrityError(RuntimeError):
    """Raised when an existing audit journal is malformed or tampered with."""

def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def _digest(prev: str, ts: float, event: str, data: dict[str, Any]) -> str:
    body = _canonical({"ts": ts, "event": event, "data": data})
    return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()

class AuditLog:
    def __init__(self, path: str | Path, *, fsync: bool = True):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.fsync = fsync
        self._last = self._verify_and_get_last()

    def _read_entries(self):
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as fh:
            for number, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                    if not isinstance(entry, dict):
                        raise ValueError("entry must be an object")
                    required = {"ts", "event", "data", "prev", "hash"}
                    if set(entry) != required or not isinstance(entry["data"], dict):
                        raise ValueError("invalid entry fields")
                    yield number, entry
                except (json.JSONDecodeError, ValueError, TypeError) as exc:
                    raise AuditIntegrityError(f"invalid audit entry at line {number}: {exc}") from exc

    def _verify_and_get_last(self) -> str:
        prev = GENESIS
        for number, entry in self._read_entries() or ():
            if entry["prev"] != prev:
                raise AuditIntegrityError(f"broken audit chain at line {number}")
            try:
                expected = _digest(prev, float(entry["ts"]), str(entry["event"]), entry["data"])
            except (TypeError, ValueError) as exc:
                raise AuditIntegrityError(f"invalid audit values at line {number}") from exc
            if not hmac.compare_digest(expected, str(entry["hash"])):
                raise AuditIntegrityError(f"audit hash mismatch at line {number}")
            prev = entry["hash"]
        return prev

    def record(self, event: str, **data: Any) -> None:
        if not event or not isinstance(event, str):
            raise ValueError("event must be a non-empty string")
        with self._lock:
            # Re-check before append to detect edits made by another process.
            current = self._verify_and_get_last()
            if current != self._last:
                raise AuditIntegrityError("audit journal changed outside this process")
            ts = time.time()
            digest = _digest(self._last, ts, event, data)
            entry = {"ts": ts, "event": event, "data": data, "prev": self._last, "hash": digest}
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(_canonical(entry) + "\n")
                fh.flush()
                if self.fsync:
                    os.fsync(fh.fileno())
            self._last = digest

    def verify(self) -> bool:
        try:
            with self._lock:
                return self._verify_and_get_last() == self._last
        except AuditIntegrityError:
            return False
