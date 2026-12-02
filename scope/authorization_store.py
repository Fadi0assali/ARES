"""Validated, atomic persistence for written program authorizations."""
from __future__ import annotations
import json, os, tempfile, threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

@dataclass
class Authorization:
    program: str
    authorized_by: str
    valid_from: str
    valid_until: str
    reference: str = ""
    targets: list[str] | None = None

    def __post_init__(self):
        if not self.program.strip() or not self.authorized_by.strip():
            raise ValueError("program and authorized_by are required")
        self.targets = list(self.targets or [])
        if any(not isinstance(item, str) or not item.strip() for item in self.targets):
            raise ValueError("authorization targets must be non-empty strings")
        start, end = _parse(self.valid_from), _parse(self.valid_until)
        if end < start:
            raise ValueError("valid_until must not precede valid_from")

    def is_active(self, now: datetime | None = None) -> bool:
        now = _aware(now or datetime.now(timezone.utc))
        return _parse(self.valid_from) <= now <= _parse(self.valid_until)

def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

def _parse(value: str) -> datetime:
    try:
        return _aware(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid ISO-8601 datetime: {value!r}") from exc

class AuthorizationStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._records: list[Authorization] = []
        self._lock = threading.RLock()
        if self.path and self.path.exists():
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, list):
                raise ValueError("authorization file must contain a JSON list")
            self._records = [Authorization(**item) for item in raw]

    def add(self, record: Authorization) -> None:
        with self._lock:
            self._records.append(record)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp = tempfile.mkstemp(prefix=self.path.name, dir=self.path.parent, text=True)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        json.dump([asdict(r) for r in self._records], fh, indent=2)
                        fh.flush(); os.fsync(fh.fileno())
                    os.replace(tmp, self.path)
                finally:
                    if os.path.exists(tmp): os.unlink(tmp)

    def active(self, now: datetime | None = None) -> list[Authorization]:
        with self._lock:
            return [r for r in self._records if r.is_active(now)]

    def is_authorized(self, now: datetime | None = None) -> bool:
        return bool(self.active(now))
