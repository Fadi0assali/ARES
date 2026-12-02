"""Evidence records with provenance and content integrity hashes."""
from __future__ import annotations
import hashlib, json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

@dataclass(frozen=True)
class Evidence:
    kind: str
    target: str
    source: str
    observed_at: str
    data: dict[str, Any]
    sha256: str

    @classmethod
    def create(cls, kind: str, target: str, source: str, data: dict[str, Any]):
        if not all(isinstance(x, str) and x.strip() for x in (kind, target, source)):
            raise ValueError("kind, target and source are required")
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return cls(kind, target, source, datetime.now(timezone.utc).isoformat(), data,
                   hashlib.sha256(canonical.encode()).hexdigest())

    def verify(self) -> bool:
        canonical = json.dumps(self.data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode()).hexdigest() == self.sha256

    def to_dict(self):
        return asdict(self)
