"""Politique réseau : modes autorisés et limitation de débit."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Policy:
    name: str = "passive_only"
    allowed_modes: tuple[str, ...] = ("passive",)
    require_authorization_for_active: bool = True
    require_approval_for_active: bool = True
    max_rps: float = 5.0
    extra: dict[str, Any] = field(default_factory=dict, compare=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        return cls(
            name=str(data.get("name", "unnamed")),
            allowed_modes=tuple(data.get("allowed_modes", ("passive",))),
            require_authorization_for_active=bool(
                data.get("require_authorization_for_active", True)
            ),
            require_approval_for_active=bool(data.get("require_approval_for_active", True)),
            max_rps=float(data.get("max_rps", 5.0)),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls.from_dict(data)


class RateLimiter:
    """Espace les appels d'au moins 1/rps seconde (thread-safe)."""

    def __init__(self, rps: float):
        self.interval = 1.0 / rps if rps > 0 else 0.0
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        if not self.interval:
            return
        with self._lock:
            now = time.monotonic()
            delay = self._next - now
            self._next = max(now, self._next) + self.interval
        if delay > 0:
            time.sleep(delay)
