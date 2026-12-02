"""Contexte fourni à chaque plugin à l'exécution."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from scope.manager import ScopeManager
from sdk.exceptions import ScopeViolation


@dataclass
class PluginContext:
    project: str
    scope: ScopeManager
    logger: logging.Logger = field(default_factory=lambda: logging.getLogger("ares.plugin"))
    throttle: Callable[[], None] = lambda: None
    emit: Callable[..., None] = lambda event_type, **payload: None
    config: dict[str, Any] = field(default_factory=dict)

    def in_scope(self, target: str) -> bool:
        return self.scope.is_in_scope(target)

    def require_in_scope(self, target: str) -> None:
        if not self.scope.is_in_scope(target):
            raise ScopeViolation(f"{target} est hors scope")
