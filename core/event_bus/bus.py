"""Bus d'événements synchrone, thread-safe, avec isolation des erreurs."""
from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable

log = logging.getLogger("ares.event_bus")

WILDCARD = "*"


@dataclass(frozen=True)
class Event:
    type: str
    payload: dict[str, Any] = field(default_factory=dict)
    project: str | None = None
    ts: float = field(default_factory=time.time)


Handler = Callable[[Event], None]


class EventBus:
    def __init__(self) -> None:
        self._handlers: dict[str, list[Handler]] = defaultdict(list)
        self._lock = threading.Lock()

    def subscribe(self, event_type: str, handler: Handler) -> None:
        """`event_type="*"` reçoit tous les événements."""
        with self._lock:
            self._handlers[event_type].append(handler)

    def unsubscribe(self, event_type: str, handler: Handler) -> None:
        with self._lock:
            if handler in self._handlers[event_type]:
                self._handlers[event_type].remove(handler)

    def publish(self, event: Event) -> None:
        with self._lock:
            handlers = list(self._handlers[event.type]) + list(self._handlers[WILDCARD])
        for handler in handlers:
            try:
                handler(event)
            except Exception:  # un abonné défaillant ne casse jamais l'émetteur
                log.exception("handler en erreur pour l'événement %s", event.type)

    def emit(self, event_type: str, project: str | None = None, **payload: Any) -> None:
        self.publish(Event(event_type, payload, project))
