"""Politique de périmètre : adaptateur du ScopeManager vers le moteur de politiques."""
from __future__ import annotations

from scope.manager import ScopeDecision, ScopeManager


class ScopePolicy:
    def __init__(self, scope: ScopeManager):
        self.scope = scope

    def check(self, target: str) -> ScopeDecision:
        return self.scope.check(target)
