"""Garde-fou de redirections : chaque saut doit rester dans le scope."""
from __future__ import annotations

from scope.manager import ScopeDecision, ScopeManager


class RedirectGuard:
    def __init__(self, scope: ScopeManager, max_hops: int = 5):
        self.scope = scope
        self.max_hops = max_hops

    def check_hop(self, url: str) -> ScopeDecision:
        return self.scope.check(url)

    def check_chain(self, urls: list[str]) -> ScopeDecision:
        """Retourne le premier refus, ou une décision positive pour toute la chaîne."""
        if len(urls) > self.max_hops + 1:
            return ScopeDecision(False, f"plus de {self.max_hops} redirections", urls[-1])
        for url in urls:
            decision = self.scope.check(url)
            if not decision.allowed:
                return decision
        return ScopeDecision(True, "toute la chaîne est dans le scope", urls[-1] if urls else "")
