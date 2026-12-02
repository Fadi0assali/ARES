"""Target-bound validation for written authorizations."""
from __future__ import annotations
from datetime import datetime
from scope.authorization_store import AuthorizationStore
from scope.manager import ScopeManager

class AuthorizationPolicy:
    def __init__(self, store: AuthorizationStore | None): self.store = store
    def check(self, target: str | None = None, now: datetime | None = None) -> tuple[bool, str]:
        if self.store is None: return False, "aucun registre d'autorisations configuré"
        active = self.store.active(now)
        if not active: return False, "aucune autorisation valide à la date courante"
        bound = [record for record in active if record.targets]
        if not bound: return False, "autorisations actives sans cibles explicitement liées"
        if target is None: return True, f"autorisation bornée par : {bound[0].program}"
        for record in bound:
            try: scope = ScopeManager.from_text("\n".join(record.targets))
            except ValueError: continue
            if scope.is_in_scope(target): return True, f"{record.program} couvre {target}"
        return False, f"aucune autorisation active ne couvre la cible {target}"
