"""Human-gated planning agent. It proposes work; it never executes tools itself."""
from __future__ import annotations
from dataclasses import dataclass, asdict
from typing import Any

@dataclass
class ProposedAction:
    action: str
    target: str
    rationale: str
    requires_approval: bool = True
    mode: str = 'passive'

class ReconAgent:
    def propose(self, assets: list[dict[str,Any]], available_plugins: list[dict[str,Any]]) -> list[ProposedAction]:
        proposals=[]
        names={p.get('name') for p in available_plugins if p.get('mode')=='passive'}
        for asset in assets:
            if not asset.get('in_scope',True): continue
            if asset.get('kind')=='domain' and 'dns_records' in names:
                proposals.append(ProposedAction('run_plugin','dns_records',f"Résoudre le domaine en scope {asset['value']}"))
            if asset.get('kind')=='domain' and 'crtsh' in names:
                proposals.append(ProposedAction('run_plugin','crtsh',f"Découverte CT passive pour {asset['value']}"))
        # deterministic deduplication; no active plugin is ever proposed
        seen=set(); out=[]
        for p in proposals:
            key=(p.action,p.target,p.rationale)
            if key not in seen: seen.add(key); out.append(p)
        return out
    @staticmethod
    def serialize(actions): return [asdict(a) for a in actions]
