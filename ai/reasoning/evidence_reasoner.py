"""Evidence-first summaries with optional local LLM assistance."""
from __future__ import annotations
from typing import Any

class EvidenceReasoner:
    def __init__(self, client=None): self.client=client
    def summarize(self, assets: list[dict[str,Any]], findings: list[dict[str,Any]]) -> dict[str,Any]:
        facts={'asset_count':len(assets),'in_scope_count':sum(bool(a.get('in_scope')) for a in assets),
               'finding_count':len(findings),'findings_by_severity':{}}
        for f in findings:
            sev=str(f.get('severity','unknown')).lower(); facts['findings_by_severity'][sev]=facts['findings_by_severity'].get(sev,0)+1
        if not self.client: return {'facts':facts,'narrative':'Résumé déterministe. Aucune vulnérabilité ne doit être déduite des seuls assets.','ai_used':False}
        prompt=('Summarize only these JSON facts. Do not infer vulnerabilities or invent evidence. '
                'Explicitly distinguish observations from hypotheses.\n'+__import__('json').dumps(facts,ensure_ascii=False))
        return {'facts':facts,'narrative':self.client.generate(prompt),'ai_used':True}
