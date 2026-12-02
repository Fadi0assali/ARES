"""Transparent heuristic prioritization; scores are triage hints, not vuln claims."""
from __future__ import annotations

KEYWORDS={'admin':18,'login':12,'auth':12,'api':10,'staging':8,'dev':8,'test':5,'vpn':10,'portal':8,'internal':5}
def score_asset(asset: dict) -> dict:
    value=str(asset.get('value','')).lower(); kind=asset.get('kind','')
    score=10 if kind=='url' else 6 if kind=='domain' else 3
    reasons=[f'base:{kind or "unknown"}']
    for word,weight in KEYWORDS.items():
        if word in value: score+=weight; reasons.append(f'keyword:{word}(+{weight})')
    if asset.get('in_scope'): score+=5; reasons.append('in-scope(+5)')
    score=min(100,score)
    return {'score':score,'priority':'high' if score>=35 else 'medium' if score>=18 else 'low','reasons':reasons}
def rank_assets(assets):
    return sorted([{**a,**score_asset(a)} for a in assets],key=lambda x:(-x['score'],x.get('value','')))
