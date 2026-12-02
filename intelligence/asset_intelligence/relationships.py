"""Deterministic asset relationship helpers (pure local computation)."""
from __future__ import annotations
from collections import defaultdict

def group_by_registrable_hint(domains: list[str]) -> dict[str, list[str]]:
    """Group by last two labels as a display hint, not a public-suffix decision."""
    groups = defaultdict(list)
    for raw in domains:
        host = raw.strip().rstrip(".").lower()
        labels = host.split(".")
        key = ".".join(labels[-2:]) if len(labels) >= 2 else host
        if host and host not in groups[key]: groups[key].append(host)
    return {key: sorted(values) for key, values in sorted(groups.items())}
