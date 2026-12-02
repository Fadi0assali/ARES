"""Ordonnancement des plugins en vagues (tri topologique).

`requires` : dépendance dure, le plugin requis doit faire partie de la sélection.
`after`    : ordre souple, appliqué seulement si l'autre plugin est sélectionné.
Les plugins d'une même vague sont indépendants et peuvent tourner en parallèle.
"""
from __future__ import annotations

from sdk.exceptions import DependencyError
from sdk.plugin_manifest import PluginManifest


def resolve_waves(manifests: list[PluginManifest]) -> list[list[str]]:
    selected = {m.name: m for m in manifests}
    deps: dict[str, set[str]] = {}
    for m in manifests:
        missing = [r for r in m.requires if r not in selected]
        if missing:
            raise DependencyError(f"{m.name} requiert {', '.join(missing)} (non sélectionné)")
        deps[m.name] = set(m.requires) | {a for a in m.after if a in selected}
        if m.name in deps[m.name]:
            raise DependencyError(f"{m.name} dépend de lui-même")

    waves: list[list[str]] = []
    done: set[str] = set()
    remaining = dict(deps)
    while remaining:
        ready = sorted(name for name, d in remaining.items() if d <= done)
        if not ready:
            raise DependencyError("dépendance circulaire : " + ", ".join(sorted(remaining)))
        waves.append(ready)
        done.update(ready)
        for name in ready:
            del remaining[name]
    return waves
