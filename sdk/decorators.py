"""Décorateurs utilitaires pour les plugins."""
from __future__ import annotations

import functools
from typing import Callable

from sdk.plugin_context import PluginContext
from sdk.result_schema import Asset, PluginResult


def scope_guarded(run: Callable) -> Callable:
    """Défense en profondeur : retire les cibles hors scope avant `run`."""

    @functools.wraps(run)
    def wrapper(self, ctx: PluginContext, targets: list[Asset]) -> PluginResult:
        allowed = [t for t in targets if ctx.in_scope(t.value)]
        dropped = len(targets) - len(allowed)
        result = run(self, ctx, allowed)
        if dropped:
            result.errors.append(f"{dropped} cible(s) hors scope ignorée(s)")
        return result

    return wrapper
