"""Approbation humaine pour les actions actives."""
from __future__ import annotations

from typing import Callable, Protocol

from sdk.plugin_manifest import PluginManifest


class Approver(Protocol):
    def approve(self, manifest: PluginManifest) -> bool: ...


class DenyApprover:
    """Par défaut : aucune approbation, donc aucune action active."""

    def approve(self, manifest: PluginManifest) -> bool:
        return False


class StaticApprover:
    def __init__(self, answer: bool):
        self.answer = answer

    def approve(self, manifest: PluginManifest) -> bool:
        return self.answer


class CallbackApprover:
    def __init__(self, callback: Callable[[PluginManifest], bool]):
        self.callback = callback

    def approve(self, manifest: PluginManifest) -> bool:
        return bool(self.callback(manifest))
