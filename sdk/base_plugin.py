"""Classe de base de tous les plugins ARES."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar

from sdk.plugin_context import PluginContext
from sdk.plugin_manifest import PluginManifest
from sdk.result_schema import Asset, PluginResult


class BasePlugin(ABC):
    #: injecté par le loader depuis manifest.yaml
    manifest: ClassVar[PluginManifest]

    def __init__(self, config: dict[str, Any] | None = None):
        self.config: dict[str, Any] = config or {}

    @abstractmethod
    def run(self, ctx: PluginContext, targets: list[Asset]) -> PluginResult:
        """Traite des assets en entrée et retourne ce qui a été découvert."""
