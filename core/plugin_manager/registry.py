"""Registre des plugins chargés."""
from __future__ import annotations

from sdk.base_plugin import BasePlugin
from sdk.exceptions import PluginError
from sdk.plugin_manifest import PluginManifest


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, type[BasePlugin]] = {}

    def register(self, plugin_cls: type[BasePlugin]) -> None:
        manifest = getattr(plugin_cls, "manifest", None)
        if not isinstance(manifest, PluginManifest):
            raise PluginError(f"{plugin_cls.__name__} n'a pas de manifeste")
        if manifest.name in self._plugins:
            raise PluginError(f"plugin déjà enregistré : {manifest.name}")
        self._plugins[manifest.name] = plugin_cls

    def get(self, name: str) -> type[BasePlugin]:
        try:
            return self._plugins[name]
        except KeyError:
            raise PluginError(f"plugin inconnu : {name}") from None

    def manifest(self, name: str) -> PluginManifest:
        return self.get(name).manifest

    def names(self) -> list[str]:
        return sorted(self._plugins)

    def __contains__(self, name: str) -> bool:
        return name in self._plugins
