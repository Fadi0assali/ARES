"""Façade : charge tous les plugins d'un dossier sans qu'un plugin cassé bloque les autres."""
from __future__ import annotations

import logging
from pathlib import Path

from core.plugin_manager.loader import discover, load_plugin
from core.plugin_manager.registry import PluginRegistry
from sdk.exceptions import PluginError

log = logging.getLogger("ares.plugin_manager")


class PluginManager:
    def __init__(self, plugins_dir: str | Path):
        self.plugins_dir = Path(plugins_dir)
        self.registry = PluginRegistry()
        self.errors: dict[str, str] = {}

    def load_all(self) -> PluginRegistry:
        for plugin_dir in discover(self.plugins_dir):
            try:
                self.registry.register(load_plugin(plugin_dir))
            except PluginError as exc:
                self.errors[plugin_dir.name] = str(exc)
                log.warning("plugin ignoré : %s", exc)
        return self.registry
