"""Découverte et chargement des plugins depuis un dossier.

Un plugin = un dossier contenant `manifest.yaml` et `plugin.py` avec
exactement une sous-classe de BasePlugin.
"""
from __future__ import annotations

import importlib.util
import inspect
from pathlib import Path

import yaml

from sdk.base_plugin import BasePlugin
from sdk.exceptions import ManifestError, PluginError
from sdk.plugin_manifest import PluginManifest


def discover(plugins_dir: str | Path) -> list[Path]:
    """Tous les dossiers de plugin (contenant manifest.yaml et plugin.py)."""
    root = Path(plugins_dir).resolve()
    if not root.exists():
        return []
    found = []
    for manifest_path in sorted(root.rglob("manifest.yaml")):
        # Refuse symlinked plugin files/directories: discovery must stay under root.
        if manifest_path.is_symlink() or manifest_path.parent.is_symlink():
            continue
        resolved = manifest_path.resolve()
        if root not in resolved.parents:
            continue
        if (manifest_path.parent / "plugin.py").exists():
            found.append(manifest_path.parent)
    return found


def load_manifest(plugin_dir: Path) -> PluginManifest:
    manifest_file = plugin_dir / "manifest.yaml"
    if manifest_file.is_symlink() or (plugin_dir / "plugin.py").is_symlink():
        raise ManifestError(f"{plugin_dir.name} : fichiers symboliques interdits")
    try:
        data = yaml.safe_load(manifest_file.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ManifestError(f"{plugin_dir.name} : YAML invalide ({exc})") from exc
    try:
        return PluginManifest.from_dict(data)
    except ManifestError as exc:
        raise ManifestError(f"{plugin_dir.name} : {exc}") from exc


def load_plugin(plugin_dir: Path) -> type[BasePlugin]:
    manifest = load_manifest(plugin_dir)
    if not manifest.name.replace("_", "").replace("-", "").isalnum():
        raise PluginError(f"{plugin_dir.name} : nom de plugin invalide")
    module_name = f"ares_plugin_{manifest.name}"
    spec = importlib.util.spec_from_file_location(module_name, plugin_dir / "plugin.py")
    if spec is None or spec.loader is None:
        raise PluginError(f"{plugin_dir.name} : plugin.py illisible")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise PluginError(f"{plugin_dir.name} : erreur à l'import ({exc})") from exc

    candidates = [
        obj for _, obj in inspect.getmembers(module, inspect.isclass)
        if issubclass(obj, BasePlugin) and obj is not BasePlugin
        and obj.__module__ == module_name
    ]
    if len(candidates) != 1:
        raise PluginError(
            f"{plugin_dir.name} : {len(candidates)} classes BasePlugin trouvées (1 attendue)"
        )
    plugin_cls = candidates[0]
    plugin_cls.manifest = manifest
    return plugin_cls
