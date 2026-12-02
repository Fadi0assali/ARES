"""Manifeste d'un plugin (manifest.yaml)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sdk.exceptions import ManifestError
from sdk.result_schema import ASSET_KINDS

MODES = ("passive", "active")


@dataclass(frozen=True)
class PluginManifest:
    name: str
    version: str
    category: str
    mode: str = "passive"
    description: str = ""
    consumes: tuple[str, ...] = ()
    produces: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()  # dépendances dures : doivent être sélectionnées
    after: tuple[str, ...] = ()     # ordre souple : appliqué seulement si présentes
    timeout: float = 60.0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PluginManifest":
        if not isinstance(data, dict):
            raise ManifestError("le manifeste doit être un mapping YAML")
        for key in ("name", "version", "category"):
            if not data.get(key):
                raise ManifestError(f"champ obligatoire manquant : {key}")
        mode = data.get("mode", "passive")
        if mode not in MODES:
            raise ManifestError(f"mode invalide : {mode!r} (attendu : {MODES})")
        consumes = tuple(data.get("consumes", ()))
        produces = tuple(data.get("produces", ()))
        for kind in consumes + produces:
            if kind not in ASSET_KINDS:
                raise ManifestError(f"type d'asset inconnu dans le manifeste : {kind!r}")
        timeout = float(data.get("timeout", 60))
        if timeout <= 0:
            raise ManifestError("timeout doit être positif")
        return cls(
            name=str(data["name"]),
            version=str(data["version"]),
            category=str(data["category"]),
            mode=mode,
            description=str(data.get("description", "")),
            consumes=consumes,
            produces=produces,
            requires=tuple(data.get("requires", ())),
            after=tuple(data.get("after", ())),
            timeout=timeout,
        )
