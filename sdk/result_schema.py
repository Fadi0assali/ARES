"""Schémas de résultats échangés entre plugins, orchestrateur et stockage."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ASSET_KINDS = ("domain", "ip", "url")
SEVERITIES = ("info", "low", "medium", "high", "critical")


def normalize_value(kind: str, value: str) -> str:
    from intelligence.deduplication.normalizer import normalize_asset
    return normalize_asset(kind, value)


@dataclass
class Asset:
    kind: str
    value: str
    source: str = ""
    confidence: float = 1.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in ASSET_KINDS:
            raise ValueError(f"type d'asset inconnu : {self.kind!r}")
        self.value = normalize_value(self.kind, self.value)
        if not self.value:
            raise ValueError("valeur d'asset vide")

    @property
    def key(self) -> tuple[str, str]:
        return (self.kind, self.value)


@dataclass
class Finding:
    title: str
    severity: str
    asset_kind: str
    asset_value: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"sévérité inconnue : {self.severity!r}")


@dataclass
class PluginResult:
    assets: list[Asset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
