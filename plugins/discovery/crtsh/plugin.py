"""Découverte passive de sous-domaines via crt.sh (Certificate Transparency).

Interroge crt.sh (tiers public), jamais la cible : mode « passive ».
"""
from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request

from sdk import Asset, BasePlugin, PluginContext, PluginResult, scope_guarded

_NAME_RE = re.compile(r"^[a-z0-9_]([a-z0-9_.-]*[a-z0-9])?$")


def fetch_crtsh(domain: str, timeout: float = 30.0) -> list[dict]:
    query = urllib.parse.quote(f"%.{domain}")
    request = urllib.request.Request(
        f"https://crt.sh/?q={query}&output=json",
        headers={"User-Agent": "ARES/0.1 (passive recon)"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8"))


def extract_names(entries: list[dict], domain: str) -> set[str]:
    """Noms de certificats appartenant à `domain` (apex inclus), nettoyés."""
    names: set[str] = set()
    for entry in entries:
        for raw in str(entry.get("name_value", "")).splitlines():
            name = raw.strip().lower().removeprefix("*.").rstrip(".")
            if not name or "@" in name or not _NAME_RE.match(name):
                continue
            if name == domain or name.endswith("." + domain):
                names.add(name)
    return names


class CrtshPlugin(BasePlugin):
    @scope_guarded
    def run(self, ctx: PluginContext, targets: list[Asset]) -> PluginResult:
        fetch = self.config.get("fetch") or fetch_crtsh
        result = PluginResult()
        for target in targets:
            ctx.throttle()
            try:
                entries = fetch(target.value)
            except Exception as exc:
                result.errors.append(f"{target.value}: {type(exc).__name__}: {exc}")
                continue
            for name in sorted(extract_names(entries, target.value)):
                if name == target.value:
                    continue
                result.assets.append(
                    Asset("domain", name, source="crtsh", confidence=0.8,
                          metadata={"evidence": "certificate_transparency",
                                    "parent": target.value})
                )
        return result
