"""Analyse des règles de périmètre (scope).

Syntaxe d'une ligne :
    example.com            -> domaine exact (PAS les sous-domaines)
    *.example.com          -> tous les sous-domaines (PAS l'apex)
    203.0.113.0/24         -> plage CIDR
    203.0.113.7            -> IP unique
    https://app.example.com/api -> préfixe d'URL
    !admin.example.com     -> exclusion (prioritaire sur toute inclusion)
    # commentaire
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*"
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
)


@dataclass(frozen=True)
class Rule:
    kind: str  # "domain" | "wildcard" | "cidr" | "ip" | "url"
    value: str
    raw: str


def _valid_host(host: str) -> bool:
    if not _HOST_RE.match(host):
        return False
    return not host.rsplit(".", 1)[-1].isdigit()  # évite 999.1.1.1


def parse_rule(raw: str) -> Rule:
    text = raw.strip()
    if not text:
        raise ValueError("règle de scope vide")
    low = text.lower()

    if "://" in low:
        parsed = urlparse(low)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"URL de scope invalide : {raw!r}")
        return Rule("url", low.rstrip("/"), text)

    if low.startswith("*."):
        base = low[2:].rstrip(".")
        if not _valid_host(base):
            raise ValueError(f"wildcard invalide : {raw!r}")
        return Rule("wildcard", base, text)

    try:
        net = ipaddress.ip_network(low, strict=False)
    except ValueError:
        pass
    else:
        if "/" in low:
            return Rule("cidr", str(net), text)
        return Rule("ip", str(net.network_address), text)

    host = low.rstrip(".")
    if not _valid_host(host):
        raise ValueError(f"règle de scope invalide : {raw!r}")
    return Rule("domain", host, text)


def parse_lines(text: str) -> tuple[list[Rule], list[Rule]]:
    """Retourne (inclusions, exclusions)."""
    includes: list[Rule] = []
    excludes: list[Rule] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("!"):
            excludes.append(parse_rule(line[1:]))
        else:
            includes.append(parse_rule(line))
    return includes, excludes
