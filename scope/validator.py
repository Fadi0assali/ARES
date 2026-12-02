"""Validation de la largeur d'un scope : refuse les règles trop larges."""
from __future__ import annotations

import ipaddress

from scope.parser import Rule

# Suffixes publics à deux niveaux courants (liste volontairement courte).
_TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.jp", "co.nz",
    "com.br", "co.in", "co.za", "com.tn", "com.tr", "com.cn", "com.mx",
}
MIN_IPV4_PREFIX = 16
MIN_IPV6_PREFIX = 48


def validate_rules(includes: list[Rule]) -> list[str]:
    """Retourne la liste des problèmes (vide = scope acceptable)."""
    problems: list[str] = []
    for rule in includes:
        if rule.kind in ("wildcard", "domain"):
            labels = rule.value.split(".")
            if rule.value in _TWO_LEVEL_SUFFIXES or (
                rule.kind == "wildcard" and len(labels) < 2
            ):
                problems.append(f"{rule.raw} : suffixe public, scope trop large")
            elif rule.kind == "domain" and len(labels) < 2 and rule.value != "localhost":
                problems.append(f"{rule.raw} : domaine à un seul label")
        elif rule.kind == "cidr":
            net = ipaddress.ip_network(rule.value)
            minimum = MIN_IPV4_PREFIX if net.version == 4 else MIN_IPV6_PREFIX
            if net.prefixlen < minimum:
                problems.append(
                    f"{rule.raw} : plage trop large (préfixe minimum /{minimum})"
                )
    return problems
