"""Correspondance d'hôtes et d'URL avec les règles."""
from __future__ import annotations

import ipaddress

from scope.parser import Rule


def wildcard_matches(base: str, host: str) -> bool:
    """`*.base` correspond à tout sous-domaine strict de `base`."""
    return host.endswith("." + base) and len(host) > len(base) + 1


def url_matches(rule_url: str, target_url: str) -> bool:
    """Préfixe d'URL avec frontière de segment (/api ne couvre pas /apix)."""
    if not target_url.startswith(rule_url):
        return False
    rest = target_url[len(rule_url):]
    return rest == "" or rest[0] in "/?#"


def rule_matches(rule: Rule, host: str, url: str | None) -> bool:
    if rule.kind == "domain":
        return host == rule.value
    if rule.kind == "wildcard":
        return wildcard_matches(rule.value, host)
    if rule.kind == "url":
        return url is not None and url_matches(rule.value, url)
    if rule.kind in ("ip", "cidr"):
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        if rule.kind == "ip":
            return addr == ipaddress.ip_address(rule.value)
        net = ipaddress.ip_network(rule.value)
        return addr.version == net.version and addr in net
    return False
