"""Gestionnaire de périmètre : source de vérité « cette cible est-elle autorisée ? »."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from scope.ip_policy import IPPolicy
from scope.parser import Rule, parse_lines
from scope.validator import validate_rules
from scope.wildcard import rule_matches
from sdk.exceptions import ScopeViolation


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    target: str

    def __bool__(self) -> bool:
        return self.allowed


def normalize_target(target: str) -> tuple[str, str | None]:
    """Retourne (hôte ou IP en minuscules, URL normalisée ou None)."""
    text = target.strip().lower()
    if not text:
        raise ValueError("cible vide")
    has_scheme = "://" in text
    parsed = urlparse(text if has_scheme else "//" + text)
    host = (parsed.hostname or "").rstrip(".")
    if not host:
        raise ValueError(f"cible illisible : {target!r}")
    url = None
    if has_scheme:
        url = text.rstrip("/")
    return host, url


class ScopeManager:
    def __init__(
        self,
        includes: list[Rule],
        excludes: list[Rule] | None = None,
        ip_policy: IPPolicy | None = None,
        validate: bool = True,
    ):
        self.includes = list(includes)
        self.excludes = list(excludes or [])
        self.ip_policy = ip_policy or IPPolicy()
        if validate:
            problems = validate_rules(self.includes)
            if problems:
                raise ValueError("scope refusé : " + " ; ".join(problems))

    @classmethod
    def from_text(cls, text: str, **kwargs) -> "ScopeManager":
        includes, excludes = parse_lines(text)
        return cls(includes, excludes, **kwargs)

    @classmethod
    def from_file(cls, path: str | Path, **kwargs) -> "ScopeManager":
        return cls.from_text(Path(path).read_text(encoding="utf-8"), **kwargs)

    def seed_candidates(self) -> list[str]:
        """Cibles de départ évidentes : domaines exacts et IP uniques."""
        return [r.value for r in self.includes if r.kind in ("domain", "ip")]

    def check(self, target: str) -> ScopeDecision:
        try:
            host, url = normalize_target(target)
        except ValueError as exc:
            return ScopeDecision(False, str(exc), target)

        for rule in self.excludes:  # les exclusions priment toujours
            if rule_matches(rule, host, url):
                return ScopeDecision(False, f"exclu par la règle !{rule.raw}", target)

        is_ip = _is_ip(host)
        if is_ip:
            ok, why = self.ip_policy.check(host)
            if not ok:
                return ScopeDecision(False, why, target)

        for rule in self.includes:
            if rule_matches(rule, host, url):
                return ScopeDecision(True, f"inclus par la règle {rule.raw}", target)
        return ScopeDecision(False, "aucune règle d'inclusion ne correspond", target)

    def is_in_scope(self, target: str) -> bool:
        return self.check(target).allowed

    def require(self, target: str) -> None:
        decision = self.check(target)
        if not decision.allowed:
            raise ScopeViolation(f"{target} : {decision.reason}")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True
