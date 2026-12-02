"""Garanties de sécurité du périmètre : ce qui ne doit JAMAIS être autorisé."""
import pytest

from scope.ip_policy import IPPolicy
from scope.manager import ScopeManager


def test_exclusion_always_wins(scope):
    decision = scope.check("admin.example.com")
    assert not decision.allowed and "exclu" in decision.reason
    assert not scope.is_in_scope("https://admin.example.com/login")


def test_url_exclusion_blocks_path_only():
    s = ScopeManager.from_text("*.example.com\n!https://app.example.com/admin")
    assert s.is_in_scope("https://app.example.com/public")
    assert not s.is_in_scope("https://app.example.com/admin/users")


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.9",
    "169.254.169.254",       # métadonnées cloud
    "::1", "fe80::1", "::ffff:127.0.0.1",
])
def test_non_public_ips_blocked_even_if_cidr_matches(ip):
    s = ScopeManager.from_text("10.0.0.0/16\n127.0.0.0/16\n169.254.0.0/16\nfe80::/64\n::1")
    assert not s.is_in_scope(ip)


def test_private_ip_allowed_only_with_explicit_policy():
    s = ScopeManager.from_text("10.0.0.0/24", ip_policy=IPPolicy(allow_private=True))
    assert s.is_in_scope("10.0.0.7")
    assert not s.is_in_scope("10.0.1.7")  # reste limité à la plage déclarée


@pytest.mark.parametrize("rule", ["*.co.uk", "*.com", "0.0.0.0/0", "10.0.0.0/8", "93.0.0.0/8", "com"])
def test_overly_broad_scope_refused(rule):
    with pytest.raises(ValueError):
        ScopeManager.from_text(rule)


def test_empty_scope_denies_everything():
    s = ScopeManager.from_text("# rien")
    assert not s.is_in_scope("example.com")
    assert s.seed_candidates() == []


@pytest.mark.parametrize("target", ["", "   ", "http://", "://"])
def test_unparseable_targets_denied(scope, target):
    assert not scope.check(target).allowed
