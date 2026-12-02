import pytest

from scope.manager import ScopeManager
from scope.parser import parse_lines, parse_rule
from scope.redirect_guard import RedirectGuard
from sdk.exceptions import ScopeViolation


def test_parse_rule_kinds():
    assert parse_rule("Example.COM").kind == "domain"
    assert parse_rule("*.example.com").kind == "wildcard"
    assert parse_rule("93.184.216.0/24").kind == "cidr"
    assert parse_rule("93.184.216.34").kind == "ip"
    assert parse_rule("https://app.example.com/api/").value == "https://app.example.com/api"


@pytest.mark.parametrize("bad", ["", "   ", "not a host", "ftp://x.com", "*.", "999.1.1.1"])
def test_parse_rule_rejects_garbage(bad):
    with pytest.raises(ValueError):
        parse_rule(bad)


def test_parse_lines_comments_and_exclusions():
    includes, excludes = parse_lines("# prog\nexample.com  # apex\n\n!admin.example.com\n")
    assert [r.value for r in includes] == ["example.com"]
    assert [r.value for r in excludes] == ["admin.example.com"]


def test_domain_vs_wildcard_semantics(scope):
    assert scope.is_in_scope("example.com")          # apex : règle domaine
    assert scope.is_in_scope("a.b.example.com")      # profondeur quelconque
    assert not scope.is_in_scope("notexample.com")   # pas de correspondance par suffixe de texte
    assert not scope.is_in_scope("example.com.evil.com")


def test_wildcard_does_not_cover_apex():
    s = ScopeManager.from_text("*.example.com")
    assert s.is_in_scope("a.example.com")
    assert not s.is_in_scope("example.com")


def test_normalization(scope):
    assert scope.is_in_scope("A.Example.com.")
    assert scope.is_in_scope("https://a.example.com:8443/path?q=1")
    assert scope.is_in_scope("a.example.com:8080")


def test_cidr_matching(scope):
    assert scope.is_in_scope("93.184.216.34")
    assert not scope.is_in_scope("93.184.217.1")


def test_url_rule_prefix_boundary():
    s = ScopeManager.from_text("https://app.example.com/api")
    assert s.is_in_scope("https://app.example.com/api")
    assert s.is_in_scope("https://app.example.com/api/v1/users")
    assert not s.is_in_scope("https://app.example.com/apix")
    assert not s.is_in_scope("https://app.example.com/")
    assert not s.is_in_scope("app.example.com")  # une règle URL ne couvre pas l'hôte nu


def test_require_raises(scope):
    scope.require("a.example.com")
    with pytest.raises(ScopeViolation):
        scope.require("evil.com")


def test_redirect_guard(scope):
    guard = RedirectGuard(scope, max_hops=2)
    ok = guard.check_chain(["https://a.example.com/", "https://b.example.com/login"])
    assert ok.allowed
    bad = guard.check_chain(["https://a.example.com/", "https://evil.com/steal"])
    assert not bad.allowed and bad.target == "https://evil.com/steal"
    too_long = guard.check_chain([f"https://a{i}.example.com/" for i in range(5)])
    assert not too_long.allowed
