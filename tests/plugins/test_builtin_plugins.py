from pathlib import Path

from core.plugin_manager.manager import PluginManager
from sdk import Asset, PluginContext
from scope.manager import ScopeManager

PLUGINS_DIR = Path(__file__).resolve().parents[2] / "plugins"


def ctx(scope):
    return PluginContext(project="t", scope=scope)


def load(name):
    registry = PluginManager(PLUGINS_DIR).load_all()
    return registry.get(name)


def test_builtin_plugins_load_without_errors():
    manager = PluginManager(PLUGINS_DIR)
    registry = manager.load_all()
    assert manager.errors == {}
    assert {"crtsh", "dns_records"} <= set(registry.names())
    assert registry.manifest("crtsh").mode == "passive"


def test_crtsh_extracts_clean_subdomains(scope):
    entries = [
        {"name_value": "a.example.com\n*.example.com\nadmin@example.com"},
        {"name_value": "B.Example.com.\nexample.com"},
        {"name_value": "evil-example.com\nexample.com.evil.org"},
        {"name_value": "weird name.example.com"},
    ]
    plugin = load("crtsh")({"fetch": lambda domain: entries})
    result = plugin.run(ctx(scope), [Asset("domain", "example.com")])
    assert sorted(a.value for a in result.assets) == ["a.example.com", "b.example.com"]
    assert all(a.metadata["parent"] == "example.com" for a in result.assets)


def test_crtsh_fetch_error_is_reported_not_raised(scope):
    def boom(domain):
        raise TimeoutError("réseau")

    result = load("crtsh")({"fetch": boom}).run(ctx(scope), [Asset("domain", "example.com")])
    assert result.assets == [] and "TimeoutError" in result.errors[0]


def test_crtsh_ignores_out_of_scope_targets(scope):
    calls = []
    plugin = load("crtsh")({"fetch": lambda d: calls.append(d) or []})
    result = plugin.run(ctx(scope), [Asset("domain", "evil.com"), Asset("domain", "admin.example.com")])
    assert calls == []
    assert "2 cible(s) hors scope" in result.errors[0]


def test_dns_records_resolves_and_isolates_errors(scope):
    def resolver(host):
        if host == "bad.example.com":
            raise RuntimeError("SERVFAIL")
        return ["93.184.216.34"]

    plugin = load("dns_records")({"resolver": resolver})
    targets = [Asset("domain", "example.com"), Asset("domain", "bad.example.com")]
    result = plugin.run(ctx(scope), targets)
    assert [(a.kind, a.value) for a in result.assets] == [("ip", "93.184.216.34")]
    assert result.assets[0].metadata["resolved_from"] == ["example.com"]
    assert "SERVFAIL" in result.errors[0]
