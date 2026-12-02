import pytest

from core.orchestrator.dependency_resolver import resolve_waves
from sdk import DependencyError, PluginManifest


def m(name, requires=(), after=()):
    return PluginManifest(name=name, version="1", category="t",
                          requires=tuple(requires), after=tuple(after))


def test_independent_plugins_share_a_wave():
    assert resolve_waves([m("a"), m("b")]) == [["a", "b"]]


def test_chain_ordered_in_waves():
    waves = resolve_waves([m("c", requires=["b"]), m("b", requires=["a"]), m("a")])
    assert waves == [["a"], ["b"], ["c"]]


def test_after_orders_only_when_present():
    assert resolve_waves([m("dns", after=["crt"]), m("crt")]) == [["crt"], ["dns"]]
    assert resolve_waves([m("dns", after=["crt"])]) == [["dns"]]


def test_missing_hard_dependency():
    with pytest.raises(DependencyError, match="requiert"):
        resolve_waves([m("b", requires=["a"])])


def test_cycle_detected():
    with pytest.raises(DependencyError, match="circulaire"):
        resolve_waves([m("a", requires=["b"]), m("b", requires=["a"])])


def test_self_dependency():
    with pytest.raises(DependencyError):
        resolve_waves([m("a", requires=["a"])])
