import pytest

from core.event_bus.bus import EventBus
from core.plugin_manager.registry import PluginRegistry
from core.policy_engine.approval import StaticApprover
from core.policy_engine.engine import PolicyEngine
from core.policy_engine.network_policy import Policy
from core.orchestrator.orchestrator import Orchestrator
from scope.authorization_store import Authorization, AuthorizationStore
from scope.manager import ScopeManager
from sdk import BasePlugin, PluginManifest, PluginResult
from storage.database import Database

SCOPE_TEXT = """
example.com
*.example.com
93.184.216.0/24
!admin.example.com
"""


@pytest.fixture
def scope():
    return ScopeManager.from_text(SCOPE_TEXT)


@pytest.fixture
def plugin_factory():
    def make(name, mode="passive", consumes=("domain",), produces=(), run=None,
             timeout=5.0, requires=(), after=()):
        manifest = PluginManifest(
            name=name, version="1", category="test", mode=mode, consumes=tuple(consumes),
            produces=tuple(produces), timeout=timeout, requires=tuple(requires), after=tuple(after),
        )

        class FakePlugin(BasePlugin):
            def run(self, ctx, targets):
                return run(ctx, targets) if run else PluginResult()

        FakePlugin.manifest = manifest
        return FakePlugin

    return make


@pytest.fixture
def valid_authorizations(tmp_path):
    store = AuthorizationStore(tmp_path / "auth.json")
    store.add(Authorization("Programme test", "security@example.com",
                            "2020-01-01T00:00:00+00:00", "2099-01-01T00:00:00+00:00",
                            targets=["example.com", "*.example.com", "93.184.216.0/24"]))
    return store


@pytest.fixture
def build_orchestrator(scope):
    def build(plugin_classes, policy="passive_only", authorizations=None, approve=False):
        registry = PluginRegistry()
        for cls in plugin_classes:
            registry.register(cls)
        policy_obj = {
            "passive_only": Policy("passive_only", ("passive",), max_rps=0),
            "active": Policy("controlled_active", ("passive", "active"), max_rps=0),
        }[policy]
        engine = PolicyEngine(policy_obj, scope, authorizations, StaticApprover(approve))
        bus = EventBus()
        db = Database(":memory:")
        return Orchestrator(registry, engine, bus, db), db, bus

    return build
