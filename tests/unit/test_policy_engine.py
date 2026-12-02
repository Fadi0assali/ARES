from core.policy_engine.engine import PolicyEngine
from core.policy_engine.network_policy import Policy, RateLimiter
from core.policy_engine.approval import CallbackApprover, StaticApprover
from scope.authorization_store import Authorization, AuthorizationStore
from sdk import PluginManifest
import time


def manifest(mode="passive"):
    return PluginManifest(name="p", version="1", category="t", mode=mode)


def engine(scope, modes=("passive",), store=None, approver=None):
    return PolicyEngine(Policy("t", modes, max_rps=0), scope, store, approver)


def test_passive_allowed(scope):
    assert engine(scope).authorize_plugin(manifest("passive")).allowed


def test_active_blocked_by_mode(scope):
    d = engine(scope).authorize_plugin(manifest("active"))
    assert not d.allowed and d.stage == "mode"


def test_active_needs_authorization(scope):
    d = engine(scope, ("passive", "active"), None, StaticApprover(True)).authorize_plugin(manifest("active"))
    assert not d.allowed and d.stage == "authorization"


def test_expired_authorization_rejected(scope, tmp_path):
    store = AuthorizationStore(tmp_path / "a.json")
    store.add(Authorization("old", "x", "2020-01-01T00:00:00+00:00", "2021-01-01T00:00:00+00:00"))
    d = engine(scope, ("passive", "active"), store, StaticApprover(True)).authorize_plugin(manifest("active"))
    assert d.stage == "authorization" and not d.allowed


def test_active_needs_approval(scope, valid_authorizations):
    d = engine(scope, ("passive", "active"), valid_authorizations).authorize_plugin(manifest("active"))
    assert not d.allowed and d.stage == "approval"  # DenyApprover par défaut


def test_active_fully_authorized(scope, valid_authorizations):
    e = engine(scope, ("passive", "active"), valid_authorizations, StaticApprover(True))
    assert e.authorize_plugin(manifest("active")).allowed


def test_approval_asked_once_per_plugin(scope, valid_authorizations):
    calls = []
    e = engine(scope, ("passive", "active"), valid_authorizations,
               CallbackApprover(lambda m: calls.append(m.name) or True))
    e.authorize_plugin(manifest("active"))
    e.authorize_plugin(manifest("active"))
    assert calls == ["p"]


def test_target_scope_check(scope):
    e = engine(scope)
    assert e.authorize_target("a.example.com").allowed
    d = e.authorize_target("evil.com")
    assert not d.allowed and d.stage == "scope"


def test_policy_from_yaml_files():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2] / "config" / "policies"
    assert Policy.from_file(root / "passive_only.yaml").allowed_modes == ("passive",)
    active = Policy.from_file(root / "controlled_active.yaml")
    assert "active" in active.allowed_modes and active.require_approval_for_active


def test_rate_limiter_spaces_calls():
    limiter = RateLimiter(50)  # 20 ms entre appels
    start = time.monotonic()
    for _ in range(4):
        limiter.wait()
    assert time.monotonic() - start >= 0.05


def test_active_authorization_is_bound_to_declared_targets(scope, valid_authorizations):
    e = engine(scope, ("passive", "active"), valid_authorizations, StaticApprover(True))
    assert e.authorize_plugin(manifest("active")).allowed
    assert e.authorize_target("a.example.com", "p").allowed
    denied = e.authorize_target("evil.com", "p")
    assert not denied.allowed and denied.stage == "authorization"
