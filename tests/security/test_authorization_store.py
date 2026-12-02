import pytest
from scope.authorization_store import Authorization, AuthorizationStore

def test_authorization_validation_and_atomic_roundtrip(tmp_path):
    path = tmp_path / "auth.json"
    store = AuthorizationStore(path)
    record = Authorization("program-x", "owner", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")
    store.add(record)
    assert AuthorizationStore(path).active()
    with pytest.raises(ValueError):
        Authorization("x", "y", "2027-01-01", "2026-01-01")


def test_authorization_targets_are_required_for_active_use(scope):
    from core.policy_engine.authorization import AuthorizationPolicy
    from scope.authorization_store import Authorization, AuthorizationStore
    store = AuthorizationStore()
    store.add(Authorization("program", "owner", "2020-01-01T00:00:00+00:00", "2099-01-01T00:00:00+00:00"))
    assert not AuthorizationPolicy(store).check()[0]
    store2 = AuthorizationStore()
    store2.add(Authorization("program", "owner", "2020-01-01T00:00:00+00:00", "2099-01-01T00:00:00+00:00", targets=["example.com"]))
    policy = AuthorizationPolicy(store2)
    assert policy.check("example.com")[0]
    assert not policy.check("evil.com")[0]
