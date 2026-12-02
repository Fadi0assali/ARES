import json

import pytest

from core.event_bus.bus import EventBus
from sdk import ManifestError, PluginManifest
from security.audit_log import AuditLog


def test_bus_delivers_to_typed_and_wildcard_handlers():
    bus, typed, wild = EventBus(), [], []
    bus.subscribe("a", typed.append)
    bus.subscribe("*", wild.append)
    bus.emit("a", "p", x=1)
    bus.emit("b", "p")
    assert [e.payload for e in typed] == [{"x": 1}]
    assert [e.type for e in wild] == ["a", "b"]


def test_bus_isolates_failing_handler():
    bus, ok = EventBus(), []
    bus.subscribe("a", lambda e: 1 / 0)
    bus.subscribe("a", ok.append)
    bus.emit("a")
    assert len(ok) == 1


def test_audit_chain_verifies(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.record("one", a=1)
    log.record("two", b=2)
    assert log.verify()
    assert AuditLog(tmp_path / "audit.jsonl").verify()  # rechargement


def test_audit_detects_tampering(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("one", a=1)
    log.record("two", b=2)
    lines = path.read_text().splitlines()
    entry = json.loads(lines[0])
    entry["data"]["a"] = 999
    lines[0] = json.dumps(entry, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    assert not log.verify()


def test_manifest_validation():
    ok = PluginManifest.from_dict({"name": "x", "version": "1", "category": "c",
                                   "consumes": ["domain"], "mode": "active"})
    assert ok.mode == "active"
    for bad in [
        {"version": "1", "category": "c"},
        {"name": "x", "version": "1", "category": "c", "mode": "aggressive"},
        {"name": "x", "version": "1", "category": "c", "consumes": ["banana"]},
        {"name": "x", "version": "1", "category": "c", "timeout": 0},
    ]:
        with pytest.raises(ManifestError):
            PluginManifest.from_dict(bad)
