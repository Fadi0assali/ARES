import json
import time

import pytest

from core.engine.engine import AresEngine
from core.event_bus import event_types as ev
from reports.exporters.json_exporter import export_json
from scope.manager import ScopeManager
from sdk import Asset, DependencyError, Finding, PluginResult
from security.audit_log import AuditLog


def test_full_passive_workflow_respects_scope(tmp_path, scope):
    fetched, resolved = [], []

    def fake_fetch(domain):
        fetched.append(domain)
        return [{"name_value": "a.example.com\nadmin.example.com\nexample.com"}]

    def fake_resolver(host):
        resolved.append(host)
        return {
            "example.com": ["93.184.216.34", "10.0.0.5"],
            "a.example.com": ["1.1.1.1"],
        }.get(host, [])

    engine = AresEngine(
        scope,
        db_path=tmp_path / "ares.db",
        audit_path=tmp_path / "audit.jsonl",
        plugin_configs={"crtsh": {"fetch": fake_fetch}, "dns_records": {"resolver": fake_resolver}},
    )
    events = []
    engine.bus.subscribe("*", events.append)
    summary = engine.run("demo", seeds=["example.com"])

    # la cible exclue n'est jamais transmise à un plugin
    assert fetched == ["example.com"]
    assert sorted(resolved) == ["a.example.com", "example.com"]

    in_scope = {(a["kind"], a["value"]) for a in engine.db.list_assets("demo", in_scope=True)}
    assert in_scope == {("domain", "example.com"), ("domain", "a.example.com"),
                        ("ip", "93.184.216.34")}
    out = {a["value"] for a in engine.db.list_assets("demo", in_scope=False)}
    assert out == {"admin.example.com", "1.1.1.1", "10.0.0.5"}

    assert [t.status for t in summary.tasks] == ["finished", "finished"]
    assert summary.new_assets == 2 + 1 - 1  # a.example.com + 93.184.216.34 (+ example.com seed non compté)
    assert summary.out_of_scope == 3
    types = [e.type for e in events]
    assert types[0] == ev.RUN_STARTED and types[-1] == ev.RUN_FINISHED
    assert ev.ASSET_OUT_OF_SCOPE in types

    out_file = export_json(engine.db, "demo", tmp_path / "demo.json")
    report = json.loads(out_file.read_text())
    assert report["summary"] == {"assets_in_scope": 3, "assets_out_of_scope": 3, "findings": 0}
    assert AuditLog(tmp_path / "audit.jsonl").verify()
    engine.close()


def test_out_of_scope_seed_is_refused(tmp_path, scope):
    engine = AresEngine(scope, db_path=tmp_path / "a.db", audit_path=tmp_path / "au.jsonl",
                        plugin_configs={"crtsh": {"fetch": lambda d: 1 / 0}})
    summary = engine.run("demo", seeds=["evil.com"], plugins=["crtsh"])
    assert summary.denied_seeds and "evil.com" in summary.denied_seeds[0]
    assert summary.tasks[0].status == "skipped"
    engine.close()


def test_seeds_default_to_scope_candidates(tmp_path, scope):
    seen = []
    engine = AresEngine(scope, db_path=tmp_path / "a.db", audit_path=tmp_path / "au.jsonl",
                        plugin_configs={"crtsh": {"fetch": lambda d: seen.append(d) or []}})
    engine.run("demo", plugins=["crtsh"])
    assert seen == ["example.com"]  # seule règle « domaine exact » du scope
    engine.close()


def test_rerun_reports_only_new_assets(tmp_path, scope):
    cfg = {"crtsh": {"fetch": lambda d: [{"name_value": "a.example.com"}]}}
    engine = AresEngine(scope, db_path=tmp_path / "a.db", audit_path=tmp_path / "au.jsonl",
                        plugin_configs=cfg)
    first = engine.run("demo", seeds=["example.com"], plugins=["crtsh"])
    second = engine.run("demo", seeds=["example.com"], plugins=["crtsh"])
    assert first.new_assets == 1 and second.new_assets == 0
    assert len(engine.db.list_assets("demo", in_scope=True)) == 2
    engine.close()


def test_active_plugin_denied_under_passive_policy(build_orchestrator, plugin_factory):
    ran = []
    active = plugin_factory("scanner", mode="active", run=lambda c, t: ran.append(1) or PluginResult())
    orch, db, _ = build_orchestrator([active], policy="passive_only")
    summary = orch.run("p", ["example.com"], ["scanner"])
    assert summary.tasks[0].status == "denied" and ran == []


def test_active_plugin_needs_authorization_and_approval(build_orchestrator, plugin_factory,
                                                         valid_authorizations):
    ran = []
    active = plugin_factory("scanner", mode="active", run=lambda c, t: ran.append(1) or PluginResult())

    orch, _, _ = build_orchestrator([active], "active", None, True)
    assert orch.run("p", ["example.com"], ["scanner"]).tasks[0].status == "denied"      # pas d'autorisation

    orch, _, _ = build_orchestrator([active], "active", valid_authorizations, False)
    assert orch.run("p", ["example.com"], ["scanner"]).tasks[0].status == "denied"      # pas d'approbation

    orch, _, _ = build_orchestrator([active], "active", valid_authorizations, True)
    assert orch.run("p", ["example.com"], ["scanner"]).tasks[0].status == "finished"
    assert ran == [1]


def test_failing_plugin_does_not_stop_others(build_orchestrator, plugin_factory):
    def boom(ctx, targets):
        raise RuntimeError("kaboom")

    ok = plugin_factory("ok", run=lambda c, t: PluginResult(assets=[Asset("domain", "z.example.com")]))
    bad = plugin_factory("bad", run=boom)
    orch, db, _ = build_orchestrator([ok, bad])
    summary = orch.run("p", ["example.com"], ["ok", "bad"])
    status = {t.plugin: t.status for t in summary.tasks}
    assert status == {"ok": "finished", "bad": "failed"}
    assert "kaboom" in next(t.error for t in summary.tasks if t.plugin == "bad")
    assert db.list_runs("p")[0]["status"] == "finished"


def test_plugin_timeout(build_orchestrator, plugin_factory):
    slow = plugin_factory("slow", timeout=0.1, run=lambda c, t: time.sleep(1) or PluginResult())
    orch, _, _ = build_orchestrator([slow])
    start = time.monotonic()
    summary = orch.run("p", ["example.com"], ["slow"])
    assert summary.tasks[0].status == "timeout"
    assert time.monotonic() - start < 0.9  # l'orchestrateur n'attend pas le plugin bloqué


def test_findings_are_stored(build_orchestrator, plugin_factory):
    def run(ctx, targets):
        return PluginResult(findings=[Finding("CT log exposé", "info", "domain", "example.com", {"k": 1})])

    orch, db, bus = build_orchestrator([plugin_factory("f", run=run)])
    got = []
    bus.subscribe(ev.FINDING_CREATED, got.append)
    summary = orch.run("p", ["example.com"], ["f"])
    assert summary.findings == 1 and len(got) == 1
    assert db.list_findings("p")[0]["evidence"] == {"k": 1}


def test_unknown_or_unsatisfied_plugins_fail_before_any_action(build_orchestrator, plugin_factory):
    needs = plugin_factory("needs", requires=["missing"])
    orch, db, _ = build_orchestrator([needs])
    with pytest.raises(DependencyError):
        orch.run("p", ["example.com"], ["needs"])
    assert db.list_runs("p") == []


def test_same_wave_plugins_see_same_inputs_later_wave_sees_discoveries(build_orchestrator, plugin_factory):
    seen = {}

    def first(ctx, targets):
        seen["first"] = sorted(t.value for t in targets)
        return PluginResult(assets=[Asset("domain", "new.example.com"), Asset("domain", "admin.example.com")])

    def second(ctx, targets):
        seen["second"] = sorted(t.value for t in targets)
        return PluginResult()

    p1 = plugin_factory("first", run=first)
    p2 = plugin_factory("second", run=second, after=["first"])
    orch, _, _ = build_orchestrator([p1, p2])
    orch.run("p", ["example.com"], ["first", "second"])
    assert seen["first"] == ["example.com"]
    assert seen["second"] == ["example.com", "new.example.com"]  # admin.example.com exclu : jamais réinjecté
