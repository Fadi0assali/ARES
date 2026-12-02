"""Orchestrateur : exécute des plugins par vagues, sous contrôle de la politique.

Règles de sécurité appliquées ici :
  1. Chaque plugin est autorisé (mode / autorisation / approbation) avant exécution.
  2. Chaque cible d'entrée est vérifiée dans le scope avant d'être donnée à un plugin.
  3. Tout asset découvert est vérifié dans le scope : hors scope = enregistré
     pour information, mais JAMAIS réinjecté comme cible dans les vagues suivantes.
"""
from __future__ import annotations

import ipaddress
import logging
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field

from core.event_bus import event_types as ev
from core.event_bus.bus import EventBus
from core.orchestrator.dependency_resolver import resolve_waves
from core.plugin_manager.registry import PluginRegistry
from core.policy_engine.engine import PolicyEngine
from core.policy_engine.network_policy import RateLimiter
from sdk.plugin_context import PluginContext
from sdk.plugin_manifest import PluginManifest
from sdk.result_schema import Asset, PluginResult
from storage.database import Database
from core.plugin_manager.process_runner import ProcessPluginRunner
from intelligence.graph.asset_graph import AssetGraph

log = logging.getLogger("ares.orchestrator")


def seed_asset(value: str) -> Asset:
    """Classe une cible de départ : url, ip ou domaine."""
    text = value.strip()
    if "://" in text:
        return Asset("url", text, source="seed")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return Asset("domain", text, source="seed")
    return Asset("ip", text, source="seed")


@dataclass
class TaskReport:
    plugin: str
    status: str  # finished | failed | denied | skipped | timeout
    inputs: int = 0
    new_assets: int = 0
    error: str | None = None
    duration: float = 0.0


@dataclass
class RunSummary:
    run_id: int
    project: str
    tasks: list[TaskReport] = field(default_factory=list)
    new_assets: int = 0
    out_of_scope: int = 0
    findings: int = 0
    denied_seeds: list[str] = field(default_factory=list)


class Orchestrator:
    def __init__(
        self,
        registry: PluginRegistry,
        policy: PolicyEngine,
        bus: EventBus,
        db: Database,
        plugin_configs: dict[str, dict] | None = None,
        max_workers: int = 4,
    ):
        self.registry = registry
        self.policy = policy
        self.bus = bus
        self.db = db
        self.plugin_configs = plugin_configs or {}
        self.max_workers = max_workers
        self.limiter = RateLimiter(policy.policy.max_rps)
        self.process_runner = ProcessPluginRunner(max_rps=policy.policy.max_rps)
        self.graph = AssetGraph(db.path)

    def run(self, project: str, seeds: list[str], plugin_names: list[str]) -> RunSummary:
        manifests = [self.registry.manifest(name) for name in plugin_names]
        waves = resolve_waves(manifests)  # lève DependencyError avant toute action
        by_name = {m.name: m for m in manifests}

        self.db.ensure_project(project)
        run_id = self.db.start_run(project, self.policy.policy.name)
        summary = RunSummary(run_id=run_id, project=project)
        self.bus.emit(ev.RUN_STARTED, project, run_id=run_id, waves=waves)

        pool = self._load_seeds(project, seeds, summary)
        seen_out_of_scope: set[tuple[str, str]] = set()

        try:
            for wave in waves:
                self._run_wave(project, run_id, wave, by_name, pool, summary, seen_out_of_scope)
            self.db.finish_run(run_id, "finished")
        except Exception:
            self.db.finish_run(run_id, "failed")
            raise
        self.bus.emit(ev.RUN_FINISHED, project, run_id=run_id, new_assets=summary.new_assets)
        return summary

    # -- étapes ----------------------------------------------------------------
    def _load_seeds(self, project: str, seeds: list[str], summary: RunSummary) -> dict:
        pool: dict[tuple[str, str], Asset] = {}
        for raw in seeds:
            try:
                asset = seed_asset(raw)
            except ValueError as exc:
                summary.denied_seeds.append(f"{raw} ({exc})")
                continue
            decision = self.policy.authorize_target(asset.value, "seed")
            self.db.upsert_asset(project, asset.kind, asset.value, decision.allowed, "seed")
            if decision.allowed:
                pool[asset.key] = asset
            else:
                summary.denied_seeds.append(f"{raw} ({decision.reason})")
        return pool

    def _run_wave(self, project, run_id, wave, by_name, pool, summary, seen_oos) -> None:
        jobs: list[tuple[str, PluginManifest, list[Asset]]] = []
        for name in wave:
            manifest = by_name[name]
            decision = self.policy.authorize_plugin(manifest)
            if not decision.allowed:
                self._record(summary, run_id, project, TaskReport(name, "denied", error=decision.reason),
                             ev.TASK_DENIED)
                continue
            candidates = [a for a in pool.values() if not manifest.consumes or a.kind in manifest.consumes]
            inputs = [a for a in candidates if self.policy.authorize_target(a.value, name).allowed]
            if not inputs:
                self._record(summary, run_id, project, TaskReport(name, "skipped", error="aucune cible"),
                             ev.TASK_SKIPPED)
                continue
            jobs.append((name, manifest, inputs))
        if not jobs:
            return

        # Execute each plugin in a killable child process. A timeout terminates
        # the process instead of leaving a background thread running.
        for name, manifest, inputs in jobs:
            self.bus.emit(ev.TASK_STARTED, project, plugin=name, inputs=len(inputs))
            report = TaskReport(name, "finished", inputs=len(inputs))
            t0 = time.monotonic()
            try:
                plugin_cls = self.registry.get(name)
                plugin_config = self.plugin_configs.get(name, {})
                # Test/custom injected plugins and callable test adapters intentionally
                # stay inline so their in-process mocks retain their semantics. Discovered
                # filesystem plugins use killable child processes by default.
                if plugin_cls.__module__.startswith("ares_plugin_") and not any(callable(v) for v in plugin_config.values()):
                    result = self.process_runner.run(
                        plugin_cls, plugin_config, project, self.policy.scope, inputs, manifest.timeout
                    )
                else:
                    # Inline adapters are primarily used by tests and embedding apps;
                    # keep their callback semantics while enforcing caller wait timeout.
                    inline_pool = ThreadPoolExecutor(max_workers=1)
                    future = inline_pool.submit(self._execute, project, name, inputs)
                    try:
                        result = future.result(timeout=manifest.timeout)
                    except FutureTimeout:
                        future.cancel()
                        inline_pool.shutdown(wait=False, cancel_futures=True)
                        raise TimeoutError(f"inline adapter exceeded {manifest.timeout}s (thread cannot be killed)")
                    else:
                        inline_pool.shutdown(wait=True)
            except TimeoutError as exc:
                report.status, report.error = "timeout", str(exc)
                self._record(summary, run_id, project, report, ev.TASK_FAILED)
                continue
            except Exception as exc:
                report.status, report.error = "failed", f"{type(exc).__name__}: {exc}"
                log.exception("plugin %s en échec", name)
                self._record(summary, run_id, project, report, ev.TASK_FAILED)
                continue
            report.duration = time.monotonic() - t0
            report.new_assets = self._ingest(project, run_id, name, result, pool, summary, seen_oos)
            if result.errors:
                report.error = "; ".join(result.errors)
            self._record(summary, run_id, project, report, ev.TASK_FINISHED)

    def close(self) -> None:
        self.graph.close()

    def _execute(self, project: str, name: str, inputs: list[Asset]) -> PluginResult:
        plugin = self.registry.get(name)(self.plugin_configs.get(name, {}))
        ctx = PluginContext(
            project=project,
            scope=self.policy.scope,
            logger=logging.getLogger(f"ares.plugin.{name}"),
            throttle=self.limiter.wait,
            emit=lambda event_type, **payload: self.bus.emit(event_type, project, plugin=name, **payload),
            config=self.plugin_configs.get(name, {}),
        )
        return plugin.run(ctx, inputs)

    def _ingest(self, project, run_id, plugin, result, pool, summary, seen_oos) -> int:
        new_count = 0
        for asset in result.assets:
            in_scope = self.policy.scope.is_in_scope(asset.value)
            is_new = self.db.upsert_asset(
                project, asset.kind, asset.value, in_scope, asset.source or plugin, asset.metadata
            )
            self.graph.add_node(asset.kind, asset.value, {"source": asset.source or plugin}, project=project)
            parent = asset.metadata.get("parent")
            if parent:
                self.graph.add_edge("domain", str(parent), asset.kind, asset.value,
                                    "certificate_transparency_observation", {"plugin": plugin}, project=project)
            for source_domain in asset.metadata.get("resolved_from", []):
                self.graph.add_edge("domain", str(source_domain), asset.kind, asset.value,
                                    "resolves_to", {"plugin": plugin}, project=project)
            if in_scope:
                if asset.key not in pool:
                    pool[asset.key] = asset
                    self.bus.emit(ev.ASSET_DISCOVERED, project, plugin=plugin,
                                  kind=asset.kind, value=asset.value, new=is_new)
                if is_new:
                    new_count += 1
                    summary.new_assets += 1
            elif asset.key not in seen_oos:
                seen_oos.add(asset.key)
                summary.out_of_scope += 1
                self.bus.emit(ev.ASSET_OUT_OF_SCOPE, project, plugin=plugin,
                              kind=asset.kind, value=asset.value)
        for finding in result.findings:
            self.db.add_finding(project, run_id, plugin, finding.title, finding.severity,
                                finding.asset_kind, finding.asset_value, finding.evidence)
            summary.findings += 1
            self.bus.emit(ev.FINDING_CREATED, project, plugin=plugin, title=finding.title,
                          severity=finding.severity)
        return new_count

    def _record(self, summary, run_id, project, report: TaskReport, event_type: str) -> None:
        summary.tasks.append(report)
        self.db.record_task(run_id, report.plugin, report.status, report.inputs,
                            report.new_assets, report.error, report.duration)
        self.bus.emit(event_type, project, plugin=report.plugin, status=report.status,
                      error=report.error)
