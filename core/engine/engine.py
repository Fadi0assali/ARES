"""Point d'entrée de haut niveau : assemble scope, politique, plugins, stockage."""
from __future__ import annotations

from pathlib import Path

from core.event_bus.bus import EventBus
from core.orchestrator.orchestrator import Orchestrator, RunSummary
from core.plugin_manager.manager import PluginManager
from core.policy_engine.approval import Approver
from core.policy_engine.engine import PolicyEngine
from core.policy_engine.network_policy import Policy
from core.workflow.engine import load_workflow
from scope.authorization_store import AuthorizationStore
from scope.manager import ScopeManager
from sdk.exceptions import AresError
from security.audit_log import AuditLog
from storage.database import Database

ROOT = Path(__file__).resolve().parents[2]


class AresEngine:
    def __init__(
        self,
        scope: ScopeManager,
        policy_name: str = "passive_only",
        root: Path = ROOT,
        db_path: str | Path | None = None,
        audit_path: str | Path | None = None,
        authorizations_path: str | Path | None = None,
        approver: Approver | None = None,
        plugin_configs: dict[str, dict] | None = None,
    ):
        self.root = Path(root)
        policy_file = self.root / "config" / "policies" / f"{policy_name}.yaml"
        if not policy_file.exists():
            raise AresError(f"politique introuvable : {policy_name}")
        self.scope = scope
        self.bus = EventBus()
        self.db = Database(db_path or self.root / "data" / "projects" / "ares.db")
        self.audit = AuditLog(audit_path or self.root / "data" / "logs" / "audit.jsonl")
        self.plugins = PluginManager(self.root / "plugins")
        self.registry = self.plugins.load_all()
        authorizations = AuthorizationStore(authorizations_path) if authorizations_path else None
        self.policy = PolicyEngine(
            Policy.from_file(policy_file), scope, authorizations, approver, self.audit
        )
        self.orchestrator = Orchestrator(
            self.registry, self.policy, self.bus, self.db, plugin_configs
        )

    def run(
        self,
        project: str,
        seeds: list[str] | None = None,
        workflow: str = "passive_recon",
        plugins: list[str] | None = None,
    ) -> RunSummary:
        names = plugins or list(load_workflow(workflow).plugins)
        targets = seeds if seeds else self.scope.seed_candidates()
        if not targets:
            raise AresError("aucune cible : fournir des seeds ou des règles domaine/IP dans le scope")
        self.audit.record("run.requested", project=project, seeds=targets, plugins=names,
                          policy=self.policy.policy.name)
        return self.orchestrator.run(project, targets, names)

    def close(self) -> None:
        self.orchestrator.close()
        self.db.close()
