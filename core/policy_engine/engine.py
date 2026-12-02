"""Moteur de politiques : décide si un plugin et une cible peuvent être traités.

Deux niveaux :
  - authorize_plugin : mode autorisé par la politique ? (actif) autorisation
    écrite valide ? approbation humaine ?
  - authorize_target : la cible est-elle dans le scope ?
Chaque décision négative est écrite dans le journal d'audit.
"""
from __future__ import annotations

from dataclasses import dataclass

from core.policy_engine.approval import Approver, DenyApprover
from core.policy_engine.authorization import AuthorizationPolicy
from core.policy_engine.network_policy import Policy
from core.policy_engine.scope_policy import ScopePolicy
from scope.authorization_store import AuthorizationStore
from scope.manager import ScopeManager
from sdk.plugin_manifest import PluginManifest
from security.audit_log import AuditLog


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    stage: str  # "mode" | "authorization" | "approval" | "scope" | "ok"

    def __bool__(self) -> bool:
        return self.allowed


class PolicyEngine:
    def __init__(
        self,
        policy: Policy,
        scope: ScopeManager,
        authorizations: AuthorizationStore | None = None,
        approver: Approver | None = None,
        audit: AuditLog | None = None,
    ):
        self.policy = policy
        self.scope = scope
        self.scope_policy = ScopePolicy(scope)
        self.authorization = AuthorizationPolicy(authorizations)
        self.approver = approver or DenyApprover()
        self.audit = audit
        self._approved: dict[str, bool] = {}
        self._active_plugins: set[str] = set()

    def authorize_plugin(self, manifest: PluginManifest) -> Decision:
        decision = self._evaluate_plugin(manifest)
        self._log("plugin.authorize", plugin=manifest.name, mode=manifest.mode,
                  allowed=decision.allowed, stage=decision.stage, reason=decision.reason)
        return decision

    def _evaluate_plugin(self, manifest: PluginManifest) -> Decision:
        if manifest.mode not in self.policy.allowed_modes:
            return Decision(
                False,
                f"mode {manifest.mode!r} non autorisé par la politique {self.policy.name!r}",
                "mode",
            )
        if manifest.mode == "active":
            if self.policy.require_authorization_for_active:
                ok, why = self.authorization.check()
                if not ok:
                    return Decision(False, why, "authorization")
            if self.policy.require_approval_for_active:
                if manifest.name not in self._approved:
                    self._approved[manifest.name] = self.approver.approve(manifest)
                if not self._approved[manifest.name]:
                    return Decision(False, "approbation humaine refusée ou absente", "approval")
        if manifest.mode == "active":
            self._active_plugins.add(manifest.name)
        return Decision(True, "autorisé", "ok")

    def authorize_target(self, target: str, plugin: str = "") -> Decision:
        if plugin in self._active_plugins and self.policy.require_authorization_for_active:
            authorized, reason = self.authorization.check(target=target)
            if not authorized:
                self._log("target.authorization_denied", plugin=plugin, target=target, reason=reason)
                return Decision(False, reason, "authorization")
        scope_decision = self.scope_policy.check(target)
        if not scope_decision.allowed:
            self._log("target.denied", plugin=plugin, target=target, reason=scope_decision.reason)
            return Decision(False, scope_decision.reason, "scope")
        return Decision(True, scope_decision.reason, "ok")

    def _log(self, event: str, **data) -> None:
        if self.audit:
            self.audit.record(event, **data)
