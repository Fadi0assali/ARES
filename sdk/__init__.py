"""SDK de développement de plugins ARES."""
from sdk.base_plugin import BasePlugin
from sdk.decorators import scope_guarded
from sdk.exceptions import (
    AresError, DependencyError, ManifestError, PluginError, PolicyDenied, ScopeViolation,
)
from sdk.plugin_context import PluginContext
from sdk.plugin_manifest import PluginManifest
from sdk.result_schema import Asset, Finding, PluginResult

__all__ = [
    "BasePlugin", "PluginContext", "PluginManifest", "PluginResult", "Asset", "Finding",
    "scope_guarded", "AresError", "DependencyError", "ManifestError", "PluginError",
    "PolicyDenied", "ScopeViolation",
]
