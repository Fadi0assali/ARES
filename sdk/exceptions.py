"""Exceptions partagées par tout ARES."""


class AresError(Exception):
    """Base de toutes les erreurs ARES."""


class ScopeViolation(AresError):
    """Une cible est hors du périmètre autorisé."""


class PolicyDenied(AresError):
    """Une action est refusée par le moteur de politiques."""


class PluginError(AresError):
    """Erreur liée à un plugin (chargement, exécution)."""


class ManifestError(PluginError):
    """Manifeste de plugin invalide."""


class DependencyError(AresError):
    """Dépendances de plugins manquantes ou circulaires."""
