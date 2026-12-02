"""Chargement des workflows (listes de plugins) depuis des fichiers YAML."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from sdk.exceptions import AresError

TEMPLATES_DIR = Path(__file__).parent / "templates"


@dataclass(frozen=True)
class Workflow:
    name: str
    description: str
    plugins: tuple[str, ...]


def load_workflow(name_or_path: str | Path) -> Workflow:
    path = Path(name_or_path)
    if not path.suffix:
        path = TEMPLATES_DIR / f"{name_or_path}.yaml"
    if not path.exists():
        raise AresError(f"workflow introuvable : {name_or_path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    plugins = data.get("plugins")
    if not plugins or not isinstance(plugins, list):
        raise AresError(f"workflow {path.name} : liste `plugins` manquante")
    return Workflow(str(data.get("name", path.stem)), str(data.get("description", "")), tuple(plugins))
