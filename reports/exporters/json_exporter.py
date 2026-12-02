"""Export JSON complet d'un projet."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from storage.database import Database


def build_report(db: Database, project: str) -> dict[str, Any]:
    assets = db.list_assets(project)
    return {
        "project": project,
        "generated_at": time.time(),
        "summary": {
            "assets_in_scope": sum(1 for a in assets if a["in_scope"]),
            "assets_out_of_scope": sum(1 for a in assets if not a["in_scope"]),
            "findings": len(db.list_findings(project)),
        },
        "assets": assets,
        "findings": db.list_findings(project),
        "runs": db.list_runs(project),
    }


def export_json(db: Database, project: str, path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_report(db, project), indent=2, ensure_ascii=False),
                   encoding="utf-8")
    return out
