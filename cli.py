"""Interface en ligne de commande d'ARES.

    python cli.py plugins
    python cli.py scan --project demo --scope scope.txt
    python cli.py assets --project demo
    python cli.py export --project demo --out data/exports/demo.json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from core.engine.engine import ROOT, AresEngine
from core.plugin_manager.manager import PluginManager
from core.policy_engine.approval import StaticApprover
from reports.exporters.json_exporter import export_json
from reports.exporters.html_exporter import export_html
from ai.agents.orchestrator import ReconAgent
from ai.reasoning.evidence_reasoner import EvidenceReasoner
from intelligence.prioritization.scorer import rank_assets
from scope.manager import ScopeManager
from sdk.exceptions import AresError
from storage.database import Database

DEFAULT_DB = ROOT / "data" / "projects" / "ares.db"


def cmd_plugins(args) -> int:
    manager = PluginManager(ROOT / "plugins")
    registry = manager.load_all()
    for name in registry.names():
        m = registry.manifest(name)
        print(f"{name:<16} {m.mode:<8} {m.category:<10} {m.description}")
    for name, err in manager.errors.items():
        print(f"[ignoré] {name}: {err}", file=sys.stderr)
    return 0


def cmd_scan(args) -> int:
    scope = ScopeManager.from_file(args.scope)
    engine = AresEngine(
        scope,
        policy_name=args.policy,
        db_path=args.db,
        authorizations_path=args.authorizations,
        approver=StaticApprover(args.approve_active),
    )
    try:
        summary = engine.run(args.project, args.seed or None, workflow=args.workflow)
    finally:
        engine.close()
    for t in summary.tasks:
        extra = f" — {t.error}" if t.error else ""
        print(f"[{t.status:<8}] {t.plugin:<14} entrées={t.inputs} nouveaux={t.new_assets}{extra}")
    print(f"\nnouveaux assets : {summary.new_assets} | hors scope ignorés : "
          f"{summary.out_of_scope} | findings : {summary.findings}")
    for denied in summary.denied_seeds:
        print(f"[seed refusée] {denied}", file=sys.stderr)
    return 0


def cmd_assets(args) -> int:
    db = Database(args.db)
    rows = db.list_assets(args.project, kind=args.kind, in_scope=None if args.all else True)
    ranked = rank_assets(rows)
    for a in ranked:
        flag = "" if a["in_scope"] else "  [hors scope]"
        print(f"{a['kind']:<7} {a['value']}  priority={a['priority']:<6} score={a['score']:>3}  ({', '.join(a['sources'])}){flag}")
    print(f"\n{len(rows)} asset(s) — score indicatif, pas une preuve de vulnérabilité")
    return 0


def cmd_export(args) -> int:
    path = export_json(Database(args.db), args.project, args.out)
    print(f"export écrit : {path}")
    return 0


def cmd_export_html(args) -> int:
    path = export_html(Database(args.db), args.project, args.out)
    print(f"rapport HTML écrit : {path}")
    return 0


def cmd_plan(args) -> int:
    db = Database(args.db)
    try:
        manager = PluginManager(ROOT / "plugins")
        registry = manager.load_all()
        assets = db.list_assets(args.project, in_scope=True)
        plugins = [{"name": n, "mode": registry.manifest(n).mode} for n in registry.names()]
        actions = ReconAgent().propose(assets, plugins)
        for item in ReconAgent.serialize(actions):
            print(f"[{item['mode']}] {item['action']} {item['target']} — {item['rationale']} [approval required]")
        print(f"\n{len(actions)} proposition(s). Aucune action n'a été exécutée.")
    finally:
        db.close()
    return 0


def cmd_analyze(args) -> int:
    db = Database(args.db)
    try:
        client = None
        if args.ollama:
            from ai.runtime import OllamaClient
            client = OllamaClient(model=args.model)
        report = EvidenceReasoner(client).summarize(
            db.list_assets(args.project), db.list_findings(args.project)
        )
        import json
        print(json.dumps(report, indent=2, ensure_ascii=False))
    finally:
        db.close()
    return 0


def cmd_api(args) -> int:
    try:
        import uvicorn
        from api.app import create_app
    except ImportError as exc:
        raise AresError("API optionnelle absente : installez `pip install -e '.[api]'`") from exc
    uvicorn.run(create_app(args.db), host="127.0.0.1", port=args.port, log_level="info")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ares")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("plugins", help="liste les plugins").set_defaults(func=cmd_plugins)

    scan = sub.add_parser("scan", help="lance un workflow")
    scan.add_argument("--project", required=True)
    scan.add_argument("--scope", required=True, type=Path, help="fichier de règles de scope")
    scan.add_argument("--seed", action="append", help="cible de départ (répétable)")
    scan.add_argument("--policy", default="passive_only")
    scan.add_argument("--workflow", default="passive_recon")
    scan.add_argument("--db", type=Path, default=DEFAULT_DB)
    scan.add_argument("--authorizations", type=Path, help="registre JSON des autorisations")
    scan.add_argument("--approve-active", action="store_true",
                      help="approuve d'avance les plugins actifs (nécessite aussi une autorisation valide)")
    scan.set_defaults(func=cmd_scan)

    assets = sub.add_parser("assets", help="liste les assets d'un projet")
    assets.add_argument("--project", required=True)
    assets.add_argument("--kind", choices=["domain", "ip", "url"])
    assets.add_argument("--all", action="store_true", help="inclut les assets hors scope")
    assets.add_argument("--db", type=Path, default=DEFAULT_DB)
    assets.set_defaults(func=cmd_assets)

    export = sub.add_parser("export", help="export JSON d'un projet")
    export.add_argument("--project", required=True)
    export.add_argument("--out", required=True, type=Path)
    export.add_argument("--db", type=Path, default=DEFAULT_DB)
    export.set_defaults(func=cmd_export)

    html_export = sub.add_parser("export-html", help="export HTML du projet")
    html_export.add_argument("--project", required=True)
    html_export.add_argument("--out", required=True, type=Path)
    html_export.add_argument("--db", type=Path, default=DEFAULT_DB)
    html_export.set_defaults(func=cmd_export_html)

    plan = sub.add_parser("plan", help="propose les prochaines tâches passives sans les exécuter")
    plan.add_argument("--project", required=True)
    plan.add_argument("--db", type=Path, default=DEFAULT_DB)
    plan.set_defaults(func=cmd_plan)

    analyze = sub.add_parser("analyze", help="résume les observations, avec IA locale optionnelle")
    analyze.add_argument("--project", required=True)
    analyze.add_argument("--db", type=Path, default=DEFAULT_DB)
    analyze.add_argument("--ollama", action="store_true", help="utilise Ollama local sur loopback")
    analyze.add_argument("--model", default="qwen2.5:7b")
    analyze.set_defaults(func=cmd_analyze)

    api = sub.add_parser("api", help="démarre l'API locale en lecture seule")
    api.add_argument("--db", type=Path, default=DEFAULT_DB)
    api.add_argument("--port", type=int, default=8765)
    api.set_defaults(func=cmd_api)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (AresError, ValueError, FileNotFoundError) as exc:
        print(f"erreur : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
