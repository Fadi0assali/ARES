"""Read-only local API. Intentionally binds to loopback; no scan/exec endpoint."""
from __future__ import annotations
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from storage.database import Database
from intelligence.graph.asset_graph import AssetGraph
from intelligence.prioritization.scorer import rank_assets
from reports.exporters.json_exporter import build_report


def create_app(db_path: str | Path = 'data/projects/ares.db'):
    app=FastAPI(title='ARES Local API',version='1.0.0',description='Read-only local project intelligence API')
    def db(): return Database(db_path)
    @app.get('/health')
    def health(): return {'status':'ok','service':'ARES'}
    @app.get('/projects/{project}/assets')
    def assets(project: str):
        d=db()
        try: return rank_assets(d.list_assets(project))
        finally: d.close()
    @app.get('/projects/{project}/findings')
    def findings(project: str):
        d=db()
        try: return d.list_findings(project)
        finally: d.close()
    @app.get('/projects/{project}/report')
    def report(project: str):
        d=db()
        try: return build_report(d,project)
        finally: d.close()
    @app.get('/projects/{project}/graph')
    def graph(project: str):
        g=AssetGraph(db_path)
        try: return g.export(project)
        finally: g.close()
    dashboard = Path(__file__).resolve().parents[1] / 'dashboard' / 'public'
    if dashboard.exists():
        app.mount('/', StaticFiles(directory=str(dashboard), html=True), name='dashboard')
    return app
