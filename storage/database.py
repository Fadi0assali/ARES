"""Stockage SQLite (assets, findings, exécutions)."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    name TEXT PRIMARY KEY, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, policy TEXT,
    started_at REAL NOT NULL, finished_at REAL, status TEXT NOT NULL DEFAULT 'running'
);
CREATE TABLE IF NOT EXISTS assets (
    project TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
    in_scope INTEGER NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
    sources TEXT NOT NULL DEFAULT '[]', metadata TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (project, kind, value)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, run_id INTEGER,
    plugin TEXT, title TEXT NOT NULL, severity TEXT NOT NULL,
    asset_kind TEXT, asset_value TEXT, evidence TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS task_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER NOT NULL, plugin TEXT NOT NULL,
    status TEXT NOT NULL, inputs INTEGER NOT NULL DEFAULT 0,
    new_assets INTEGER NOT NULL DEFAULT 0, error TEXT, duration REAL
);
"""


class Database:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- projets et exécutions -------------------------------------------------
    def ensure_project(self, name: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO projects (name, created_at) VALUES (?, ?)",
                (name, time.time()),
            )
            self._conn.commit()

    def start_run(self, project: str, policy: str) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO runs (project, policy, started_at) VALUES (?, ?, ?)",
                (project, policy, time.time()),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def finish_run(self, run_id: int, status: str = "finished") -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET finished_at = ?, status = ? WHERE id = ?",
                (time.time(), status, run_id),
            )
            self._conn.commit()

    def record_task(self, run_id: int, plugin: str, status: str, inputs: int = 0,
                    new_assets: int = 0, error: str | None = None,
                    duration: float | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO task_runs (run_id, plugin, status, inputs, new_assets, error, duration)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, plugin, status, inputs, new_assets, error, duration),
            )
            self._conn.commit()

    # -- assets ---------------------------------------------------------------
    def upsert_asset(self, project: str, kind: str, value: str, in_scope: bool,
                     source: str, metadata: dict[str, Any] | None = None) -> bool:
        """Insère ou met à jour. Retourne True si l'asset est nouveau."""
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT sources, metadata FROM assets WHERE project=? AND kind=? AND value=?",
                (project, kind, value),
            ).fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO assets (project, kind, value, in_scope, first_seen, last_seen,"
                    " sources, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (project, kind, value, int(in_scope), now, now,
                     json.dumps([source] if source else []), json.dumps(metadata or {})),
                )
                self._conn.commit()
                return True
            sources = json.loads(row["sources"])
            if source and source not in sources:
                sources.append(source)
            merged = {**json.loads(row["metadata"]), **(metadata or {})}
            self._conn.execute(
                "UPDATE assets SET last_seen=?, in_scope=?, sources=?, metadata=?"
                " WHERE project=? AND kind=? AND value=?",
                (now, int(in_scope), json.dumps(sources), json.dumps(merged),
                 project, kind, value),
            )
            self._conn.commit()
            return False

    def list_assets(self, project: str, kind: str | None = None,
                    in_scope: bool | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM assets WHERE project = ?"
        params: list[Any] = [project]
        if kind:
            query += " AND kind = ?"
            params.append(kind)
        if in_scope is not None:
            query += " AND in_scope = ?"
            params.append(int(in_scope))
        query += " ORDER BY kind, value"
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [self._asset_row(r) for r in rows]

    @staticmethod
    def _asset_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["in_scope"] = bool(data["in_scope"])
        data["sources"] = json.loads(data["sources"])
        data["metadata"] = json.loads(data["metadata"])
        return data

    # -- findings -------------------------------------------------------------
    def add_finding(self, project: str, run_id: int, plugin: str, title: str, severity: str,
                    asset_kind: str, asset_value: str, evidence: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO findings (project, run_id, plugin, title, severity, asset_kind,"
                " asset_value, evidence, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (project, run_id, plugin, title, severity, asset_kind, asset_value,
                 json.dumps(evidence), time.time()),
            )
            self._conn.commit()

    def list_findings(self, project: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM findings WHERE project = ? ORDER BY id", (project,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["evidence"] = json.loads(d["evidence"])
            out.append(d)
        return out

    def list_runs(self, project: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM runs WHERE project = ? ORDER BY id", (project,)
            ).fetchall()
        return [dict(r) for r in rows]

    def list_tasks(self, run_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM task_runs WHERE run_id = ? ORDER BY id", (run_id,)
            ).fetchall()
        return [dict(r) for r in rows]
