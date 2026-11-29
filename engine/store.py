"""store — durable report persistence, exercised against a real database.

Two backends behind one `persist_report(rep)` / `get_report(run_id)` / `list_reports()`
API (BUILD-PLAN §3.2, §4):

  - SQLite (stdlib, zero-config): used when STHUTHI_DB_PATH is set, or by the worker
    tier for local history. Fully exercised in tests — a real database.
  - Postgres (Vercel/Neon): used when DATABASE_URL is set (see board_pg). Prod-durable.

Serverless note: SQLite on Vercel lives on an ephemeral FS, so use Postgres for
durable multi-invocation history there. The store is fail-soft: if neither backend
is configured it is a no-op and the campaign still returns its report.
"""
from __future__ import annotations

import json
import os
import sqlite3
from typing import Any, Dict, List, Optional

_DDL = """
CREATE TABLE IF NOT EXISTS reports (
    run_id       TEXT PRIMARY KEY,
    target       TEXT NOT NULL,
    operator     TEXT,
    generated_at TEXT,
    verified     INTEGER NOT NULL DEFAULT 0,
    report       TEXT NOT NULL
);
"""


def _sqlite_path() -> Optional[str]:
    return os.environ.get("STHUTHI_DB_PATH")


def backend() -> str:
    if os.environ.get("DATABASE_URL"):
        return "postgres"
    if _sqlite_path():
        return "sqlite"
    return "none"


def persist_report(rep: Dict[str, Any]) -> Optional[str]:
    be = backend()
    if be == "postgres":
        from . import board_pg
        return board_pg.persist_report(rep)
    if be == "sqlite":
        return _sqlite_persist(rep, _sqlite_path())
    return None


def _conn(path: str) -> sqlite3.Connection:
    c = sqlite3.connect(path)
    c.execute(_DDL)
    return c


def _sqlite_persist(rep: Dict[str, Any], path: str) -> Optional[str]:
    dc = rep.get("document_control", {})
    run_id = str(dc.get("run_id", ""))
    try:
        with _conn(path) as c:
            c.execute(
                "INSERT INTO reports (run_id, target, operator, generated_at, verified, report) "
                "VALUES (?,?,?,?,?,?) ON CONFLICT(run_id) DO UPDATE SET "
                "report=excluded.report, verified=excluded.verified",
                (run_id, dc.get("target", ""), dc.get("operator", ""),
                 dc.get("generated_at", ""), len(rep.get("findings", [])),
                 json.dumps(rep)))
        return run_id
    except Exception:
        return None


def get_report(run_id: str) -> Optional[Dict[str, Any]]:
    path = _sqlite_path()
    if not path:
        return None
    try:
        with _conn(path) as c:
            row = c.execute("SELECT report FROM reports WHERE run_id=?", (run_id,)).fetchone()
            return json.loads(row[0]) if row else None
    except Exception:
        return None


def list_reports(limit: int = 50) -> List[Dict[str, Any]]:
    path = _sqlite_path()
    if not path:
        return []
    try:
        with _conn(path) as c:
            rows = c.execute(
                "SELECT run_id, target, operator, generated_at, verified "
                "FROM reports ORDER BY generated_at DESC LIMIT ?", (limit,)).fetchall()
            return [{"run_id": r[0], "target": r[1], "operator": r[2],
                     "generated_at": r[3], "verified": r[4]} for r in rows]
    except Exception:
        return []
