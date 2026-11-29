"""board_pg — durable Postgres persistence for campaigns/reports (BUILD-PLAN §3.2, §4).

Vercel-compatible: Vercel/Neon Postgres is reachable from serverless functions, so
this runs on Vercel when DATABASE_URL is set. It is OPT-IN and fail-soft: with no
DATABASE_URL (or no driver installed) persistence is skipped and the campaign still
returns its report — never a hard dependency, never silent unwired code.

Driver (`psycopg[binary]`) is imported lazily; add it to requirements.txt to enable.
The worker tier uses the same module for campaign history.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional

_DDL = """
CREATE TABLE IF NOT EXISTS reports (
    run_id       TEXT PRIMARY KEY,
    target       TEXT NOT NULL,
    operator     TEXT,
    generated_at TIMESTAMPTZ DEFAULT now(),
    verified     INT NOT NULL DEFAULT 0,
    report       JSONB NOT NULL
);
"""


def enabled() -> bool:
    return bool(os.environ.get("DATABASE_URL"))


def _connect():
    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        return None
    try:
        import psycopg  # type: ignore
    except Exception:
        return None
    try:
        return psycopg.connect(dsn, connect_timeout=5)
    except Exception:
        return None


def persist_report(rep: Dict[str, Any]) -> Optional[str]:
    """Store a finished report. Returns the run_id on success, None if skipped."""
    conn = _connect()
    if conn is None:
        return None
    dc = rep.get("document_control", {})
    run_id = str(dc.get("run_id", ""))
    try:
        with conn, conn.cursor() as cur:
            cur.execute(_DDL)
            cur.execute(
                "INSERT INTO reports (run_id, target, operator, verified, report) "
                "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (run_id) DO UPDATE "
                "SET report = EXCLUDED.report, verified = EXCLUDED.verified",
                (run_id, dc.get("target", ""), dc.get("operator", ""),
                 len(rep.get("findings", [])), json.dumps(rep)))
        return run_id
    except Exception:
        return None
    finally:
        try:
            conn.close()
        except Exception:
            pass
