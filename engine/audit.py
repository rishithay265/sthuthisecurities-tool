"""audit — hash-chained, append-only event log (BUILD-PLAN invariant I6).

Every record carries the SHA-256 of the previous record, so any deletion or edit
of an earlier line is detectable (tamper-evident — closes report finding S9). The
engine writes here directly; UIs are read-only observers and can never replace the
sink the way the reference TUI did (closes §5.5).

On Vercel the filesystem is ephemeral and read-only except /tmp, so the log is held
in memory for the request and returned with the result; a worker/DB sink implements
the same interface for durable storage.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List

GENESIS = "0" * 64


@dataclass
class AuditRecord:
    seq: int
    ts: float
    kind: str
    detail: Dict[str, Any]
    prev_hash: str
    this_hash: str = ""

    def compute_hash(self) -> str:
        payload = json.dumps(
            {"seq": self.seq, "ts": self.ts, "kind": self.kind,
             "detail": self.detail, "prev_hash": self.prev_hash},
            sort_keys=True, separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode()).hexdigest()


class AuditLog:
    def __init__(self) -> None:
        self._records: List[AuditRecord] = []

    def record(self, kind: str, **detail: Any) -> AuditRecord:
        prev = self._records[-1].this_hash if self._records else GENESIS
        rec = AuditRecord(
            seq=len(self._records), ts=time.time(), kind=kind,
            detail=_redact(detail), prev_hash=prev,
        )
        rec.this_hash = rec.compute_hash()
        self._records.append(rec)
        return rec

    def verify(self) -> bool:
        prev = GENESIS
        for rec in self._records:
            if rec.prev_hash != prev or rec.compute_hash() != rec.this_hash:
                return False
            prev = rec.this_hash
        return True

    def to_list(self) -> List[Dict[str, Any]]:
        return [rec.__dict__ for rec in self._records]


_SECRET_KEYS = {"password", "password2", "secret", "token", "authorization",
                "api_key", "cookie", "set-cookie"}


def _redact(detail: Dict[str, Any]) -> Dict[str, Any]:
    """Never let a secret into the audit trail (invariant I7)."""
    out: Dict[str, Any] = {}
    for k, v in detail.items():
        if k.lower() in _SECRET_KEYS:
            out[k] = "***redacted***"
        elif isinstance(v, dict):
            out[k] = _redact(v)
        else:
            out[k] = v
    return out
