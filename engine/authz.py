"""authz — authorization gate (BUILD-PLAN invariant I10).

A login credential is NOT authorization to attack. Before any campaign runs, the
operator must attest they own or are contracted to test the target. The gate is
fail-closed: no attestation -> no run. On a server (Vercel) there is no interactive
TTY, so the attestation is an explicit boolean the caller must set true, plus a
recorded receipt carried into the audit log.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import List

TERMS_VERSION = "2026-11-01"


class AuthorizationError(Exception):
    pass


@dataclass
class Authorization:
    target: str
    authorized: bool
    operator: str = "unknown"
    terms_version: str = TERMS_VERSION
    accepted_at: float = field(default_factory=time.time)

    @property
    def receipt_id(self) -> str:
        raw = f"{self.target}|{self.operator}|{self.terms_version}|{int(self.accepted_at)}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def enforce(self, scoped_hosts: List[str]) -> None:
        if not self.authorized:
            raise AuthorizationError(
                "authorization not granted — a login does not authorize testing; "
                "the operator must attest ownership/contract for the target"
            )
        if not scoped_hosts:
            raise AuthorizationError("fail-closed: no in-scope host derived from target")
