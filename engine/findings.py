"""findings — the typed finding/candidate model and a lightweight in-memory
blackboard with pheromone decay (BUILD-PLAN §3.2). Serverless-safe: no external
store. The full Postgres-backed board implements the same Board interface for a
worker deployment.
"""
from __future__ import annotations

import math
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


class Verdict(str, Enum):
    VERIFIED = "VERIFIED"          # externally proven (oracle / tool ground truth)
    INCONCLUSIVE = "INCONCLUSIVE"  # suspected, not proven -> quarantined, not reported as a vuln
    DISPROVEN = "DISPROVEN"


@dataclass
class Evidence:
    """One piece of proof, referenced by the report with a stable id."""
    id: str
    kind: str                       # "exchange" | "oracle-proof" | "poc-receipt" | "note"
    summary: str
    data: Dict[str, Any] = field(default_factory=dict)
    provenance: str = "untrusted"


@dataclass
class Finding:
    id: str
    title: str
    severity: Severity
    verdict: Verdict
    cwe: Optional[str]
    owasp: Optional[str]
    wstg: Optional[str]
    affected: str
    summary: str
    impact: str
    remediation: str
    cvss_score: float
    cvss_vector: str
    evidence: List[Evidence] = field(default_factory=list)
    pheromone_base: float = 0.5
    half_life_sec: float = 600.0
    created_at: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        # Clamp pheromone to [0,1] — the one gate the reference actually wired.
        self.pheromone_base = max(0.0, min(1.0, self.pheromone_base))

    def pheromone(self) -> float:
        age = time.time() - self.created_at
        if self.half_life_sec <= 0:
            return self.pheromone_base
        return self.pheromone_base * math.pow(0.5, age / self.half_life_sec)


class Blackboard:
    """Minimal in-memory board. Writers append; agents read. Pheromone-decayed."""

    def __init__(self) -> None:
        self.campaign_id = str(uuid.uuid4())
        self._findings: List[Finding] = []
        self.endpoints: List[str] = []
        self.notes: List[str] = []

    def write(self, f: Finding) -> str:
        self._findings.append(f)
        return f.id

    def all(self) -> List[Finding]:
        return list(self._findings)

    def verified(self) -> List[Finding]:
        return [f for f in self._findings if f.verdict == Verdict.VERIFIED]

    def quarantined(self) -> List[Finding]:
        return [f for f in self._findings if f.verdict == Verdict.INCONCLUSIVE]


def new_id(prefix: str = "PTS") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"
