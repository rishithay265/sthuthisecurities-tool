"""report — senior-pentester-grade deliverable builder (BUILD-PLAN §3.9).

Assembled deterministically from VERIFIED blackboard state. An LLM may draft the
executive narrative, but every factual claim (severity, CVSS, evidence, endpoint)
comes from structured data the engine owns — never from model free-text — so a
finding can never be hallucinated (invariants I4/I8). Produces a standards-aligned
JSON the UI renders as HTML/PDF.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List

from .authz import Authorization
from .coverage import Coverage, Reason
from .findings import Blackboard, Finding, Severity
from .llm import LLM

_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _finding_dict(f: Finding) -> Dict[str, Any]:
    return {
        "id": f.id, "title": f.title, "severity": f.severity.value,
        "verdict": f.verdict.value, "cwe": f.cwe, "owasp": f.owasp, "wstg": f.wstg,
        "affected": f.affected, "summary": f.summary, "impact": f.impact,
        "remediation": f.remediation, "cvss_score": f.cvss_score,
        "cvss_vector": f.cvss_vector,
        "evidence": [{"id": e.id, "kind": e.kind, "summary": e.summary, "data": e.data}
                     for e in f.evidence],
    }


def build(bb: Blackboard, auth: Authorization, coverage: Coverage,
          target: str, *, started: float, audit_valid: bool,
          llm: LLM | None = None) -> Dict[str, Any]:
    verified = sorted(bb.verified(), key=lambda f: (_SEV_ORDER[f.severity], -f.cvss_score))
    quarantined = bb.quarantined()

    counts = {s.value: 0 for s in Severity}
    for f in verified:
        counts[f.severity.value] += 1

    # Executive summary: LLM prose over verified facts only, else a deterministic one.
    exec_summary = _deterministic_exec(target, verified, counts, coverage)
    if llm and llm.enabled and verified:
        facts = "\n".join(f"- {f.severity.value}: {f.title} ({f.cwe}) at {f.affected}"
                          for f in verified)
        prose = llm.narrate(
            "Write a 4-6 sentence executive summary for a penetration-test report "
            "aimed at non-technical leadership, based ONLY on these verified findings:",
            facts, max_tokens=500)
        if prose:
            exec_summary = prose.strip()

    return {
        "schema": "sthuthi.report.v1",
        "document_control": {
            "product": "Sthuthi Securities",
            "version": "0.1",
            "target": target,
            "classification": "CONFIDENTIAL",
            "assessor": "Sthuthi Securities AI Swarm v0.1",
            "run_id": bb.campaign_id,
            "authorization_receipt": auth.receipt_id,
            "operator": auth.operator,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "duration_sec": round(time.time() - started, 1),
            "audit_chain_valid": audit_valid,
        },
        "executive_summary": exec_summary,
        "scope_and_authorization": {
            "in_scope": target,
            "authorization": "attested by operator" if auth.authorized else "NOT AUTHORIZED",
            "terms_version": auth.terms_version,
            "out_of_scope": "All assets other than the host above. Enforced fail-closed.",
            "limitations": ("Bounded serverless assessment: non-destructive checks, "
                            "bounded crawl, no external tools or sandboxed exploit "
                            "execution. Deep active testing runs on the worker tier."),
        },
        "methodology": {
            "phases": ["Authorization & scoping", "Authenticated mapping",
                       "Security-control assertion", "Access-control (differential)",
                       "Verification", "Reporting"],
            "standards": ["OWASP WSTG", "OWASP Top 10 2021", "OWASP API Top 10 2023",
                          "CWE", "CVSS v4.0/v3.1"],
            "verification_philosophy": ("Every reported finding is externally proven "
                                        "(oracle or direct response evidence), not "
                                        "model-asserted. Unproven suspicions are "
                                        "quarantined, not reported as vulnerabilities."),
            "checks_run": coverage.checks_run,
        },
        "severity_summary": counts,
        "coverage": {
            "reason": coverage.reason.value,
            "statement": coverage.statement(),
            "endpoints_mapped": coverage.endpoints_mapped,
            "authenticated": coverage.authenticated,
            "confidence": coverage.confidence,
        },
        "findings": [_finding_dict(f) for f in verified],
        "observations_needs_review": [
            {"id": f.id, "title": f.title, "note": "unproven — manual review recommended"}
            for f in quarantined
        ],
        "strategic_recommendations": _themes(verified),
    }


def _deterministic_exec(target: str, verified: List[Finding], counts, coverage: Coverage) -> str:
    if not verified:
        return (f"An authorized security assessment of {target} was performed. "
                + coverage.statement())
    top = verified[0]
    hi = counts[Severity.CRITICAL.value] + counts[Severity.HIGH.value]
    return (f"An authorized security assessment of {target} identified "
            f"{len(verified)} externally-verified finding(s), including {hi} of "
            f"high or critical severity. The most significant is \"{top.title}\" "
            f"({top.severity.value}, CVSS {top.cvss_score}). Each finding below is "
            f"proven against the live application and accompanied by evidence and "
            f"remediation. Prioritised remediation of the high-severity items is "
            f"recommended.")


def _themes(verified: List[Finding]) -> List[str]:
    themes = []
    if any(f.cwe == "CWE-639" for f in verified):
        themes.append("Implement consistent server-side object-level authorization across the API.")
    if any("header" in f.title.lower() for f in verified):
        themes.append("Adopt a baseline secure-response-header policy enforced at the edge/gateway.")
    if any(f.cwe == "CWE-614" for f in verified):
        themes.append("Harden all session cookies (Secure, HttpOnly, SameSite) centrally.")
    if not themes:
        themes.append("Maintain current controls and schedule deeper active testing on the worker tier.")
    return themes
