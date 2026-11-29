"""orchestrator — the single engine entrypoint (BUILD-PLAN §3.3, invariant I3).

One path. Every input is consumed or rejected; no silent no-op flags. Takes the
tiny intake contract (URL + login + password [+ optional second identity]) and an
authorization attestation, runs the bounded serverless assessment, and returns the
professional report plus the tamper-evident audit trail.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import urlsplit

from . import agents, report
from .audit import AuditLog
from .authz import Authorization, AuthorizationError
from .coverage import Coverage, Reason
from .findings import Blackboard
from .httpclient import ScopedClient
from .llm import get_llm
from .netgate import Scope, ScopeViolation
from .swarm import run_swarm


@dataclass
class Intake:
    url: str
    login: str
    password: str
    login2: Optional[str] = None
    password2: Optional[str] = None
    authorized: bool = False
    operator: str = "unknown"


def _scope_for(url: str) -> Scope:
    host = urlsplit(url).hostname or ""
    return Scope(allowed_domains=[host], allowed_ports=[80, 443], follow_redirects=True)


async def run_campaign(intake: Intake) -> dict:
    import time
    started = time.time()
    audit = AuditLog()
    bb = Blackboard()

    base = intake.url if intake.url.startswith("http") else f"https://{intake.url}"
    scope = _scope_for(base)
    host = urlsplit(base).hostname or ""

    auth = Authorization(target=base, authorized=intake.authorized, operator=intake.operator)
    audit.record("intake", target=base, operator=intake.operator)

    try:
        auth.enforce([host] if host else [])
    except AuthorizationError as e:
        audit.record("authorization_denied", reason=str(e))
        return _early(base, auth, bb, audit, started, Reason.RECON_NEVER_RAN,
                      detail=str(e))

    audit.record("authorized", receipt=auth.receipt_id, scope_host=host)

    checks_run: List[str] = []
    endpoints_mapped = 0
    authenticated = False

    try:
        async with ScopedClient(scope) as client:
            victim = agents.Identity("primary", intake.login, intake.password)
            attacker = (agents.Identity("secondary", intake.login2, intake.password2)
                        if intake.login2 and intake.password2 else None)
            # Drive the stigmergic swarm scheduler — the real execution path.
            from .oracles import OOBCollaborator
            collaborator = OOBCollaborator()  # enabled only if STHUTHI_OOB_URL set
            sr = await run_swarm(client, base, victim, attacker, bb, audit,
                                 collaborator=collaborator)
            checks_run = sr.checks_run
            endpoints_mapped = sr.endpoints_mapped
            authenticated = sr.authenticated
    except ScopeViolation as e:
        audit.record("scope_violation", detail=str(e))
    except Exception as e:  # network/login failure must not crash the run
        audit.record("assessment_error", detail=type(e).__name__)

    verified = bb.verified()
    if endpoints_mapped == 0 and not authenticated and not verified:
        reason = Reason.RECON_NEVER_RAN
    elif verified:
        reason = Reason.FINDINGS_PRESENT
    else:
        reason = Reason.RECON_RAN_NO_FINDINGS

    confidence = "high" if verified else ("medium" if endpoints_mapped else "low")
    coverage = Coverage(reason=reason, endpoints_mapped=endpoints_mapped,
                        authenticated=authenticated, checks_run=checks_run,
                        confidence=confidence)
    audit.record("campaign_complete", verified_findings=len(verified), reason=reason.value)

    rep = report.build(bb, auth, coverage, base, started=started,
                       audit_valid=audit.verify(), llm=get_llm())
    rep["audit_trail"] = audit.to_list()
    try:
        from . import report_html
        rep["report_html"] = report_html.render(rep)
    except Exception:
        pass
    try:
        from . import store
        if store.backend() != "none":
            stored = store.persist_report(rep)
            audit.record("report_persisted", backend=store.backend(),
                         run_id=stored or "skipped")
            rep["audit_trail"] = audit.to_list()
    except Exception:
        pass
    return rep


def _early(base, auth, bb, audit, started, reason: Reason, detail: str) -> dict:
    coverage = Coverage(reason=reason, endpoints_mapped=0, authenticated=False,
                        checks_run=[], confidence="low")
    rep = report.build(bb, auth, coverage, base, started=started,
                       audit_valid=audit.verify(), llm=None)
    rep["error"] = detail
    rep["audit_trail"] = audit.to_list()
    return rep
