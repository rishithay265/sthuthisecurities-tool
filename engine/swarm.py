"""swarm — wires the real agents onto the stigmergic Scheduler (BUILD-PLAN §3.3).

This IS the execution path the orchestrator uses: a recon agent reacts to the
seed event, logs in and maps the app, then emits a "mapped" event; control,
injection, cors, and access-control agents all trigger on "mapped" and run
concurrently, writing verified findings to the shared blackboard. Coordination
is emergent (event-driven), not a hard-coded sequence — the swarm model, actually
used rather than sitting in dead code.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List

from . import agents
from .audit import AuditLog
from .findings import Blackboard
from .httpclient import ScopedClient
from .scheduler import Budget, Event, Scheduler, SimpleAgent


@dataclass
class SwarmResult:
    endpoints_mapped: int = 0
    authenticated: bool = False
    checks_run: List[str] = field(default_factory=list)


async def run_swarm(client: ScopedClient, base: str, victim: agents.Identity,
                    attacker: agents.Identity | None, bb: Blackboard,
                    audit: AuditLog) -> SwarmResult:
    result = SwarmResult()
    state = {"endpoints": [], "exchanges": []}
    sched: Scheduler = None  # set below; agents close over it via _submit

    def _submit(e: Event) -> None:
        sched.submit(e)

    async def recon(e: Event) -> None:
        login_ex = await agents.establish_session(client, base, victim)
        result.authenticated = victim.authenticated
        audit.record("session_established", identity="primary",
                     authenticated=victim.authenticated, status=login_ex.status)
        result.checks_run.append("authenticated-login")
        if attacker:
            await agents.establish_session(client, base, attacker)
            audit.record("session_established", identity="secondary",
                         authenticated=attacker.authenticated)
        endpoints, exchanges = await agents.map_app(client, base, victim)
        state["endpoints"] = endpoints
        state["exchanges"] = [login_ex] + exchanges
        result.endpoints_mapped = len(endpoints)
        result.checks_run.append("authenticated-mapping")
        audit.record("mapping_complete", endpoints=len(endpoints))
        _submit(Event("mapped"))

    async def controls(e: Event) -> None:
        agents.run_control_checks(bb, state["exchanges"])
        agents.run_passive_findings(bb, state["exchanges"])
        await agents.run_open_redirect(client, bb, state["endpoints"], victim)
        result.checks_run += ["security-headers", "cookie-hardening",
                              "error-disclosure", "version-disclosure",
                              "directory-listing", "open-redirect"]
        audit.record("control_checks_complete", findings=len(bb.all()))

    async def injection(e: Event) -> None:
        await agents.run_injection_reflection(client, bb, state["endpoints"], victim)
        await agents.run_cors_check(client, bb, base, victim)
        result.checks_run += ["reflected-xss", "error-based-sqli", "cors"]
        audit.record("injection_checks_complete")

    async def access(e: Event) -> None:
        if attacker:
            await agents.run_access_control(client, bb, victim, attacker, state["endpoints"])
            result.checks_run.append("differential-access-control")
            audit.record("access_control_complete")
        # No explicit completion: the scheduler completes on quiescence once the
        # controls/injection/access agents all finish — so none is cancelled early.

    swarm_agents = [
        SimpleAgent("recon", lambda e: e.type == "target_registered", recon),
        SimpleAgent("controls", lambda e: e.type == "mapped", controls),
        SimpleAgent("injection", lambda e: e.type == "mapped", injection),
        SimpleAgent("access", lambda e: e.type == "mapped", access),
    ]
    sched = Scheduler(swarm_agents, budget=Budget(max_wall_sec=55.0),
                      idle_timeout=2.0,
                      rate_limits={"injection": 20.0, "controls": 20.0})
    sched.submit(Event("target_registered"))
    await sched.run()
    return result
