"""Sthuthi Securities engine — portable, serverless-safe core.

Faithful to AI-Pentest-Swarm-BUILD-PLAN.md §1 invariants. The same package runs
behind a Vercel serverless function (bounded assessment) today and behind a
long-running worker (full swarm) later, without changing the public surface.

Exports are lazy (PEP 562) so that stdlib-only modules such as ``engine.netgate``
can be imported without pulling in httpx/anthropic — keeps the Phase 0 boundary
tests dependency-free and cold starts light.
"""
__version__ = "0.1.0"

__all__ = ["Intake", "run_campaign"]


def __getattr__(name):
    if name in ("Intake", "run_campaign"):
        from . import orchestrator
        return getattr(orchestrator, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
