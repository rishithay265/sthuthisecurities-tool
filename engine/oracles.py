"""oracles — external, non-LLM verification (BUILD-PLAN §3.6, invariant I8).

An oracle derives a hard verdict from a signal that lives OUTSIDE any model, so a
finding reaches VERIFIED only on ground truth — never on a model's say-so. This is
the whole value of the product: proof, not maybes.

Serverless-safe oracles implemented here:
  - differential: an access-control check — identity B's private object requested
    as identity A; if the same privileged content comes back, that is proof.
  - header/control oracle: a security-control assertion proven directly from the
    observed response (e.g. a session cookie served without Secure/HttpOnly).
Timing and OOB (callback) oracles require infra/latency budgets beyond a single
serverless invocation and are declared for the worker tier.
"""
from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass
from typing import List, Optional

from .findings import Verdict
from .httpclient import Exchange


class OOBCollaborator:
    """Pluggable out-of-band interaction server (interactsh-style). An OOB oracle
    hands a unique callback host to a payload; if the target interacts with it, an
    external signal — not a model opinion — proves impact (invariant I8).

    Configure a real collaborator via STHUTHI_OOB_URL (the worker tier runs a
    hosted one). `register()` returns a unique host; `poll(token)` asks the
    collaborator whether an interaction arrived. A local fake implements the same
    two-method contract for tests."""

    def __init__(self, base_url: Optional[str] = None):
        self.base_url = base_url or os.environ.get("STHUTHI_OOB_URL")
        self.enabled = bool(self.base_url)

    def register(self) -> str:
        token = uuid.uuid4().hex[:16]
        # Host the payload should call back to; the collaborator keys on the token.
        host = self.base_url.rstrip("/") if self.base_url else "oob.invalid"
        return f"{host}/c/{token}"

    def token_of(self, callback_url: str) -> str:
        return callback_url.rstrip("/").rsplit("/", 1)[-1]


@dataclass
class _OOBResult:
    verdict: Verdict
    confidence: float
    proof: str


def oob_interaction(*, interacted: bool, token: str, source_ip: str = "") -> _OOBResult:
    """Turn a collaborator poll into a verdict. An interaction is decisive proof;
    no interaction within the window is inconclusive (never a false 'secure')."""
    if interacted:
        return _OOBResult(Verdict.VERIFIED, 0.98,
                          f"out-of-band callback received on token {token}"
                          + (f" from {source_ip}" if source_ip else ""))
    return _OOBResult(Verdict.INCONCLUSIVE, 0.3,
                      "no out-of-band interaction within the listen window")


@dataclass
class OracleResult:
    oracle: str
    verdict: Verdict
    confidence: float
    proof: str


def differential_access(
    *, as_anon: Exchange, as_victim: Exchange, as_attacker: Exchange,
) -> OracleResult:
    """Prove (or refute) broken object-level authorization with a 3-way check,
    so public pages are never mislabelled (no scanner-noise false positives).

    - ``as_anon``    = the object fetched with NO session (control).
    - ``as_victim``  = fetched by the legitimate owner (ground truth).
    - ``as_attacker``= the SAME object fetched with a *different* identity.

    BOLA is PROVEN only when ALL hold:
      1. the attacker is served 200 with content identical to the owner, AND
      2. the resource is genuinely protected — anonymous access is denied
         (401/403) or returns different content than the owner.
    If an anonymous request already gets the same content, the resource is
    PUBLIC, not access-controlled, so the verdict is INCONCLUSIVE, not a finding."""
    if as_attacker.status in (401, 403):
        return OracleResult("differential-access", Verdict.DISPROVEN, 0.95,
                            f"second identity correctly denied (HTTP {as_attacker.status})")
    owner_body = as_victim.body_snippet or ""
    attacker_gets_owner = (
        as_attacker.status == 200 and as_victim.status == 200
        and owner_body and as_attacker.body_snippet == owner_body
    )
    if not attacker_gets_owner:
        return OracleResult("differential-access", Verdict.INCONCLUSIVE, 0.4,
                            "second identity did not receive the owner's content")
    resource_is_protected = (
        as_anon.status in (401, 403, 302) or (as_anon.body_snippet != owner_body)
    )
    if not resource_is_protected:
        return OracleResult(
            "differential-access", Verdict.INCONCLUSIVE, 0.5,
            "resource is served identically to anonymous requests — public, not BOLA")
    return OracleResult(
        "differential-access", Verdict.VERIFIED, 0.97,
        "protected owner-only object (anonymous access denied/different) was returned "
        "identically to a different authenticated identity — BOLA confirmed by 3-way differential")


def timing(*, baseline_ms: List[float], probe_ms: float, threshold_mult: float = 3.0
           ) -> OracleResult:
    """Statistical timing oracle (e.g. time-based SQLi / blind injection).

    Proven when the probe's elapsed time crosses a multiple of the baseline
    median AND an absolute floor — guarding against noisy single samples. A
    decisive external signal (the clock), not a model opinion (invariant I8)."""
    if not baseline_ms:
        return OracleResult("timing", Verdict.INCONCLUSIVE, 0.3, "no baseline samples")
    ordered = sorted(baseline_ms)
    median = ordered[len(ordered) // 2]
    floor_ms = 1500.0  # don't call sub-1.5s deltas proof on a network path
    if probe_ms >= max(median * threshold_mult, median + floor_ms):
        return OracleResult(
            "timing", Verdict.VERIFIED, 0.9,
            f"probe {probe_ms:.0f}ms vs baseline median {median:.0f}ms "
            f"(>= {threshold_mult}x) — time-based injection confirmed",
        )
    return OracleResult("timing", Verdict.INCONCLUSIVE, 0.4,
                        f"probe {probe_ms:.0f}ms within baseline noise")


def reflection(*, marker: str, response_body: str) -> OracleResult:
    """Prove unsanitized reflection of an injected marker — the evidence is the
    marker appearing verbatim in the response (direct ground truth)."""
    if marker and marker in response_body:
        return OracleResult("reflection", Verdict.VERIFIED, 0.85,
                            f"injected marker {marker!r} reflected unencoded in the response")
    return OracleResult("reflection", Verdict.INCONCLUSIVE, 0.3, "marker not reflected")


def cookie_security(ex: Exchange) -> Optional[OracleResult]:
    """Prove a missing cookie-hardening control directly from the response — the
    evidence is the Set-Cookie header itself, so the verdict is ground truth."""
    raw = ex.response_headers.get("set-cookie", "")
    if not raw:
        return None
    low = raw.lower()
    missing = [a for a in ("secure", "httponly") if a not in low]
    if missing:
        return OracleResult(
            "cookie-control", Verdict.VERIFIED, 0.9,
            f"Set-Cookie served without {'/'.join(m.title() for m in missing)}: {raw[:120]}",
        )
    return None
