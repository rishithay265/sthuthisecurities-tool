"""coverage — honest coverage/confidence with a REQUIRED cause (BUILD-PLAN §3.9, I9).

A zero-finding report must never claim "no vulnerabilities / no remediation
required" when nothing was actually tested (closes report §5.7/§7.4). The cause is
a required field, so the report always states what was and was not exercised.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import List


class Reason(str, Enum):
    RECON_NEVER_RAN = "recon_never_ran"          # scope blocked / auth failed / unreachable
    RECON_RAN_NO_FINDINGS = "recon_ran_no_findings"
    FINDINGS_PRESENT = "findings_present"
    BUDGET_EXHAUSTED = "budget_exhausted"


@dataclass
class Coverage:
    reason: Reason
    endpoints_mapped: int
    authenticated: bool
    checks_run: List[str]
    confidence: str  # "high" | "medium" | "low"

    def statement(self) -> str:
        if self.reason == Reason.RECON_NEVER_RAN:
            return ("No part of the target was successfully exercised (authentication or "
                    "reachability failed, or the target was out of scope). This is NOT an "
                    "assurance that the application is secure — it means the assessment "
                    "could not run. Resolve access and re-run.")
        if self.reason == Reason.RECON_RAN_NO_FINDINGS:
            return (f"{self.endpoints_mapped} endpoint(s) were mapped and the following checks "
                    f"ran: {', '.join(self.checks_run)}. No issues were proven within this "
                    f"bounded serverless assessment. Deeper/active testing (worker tier) is "
                    f"recommended before concluding the surface is clean.")
        if self.reason == Reason.FINDINGS_PRESENT:
            return (f"{self.endpoints_mapped} endpoint(s) mapped "
                    f"({'authenticated' if self.authenticated else 'unauthenticated'}); "
                    f"checks: {', '.join(self.checks_run)}. Findings below are externally "
                    f"verified. Absence of a class of finding reflects this bounded scope, "
                    f"not a guarantee.")
        return "The assessment stopped early on a budget limit; results are partial."
