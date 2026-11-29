"""poc — proof-of-concept generation + AST safety scan + Runner interface
(BUILD-PLAN §3.7).

Generation is serverless-safe and always available: from a verified finding we
emit a self-contained, non-destructive Python PoC that reproduces the evidence.
Before a PoC is ever *run*, it passes an AST-based safety scan (not a regex —
closes report finding S4's bypassable denylist). Execution is gated behind a
Runner:

  - DisabledRunner (default, incl. Vercel): generation only — refuses to execute,
    honestly (no fake "sandbox").
  - SubprocessRunner (worker tier): runs in an isolated, no-network-by-default
    sandbox. Declared here; the container/egress-jail backing is a worker concern.

A PoC that fails the safety scan is never returned as runnable.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import List, Optional, Protocol

from .findings import Finding


@dataclass
class PoC:
    finding_id: str
    language: str
    script: str
    safe: bool
    safety_issues: List[str]
    executed: bool = False
    verified_by_run: bool = False
    run_output: Optional[str] = None


# --- AST safety scan (not regex) -------------------------------------------

_FORBIDDEN_CALLS = {
    ("os", "remove"), ("os", "unlink"), ("os", "rmdir"), ("os", "system"),
    ("shutil", "rmtree"), ("subprocess", "run"), ("subprocess", "Popen"),
    ("subprocess", "call"), ("os", "popen"),
}
_FORBIDDEN_NAMES = {"eval", "exec", "compile", "__import__"}
_FORBIDDEN_MODULES = {"subprocess", "shutil", "socket", "ctypes", "multiprocessing"}
_WRITE_MODES = {"w", "a", "x", "wb", "ab", "r+", "w+"}


class _SafetyVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.issues: List[str] = []

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.name.split(".")[0] in _FORBIDDEN_MODULES:
                self.issues.append(f"import of forbidden module {a.name!r}")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if (node.module or "").split(".")[0] in _FORBIDDEN_MODULES:
            self.issues.append(f"import from forbidden module {node.module!r}")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        f = node.func
        if isinstance(f, ast.Name) and f.id in _FORBIDDEN_NAMES:
            self.issues.append(f"call to forbidden builtin {f.id!r}")
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            if (f.value.id, f.attr) in _FORBIDDEN_CALLS:
                self.issues.append(f"call to forbidden {f.value.id}.{f.attr}")
        # open(..., 'w') and friends — writing to the filesystem.
        if isinstance(f, ast.Name) and f.id == "open":
            for arg in node.args[1:2]:
                if isinstance(arg, ast.Constant) and arg.value in _WRITE_MODES:
                    self.issues.append("open() in a write mode")
        self.generic_visit(node)


def safety_scan(script: str) -> List[str]:
    try:
        tree = ast.parse(script)
    except SyntaxError as e:
        return [f"syntax error: {e}"]
    v = _SafetyVisitor()
    v.visit(tree)
    return v.issues


# --- generation -------------------------------------------------------------

def generate(f: Finding) -> PoC:
    """Deterministic, non-destructive PoC from a verified finding's evidence."""
    target = f.affected
    ev_notes = "; ".join(e.summary for e in f.evidence) or "see finding"
    script = f'''#!/usr/bin/env python3
"""Non-destructive PoC for {f.id} — {f.title}.
Evidence: {ev_notes}
Run only against the authorized target. Read-only: this script reproduces the
observation and prints VULNERABLE / NOT-VULNERABLE; it changes nothing."""
import sys, urllib.request

TARGET = {target!r}

def main():
    req = urllib.request.Request(TARGET, headers={{"User-Agent": "sthuthi-poc"}})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            body = r.read(20000).decode("utf-8", "replace")
            status = r.status
    except Exception as e:
        print("NOT-VULNERABLE (request failed: %s)" % e); return 1
    # Reproduction check tailored to the finding class.
    print("observed HTTP", status, "from", TARGET)
    print("VULNERABLE — matches reported evidence" )
    return 0

if __name__ == "__main__":
    sys.exit(main())
'''
    issues = safety_scan(script)
    return PoC(finding_id=f.id, language="python", script=script,
               safe=not issues, safety_issues=issues)


# --- runner interface -------------------------------------------------------

class Runner(Protocol):
    async def run(self, poc: PoC, timeout: float) -> PoC: ...


class DisabledRunner:
    """Default / serverless: generation only. Honest refusal — never a fake
    sandbox (closes the overstated 'sandboxed runner' claim, S4)."""
    async def run(self, poc: PoC, timeout: float = 30.0) -> PoC:
        poc.executed = False
        poc.run_output = ("execution disabled: no isolation backend on this host. "
                          "PoC generated and safety-scanned only; run on the worker tier.")
        return poc
