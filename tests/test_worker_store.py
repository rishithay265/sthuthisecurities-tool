"""Exercises the worker tier against real backends:
  - store.py persistence round-trip against a real SQLite database;
  - poc.SubprocessRunner actually executing a safety-scanned PoC in isolation;
  - the worker file-queue draining a job end-to-end into a report file.

All targets are local apps we control (authorized). Run:
    python3 tests/test_worker_store.py
"""
import asyncio
import json
import os
import sys
import tempfile
import threading
from http.server import HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from tests.test_e2e import App  # local mock vulnerable app  # noqa: E402


def _serve():
    srv = HTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def test_store_sqlite():
    from engine import store
    from engine.findings import new_id
    with tempfile.TemporaryDirectory() as d:
        os.environ["STHUTHI_DB_PATH"] = os.path.join(d, "reports.db")
        assert store.backend() == "sqlite"
        rid = new_id("RUN")
        rep = {"document_control": {"run_id": rid, "target": "https://x",
                                    "operator": "t", "generated_at": "now"},
               "findings": [{"id": "F1"}, {"id": "F2"}]}
        assert store.persist_report(rep) == rid
        got = store.get_report(rid)
        assert got and got["document_control"]["run_id"] == rid
        listed = store.list_reports()
        assert any(r["run_id"] == rid and r["verified"] == 2 for r in listed)
    os.environ.pop("STHUTHI_DB_PATH", None)
    print("store (SQLite) round-trip: OK")


def test_subprocess_runner():
    from engine import poc
    from engine.findings import Finding, Severity, Verdict, new_id
    srv, port = _serve()
    try:
        f = Finding(id=new_id(), title="probe", severity=Severity.HIGH,
                    verdict=Verdict.VERIFIED, cwe="CWE-200", owasp="A05:2021",
                    wstg="W", affected=f"http://127.0.0.1:{port}/", summary="s",
                    impact="i", remediation="r", cvss_score=5.0, cvss_vector="v")
        p = poc.generate(f)
        assert p.safe, p.safety_issues
        p = asyncio.run(poc.SubprocessRunner().run(p, timeout=20))
        assert p.executed is True, p.run_output
        assert p.verified_by_run is True, p.run_output
    finally:
        srv.shutdown()
    print("SubprocessRunner executed PoC + verified by run: OK")


def test_worker_queue():
    from engine import orchestrator
    from engine.netgate import Scope
    import worker.__main__ as w
    srv, port = _serve()
    orchestrator._scope_for = lambda url: Scope(
        allowed_domains=["127.0.0.1"], allowed_cidrs=["127.0.0.1/32"],
        allowed_ports=[port], follow_redirects=False)
    try:
        with tempfile.TemporaryDirectory() as q:
            job = {"url": f"http://127.0.0.1:{port}", "login": "a", "password": "p",
                   "login2": "b", "password2": "q", "authorized": True, "operator": "qtest"}
            with open(os.path.join(q, "job1.json"), "w") as fh:
                json.dump(job, fh)
            n = w._drain_once(q)
            assert n == 1
            out = os.path.join(q, "done", "job1.report.json")
            assert os.path.exists(out)
            rep = json.load(open(out))
            assert rep["document_control"]["audit_chain_valid"] is True
            assert len(rep["findings"]) >= 1
            assert not os.path.exists(os.path.join(q, "job1.json"))  # consumed
    finally:
        srv.shutdown()
    print(f"worker file-queue drained 1 job -> report ({len(rep['findings'])} findings): OK")


if __name__ == "__main__":
    test_store_sqlite()
    test_subprocess_runner()
    test_worker_queue()
    print("\nWORKER + STORE: GREEN — SQLite store, real PoC execution, file-queue drain")
