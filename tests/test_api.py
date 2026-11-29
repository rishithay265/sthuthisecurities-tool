"""Proves the real Vercel serverless entrypoint (api/scan.py) end-to-end: starts
the actual `handler` over HTTP (as Vercel's @vercel/python runtime invokes it),
POSTs the intake contract, and asserts it drives a full campaign against a local
mock app we control and returns a verified report. Also checks the auth gate.

Requires httpx + PyYAML (the .venv).  Run:  python3 tests/test_api.py
"""
import importlib.util
import json
import os
import sys
import threading
from http.server import HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import httpx  # noqa: E402
from tests.test_e2e import App  # reuse the mock vulnerable app  # noqa: E402


def _load_scan_handler():
    spec = importlib.util.spec_from_file_location("api_scan", os.path.join(ROOT, "api", "scan.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.handler


def main():
    # Mock target app.
    target = HTTPServer(("127.0.0.1", 0), App)
    tport = target.server_address[1]
    threading.Thread(target=target.serve_forever, daemon=True).start()

    # Allow loopback for this authorized local test.
    from engine import orchestrator
    from engine.netgate import Scope
    orchestrator._scope_for = lambda url: Scope(
        allowed_domains=["127.0.0.1"], allowed_cidrs=["127.0.0.1/32"],
        allowed_ports=[tport], follow_redirects=False)

    # The real serverless function, served over HTTP exactly as Vercel invokes it.
    Handler = _load_scan_handler()
    api = HTTPServer(("127.0.0.1", 0), Handler)
    aport = api.server_address[1]
    threading.Thread(target=api.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{aport}/api/scan"

    try:
        # 1. Missing authorization -> 403 from the real handler.
        r = httpx.post(base, json={"url": f"http://127.0.0.1:{tport}", "login": "a",
                                   "password": "p"}, timeout=60)
        assert r.status_code == 403, f"expected 403, got {r.status_code}"
        assert "authorization" in r.json().get("error", "").lower()
        print("auth gate (no attestation -> 403): OK")

        # 2. Authorized -> 200 + verified report through the serverless path.
        r = httpx.post(base, json={
            "url": f"http://127.0.0.1:{tport}", "login": "alice", "password": "pw",
            "login2": "bob", "password2": "pw2", "authorized": True, "operator": "api-test",
        }, timeout=60)
        assert r.status_code == 200, f"expected 200, got {r.status_code}: {r.text[:200]}"
        rep = r.json()
        n = len(rep["findings"])
        print(f"serverless /api/scan -> 200, {n} verified findings, "
              f"audit_chain_valid={rep['document_control']['audit_chain_valid']}")
        assert n >= 8 and rep["document_control"]["audit_chain_valid"] is True
        assert rep["schema"] == "sthuthi.report.v1"
        print("\nAPI ENTRYPOINT: GREEN — real Vercel serverless function verified end-to-end")
    finally:
        target.shutdown()
        api.shutdown()


def test_api():
    main()


if __name__ == "__main__":
    main()
