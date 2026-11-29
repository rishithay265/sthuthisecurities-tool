"""End-to-end regression test: the real orchestrator against a local mock app we
control (authorized). Proves the full path — authz -> authenticated session ->
mapping -> control/passive checks -> open-redirect -> 3-way differential BOLA ->
verification -> professional report -> tamper-evident audit — and guards against
the false-positive and identity-bleed regressions fixed during the build.

Requires httpx + PyYAML (installed in CI / the local .venv):
    python3 tests/test_e2e.py
"""
import asyncio
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

HOME = (
    '<html><head><title>Mock</title></head><body>'
    '<a href="/home">home</a> <a href="/api/orders/1001">order</a> '
    '<a href="/go?next=/home">continue</a> <a href="/errorpage">err</a> '
    '<a href="/search?q=hello">search</a> <a href="/item?id=5">item</a>'
    '</body></html>'
)


class App(BaseHTTPRequestHandler):
    server_version = "TestServer/1.2.3"

    def log_message(self, *a):
        pass

    def _h(self, code, body, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        import urllib.parse as u
        split = u.urlsplit(self.path)
        q = dict(u.parse_qsl(split.query))
        if split.path == "/go":
            return self._h(302, "", [("Location", q.get("next", "/"))])
        if self.path.startswith("/api/orders/"):
            # Real BOLA: session required (anon denied) but NOT object-scoped.
            if "session=" not in (self.headers.get("Cookie") or ""):
                return self._h(401, '{"error":"authentication required"}')
            return self._h(200, '{"order_id":1001,"owner":"victim","total":"$4,200"}')
        if split.path == "/errorpage":
            return self._h(500, "Traceback (most recent call last):\n  ValueError")
        if split.path == "/search":
            # Reflected XSS: echo q unencoded.
            return self._h(200, f"<div>results for {q.get('q','')}</div>")
        if split.path == "/item":
            # Error-based SQLi: a single quote in id elicits a DB error.
            if "'" in q.get("id", ""):
                return self._h(500, "You have an error in your SQL syntax near \"'\"")
            return self._h(200, f"<div>item {q.get('id','')}</div>")
        # Home: reflect Origin with credentials -> CORS misconfiguration.
        origin = self.headers.get("Origin")
        extra = ([("Access-Control-Allow-Origin", origin),
                  ("Access-Control-Allow-Credentials", "true")] if origin else None)
        return self._h(200, HOME, extra)  # intentionally no security headers

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._h(200, HOME, [("Set-Cookie", "session=abc123; Path=/; SameSite=Lax")])


def run_e2e():
    srv = HTTPServer(("127.0.0.1", 0), App)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        from engine import orchestrator
        from engine.netgate import Scope
        orchestrator._scope_for = lambda url: Scope(
            allowed_domains=["127.0.0.1"], allowed_cidrs=["127.0.0.1/32"],
            allowed_ports=[port], follow_redirects=False)
        intake = orchestrator.Intake(
            url=f"http://127.0.0.1:{port}", login="alice@example.com", password="pw",
            login2="bob@example.com", password2="pw2", authorized=True, operator="e2e")
        return asyncio.run(orchestrator.run_campaign(intake))
    finally:
        srv.shutdown()


def _assert(rep):
    assert rep["document_control"]["audit_chain_valid"] is True
    titles = " ".join(f["title"].lower() for f in rep["findings"])
    for expect in ["security header", "cookie", "redirect", "broken object-level",
                   "version", "reflected input", "sql injection", "cors"]:
        assert expect in titles, f"missing finding: {expect!r}"
    # Exactly one BOLA — no public-page false positives (regression guard).
    bola = [f for f in rep["findings"] if f["cwe"] == "CWE-639"]
    assert len(bola) == 1, f"expected exactly 1 BOLA, got {len(bola)}"
    assert bola[0]["affected"].endswith("/api/orders/1001")
    # Every reported finding must be externally verified with evidence.
    for f in rep["findings"]:
        assert f["verdict"] == "VERIFIED"
        assert f["evidence"], f"{f['id']} has no evidence"


def test_e2e():
    _assert(run_e2e())


if __name__ == "__main__":
    rep = run_e2e()
    _assert(rep)
    print(f"END-TO-END: GREEN — {len(rep['findings'])} verified findings, "
          f"1 BOLA, audit chain valid, no false positives")
