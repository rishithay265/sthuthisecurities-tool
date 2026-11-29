"""Advanced live-oracle regression test: time-based (blind) SQLi via the timing
oracle, JWT alg=none acceptance via the typed jwt adapter, and blind SSRF proven
by a real out-of-band collaborator callback. All against local apps we control.

Requires httpx + PyYAML (the .venv).  Run:  python3 tests/test_advanced.py
"""
import asyncio
import base64
import json
import os
import sys
import threading
import time
import urllib.parse as u
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)


def _b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


JWT = f"{_b64({'alg':'HS256','typ':'JWT'})}.{_b64({'sub':'alice','role':'user'})}.c2ln"

# --- out-of-band collaborator (records callbacks) ---------------------------
_HITS = set()


class Collab(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/c/"):
            _HITS.add(self.path.split("/c/")[-1])
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")


class FakeCollaborator:
    def __init__(self, base):
        self.base = base
        self.enabled = True

    def register(self):
        import uuid
        return f"{self.base}/c/{uuid.uuid4().hex[:12]}"

    def token_of(self, cb):
        return cb.rsplit("/", 1)[-1]

    def poll(self, token):
        return (token in _HITS, "127.0.0.1")


# --- vulnerable app ---------------------------------------------------------
class App(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _h(self, c, b, extra=None):
        self.send_response(c); self.send_header("Content-Type", "text/html")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(b.encode())

    def do_GET(self):
        split = u.urlsplit(self.path); q = dict(u.parse_qsl(split.query))
        if split.path == "/slow":
            if "SLEEP" in q.get("id", "").upper():
                time.sleep(5)                       # time-based SQLi
            return self._h(200, f"<p>id {q.get('id','')}</p>")
        if split.path == "/api/me":
            tok = ""
            for part in (self.headers.get("Cookie") or "").split(";"):
                if part.strip().startswith("token="):
                    tok = part.strip()[6:]
            if tok.count(".") == 2:                 # accepts ANY JWT incl alg=none
                return self._h(200, '{"sub":"alice","role":"user"}')
            return self._h(401, '{"error":"no token"}')
        if split.path == "/fetch":
            url = q.get("url", "")
            if url.startswith("http"):              # SSRF: server fetches it
                try:
                    urllib.request.urlopen(url, timeout=3).read()
                except Exception:
                    pass
            return self._h(200, "<p>fetched</p>")
        links = ('<a href="/slow?id=1">s</a> <a href="/api/me">me</a> '
                 '<a href="/fetch?url=http://x">f</a>')
        return self._h(200, f"<body>{links}</body>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._h(200, "<body></body>", [("Set-Cookie", f"token={JWT}; Path=/")])


def _serve(handler):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def main():
    collab_srv, cport = _serve(Collab)
    app_srv, aport = _serve(App)
    try:
        from engine import agents
        from engine.findings import Blackboard
        from engine.httpclient import ScopedClient
        from engine.netgate import Scope
        from engine.audit import AuditLog
        from engine import swarm

        scope = Scope(allowed_domains=["127.0.0.1"], allowed_cidrs=["127.0.0.1/32"],
                      allowed_ports=[aport], follow_redirects=False)
        base = f"http://127.0.0.1:{aport}"
        collaborator = FakeCollaborator(f"http://127.0.0.1:{cport}")
        bb = Blackboard(); audit = AuditLog()

        async def go():
            async with ScopedClient(scope) as client:
                v = agents.Identity("primary", "alice", "pw")
                return await swarm.run_swarm(client, base, v, None, bb, audit,
                                             collaborator=collaborator)

        asyncio.run(go())
        titles = " ".join(f.title.lower() for f in bb.verified())
        print("verified findings:")
        for f in bb.verified():
            print(f"  [{f.severity.value:>13}] {f.title}  ({f.cwe})")
        for expect in ["time-based", "alg=none", "blind ssrf"]:
            assert expect in titles, f"missing: {expect!r}"
        # PoC generation attached to high/critical findings.
        hi = [f for f in bb.verified() if f.severity.value in ("High", "Critical")]
        assert all(any(e.kind == "poc-receipt" for e in f.evidence) for f in hi), \
            "every high/critical finding must carry a generated PoC"
        print("\nADVANCED: GREEN — timing, JWT alg=none (OOB), and SSRF proven; PoCs generated")
    finally:
        collab_srv.shutdown(); app_srv.shutdown()


def test_advanced():
    main()


if __name__ == "__main__":
    main()
