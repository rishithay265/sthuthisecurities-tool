"""Vercel Python serverless function: GET /api/chains

Lists the ported CVE exploit-chain + playbook knowledge base (read-only), the way
the reference tool's `chain list` / `playbook list` do.
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import chains  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        payload = {
            "chains": chains.list_chains(),
            "playbooks": chains.list_playbooks(),
        }
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
