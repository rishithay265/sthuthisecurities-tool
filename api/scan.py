"""Vercel Python serverless function: POST /api/scan

Intake contract (BUILD-PLAN §0.1): { url, login, password, login2?, password2?,
authorized, operator? } -> professional report JSON.

Runs the bounded serverless-safe campaign. Heavy/active/long work belongs to the
worker tier (see README). Uses only the stdlib BaseHTTPRequestHandler shape that
Vercel's @vercel/python runtime expects.
"""
import json
import os
import sys
import asyncio
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import Intake, run_campaign  # noqa: E402
from engine import rbac  # noqa: E402

MAX_BODY = 8192


class handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", _allowed_origin(self.headers.get("Origin")))
        self.send_header("Vary", "Origin")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", _allowed_origin(self.headers.get("Origin")))
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_BODY:
                return self._send(413, {"error": "request too large"})
            data = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._send(400, {"error": "invalid JSON body"})

        # RBAC: when API keys are configured, a bearer key with scan rights is required.
        allowed, role, reason = rbac.authorize(self.headers.get("Authorization"), "scan")
        if not allowed:
            return self._send(401, {"error": "unauthorized", "detail": reason})

        url = (data.get("url") or "").strip()
        if not url:
            return self._send(400, {"error": "url is required"})
        if not data.get("authorized"):
            return self._send(403, {
                "error": "authorization required",
                "detail": ("You must attest that you own or are contracted to test this "
                           "target. A login credential is not authorization."),
            })

        intake = Intake(
            url=url,
            login=(data.get("login") or "").strip(),
            password=data.get("password") or "",
            login2=(data.get("login2") or "").strip() or None,
            password2=data.get("password2") or None,
            authorized=True,
            operator=(data.get("operator") or "operator").strip(),
        )
        try:
            report = asyncio.run(run_campaign(intake))
            return self._send(200, report)
        except Exception as e:
            return self._send(500, {"error": "campaign failed", "detail": type(e).__name__})


def _allowed_origin(origin):
    """No wildcard CORS (closes report S5/S6). Echo only an allowlisted origin."""
    allow = set(filter(None, (os.environ.get("STHUTHI_ALLOWED_ORIGINS") or "").split(",")))
    vercel = os.environ.get("VERCEL_URL")
    if vercel:
        allow.add(f"https://{vercel}")
    if origin and origin in allow:
        return origin
    # Same-origin browser requests send no Origin; default to the deployment URL.
    return f"https://{vercel}" if vercel else "null"
