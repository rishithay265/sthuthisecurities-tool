"""Vercel serverless function: POST /api/report_pdf

Takes a report JSON (as produced by /api/scan) and returns a branded PDF. Falls
back to 501 with a clear message if reportlab is unavailable (the UI then offers
the print-to-PDF HTML instead) — never a silent failure.
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import report_pdf  # noqa: E402

MAX_BODY = 4_000_000


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_BODY:
                return self._json(413, {"error": "report too large"})
            rep = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._json(400, {"error": "invalid JSON"})
        if not report_pdf.available():
            return self._json(501, {"error": "pdf_unavailable",
                                    "detail": "reportlab not installed; use the HTML report (print to PDF)."})
        pdf = report_pdf.render(rep)
        if pdf is None:
            return self._json(500, {"error": "pdf_render_failed"})
        run = str(rep.get("document_control", {}).get("run_id", "report"))[:8]
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", f'attachment; filename="sthuthi-report-{run}.pdf"')
        self.send_header("Content-Length", str(len(pdf)))
        self.end_headers()
        self.wfile.write(pdf)

    def _json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
