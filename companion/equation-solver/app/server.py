#!/usr/bin/env python3
"""
Minimal HTTP server for the equation solver (stdlib only).
Run: python app/server.py
Serves static frontend + /api/solve endpoint.
"""

from __future__ import annotations

import json
import os
import sys
from http.server import HTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from pathlib import Path

# Make lib importable
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib.solver import solve_equation, ocr_equation_from_image

PORT = int(os.environ.get("PORT", 8000))
STATIC_DIR = ROOT / "public"


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/solve":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body.decode("utf-8"))
                equation = data.get("equation", "").strip()
                if not equation:
                    self._json(400, {"error": "equation required"})
                    return
                result = solve_equation(equation)
                self._json(200, result.to_dict())
            except Exception as e:
                self._json(500, {"error": str(e)})
        elif parsed.path == "/api/ocr":
            # Expect multipart or base64; for simplicity accept JSON with path (local only)
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body.decode("utf-8"))
                path = data.get("image_path")
                if not path or not os.path.isfile(path):
                    self._json(400, {"error": "valid image_path required (local demo)"})
                    return
                text = ocr_equation_from_image(path)
                self._json(200, {"transcription": text, "note": "Confirm or edit before solving"})
            except Exception as e:
                self._json(500, {"error": str(e)})
        else:
            self.send_error(404)

    def _json(self, code: int, obj):
        payload = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(payload)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def log_message(self, fmt, *args):
        print(f"[server] {self.address_string()} - {fmt % args}")


def main():
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    httpd = HTTPServer(("", PORT), Handler)
    print(f"Equation solver listening on http://0.0.0.0:{PORT}")
    print(f"Static root: {STATIC_DIR}")
    httpd.serve_forever()


if __name__ == "__main__":
    main()
