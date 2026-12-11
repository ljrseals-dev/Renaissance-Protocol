"""Vercel Python function: exact SymPy solve used to verify math before the chat explains it."""
import json, os, sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from lib.solver import solve_equation  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            eq = json.loads(self.rfile.read(n).decode()).get("equation", "").strip()
            if not eq:
                return self._send(400, {"error": "equation required"})
            self._send(200, solve_equation(eq).to_dict())
        except Exception as e:
            self._send(500, {"error": str(e)})

    def _send(self, code, obj):
        b = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
