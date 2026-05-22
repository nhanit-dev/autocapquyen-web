"""Config endpoint - get/save config."""
import json
from http.server import BaseHTTPRequestHandler

# In-memory config (Vercel serverless is stateless, but fine for session)
_config = {}


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(_config).encode())
    
    def do_POST(self):
        global _config
        length = int(self.headers.get('Content-Length', 0))
        if length:
            _config = json.loads(self.rfile.read(length))
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({"ok": True}).encode())
