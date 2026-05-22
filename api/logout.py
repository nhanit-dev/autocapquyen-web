"""Logout - clear auth cookie."""
import json
from http.server import BaseHTTPRequestHandler


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Set-Cookie',
                        'auth_token=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0')
        self.end_headers()
        self.wfile.write(json.dumps({"ok": True}).encode())
    
    def do_GET(self):
        self.send_response(302)
        self.send_header('Location', '/')
        self.send_header('Set-Cookie',
                        'auth_token=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0')
        self.end_headers()
