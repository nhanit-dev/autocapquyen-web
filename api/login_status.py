"""Check login status from cookie."""
import os
import json
import hashlib
import hmac
import base64
import time
from http.server import BaseHTTPRequestHandler
from urllib.request import urlopen, Request
from urllib.parse import urlencode


COOKIE_SECRET = os.environ.get('COOKIE_SECRET', 'autocapquyen-secret-2026')
CLIENT_ID = os.environ.get('GOOGLE_CLIENT_ID', '')
CLIENT_SECRET = os.environ.get('GOOGLE_CLIENT_SECRET', '')


def verify_token(token: str) -> dict | None:
    try:
        payload, sig = token.rsplit('.', 1)
        expected = hmac.new(COOKIE_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, expected):
            return None
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return None


def sign_token(data: dict) -> str:
    payload = base64.urlsafe_b64encode(json.dumps(data).encode()).decode()
    sig = hmac.new(COOKIE_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{sig}"


def get_auth_from_cookie(cookie_header: str) -> dict | None:
    if not cookie_header:
        return None
    for part in cookie_header.split(';'):
        part = part.strip()
        if part.startswith('auth_token='):
            token = part[len('auth_token='):]
            return verify_token(token)
    return None


def refresh_access_token(refresh_token: str) -> dict | None:
    """Use refresh token to get new access token."""
    try:
        data = urlencode({
            'client_id': CLIENT_ID,
            'client_secret': CLIENT_SECRET,
            'refresh_token': refresh_token,
            'grant_type': 'refresh_token',
        }).encode()
        req = Request('https://oauth2.googleapis.com/token',
                     data=data,
                     headers={'Content-Type': 'application/x-www-form-urlencoded'})
        resp = urlopen(req, timeout=15)
        return json.loads(resp.read())
    except Exception:
        return None


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        cookie = self.headers.get('Cookie', '')
        auth = get_auth_from_cookie(cookie)
        
        if not auth:
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"logged_in": False, "email": ""}).encode())
            return
        
        # Check if token expired
        expires_at = auth.get('expires_at', 0)
        access_token = auth.get('access_token', '')
        refresh_token = auth.get('refresh_token', '')
        email = auth.get('email', 'unknown')
        
        new_cookie = None
        
        if time.time() > expires_at - 60:  # Expired or expiring in 60s
            if refresh_token:
                new_tokens = refresh_access_token(refresh_token)
                if new_tokens:
                    access_token = new_tokens.get('access_token', access_token)
                    new_expires = new_tokens.get('expires_in', 3600)
                    auth['access_token'] = access_token
                    auth['expires_at'] = int(time.time()) + new_expires
                    new_cookie = sign_token(auth)
                else:
                    # Refresh failed
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({"logged_in": False, "email": "", "reason": "token_expired"}).encode())
                    return
            else:
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({"logged_in": False, "email": "", "reason": "no_refresh_token"}).encode())
                return
        
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        if new_cookie:
            self.send_header('Set-Cookie',
                           f'auth_token={new_cookie}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=3600')
        self.end_headers()
        self.wfile.write(json.dumps({"logged_in": True, "email": email}).encode())
