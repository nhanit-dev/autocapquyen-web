"""Google OAuth2 callback - exchange code for tokens, save to cookie."""
import os
import json
import hashlib
import hmac
import base64
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse, urlencode
from urllib.request import urlopen, Request


CLIENT_ID = os.environ.get('GOOGLE_CLIENT_ID', '')
CLIENT_SECRET = os.environ.get('GOOGLE_CLIENT_SECRET', '')
COOKIE_SECRET = os.environ.get('COOKIE_SECRET', 'autocapquyen-secret-2026')


def sign_token(data: dict) -> str:
    """Create a signed token (base64 JSON + HMAC signature)."""
    payload = base64.urlsafe_b64encode(json.dumps(data).encode()).decode()
    sig = hmac.new(COOKIE_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{sig}"


def verify_token(token: str) -> dict | None:
    """Verify and decode a signed token."""
    try:
        payload, sig = token.rsplit('.', 1)
        expected = hmac.new(COOKIE_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, expected):
            return None
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return None


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        
        code = params.get('code', [None])[0]
        error = params.get('error', [None])[0]
        
        if error or not code:
            self.send_response(302)
            self.send_header('Location', '/?error=auth_failed')
            self.end_headers()
            return
        
        # Determine base URL
        host = self.headers.get('x-forwarded-host', self.headers.get('host', 'localhost'))
        proto = self.headers.get('x-forwarded-proto', 'https')
        base_url = f"{proto}://{host}"
        redirect_uri = f"{base_url}/api/callback"
        
        # Exchange code for tokens
        token_data = urlencode({
            'code': code,
            'client_id': CLIENT_ID,
            'client_secret': CLIENT_SECRET,
            'redirect_uri': redirect_uri,
            'grant_type': 'authorization_code',
        }).encode()
        
        try:
            req = Request('https://oauth2.googleapis.com/token',
                         data=token_data,
                         headers={'Content-Type': 'application/x-www-form-urlencoded'})
            resp = urlopen(req, timeout=15)
            tokens = json.loads(resp.read())
        except Exception as e:
            self.send_response(302)
            self.send_header('Location', f'/?error=token_exchange_failed')
            self.end_headers()
            return
        
        access_token = tokens.get('access_token', '')
        refresh_token = tokens.get('refresh_token', '')
        expires_in = tokens.get('expires_in', 3600)
        
        # Get user info
        email = 'unknown'
        try:
            req = Request('https://www.googleapis.com/oauth2/v2/userinfo',
                         headers={'Authorization': f'Bearer {access_token}'})
            resp = urlopen(req, timeout=10)
            user = json.loads(resp.read())
            email = user.get('email', 'unknown')
        except Exception:
            pass
        
        # Create signed cookie
        cookie_data = {
            'access_token': access_token,
            'refresh_token': refresh_token,
            'email': email,
            'expires_at': int(time.time()) + expires_in,
        }
        signed = sign_token(cookie_data)
        
        # Set cookie and redirect to main page
        self.send_response(302)
        self.send_header('Location', '/?login=success')
        self.send_header('Set-Cookie',
                        f'auth_token={signed}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age={expires_in}')
        self.end_headers()
