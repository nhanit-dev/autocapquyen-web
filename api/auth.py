"""Google OAuth2 login redirect."""
import os
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlencode


CLIENT_ID = os.environ.get('GOOGLE_CLIENT_ID', '')
SCOPES = 'openid email profile https://www.googleapis.com/auth/drive https://www.googleapis.com/auth/spreadsheets'


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Determine the base URL from the request
        host = self.headers.get('x-forwarded-host', self.headers.get('host', 'localhost'))
        proto = self.headers.get('x-forwarded-proto', 'https')
        base_url = f"{proto}://{host}"
        
        redirect_uri = f"{base_url}/api/callback"
        
        params = urlencode({
            'client_id': CLIENT_ID,
            'redirect_uri': redirect_uri,
            'response_type': 'code',
            'scope': SCOPES,
            'access_type': 'offline',
            'prompt': 'consent',
            'include_granted_scopes': 'true',
        })
        
        auth_url = f"https://accounts.google.com/o/oauth2/v2/auth?{params}"
        
        self.send_response(302)
        self.send_header('Location', auth_url)
        self.end_headers()
