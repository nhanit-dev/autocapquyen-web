"""Share Google Drive files via official Drive API v3."""
import os
import json
import re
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


def get_auth_from_cookie(cookie_header: str) -> dict | None:
    if not cookie_header:
        return None
    for part in cookie_header.split(';'):
        part = part.strip()
        if part.startswith('auth_token='):
            return verify_token(part[len('auth_token='):])
    return None


def refresh_if_needed(auth: dict) -> str | None:
    if time.time() < auth.get('expires_at', 0) - 60:
        return auth.get('access_token')
    refresh_token = auth.get('refresh_token', '')
    if not refresh_token:
        return None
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
        tokens = json.loads(resp.read())
        auth['access_token'] = tokens.get('access_token', '')
        auth['expires_at'] = int(time.time()) + tokens.get('expires_in', 3600)
        return auth['access_token']
    except Exception:
        return None


def extract_file_id(text: str) -> str | None:
    text = text.strip()
    m = re.search(r'/(?:file|spreadsheets|document|presentation)/d/([A-Za-z0-9_-]+)', text)
    if m:
        return m.group(1)
    m = re.search(r'/folders/([A-Za-z0-9_-]+)', text)
    if m:
        return m.group(1)
    if re.match(r'^[A-Za-z0-9_-]{10,}$', text):
        return text
    return None


def share_file(access_token: str, file_id: str, email: str, role: str = 'writer',
               message: str = '', notify: bool = True) -> tuple:
    """Share a file using Google Drive API v3 permissions.create."""
    try:
        params = urlencode({
            'sendNotificationEmail': 'true' if notify else 'false',
            'supportsAllDrives': 'true',
            'fields': 'id,emailAddress,role',
        })
        if notify and message:
            params += f'&emailMessage={urlencode({"m": message})}'
        
        url = f'https://www.googleapis.com/drive/v3/files/{file_id}/permissions?{params}'
        
        body = json.dumps({
            'type': 'user',
            'role': role,
            'emailAddress': email,
        }).encode()
        
        req = Request(url, method='POST', data=body, headers={
            'Authorization': f'Bearer {access_token}',
            'Content-Type': 'application/json',
        })
        
        resp = urlopen(req, timeout=15)
        result = json.loads(resp.read())
        return True, f"OK - {result.get('emailAddress', email)}"
    
    except Exception as e:
        error_msg = str(e)
        # Try to parse error body
        if hasattr(e, 'read'):
            try:
                err_body = json.loads(e.read())
                msg = err_body.get('error', {}).get('message', error_msg)
                return False, msg[:150]
            except Exception:
                pass
        if '403' in error_msg:
            return False, "403 - Không có quyền chia sẻ file này"
        if '404' in error_msg:
            return False, "404 - File không tồn tại"
        return False, error_msg[:150]


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        cookie = self.headers.get('Cookie', '')
        auth = get_auth_from_cookie(cookie)
        
        if not auth:
            self.send_response(401)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Not logged in"}).encode())
            return
        
        access_token = refresh_if_needed(auth)
        if not access_token:
            self.send_response(401)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Token expired"}).encode())
            return
        
        length = int(self.headers.get('Content-Length', 0))
        body = json.loads(self.rfile.read(length)) if length else {}
        items = body.get('items', [])
        
        if not items:
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "No items to share"}).encode())
            return
        
        results = []
        for item in items:
            file_id_raw = item.get('file_id', '')
            email = item.get('email', '').strip()
            role = item.get('role', 'writer')
            message = item.get('message', '')
            notify = item.get('notify', True)
            
            file_id = extract_file_id(file_id_raw)
            if not file_id:
                results.append({
                    "file_id": file_id_raw[:30], "email": email,
                    "success": False, "message": "Invalid file ID"
                })
                continue
            if not email or '@' not in email:
                results.append({
                    "file_id": file_id[:30] if file_id else file_id_raw[:30],
                    "email": email,
                    "success": False, "message": "Invalid email"
                })
                continue
            
            ok, msg = share_file(access_token, file_id, email, role, message, notify)
            results.append({
                "file_id": file_id[:30], "email": email,
                "success": ok, "message": msg
            })
            time.sleep(0.3)
        
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({"results": results}).encode())
