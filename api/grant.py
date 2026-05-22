"""IMPORTRANGE grant permission via Google Sheets internal API.
Uses the user's OAuth access_token as Bearer auth.
"""
import os
import json
import re
import hashlib
import hmac
import base64
import time
from http.server import BaseHTTPRequestHandler
from urllib.request import urlopen, Request
from urllib.parse import urlencode, quote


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
    """Return a valid access token, refreshing if needed."""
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


def extract_sheet_id(text: str) -> str | None:
    text = text.strip()
    m = re.search(r'/spreadsheets/d/([A-Za-z0-9_-]+)', text)
    if m:
        return m.group(1)
    if re.match(r'^[A-Za-z0-9_-]{20,}$', text):
        return text
    return None


def get_sheet_token(access_token: str, spreadsheet_id: str) -> tuple:
    """Get the internal token from Google Sheets page source.
    
    Uses the Sheets API to open the sheet and extract the token
    needed for addimportrangepermissions.
    """
    try:
        # Method 1: Try fetching the sheet page and extracting token from HTML
        url = f'https://docs.google.com/spreadsheets/d/{spreadsheet_id}/edit'
        req = Request(url, headers={
            'Authorization': f'Bearer {access_token}',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        resp = urlopen(req, timeout=15)
        html = resp.read().decode('utf-8', errors='ignore')
        
        # Search for token patterns
        for pattern in [
            r'"token"\s*:\s*"(AOq[^"]+)"',
            r"'token'\s*:\s*'(AOq[^']+)'",
            r'(AOq[A-Za-z0-9_/+=]{15,}(?:%3A|:)\d{10,})'
        ]:
            m = re.findall(pattern, html)
            if m:
                from urllib.parse import unquote
                return unquote(m[0]), "OK"
        
        return None, "Token not found in page"
    except Exception as e:
        return None, str(e)


def grant_importrange(access_token: str, target_id: str, donor_id: str, token: str) -> tuple:
    """Call the addimportrangepermissions endpoint with Bearer auth."""
    try:
        url = (f'https://docs.google.com/spreadsheets/d/{target_id}'
               f'/externaldata/addimportrangepermissions'
               f'?donorDocId={donor_id}'
               f'&token={quote(token)}'
               f'&includes_info_params=true&cros_files=false&nded=false')
        
        req = Request(url, method='POST', headers={
            'Authorization': f'Bearer {access_token}',
            'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
            'X-Same-Domain': '1',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Origin': 'https://docs.google.com',
            'Referer': f'https://docs.google.com/spreadsheets/d/{target_id}/edit',
        }, data=b'')
        resp = urlopen(req, timeout=15)
        body = resp.read().decode()
        
        # Remove XSSI prefix
        if body.startswith(")]}'"):
            body = body[body.index('\n') + 1:]
        
        try:
            data = json.loads(body)
            if data.get('success'):
                return True, "OK"
            return False, f"Failed: {body[:80]}"
        except Exception:
            return True, f"OK (HTTP {resp.status})"
    except Exception as e:
        error_msg = str(e)
        if '403' in error_msg:
            return False, "403 Forbidden - Không có quyền truy cập sheet này"
        if '404' in error_msg:
            return False, "404 - Sheet không tồn tại"
        return False, error_msg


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
        
        # Read body
        length = int(self.headers.get('Content-Length', 0))
        body = json.loads(self.rfile.read(length)) if length else {}
        
        sources = body.get('sources', [])
        targets = body.get('targets', [])
        
        source_ids = [extract_sheet_id(s) for s in sources]
        source_ids = [s for s in source_ids if s]
        target_ids = [extract_sheet_id(t) for t in targets]
        target_ids = [t for t in target_ids if t]
        
        if not source_ids:
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "No valid sources"}).encode())
            return
        
        if not target_ids:
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": "No valid targets"}).encode())
            return
        
        results = []
        for tid in target_ids:
            # Get token once per target
            token, msg = get_sheet_token(access_token, tid)
            for sid in source_ids:
                if not token:
                    results.append({
                        "target": tid, "source": sid,
                        "success": False, "message": f"Token: {msg}"
                    })
                    continue
                ok, grant_msg = grant_importrange(access_token, tid, sid, token)
                results.append({
                    "target": tid, "source": sid,
                    "success": ok, "message": grant_msg
                })
                time.sleep(0.3)
        
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({"results": results}).encode())
