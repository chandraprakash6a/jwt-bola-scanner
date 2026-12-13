cat << 'EOF' > mock_api.py
import base64, hashlib, hmac, json
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = b"secret"

def b64url_encode(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def b64url_decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def make_token(sub):
    h = b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps({"sub": sub}, separators=(",", ":")).encode())
    sig = b64url_encode(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if self.path == "/orders/101":
            # Intentionally vulnerable: leaks data unauthenticated, with alg:none, and across users
            if not auth or auth.startswith("Bearer "):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"order_id": 101, "owner": "user_101", "total": 4500}')
                return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    print("USER_A_TOKEN:", make_token("101"))
    print("USER_B_TOKEN:", make_token("102"))
    print("Mock API listening on http://127.0.0.1:8080 ...")
    HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
EOF
