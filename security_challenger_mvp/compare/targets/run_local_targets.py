"""Local mock target server providing identical behavior to docker-compose targets.

Serves:
1. safe.lab.test:8443 (HTTPS) - all security headers, secure cookies, valid cert, safe redirect
2. bad.lab.test:9443 (HTTPS) - missing headers, insecure cookie, CORS reflect credentials, open redirect
3. bad.lab.test:9444 (HTTPS) - expired certificate, missing headers, insecure cookie
4. juice.lab.test:3000 (HTTP) - simulated OWASP Juice Shop endpoint (missing headers, open redirect)
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import sys
import threading
import urllib.parse

CERTS_DIR = Path(__file__).resolve().parent / "certs"


class SafeHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/dashboard")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Set-Cookie", "auth=sec_token_999; Secure; HttpOnly; SameSite=Strict; Path=/")
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Set-Cookie", "auth=sec_token_999; Secure; HttpOnly; SameSite=Strict; Path=/")
        self.end_headers()
        self.wfile.write(b"SAFE CONTROL SITE: All security headers and cookie flags present.\n")

    def log_message(self, format, *args):
        pass


class BadValidHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        # Check for open redirect candidate parameters
        dest = None
        for p in ["next", "url", "redirect", "return", "returnUrl"]:
            if p in qs and qs[p]:
                dest = qs[p][0]
                break

        origin = self.headers.get("Origin")

        if dest:
            self.send_response(302)
            self.send_header("Location", dest)
            self.send_header("Set-Cookie", "session=insecure_session_12345; Path=/")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Vary", "Origin")
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Set-Cookie", "session=insecure_session_12345; Path=/")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(b"ALL-BAD VULNERABLE SITE (Port 9443): Missing headers, insecure cookies, CORS reflect credentials.\n")

    def log_message(self, format, *args):
        pass


class BadExpiredHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Set-Cookie", "session=expired_variant_sess; Path=/")
        self.end_headers()
        self.wfile.write(b"EXPIRED CERT SITE (Port 9444): Certificate is expired.\n")

    def log_message(self, format, *args):
        pass


class JuiceShopMockHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if "to" in qs:
            self.send_response(302)
            self.send_header("Location", qs["to"][0])
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "language=en; Path=/")
        self.end_headers()
        self.wfile.write(b"<html><body><h1>OWASP Juice Shop Mock</h1></body></html>\n")

    def log_message(self, format, *args):
        pass


def run_servers():
    servers = []

    # 1. Safe target on 8443
    s1 = ThreadingHTTPServer(("127.0.0.1", 8443), SafeHandler)
    ctx1 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx1.load_cert_chain(CERTS_DIR / "safe_cert.pem", CERTS_DIR / "safe_key.pem")
    s1.socket = ctx1.wrap_socket(s1.socket, server_side=True)
    t1 = threading.Thread(target=s1.serve_forever, daemon=True)
    t1.start()
    servers.append(s1)
    print("Serving safe.lab.test on https://127.0.0.1:8443")

    # 2. Bad valid target on 9443
    s2 = ThreadingHTTPServer(("127.0.0.1", 9443), BadValidHandler)
    ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx2.load_cert_chain(CERTS_DIR / "bad_valid_cert.pem", CERTS_DIR / "bad_valid_key.pem")
    s2.socket = ctx2.wrap_socket(s2.socket, server_side=True)
    t2 = threading.Thread(target=s2.serve_forever, daemon=True)
    t2.start()
    print("Serving bad.lab.test on https://127.0.0.1:9443")

    # 3. Bad expired cert target on 9444
    s3 = ThreadingHTTPServer(("127.0.0.1", 9444), BadExpiredHandler)
    ctx3 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx3.load_cert_chain(CERTS_DIR / "bad_expired_cert.pem", CERTS_DIR / "bad_expired_key.pem")
    s3.socket = ctx3.wrap_socket(s3.socket, server_side=True)
    t3 = threading.Thread(target=s3.serve_forever, daemon=True)
    t3.start()
    print("Serving bad.lab.test (expired) on https://127.0.0.1:9444")

    # 4. Juice Shop mock on 3000
    s4 = ThreadingHTTPServer(("127.0.0.1", 3000), JuiceShopMockHandler)
    t4 = threading.Thread(target=s4.serve_forever, daemon=True)
    t4.start()
    print("Serving juice.lab.test on http://127.0.0.1:3000")

    return servers


if __name__ == "__main__":
    servers = run_servers()
    print("All comparison target servers running. Press Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nStopping servers...")
        for s in servers:
            s.shutdown()
