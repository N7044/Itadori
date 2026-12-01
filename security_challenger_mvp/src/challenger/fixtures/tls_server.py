from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket
import ssl
import threading
import urllib.parse
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class PKIFixture:
    """In-memory generation of test CA and various server certificate configurations."""

    __test__ = False

    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self._generate_ca()
        self._generate_variants()

    def _generate_ca(self) -> None:
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Challenger Root CA")])
        now = datetime.now(timezone.utc)
        ski = x509.SubjectKeyIdentifier.from_public_key(self.ca_key.public_key())
        ca_key_usage = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        )
        self.ca_cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(ca_key_usage, critical=True)
            .add_extension(ski, critical=False)
            .sign(self.ca_key, hashes.SHA256())
        )
        self.ca_cert_path = self.tmp_path / "ca_cert.pem"
        self.ca_cert_path.write_bytes(self.ca_cert.public_bytes(serialization.Encoding.PEM))

    def _write_cert_key(self, name: str, cert: x509.Certificate, key: rsa.RSAPrivateKey) -> tuple[Path, Path]:
        cert_path = self.tmp_path / f"{name}_cert.pem"
        key_path = self.tmp_path / f"{name}_key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        return cert_path, key_path

    def _build_leaf(
        self,
        hostname: str,
        key: rsa.RSAPrivateKey,
        issuer_cert: x509.Certificate,
        issuer_key: rsa.RSAPrivateKey,
        not_before: datetime,
        not_after: datetime,
    ) -> x509.Certificate:
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key())
        leaf_key_usage = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )
        return (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
            .issuer_name(issuer_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
            .add_extension(ski, critical=False)
            .add_extension(aki, critical=False)
            .add_extension(leaf_key_usage, critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(issuer_key, hashes.SHA256())
        )

    def _generate_variants(self) -> None:
        now = datetime.now(timezone.utc)
        self.cert_files: dict[str, tuple[Path, Path]] = {}

        # 1. Valid certificate for lab.test
        key_valid = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert_valid = self._build_leaf(
            "lab.test",
            key_valid,
            self.ca_cert,
            self.ca_key,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=30),
        )
        self.cert_files["valid"] = self._write_cert_key("valid", cert_valid, key_valid)

        # 2. Expired certificate for lab.test
        key_expired = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert_expired = self._build_leaf(
            "lab.test",
            key_expired,
            self.ca_cert,
            self.ca_key,
            not_before=now - timedelta(days=30),
            not_after=now - timedelta(days=1),
        )
        self.cert_files["expired"] = self._write_cert_key("expired", cert_expired, key_expired)

        # 3. Wrong hostname certificate (other.test)
        key_wrong = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert_wrong = self._build_leaf(
            "other.test",
            key_wrong,
            self.ca_cert,
            self.ca_key,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=30),
        )
        self.cert_files["wrong_hostname"] = self._write_cert_key("wrong_hostname", cert_wrong, key_wrong)

        # 4. Self-signed certificate for lab.test
        key_self = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.test")])
        ski_self = x509.SubjectKeyIdentifier.from_public_key(key_self.public_key())
        leaf_key_usage = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )
        cert_self = (
            x509.CertificateBuilder()
            .subject_name(self_name)
            .issuer_name(self_name)
            .public_key(key_self.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("lab.test")]), critical=False)
            .add_extension(ski_self, critical=False)
            .add_extension(leaf_key_usage, critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key_self, hashes.SHA256())
        )
        self.cert_files["self_signed"] = self._write_cert_key("self_signed", cert_self, key_self)

        # 5. Certificate signed by an unknown/untrusted CA
        key_other_ca = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other_ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Unknown Untrusted CA")])
        ski_other_ca = x509.SubjectKeyIdentifier.from_public_key(key_other_ca.public_key())
        ca_key_usage = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        )
        other_ca_cert = (
            x509.CertificateBuilder()
            .subject_name(other_ca_name)
            .issuer_name(other_ca_name)
            .public_key(key_other_ca.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(ca_key_usage, critical=True)
            .add_extension(ski_other_ca, critical=False)
            .sign(key_other_ca, hashes.SHA256())
        )
        key_unknown = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert_unknown = self._build_leaf(
            "lab.test",
            key_unknown,
            other_ca_cert,
            key_other_ca,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=30),
        )
        self.cert_files["unknown_ca"] = self._write_cert_key("unknown_ca", cert_unknown, key_unknown)

        # 6. Not-yet-valid certificate for lab.test
        key_future = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert_future = self._build_leaf(
            "lab.test",
            key_future,
            self.ca_cert,
            self.ca_key,
            not_before=now + timedelta(days=5),
            not_after=now + timedelta(days=35),
        )
        self.cert_files["not_yet_valid"] = self._write_cert_key("not_yet_valid", cert_future, key_future)


class ThreadedTLSServer:
    """Threaded local TLS test server with configurable responses and connection tracking."""

    def __init__(
        self,
        cert_file: Path,
        key_file: Path,
        *,
        response_status: int = 200,
        response_headers: list[tuple[str, str]] | None = None,
        response_body: bytes = b"OK",
        host: str = "127.0.0.1",
        cors_mode: str | None = None,
        cors_handler: Callable[[str | None], list[tuple[str, str]]] | None = None,
        ssrf_mode: str | None = None,
        ssrf_param: str = "webhook_url",
        xss_mode: str | None = None,
        xss_param: str = "q",
        sqli_mode: str | None = None,
        sqli_param: str = "id",
        sensitive_paths_mode: str | None = None,
        http_methods_mode: str | None = None,
        js_dep_mode: str | None = None,
        waf_mode: str | None = None,
        subdomain_takeover_mode: str | None = None,
        jwt_mode: str | None = None,
        graphql_mode: str | None = None,
        cache_poison_mode: str | None = None,
        sqli_boolean_mode: str | None = None,
        stored_xss_mode: str | None = None,
    ) -> None:
        self.response_status = response_status
        if response_headers is not None:
            self.response_headers = response_headers
        elif xss_mode or js_dep_mode or stored_xss_mode:
            self.response_headers = [("Content-Type", "text/html")]
        else:
            self.response_headers = [("Content-Type", "text/plain")]
        self.response_body = response_body
        self.host = host
        self.cors_mode = cors_mode
        self.cors_handler = cors_handler
        self.ssrf_mode = ssrf_mode
        self.ssrf_param = ssrf_param
        self.xss_mode = xss_mode
        self.xss_param = xss_param
        self.sqli_mode = sqli_mode
        self.sqli_param = sqli_param
        self.sensitive_paths_mode = sensitive_paths_mode
        self.http_methods_mode = http_methods_mode
        self.js_dep_mode = js_dep_mode
        self.waf_mode = waf_mode
        self.subdomain_takeover_mode = subdomain_takeover_mode
        self.jwt_mode = jwt_mode
        self.graphql_mode = graphql_mode
        self.cache_poison_mode = cache_poison_mode
        self._cached_poisoned_xfh: str | None = None
        self.sqli_boolean_mode = sqli_boolean_mode
        self.stored_xss_mode = stored_xss_mode
        self._stored_xss_data = ""

        self.ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))

        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind((self.host, 0))
        self.server_sock.listen(5)
        self.port = self.server_sock.getsockname()[1]

        self.app_bytes_received: list[int] = []
        self.raw_requests_received: list[bytes] = []
        # Optional per-request router hook: (method, path) -> (status, headers,
        # body) or None to fall through to the built-in mode handlers. Set by
        # tests that need fully custom responses (e.g. headless browser pages).
        self.router: Callable[[str, str], tuple[int, list[tuple[str, str]], bytes] | None] | None = None
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    @classmethod
    def create_insecure_variant(
        cls,
        cert_file: Path,
        key_file: Path,
        *,
        cors_mode: str = "reflect_credentials",
        session_cookie_value: str = "INSECURE_SESSION_SECRET",
    ) -> "ThreadedTLSServer":
        """Create a server fixture with NO security headers and NO cookie flags (all bad)."""
        headers = [
            ("Content-Type", "text/html"),
            ("Set-Cookie", f"session={session_cookie_value}"),
        ]
        return cls(
            cert_file,
            key_file,
            response_headers=headers,
            response_body=b"<html><body>Insecure Server</body></html>",
            cors_mode=cors_mode,
        )

    def _get_cors_headers(self, origin: str | None) -> list[tuple[str, str]]:
        if self.cors_handler:
            return self.cors_handler(origin)
        if not self.cors_mode:
            return []

        mode = self.cors_mode
        if mode == "reflect":
            if origin:
                return [("Access-Control-Allow-Origin", origin), ("Vary", "Origin")]
            return []
        elif mode in ("reflect_credentials", "reflect_with_credentials"):
            if origin:
                return [
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                    ("Vary", "Origin"),
                ]
            return []
        elif mode == "wildcard":
            return [("Access-Control-Allow-Origin", "*")]
        elif mode in ("wildcard_credentials", "wildcard_with_credentials"):
            return [
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Credentials", "true"),
            ]
        elif mode == "reflect_evil_only":
            if origin == "https://evil.invalid":
                return [("Access-Control-Allow-Origin", "https://evil.invalid"), ("Vary", "Origin")]
            return []
        elif mode == "fixed_allowlist":
            return [("Access-Control-Allow-Origin", "https://trusted.example.com"), ("Vary", "Origin")]
        elif mode == "malformed_duplicate":
            return [
                ("Access-Control-Allow-Origin", "https://evil.invalid"),
                ("Access-Control-Allow-Origin", "https://attacker.invalid"),
            ]
        elif mode == "reflect_null":
            if origin == "null":
                return [("Access-Control-Allow-Origin", "null"), ("Vary", "Origin")]
            return []
        elif mode in ("reflect_null_credentials", "reflect_null_with_credentials"):
            if origin == "null":
                return [
                    ("Access-Control-Allow-Origin", "null"),
                    ("Access-Control-Allow-Credentials", "true"),
                    ("Vary", "Origin"),
                ]
            return []
        elif mode == "preflight_permissive":
            if origin:
                return [
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                    ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
                    ("Access-Control-Allow-Headers", "content-type, authorization"),
                    ("Vary", "Origin"),
                ]
            return []
        elif mode == "preflight_restrictive":
            if origin:
                return [
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Methods", "POST, PUT"),
                    ("Access-Control-Allow-Headers", "X-Custom"),
                    ("Vary", "Origin"),
                ]
            return []
        elif mode == "preflight_missing":
            return []
        return []

    def _run(self) -> None:
        while self._running:
            try:
                self.server_sock.settimeout(0.5)
                raw_conn, _ = self.server_sock.accept()
            except (socket.timeout, OSError):
                continue

            try:
                raw_conn.settimeout(2.0)
                ssock = self.ssl_context.wrap_socket(raw_conn, server_side=True)
            except (ConnectionResetError, ConnectionAbortedError):
                self.app_bytes_received.append(0)
                try:
                    raw_conn.close()
                except Exception:
                    pass
                continue
            except Exception:
                try:
                    raw_conn.close()
                except Exception:
                    pass
                continue

            threading.Thread(target=self._handle_client, args=(ssock,), daemon=True).start()

    def _handle_client(self, ssock: ssl.SSLSocket) -> None:
        try:
            ssock.settimeout(2.0)
            data = bytearray()
            while True:
                try:
                    chunk = ssock.recv(4096)
                    if not chunk:
                        break
                    data.extend(chunk)
                    if b"\r\n\r\n" in data:
                        break
                except (socket.timeout, OSError):
                    break

            app_bytes = len(data)
            self.app_bytes_received.append(app_bytes)
            self.raw_requests_received.append(bytes(data))

            if app_bytes > 0:
                # Parse request origin header
                req_lines = bytes(data).split(b"\r\n")
                origin_hdr: str | None = None
                for line in req_lines[1:]:
                    if not line:
                        break
                    if b":" in line:
                        k_b, v_b = line.split(b":", 1)
                        if k_b.decode("latin-1").strip().lower() == "origin":
                            origin_hdr = v_b.decode("latin-1").strip()
                            break

                extra_cors_headers = self._get_cors_headers(origin_hdr)
                all_headers = list(self.response_headers) + extra_cors_headers

                resp_status = self.response_status
                resp_body = self.response_body

                # Custom router hook wins over the built-in modes.
                if self.router is not None:
                    try:
                        _first = req_lines[0].decode("latin-1").split()
                        _method = _first[0] if _first else "GET"
                        _target = _first[1] if len(_first) >= 2 else "/"
                        _path = _target.split("?", 1)[0]
                        routed = self.router(_method, _path)
                    except Exception:
                        routed = None
                    if routed is not None:
                        resp_status, _r_headers, resp_body = routed
                        all_headers = list(_r_headers)

                if self.ssrf_mode:
                    first_line = req_lines[0].decode("latin-1")
                    parts = first_line.split()
                    if len(parts) >= 2:
                        parsed_req = urllib.parse.urlsplit(parts[1])
                        q_params = urllib.parse.parse_qs(parsed_req.query)
                        target_callback = q_params.get(self.ssrf_param, [None])[0]
                        if self.ssrf_mode == "vulnerable":
                            if target_callback:
                                try:
                                    urllib.request.urlopen(target_callback, timeout=2.0)
                                except Exception:
                                    pass
                            resp_status = 200
                            resp_body = b"SSRF processed"
                        elif self.ssrf_mode == "safe":
                            resp_status = 200
                            resp_body = b"SSRF ignored"
                        elif self.ssrf_mode == "unsupported":
                            resp_status = 404
                            resp_body = b"Endpoint or parameter not found"
                elif self.sqli_mode and self.sqli_param in urllib.parse.parse_qs(urllib.parse.urlsplit(req_lines[0].decode("latin-1").split()[1]).query if len(req_lines[0].split()) >= 2 else "") and (self.sqli_mode == "baseline_error" or "'" in urllib.parse.parse_qs(urllib.parse.urlsplit(req_lines[0].decode("latin-1").split()[1]).query if len(req_lines[0].split()) >= 2 else "").get(self.sqli_param, [""])[0]):
                    first_line = req_lines[0].decode("latin-1")
                    parts = first_line.split()
                    if len(parts) >= 2:
                        parsed_req = urllib.parse.urlsplit(parts[1])
                        q_params = urllib.parse.parse_qs(parsed_req.query)
                        val = q_params.get(self.sqli_param, [""])[0]
                        if self.sqli_mode == "error_leak":
                            if "'" in val:
                                resp_status = 500
                                resp_body = b"Database query error: unrecognized token in sqlite3.operationalerror: near \"'\": syntax error"
                            else:
                                resp_status = 200
                                resp_body = b"User record: John Doe"
                        elif self.sqli_mode == "safe":
                            resp_status = 200
                            resp_body = b"User record: John Doe"
                        elif self.sqli_mode == "baseline_error":
                            resp_status = 500
                            resp_body = b"Database query error: sqlite3.operationalerror: near \"'\": syntax error"
                elif self.xss_mode:
                    first_line = req_lines[0].decode("latin-1")
                    parts = first_line.split()
                    if len(parts) >= 2:
                        parsed_req = urllib.parse.urlsplit(parts[1])
                        q_params = urllib.parse.parse_qs(parsed_req.query)
                        val = q_params.get(self.xss_param, [""])[0]
                        if self.xss_mode == "reflective":
                            resp_status = 200
                            resp_body = f"<html><body>Search results for: {val}</body></html>".encode("utf-8")
                        elif self.xss_mode == "script_reflective":
                            resp_status = 200
                            resp_body = f"<html><head><script>var query = \"{val}\";</script></head><body>Search</body></html>".encode("utf-8")
                        elif self.xss_mode == "attribute_reflective":
                            resp_status = 200
                            resp_body = f"<html><body><input type=\"text\" name=\"q\" value=\"{val}\"></body></html>".encode("utf-8")
                        elif self.xss_mode == "safe":
                            import html
                            escaped = html.escape(val)
                            resp_status = 200
                            resp_body = f"<html><body>Search results for: {escaped}</body></html>".encode("utf-8")
                        elif self.xss_mode == "unreflected":
                            resp_status = 200
                            resp_body = b"<html><body>Search completed. No query shown.</body></html>"
                elif self.sqli_mode:
                    first_line = req_lines[0].decode("latin-1")
                    parts = first_line.split()
                    if len(parts) >= 2:
                        parsed_req = urllib.parse.urlsplit(parts[1])
                        q_params = urllib.parse.parse_qs(parsed_req.query)
                        val = q_params.get(self.sqli_param, [""])[0]
                        if self.sqli_mode == "error_leak":
                            if "'" in val:
                                resp_status = 500
                                resp_body = b"Database query error: unrecognized token in sqlite3.operationalerror: near \"'\": syntax error"
                            else:
                                resp_status = 200
                                resp_body = b"User record: John Doe"
                        elif self.sqli_mode == "safe":
                            resp_status = 200
                            resp_body = b"User record: John Doe"
                        elif self.sqli_mode == "baseline_error":
                            resp_status = 500
                            resp_body = b"Database query error: sqlite3.operationalerror: near \"'\": syntax error"

                # Handle new test modes
                first_line_str = req_lines[0].decode("latin-1") if req_lines else ""
                first_parts = first_line_str.split()
                req_method = first_parts[0].upper() if len(first_parts) >= 1 else "GET"
                req_path = urllib.parse.urlsplit(first_parts[1]).path if len(first_parts) >= 2 else "/"

                if self.http_methods_mode:
                    if req_method == "OPTIONS":
                        if self.http_methods_mode == "trace_allowed":
                            resp_status = 200
                            all_headers.append(("Allow", "GET, POST, OPTIONS, TRACE"))
                        elif self.http_methods_mode == "unsafe_write":
                            resp_status = 200
                            all_headers.append(("Allow", "GET, POST, PUT, DELETE"))
                        elif self.http_methods_mode == "safe":
                            resp_status = 200
                            all_headers.append(("Allow", "GET, POST, OPTIONS"))

                if self.sensitive_paths_mode:
                    if self.sensitive_paths_mode == "exposed":
                        if req_path == "/.git/config":
                            resp_status = 200
                            resp_body = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n"
                        elif req_path == "/.env":
                            resp_status = 200
                            resp_body = b"DB_PASS=secret123\nAPI_KEY=xyz456\n"
                        elif req_path == "/.well-known/security.txt":
                            resp_status = 200
                            resp_body = b"Contact: mailto:security@lab.test\n"
                        else:
                            resp_status = 404
                            resp_body = b"Not Found"
                    elif self.sensitive_paths_mode == "safe":
                        resp_status = 404
                        resp_body = b"Not Found"

                if self.js_dep_mode:
                    if self.js_dep_mode == "vulnerable_jquery":
                        resp_status = 200
                        resp_body = b"<html><head><script src=\"/static/jquery-3.4.1.min.js\"></script></head><body>Demo App</body></html>"
                        all_headers.append(("Content-Type", "text/html"))
                    elif self.js_dep_mode == "safe_jquery":
                        resp_status = 200
                        resp_body = b"<html><head><script src=\"/static/jquery-3.6.0.min.js\"></script></head><body>Demo App</body></html>"
                        all_headers.append(("Content-Type", "text/html"))
                    elif self.js_dep_mode == "no_libraries":
                        resp_status = 200
                        resp_body = b"<html><body>No external scripts</body></html>"
                        all_headers.append(("Content-Type", "text/html"))

                if self.waf_mode:
                    if self.waf_mode == "cloudflare":
                        all_headers.extend([("CF-Ray", "123456789-DFW"), ("Server", "cloudflare")])
                    elif self.waf_mode == "akamai":
                        all_headers.extend([("X-Akamai-Transformed", "9 123 0"), ("Server", "AkamaiGHost")])

                if self.subdomain_takeover_mode:
                    if self.subdomain_takeover_mode == "unclaimed_github":
                        resp_status = 404
                        resp_body = b"There isn't a GitHub Pages site here."
                    elif self.subdomain_takeover_mode == "unclaimed_heroku":
                        resp_status = 404
                        resp_body = b"Heroku | No such app"
                    elif self.subdomain_takeover_mode == "active":
                        resp_status = 200
                        resp_body = b"Active application running"

                if self.jwt_mode:
                    import base64
                    import json
                    import time
                    if self.jwt_mode == "none_alg":
                        all_headers.append(("Set-Cookie", "auth=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiZXhwIjoxODAwMDAwMDAwfQ.; Path=/"))
                    elif self.jwt_mode == "missing_exp":
                        all_headers.append(("Set-Cookie", "auth=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.signature; Path=/"))
                    elif self.jwt_mode == "excessive_exp":
                        all_headers.append(("Set-Cookie", "auth=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiZXhwIjoyNTI0NjA4MDAwfQ.signature; Path=/"))
                    elif self.jwt_mode in ("valid", "weak_hs256"):
                        valid_exp = int(time.time() + 7200)
                        p_bytes = json.dumps({"sub": "user123", "role": "member", "exp": valid_exp}).encode("utf-8")
                        p_b64 = base64.urlsafe_b64encode(p_bytes).decode("ascii").rstrip("=")
                        all_headers.append(("Set-Cookie", f"auth=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{p_b64}.validsignature; Path=/"))

                if self.graphql_mode:
                    if req_path.rstrip("/") in ("/graphql", "/api/graphql", "/v1/graphql"):
                        if self.graphql_mode == "enabled":
                            resp_status = 200
                            resp_body = b'{"data":{"__schema":{"types":[{"name":"Query"},{"name":"User"},{"name":"Mutation"}]}}}'
                            all_headers.append(("Content-Type", "application/json"))
                        elif self.graphql_mode == "disabled":
                            resp_status = 200
                            resp_body = b'{"errors":[{"message":"GraphQL introspection is not allowed"}]}'
                            all_headers.append(("Content-Type", "application/json"))

                if self.cache_poison_mode:
                    # Find X-Forwarded-Host in request headers
                    xfh_val = None
                    for line in req_lines[1:]:
                        if not line:
                            break
                        if b":" in line:
                            kb, vb = line.split(b":", 1)
                            if kb.decode("latin-1").strip().lower() == "x-forwarded-host":
                                xfh_val = vb.decode("latin-1").strip()
                                break

                    if self.cache_poison_mode == "vulnerable":
                        resp_status = 200
                        all_headers.append(("Cache-Control", "public, max-age=3600"))
                        if xfh_val:
                            self._cached_poisoned_xfh = xfh_val
                        host_disp = self._cached_poisoned_xfh or "default.test"
                        resp_body = f"<html><body>Host: {host_disp}</body></html>".encode("utf-8")
                    elif self.cache_poison_mode == "safe_no_cache":
                        resp_status = 200
                        all_headers.append(("Cache-Control", "no-store, private"))
                        host_disp = xfh_val if xfh_val else "default.test"
                        resp_body = f"<html><body>Host: {host_disp}</body></html>".encode("utf-8")
                    elif self.cache_poison_mode == "safe_no_reflect":
                        resp_status = 200
                        all_headers.append(("Cache-Control", "public, max-age=3600"))
                        resp_body = b"<html><body>Host: default.test</body></html>"

                if self.sqli_boolean_mode:
                    raw_query = urllib.parse.urlsplit(first_parts[1]).query if len(first_parts) >= 2 else ""
                    unquoted_query = urllib.parse.unquote_plus(raw_query)
                    if self.sqli_boolean_mode == "differential":
                        if "1=2" in unquoted_query or "1 = 2" in unquoted_query:
                            resp_status = 200
                            resp_body = b"<html><body>User not found</body></html>"
                        else:
                            resp_status = 200
                            resp_body = b"<html><body>User record: John Doe, Email: john@example.com, Role: Admin, Active: True, Description: Standard account info</body></html>"
                    elif self.sqli_boolean_mode == "safe":
                        resp_status = 200
                        resp_body = b"<html><body>User record: John Doe, Email: john@example.com, Role: Admin, Active: True, Description: Standard account info</body></html>"

                if self.stored_xss_mode:
                    req_body_bytes = bytes(data).split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
                    if req_method == "POST" and ("/comments" in req_path or "/submit" in req_path):
                        parsed_body = urllib.parse.parse_qs(req_body_bytes.decode("utf-8", errors="replace"))
                        stored_val = parsed_body.get("content", [""])[0] or parsed_body.get("comment", [""])[0]
                        self._stored_xss_data = stored_val
                        resp_status = 200
                        resp_body = b"Comment stored successfully"
                    elif req_method == "GET" and ("/comments" in req_path or "/readback" in req_path):
                        resp_status = 200
                        all_headers.append(("Content-Type", "text/html"))
                        if self.stored_xss_mode == "vulnerable":
                            resp_body = f"<html><body>Comments: <div>{self._stored_xss_data}</div></body></html>".encode("utf-8")
                        else:
                            import html
                            escaped = html.escape(self._stored_xss_data)
                            resp_body = f"<html><body>Comments: <div>{escaped}</div></body></html>".encode("utf-8")

                status_text = "OK" if resp_status == 200 else ("Not Found" if resp_status == 404 else "Response")
                status_line = f"HTTP/1.1 {resp_status} {status_text}\r\n"
                headers_lines = []
                has_cl = False
                for k, v in all_headers:
                    if k.lower() == "content-length":
                        has_cl = True
                    headers_lines.append(f"{k}: {v}\r\n")
                if not has_cl and "Transfer-Encoding" not in [k for k, _ in all_headers]:
                    headers_lines.append(f"Content-Length: {len(resp_body)}\r\n")
                headers_lines.append("Connection: close\r\n\r\n")

                resp = status_line.encode("latin-1") + "".join(headers_lines).encode("latin-1") + resp_body
                ssock.sendall(resp)
        except Exception:
            pass
        finally:
            try:
                ssock.close()
            except Exception:
                pass

    def wait_for_connections(self, count: int = 1, timeout: float = 2.0) -> None:
        import time
        deadline = time.time() + timeout
        while len(self.app_bytes_received) < count and time.time() < deadline:
            time.sleep(0.01)

    def close(self) -> None:
        self._running = False
        try:
            self.server_sock.close()
        except Exception:
            pass
        self._thread.join(timeout=1.0)
