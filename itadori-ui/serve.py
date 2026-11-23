"""ITADORI UI dev server.

Serves the static frontend AND proxies /api/* to the challenger dashboard
(default http://127.0.0.1:8000) so the browser never hits CORS walls.
Stdlib only — no dependencies, no backend changes.

Extra endpoint (lives here, NOT in the backend):
    POST /api/scan-custom  {target, checks[]}
        Builds a config.ui.<host>.yaml from the entered target and the
        techniques the user armed in scan.html, writes it into the
        dashboard's config directory, then asks the dashboard to launch
        it (POST /api/scan). One click -> config forged -> scan running.

Usage:
    python serve.py [--port 5173] [--backend http://127.0.0.1:8000]
                    [--config-dir ..\\security_challenger_mvp]

Then open http://127.0.0.1:5173/         (002 cinematic dashboard)
         http://127.0.0.1:5173/report.html (003 editorial report)
         http://127.0.0.1:5173/scan.html   (hunt console)
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
# The dashboard lists/launches config*.yaml from its own working directory —
# that is the challenger repo root when started per the runbook.
DEFAULT_CONFIG_DIR = ROOT.parent / "security_challenger_mvp"

# UI chip name -> config schema key (the two that differ).
UI_TO_CONFIG_CHECK = {
    "secrets_scan": "secrets",
    "prober_enrichment": "prober",
}

# All 46 techniques with their full46 default options, in config order.
# Mirrors config.dicompute.full46.yaml — the validator proves parity.
CHECK_BLOCKS: list[tuple[str, list[str]]] = [
    # ---- Reconnaissance (14) ----
    ("fingerprint_tech", ["use_builtin_dataset: true"]),
    ("waf_fingerprint", []),
    ("js_dependency_scan", []),
    ("dns_email_security", []),
    ("subdomain_takeover", ["enumerate_subdomains: true"]),
    ("tls_certificate", []),
    ("sensitive_paths", []),
    ("http_methods", []),
    ("jwt_analysis", []),
    ("secrets", ["use_builtin: true", "strict: true"]),
    ("prober", ["favicon: true", "redirect_chain: true", "timing: true",
                "cdn: true", "tls_probe: true", "timing_samples: 2"]),
    ("dependency_audit", ["probe_remote: true", "max_dependencies: 200"]),
    ("port_scan", ["ports: [443]", "max_ports: 64", "connect_timeout_seconds: 1.5"]),
    ("cloud_config", ["enumerate_buckets: false", "probe_metadata: false"]),
    # ---- Delivery (10) ----
    ("headers", ["accepted_absent: []"]),
    ("cookies", []),
    ("cors", []),
    ("open_redirect", ["parameters: [next, url, redirect, return, returnUrl]"]),
    ("graphql_introspection", []),
    ("cache_poisoning_headers", []),
    ("rule_engine", ["use_builtin: true", "strict: true", "max_rule_requests: 10"]),
    ("host_header_injection", ["parameters: []"]),
    ("csrf", ["parameters: []"]),
    ("session_security", ["sample_count: 2"]),
    # ---- Exploitation confirmation (22) ----
    ("xss", ["parameters: [q, search, query]", "stored_check_enabled: false"]),
    ("sqli", ["parameters: [id, q, query]", "boolean_pair_enabled: true",
              "timing_probe_enabled: true", "timing_delay_seconds: 2.0"]),
    ("ssrf", ["parameters: [webhook_url, image_url, callback, url]",
              "timeout_seconds: 2.0", "callback_host: 127.0.0.1"]),
    ("ssti", ["parameters: [q, search, query, name, template]"]),
    ("lfi", ["parameters: [file, path, page, include, template]"]),
    ("crlf_injection", ["parameters: [q, search, redirect, url, next]"]),
    ("jwt_security", ["parameters: [token, jwt, access_token, id_token]"]),
    ("nosqli", ["parameters: [q, search, query, id]"]),
    ("xxe", ["parameters: []"]),
    ("cmdi", ["parameters: [q, cmd, host, ip, ping]"]),
    ("xpath_injection", ["parameters: [q, search, query, id]"]),
    ("idor", ["parameters: [id, user, account, order]"]),
    ("websocket_injection", ["endpoints: []"]),
    ("grpc_security", []),
    ("iast_correlation", ['probe_paths: ["/"]']),
    ("request_smuggling", []),
    ("race_condition", ["path: null", "method: POST", "requests: 5",
                        "expect_single_success: false"]),
    ("cache_deception", []),
    ("reset_poisoning", ["username_value: test@example.com"]),
    ("dom_xss", ["parameters: []", "probe_hash: true"]),
    ("multi_account_idor", ["path: null", "account_a_headers: {}",
                            "account_b_headers: {}"]),
    ("llm_security", ["endpoints: []", "canary_probe: true", "leakage_probe: true"]),
]

_KNOWN_CONFIG_KEYS = {k for k, _ in CHECK_BLOCKS}
_LOOPBACK_RE = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+)$", re.I)


def build_config(target: str, checks: list[str]) -> tuple[str, str]:
    """Return (config_filename, yaml_text) for a UI-driven scan.

    Raises ValueError on anything the AppConfig schema would reject.
    """
    target = (target or "").strip()
    if not target:
        raise ValueError("target is required")
    if "://" not in target:
        target = "https://" + target
    parsed = urlsplit(target)
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise ValueError("target URL must not contain userinfo")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("target URL must contain a hostname")
    try:
        port = parsed.port or 443
    except ValueError:
        raise ValueError("invalid port in target URL") from None
    if not (1 <= port <= 65535):
        raise ValueError("invalid port in target URL")
    path = parsed.path or "/"

    if not isinstance(checks, list) or not checks:
        raise ValueError("checks must be a non-empty list")
    selected: set[str] = set()
    unknown: list[str] = []
    for c in checks:
        key = UI_TO_CONFIG_CHECK.get(c, c)
        if key in _KNOWN_CONFIG_KEYS:
            selected.add(key)
        else:
            unknown.append(c)
    if unknown:
        raise ValueError("unknown techniques: " + ", ".join(sorted(set(unknown))))

    lab = bool(_LOOPBACK_RE.match(host))
    fname_host = re.sub(r"[^A-Za-z0-9.-]", "-", host)
    fname = "config.ui." + fname_host + ("" if port == 443 else f"-{port}") + ".yaml"
    target_url = f"https://{host}" + ("" if port == 443 else f":{port}") + path

    lines: list[str] = [
        "# Generated by itadori-ui scan console — safe to edit or delete.",
        f"# target {target_url} · {len(selected)} of {len(CHECK_BLOCKS)} techniques armed",
        "authorization:",
        "  acknowledged: true",
        "",
        "scope:",
        "  allowed_hosts:",
        f"    - {host}",
        "  allowed_schemes:",
        "    - https",
        "  allowed_ports_by_scheme:",
        "    https:",
        f"      - {port}",
        "",
        "lab:",
        f"  enabled: {'true' if lab else 'false'}",
        f"  allow_loopback: {'true' if lab else 'false'}",
    ]
    if lab:
        lines += ["  allowed_hosts:", f"    - {host}",
                  "  allowed_ports_by_scheme:", "    https:", f"      - {port}"]
    lines += [
        "",
        "limits:",
        "  timeout_seconds: 15.0",
        "  connect_timeout_seconds: 5.0",
        "  max_response_bytes: 2097152",
        "  max_header_bytes: 65536",
        "  max_redirects: 5",
        "  requests_per_second: 8.0",
        "  burst: 8",
        "  max_concurrent_targets: 8",
        "",
        "kill_chain:",
        "  max_phase: exploitation_confirmation",
        "",
        "checks:",
    ]
    for key, extra in CHECK_BLOCKS:
        lines.append(f"  {key}:")
        lines.append(f"    enabled: {'true' if key in selected else 'false'}")
        lines += [f"    {opt}" for opt in extra]
    lines += [
        "",
        "crawler:",
        "  enabled: true",
        "  max_pages: 30",
        "  max_depth: 2",
        "  same_host_only: true",
        "  strategy: breadth-first",
        "  filter_similar: true",
        "  promotion_threshold: 5",
        "  content_similarity: true",
        "  known_files: true",
        "  js_mining: true",
        "  collect_forms: true",
        "  extension_filter: [css, png, jpg, jpeg, gif, svg, ico, woff, woff2, ttf]",
        "",
        "storage:",
        "  directory: ./data",
        "  database: ./data/scans.sqlite3",
        "",
        "reporting:",
        "  severity_threshold: informational",
        "  formats:",
        "    - json",
        "    - html",
        "    - sarif",
        "    - markdown",
        "    - txt",
        "    - pdf",
        "",
        "verification:",
        "  refute_votes_enabled: true",
        "  retries: 1",
        "  backoff_seconds: 0.5",
        "",
        "ai:",
        "  enabled: false",
        "",
        "intel:",
        "  enabled: false",
        "",
        "targets:",
        f"  - {target_url}",
        "",
    ]
    return fname, "\n".join(lines)


class Handler(BaseHTTPRequestHandler):
    backend = "http://127.0.0.1:8000"
    config_dir = DEFAULT_CONFIG_DIR

    def log_message(self, fmt, *args):  # quiet
        pass

    def _json(self, status: int, obj: dict):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _scan_custom(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, UnicodeDecodeError):
            return self._json(400, {"error": "body must be JSON: {target, checks[]}"})
        try:
            fname, yaml_text = build_config(payload.get("target"), payload.get("checks"))
        except ValueError as exc:
            return self._json(400, {"error": str(exc)})
        if not self.config_dir.is_dir():
            return self._json(500, {"error": f"config dir not found: {self.config_dir} "
                                             "(start serve.py with --config-dir pointing at the challenger repo)"})
        (self.config_dir / fname).write_text(yaml_text, encoding="utf-8")

        # Forward the launch to the dashboard (mutations need the client header).
        upstream = urlsplit(self.backend)
        try:
            conn = http.client.HTTPConnection(upstream.hostname, upstream.port or 8000, timeout=15)
            conn.request("POST", "/api/scan", body=json.dumps({"config": fname}),
                         headers={"Content-Type": "application/json",
                                  "X-Challenger-Client": "challenger-dashboard"})
            resp = conn.getresponse()
            data = resp.read()
            conn.close()
        except OSError as exc:
            return self._json(502, {"error": f"config written as {fname} but the dashboard "
                                             f"is unreachable ({exc}) — start it with: "
                                             "python -m challenger dashboard --port 8000",
                                    "config": fname})
        try:
            out = json.loads(data)
        except ValueError:
            out = {"raw": data.decode("utf-8", errors="replace")[:500]}
        out["config"] = fname
        return self._json(resp.status, out)

    def _proxy(self):
        target = urlsplit(self.backend)
        conn = http.client.HTTPConnection(target.hostname, target.port or 8000, timeout=15)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("host", "content-length", "connection")}
        conn.request(self.command, self.path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() in ("content-type", "cache-control"):
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)
        conn.close()

    def do_GET(self):
        if self.path.startswith("/api/"):
            return self._proxy()
        self._static()

    def do_POST(self):
        if urlsplit(self.path).path == "/api/scan-custom":
            return self._scan_custom()
        if self.path.startswith("/api/"):
            return self._proxy()
        self.send_error(404)

    def _static(self):
        path = urlsplit(self.path).path
        if path in ("", "/"):
            path = "/index.html"
        target = (ROOT / path.lstrip("/")).resolve()
        if ROOT not in target.parents and target != ROOT:
            return self.send_error(403)
        if not target.is_file():
            return self.send_error(404)
        ctype = {".html": "text/html; charset=utf-8", ".css": "text/css",
                 ".js": "text/javascript", ".json": "application/json",
                 ".svg": "image/svg+xml", ".png": "image/png",
                 ".md": "text/markdown; charset=utf-8"}.get(target.suffix, "application/octet-stream")
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5173)
    ap.add_argument("--backend", default="http://127.0.0.1:8000")
    ap.add_argument("--config-dir", default=str(DEFAULT_CONFIG_DIR),
                    help="directory the dashboard scans for config*.yaml "
                         "(default: sibling security_challenger_mvp repo)")
    args = ap.parse_args()
    Handler.backend = args.backend
    Handler.config_dir = Path(args.config_dir).resolve()
    print(f"ITADORI ui → http://127.0.0.1:{args.port}  (backend proxy → {args.backend})")
    print(f"scan-custom configs → {Handler.config_dir}")
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
