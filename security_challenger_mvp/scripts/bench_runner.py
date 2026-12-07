"""Local Docker benchmark runner for Itadori Web DAST (read-only metrics + TLS bridge).

Spins up a local byte-stream TLS tunnel (127.0.0.1:<tls_port> ->
127.0.0.1:<docker_port>) using a freshly minted local CA and a valid leaf
certificate for ``localhost`` so ``challenger``'s strict HTTPS-only policy and
PinnedTransport run unmodified against plain-HTTP local Docker targets.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import select
import socket
import ssl
import tempfile
import threading
import time
import yaml

from cryptography.hazmat.primitives.asymmetric import rsa

from challenger.config import AppConfig
from challenger.fixtures.tls_server import PKIFixture
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from challenger.report import write_html, write_json, write_markdown, write_sarif, write_txt
from challenger.runner import run_scan
from challenger.storage import Storage


class _LocalTLSBridge:
    """Pure TCP-to-TLS byte tunnel so HTTP framing/headers/timeouts pass verbatim."""

    def __init__(self, target_host: str, target_port: int, cert_path: Path, key_path: Path) -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(128)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                raw_client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(raw_client,), daemon=True)
            t.start()

    def _handle_client(self, raw_client: socket.socket) -> None:
        upstream: socket.socket | None = None
        client: ssl.SSLSocket | None = None
        try:
            raw_client.settimeout(15.0)
            client = self.ssl_ctx.wrap_socket(raw_client, server_side=True)
            client.settimeout(None)
            upstream = socket.create_connection((self.target_host, self.target_port), timeout=5.0)
            upstream.settimeout(None)

            sockets = [client, upstream]
            while not self._stop.is_set():
                if client.pending() > 0:
                    r = [client]
                else:
                    r, _, _ = select.select(sockets, [], [], 1.0)
                if not r:
                    continue
                for src in r:
                    dst = upstream if src is client else client
                    try:
                        chunk = src.recv(16384)
                    except (OSError, ssl.SSLError):
                        return
                    if not chunk:
                        return
                    try:
                        dst.sendall(chunk)
                    except (OSError, ssl.SSLError):
                        return
        except Exception:
            pass
        finally:
            for s in (client, upstream, raw_client):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Itadori scan against a local Docker HTTP target via TLS tunnel.")
    parser.add_argument("--name", required=True, help="Target slug (e.g. juiceshop, dvwa, vampi)")
    parser.add_argument("--port", type=int, required=True, help="Local Docker HTTP port (e.g. 3000)")
    parser.add_argument("--out-dir", type=Path, required=True, help="Directory for saved benchmark outputs")
    parser.add_argument(
        "--config-template",
        type=Path,
        default=Path("config.ui.juice-shop.herokuapp.com.yaml"),
        help="Base YAML config template to retarget to localhost",
    )
    parser.add_argument(
        "--extra-sensitive-paths",
        nargs="*",
        default=None,
        help="Optional benchmark-only override for sensitive_paths.paths",
    )
    args = parser.parse_args(argv)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    raw = yaml.safe_load(args.config_template.read_text(encoding="utf-8"))

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        pki = PKIFixture(tmp)
        now = datetime.now(timezone.utc)
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        leaf_cert = pki._build_leaf(
            "localhost",
            leaf_key,
            pki.ca_cert,
            pki.ca_key,
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=30),
        )
        cert_path, key_path = pki._write_cert_key("localhost", leaf_cert, leaf_key)

        bridge = _LocalTLSBridge("127.0.0.1", args.port, cert_path, key_path)
        prev_ssl_cert_file = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = str(pki.ca_cert_path)

        try:
            tls_port = bridge.port
            raw["scope"] = {
                "allowed_hosts": ["localhost"],
                "allowed_schemes": ["https"],
                "allowed_ports_by_scheme": {"https": [tls_port]},
            }
            raw["lab"] = {
                "enabled": True,
                "allow_loopback": True,
                "allowed_hosts": ["localhost"],
                "allowed_ports_by_scheme": {"https": [tls_port]},
            }
            raw["storage"] = {
                "directory": str(args.out_dir),
                "database": str(args.out_dir / "scans.sqlite3"),
            }
            raw["targets"] = [f"https://localhost:{tls_port}/"]
            if args.extra_sensitive_paths:
                raw.setdefault("checks", {}).setdefault("sensitive_paths", {})["paths"] = list(
                    args.extra_sensitive_paths
                )

            cfg_path = args.out_dir / "resolved_config.yaml"
            cfg_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            cfg = AppConfig.model_validate(raw)

            resolver = FakeResolver({"localhost": ["127.0.0.1"]})
            transport = PinnedTransport(
                cfg,
                resolver=resolver,
                ssl_context_factory=lambda: ssl.create_default_context(cafile=str(pki.ca_cert_path)),
            )

            t0 = time.monotonic()
            report = run_scan(cfg, transport=transport)
            elapsed = round(time.monotonic() - t0, 2)
        finally:
            if prev_ssl_cert_file is None:
                os.environ.pop("SSL_CERT_FILE", None)
            else:
                os.environ["SSL_CERT_FILE"] = prev_ssl_cert_file
            bridge.close()

    storage = Storage(args.out_dir / "scans.sqlite3", storage_directory=args.out_dir)
    storage.save_report(report)
    write_json(report, args.out_dir / "report.json", storage_directory=args.out_dir)
    write_html(report, args.out_dir / "report.html", storage_directory=args.out_dir)
    write_markdown(report, args.out_dir / "report.md", storage_directory=args.out_dir)
    write_txt(report, args.out_dir / "report.txt", storage_directory=args.out_dir)
    write_sarif(report, args.out_dir / "report.sarif", storage_directory=args.out_dir)

    confirmed = [f for f in report.findings if str(f.status.value if hasattr(f.status, "value") else f.status) == "confirmed"]
    by_status: dict[str, int] = {}
    unique_finding_checks: set[str] = set()
    for f in report.findings:
        st = f.status.value if hasattr(f.status, "value") else str(f.status)
        by_status[st] = by_status.get(st, 0) + 1
        if f.check:
            unique_finding_checks.add(f.check)

    cfg_summary = report.config_summary or {}
    if isinstance(cfg_summary.get("enabled_checks"), list):
        header_checks = len(cfg_summary["enabled_checks"])
    elif isinstance(cfg_summary.get("checks_enabled"), int):
        header_checks = cfg_summary["checks_enabled"]
    else:
        header_checks = len(unique_finding_checks) or len(report.findings)

    metrics = {
        "name": args.name,
        "docker_port": args.port,
        "run_id": report.run_id,
        "duration_seconds": elapsed,
        "requests_sent": len(report.audit_events),
        "distinct_urls_scanned": len(report.targets_scanned),
        "execution_order_count": len((report.kill_chain or {}).get("execution_order", [])),
        "header_check_count": header_checks,
        "counts_by_status": by_status,
        "confirmed_findings": [
            {
                "check": f.check,
                "rule_id": f.rule_id,
                "severity": f.severity.value if hasattr(f.severity, "value") else f.severity,
                "confidence": f.confidence.value if hasattr(f.confidence, "value") else f.confidence,
                "reason_code": f.reason_code,
                "target_url": f.target_url,
                "rationale": f.rationale,
            }
            for f in confirmed
        ],
    }
    (args.out_dir / "bench_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps(metrics, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
