import json
from pathlib import Path
import ssl
import sys
import time

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from challenger.config import load_config
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from challenger.report import write_html, write_json
from challenger.runner import run_scan
from challenger.storage import Storage

# Import target runner
from compare.targets.run_local_targets import run_servers

CONFIG_PATH = REPO_ROOT / "compare" / "ours_config.yaml"
CERTS_DIR = REPO_ROOT / "compare" / "targets" / "certs"
OUTPUT_DIR = REPO_ROOT / "compare" / "results" / "ours"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def main():
    print("=" * 70)
    print(" STARTING COMPARISON TARGET FIXTURES")
    print("=" * 70)
    servers = run_servers()
    time.sleep(0.5)

    try:
        print("\n" + "=" * 70)
        print(" EXECUTING CHALLENGER ASSESSMENT SCAN")
        print("=" * 70)
        base_config = load_config(CONFIG_PATH)

        # Configure resolver mapping hostnames to 127.0.0.1
        resolver = FakeResolver(
            {
                "safe.lab.test": ["127.0.0.1"],
                "bad.lab.test": ["127.0.0.1"],
                "juice.lab.test": ["127.0.0.1"],
            }
        )

        # SSL context trusting our test CA
        ca_cert_path = CERTS_DIR / "ca_cert.pem"

        def ssl_factory():
            ctx = ssl.create_default_context(cafile=str(ca_cert_path))
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            return ctx

        transport = PinnedTransport(
            base_config,
            resolver=resolver,
            ssl_context_factory=ssl_factory,
        )

        db_path = OUTPUT_DIR / "comparison.sqlite3"
        storage = Storage(db_path, storage_directory=OUTPUT_DIR)

        all_reports = []
        target_results = {}
        total_time = 0.0

        for target_url in base_config.targets:
            # Slugify target name
            target_slug = (
                target_url.replace("https://", "")
                .replace("http://", "")
                .replace("/", "")
                .replace(":", "-")
                .replace(".", "_")
            )
            run_id = f"cmp-{target_slug}"

            # Create target-specific config to guarantee clean finding IDs
            target_cfg = base_config.model_copy(update={"targets": [target_url]})

            print(f"\n--> Scanning target: {target_url} (run_id: {run_id})...")
            t0 = time.time()
            report = run_scan(target_cfg, transport=transport, run_id=run_id)
            elapsed = time.time() - t0
            total_time += elapsed

            all_reports.append(report)

            # Save individual JSON and HTML reports
            json_path = OUTPUT_DIR / f"scan-{run_id}.json"
            html_path = OUTPUT_DIR / f"scan-{run_id}.html"
            write_json(report, json_path, storage_directory=OUTPUT_DIR)
            write_html(report, html_path, storage_directory=OUTPUT_DIR)
            storage.save_report(report)

            print(f"    Completed in {elapsed:.3f}s. Findings: {len(report.findings)}.")
            for f in report.findings:
                sev = f.severity.value if f.severity else "none"
                print(f"      [{f.check:<15}] {f.status.value.upper():<12} {sev.upper():<8} ({f.reason_code})")

            target_results[target_url] = {
                "run_id": run_id,
                "runtime_seconds": round(elapsed, 4),
                "findings": [
                    {
                        "id": f.id,
                        "check": f.check,
                        "status": f.status.value,
                        "severity": f.severity.value if f.severity else None,
                        "confidence": f.confidence.value if f.confidence else None,
                        "reason_code": f.reason_code,
                        "has_evidence": bool(f.observation_ids),
                        "rationale": f.rationale,
                    }
                    for f in report.findings
                ],
            }

        # Save aggregated summary JSON
        summary = {
            "tool": "security_challenger",
            "tool_version": "0.1.0",
            "total_runtime_seconds": round(total_time, 4),
            "targets_scanned": base_config.targets,
            "target_results": target_results,
        }
        (OUTPUT_DIR / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"\nSummary saved to: {OUTPUT_DIR / 'summary.json'}")

    finally:
        print("\nStopping target servers...")
        for s in servers:
            s.shutdown()
        print("Servers stopped.")


if __name__ == "__main__":
    main()
