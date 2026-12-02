"""Phase 2d tests: emu-scan & runtime-scan stay separate behavioral stages,
runtime-scan stays opt-in, flagged 'executes the sample', and blocked in hosted UI.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from typer.testing import CliRunner

from challenger import binaryscan, mission, runtimescan
from challenger.cli import app
from challenger.dashboard import _RUN_TYPE_DEFS, make_server
from challenger.storage import Storage

runner = CliRunner()


def _req(url: str, *, method: str = "GET", data: bytes | None = None, headers: dict | None = None):
    req = Request(url, data=data, method=method, headers=headers or {})
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, resp.read()
    except HTTPError as err:
        return err.code, err.read()


def test_behavioral_engines_not_merged_into_binary_scan():
    assert binaryscan.VALID_STAGES == ("triage", "recover", "static_analysis")
    assert "emu" not in binaryscan.VALID_STAGES
    assert "runtime" not in binaryscan.VALID_STAGES
    for forbidden in ("emu", "emu-scan", "runtime", "runtime-scan"):
        with pytest.raises(binaryscan.BinaryScanError):
            binaryscan.normalize_stages([forbidden])

    # Standalone CLI commands still exist separately; mission does not auto-run runtime-scan
    res_emu = runner.invoke(app, ["emu-scan", "--help"])
    assert res_emu.exit_code == 0
    res_rt = runner.invoke(app, ["runtime-scan", "--help"])
    assert res_rt.exit_code == 0
    assert "emu-scan" in mission._BLADE_RUNNERS
    assert "runtime-scan" not in mission._BLADE_RUNNERS


def test_runtime_scan_flagged_executes_the_sample():
    assert runtimescan.EXECUTES_SAMPLE is True
    assert runtimescan.EXECUTION_WARNING == "executes the sample"

    report = runtimescan.build_report(
        target="demo",
        session={"backend": "frida", "mode": "spawn"},
        events=[],
        duration_s=0.1,
    )
    assert report["executes_sample"] is True
    assert "executes the sample" in report["execution_warning"]
    md = runtimescan.render_markdown(report)
    assert "executes the sample" in md.lower()

    res_rt = runner.invoke(app, ["runtime-scan", "--help"])
    assert res_rt.exit_code == 0
    out_lower = res_rt.output.lower()
    assert "executes the sample" in out_lower
    assert "opt-in" in out_lower

    rt_labels = dict(_RUN_TYPE_DEFS)["runtime-scan"].lower()
    assert "executes the sample" in rt_labels

    scan_jsx_path = Path(__file__).resolve().parents[2] / "frontend" / "src" / "pages" / "Scan.jsx"
    if scan_jsx_path.is_file():
        scan_jsx = scan_jsx_path.read_text(encoding="utf-8").lower()
        assert "executes the sample" in scan_jsx


def test_hosted_ui_blocks_runtime_scan_and_exposes_warning(tmp_path: Path):
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True)
    db = data_dir / "scans.sqlite3"
    Storage(db, storage_directory=data_dir)
    ui_dir = tmp_path / "dist"
    (ui_dir / "assets").mkdir(parents=True)
    (ui_dir / "index.html").write_text("<html><body>SPA</body></html>", encoding="utf-8")

    srv = make_server(
        "127.0.0.1", 0, db, None, True, "secret-tok",
        cwd=tmp_path, ui_dir=ui_dir, hosted=True,
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    auth_hdrs = {"X-Challenger-Token": "secret-tok"}
    mut_hdrs = {
        "X-Challenger-Token": "secret-tok",
        "X-Challenger-Client": "challenger-dashboard",
        "Content-Type": "application/json",
    }
    try:
        st, body = _req(base + "/api/capabilities", headers=auth_hdrs)
        assert st == 200
        caps = json.loads(body)
        assert caps["runtime_scan_enabled"] is False
        assert caps["runtime_scan_executes_sample"] is True
        assert "executes the sample" in caps["runtime_scan_warning"]

        st_rt, _ = _req(
            base + "/api/runtime-scan",
            method="POST",
            data=json.dumps({"spawn": "whoami"}).encode(),
            headers=mut_hdrs,
        )
        assert st_rt == 403

        # emu-scan remains enabled as a safe sandboxed alternative (missing path -> 400, not 403)
        st_emu, _ = _req(
            base + "/api/emu-scan",
            method="POST",
            data=json.dumps({}).encode(),
            headers=mut_hdrs,
        )
        assert st_emu == 400
    finally:
        srv.shutdown()
        srv.server_close()
