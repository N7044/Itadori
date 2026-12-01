"""Tests for hosted UI forge, upload staging, capabilities, and SPA serving."""

import io
import json
import logging
import shutil
import subprocess
import threading
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest
import yaml

from challenger.config import CrawlerConfig
from challenger.dashboard import make_server
from challenger.secrets.githistory import GitHistoryError, clone_remote_git_repo
from challenger.storage import Storage
from challenger.ui_forge import ForgeError, UploadStore, build_custom_config


def _req(url, *, method="GET", data=None, headers=None):
    r = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def test_build_custom_config_rejects_private_hosts_in_hosted_mode():
    fname, yaml_text = build_custom_config("example.com", ["headers"], {"concurrency": 4, "rate": 2}, hosted=True)
    assert fname == "config.ui.example.com.yaml"
    assert "enabled: false" in yaml_text

    for bad in ("localhost:8443", "127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.1"):
        with pytest.raises(ForgeError, match="hosted mode"):
            build_custom_config(bad, ["headers"], hosted=True)


def test_upload_store_and_zip_slip_guard(tmp_path):
    store = UploadStore(tmp_path / "uploads", max_bytes=1024 * 1024)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("proj/app.py", "print('hello')\n")
        zf.writestr("../../evil.txt", "pwned")
    meta = store.save("../../my-repo.zip", buf.getvalue())
    assert meta["filename"] == "my-repo.zip"
    assert meta["token"].startswith("upload://")

    resolved, cleanup_dir = store.resolve(meta["token"], extract_zip_for_dir=True)
    assert (resolved / "app.py").is_file()
    assert not (tmp_path / "evil.txt").exists()
    assert not (cleanup_dir / "evil.txt").exists()


def test_hosted_server_capabilities_uploads_and_spa(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True)
    db = data_dir / "scans.sqlite3"
    Storage(db, storage_directory=data_dir)

    ui_dir = tmp_path / "dist"
    (ui_dir / "assets").mkdir(parents=True)
    (ui_dir / "index.html").write_text("<html><body>ITADORI_SPA</body></html>", encoding="utf-8")
    (ui_dir / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")

    # Seed a side-weapon report
    (data_dir / "repo-scan-abc123.json").write_text(
        json.dumps({"report_id": "repo-scan-abc123", "target": "https://github.com/a/b", "findings": []}),
        encoding="utf-8",
    )

    srv = make_server(
        "127.0.0.1", 0, db, None, True, "secret-tok",
        cwd=tmp_path, ui_dir=ui_dir, hosted=True,
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    auth_hdrs = {"X-Challenger-Token": "secret-tok"}
    mut_hdrs = {"X-Challenger-Token": "secret-tok", "X-Challenger-Client": "challenger-dashboard"}

    try:
        # SPA loads without token so browser can prompt; /api/* stays gated
        st, _, body = _req(base + "/scan")
        assert st == 200 and b"ITADORI_SPA" in body
        st, _, _ = _req(base + "/assets/app.js")
        assert st == 200
        assert _req(base + "/api/capabilities")[0] == 401

        st, _, body = _req(base + "/api/capabilities", headers=auth_hdrs)
        assert st == 200
        caps = json.loads(body)
        assert caps["hosted"] is True
        assert caps["allow_local_paths"] is False
        assert caps["runtime_scan_enabled"] is False
        assert caps["auth_required"] is True

        # Side-weapon report route works and rejects traversal
        st, _, body = _req(base + "/api/ui-report/repo-scan-abc123?format=json", headers=auth_hdrs)
        assert st == 200 and json.loads(body)["report_id"] == "repo-scan-abc123"
        assert _req(base + "/api/ui-report/..%2Fscans.sqlite3", headers=auth_hdrs)[0] == 400

        # Hosted mode blocks runtime-scan (403) and local paths (400)
        st, _, _ = _req(
            base + "/api/runtime-scan",
            method="POST",
            data=json.dumps({"spawn": "whoami"}).encode(),
            headers={**mut_hdrs, "Content-Type": "application/json"},
        )
        assert st == 403

        st, _, body = _req(
            base + "/api/apk-scan",
            method="POST",
            data=json.dumps({"apk_path": "C:\\temp\\app.apk"}).encode(),
            headers={**mut_hdrs, "Content-Type": "application/json"},
        )
        assert st == 400 and b"hosted mode" in body

        # Upload endpoint accepts binary payload
        st, _, body = _req(
            base + "/api/upload?filename=sample.apk",
            method="POST",
            data=b"PK\x03\x04dummy",
            headers={**mut_hdrs, "Content-Type": "application/octet-stream"},
        )
        assert st == 201
        up = json.loads(body)
        assert up["token"].startswith("upload://")
    finally:
        srv.shutdown()
        srv.server_close()


def test_clone_remote_git_repo_rejects_bad_urls(tmp_path):
    with pytest.raises(GitHistoryError):
        clone_remote_git_repo("file:///etc/passwd", tmp_path / "repo")
    with pytest.raises(GitHistoryError):
        clone_remote_git_repo("https://user:pass@github.com/a/b", tmp_path / "repo")


def test_build_custom_config_enables_headless_and_timing_reverify(tmp_path, monkeypatch):
    # Library default must stay False
    assert CrawlerConfig().headless is False

    pw_root = tmp_path / "ms-playwright"
    (pw_root / "chromium-1248").mkdir(parents=True)
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(pw_root))
    import importlib.util
    orig_find_spec = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, *a, **kw: object() if name == "playwright" else orig_find_spec(name, *a, **kw),
    )

    _, yaml_text = build_custom_config("example.com", ["headers"], {"concurrency": 4, "rate": 2})
    parsed = yaml.safe_load(yaml_text)
    assert parsed["crawler"]["headless"] is True
    assert parsed["verification"]["timing_reverify_enabled"] is True


def test_build_custom_config_warns_and_falls_back_without_chromium(tmp_path, monkeypatch, caplog):
    empty_pw = tmp_path / "empty-pw"
    empty_pw.mkdir(parents=True)
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(empty_pw))

    with caplog.at_level(logging.WARNING):
        _, yaml_text = build_custom_config("example.com", ["headers"], {"concurrency": 4, "rate": 2})

    parsed = yaml.safe_load(yaml_text)
    assert parsed["crawler"]["headless"] is False
    assert parsed["verification"]["timing_reverify_enabled"] is True
    assert any("spa coverage" in rec.message.lower() for rec in caplog.records), caplog.records


def test_node_config_forge_sets_headless_and_timing_reverify(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    forge_path = Path(__file__).resolve().parents[2] / "frontend" / "config-forge.mjs"
    if not forge_path.is_file():
        pytest.skip("frontend/config-forge.mjs not present")

    # 1. With Chromium present
    pw_ok = tmp_path / "pw-ok"
    (pw_ok / "chromium-1248").mkdir(parents=True)
    venv_pw = Path(__file__).resolve().parents[1] / ".venv" / "Lib" / "site-packages" / "playwright"
    if not venv_pw.exists():
        pytest.skip("playwright package not in .venv")

    env_ok = {**__import__("os").environ, "PLAYWRIGHT_BROWSERS_PATH": str(pw_ok)}
    res_ok = subprocess.run(
        [
            node, "--input-type=module", "-e",
            f"import {{ buildConfig }} from {json.dumps(forge_path.as_uri())}; "
            "const out = buildConfig('example.com', ['headers'], {concurrency: 4, rate: 2}); "
            "console.log(out.yaml);",
        ],
        capture_output=True, text=True, env=env_ok, check=True,
    )
    parsed_ok = yaml.safe_load(res_ok.stdout)
    assert parsed_ok["crawler"]["headless"] is True
    assert parsed_ok["verification"]["timing_reverify_enabled"] is True

    # 2. Without Chromium: fallback + visible warning on stderr
    pw_empty = tmp_path / "pw-empty"
    pw_empty.mkdir(parents=True)
    env_miss = {**__import__("os").environ, "PLAYWRIGHT_BROWSERS_PATH": str(pw_empty)}
    res_miss = subprocess.run(
        [
            node, "--input-type=module", "-e",
            f"import {{ buildConfig }} from {json.dumps(forge_path.as_uri())}; "
            "const out = buildConfig('example.com', ['headers'], {concurrency: 4, rate: 2}); "
            "console.log(out.yaml);",
        ],
        capture_output=True, text=True, env=env_miss, check=True,
    )
    parsed_miss = yaml.safe_load(res_miss.stdout)
    assert parsed_miss["crawler"]["headless"] is False
    assert parsed_miss["verification"]["timing_reverify_enabled"] is True
    assert "spa coverage" in res_miss.stderr.lower()


def test_ui_forge_dom_xss_sensible_defaults_and_noop_warnings(caplog):
    with caplog.at_level(logging.WARNING):
        _, yaml_text = build_custom_config(
            "https://example.com/",
            ["dom_xss", "cloud_config", "port_scan"],
            {"concurrency": 4, "rate": 2},
        )
    parsed = yaml.safe_load(yaml_text)
    dom_params = parsed["checks"]["dom_xss"]["parameters"]
    assert isinstance(dom_params, list) and len(dom_params) >= 4
    assert "q" in dom_params and "search" in dom_params

    # Visible YAML + logger warnings for cloud_config and port_scan no-ops
    lower_yaml = yaml_text.lower()
    assert "# warning:" in lower_yaml
    assert "cloud_config" in lower_yaml and "no-op" in lower_yaml
    assert "port_scan" in lower_yaml
    log_msgs = " ".join(r.message.lower() for r in caplog.records)
    assert "cloud_config" in log_msgs and "no-op" in log_msgs
    assert "port_scan" in log_msgs and "no-op" in log_msgs

    from challenger.ui_forge import custom_config_warnings

    warnings = custom_config_warnings("https://example.com/", ["cloud_config", "port_scan"])
    assert any("cloud_config" in w.lower() for w in warnings)
    assert any("port_scan" in w.lower() for w in warnings)


def test_node_forge_dom_xss_defaults_and_noop_warnings_and_scan_ui():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    repo_root = Path(__file__).resolve().parents[2]
    forge_path = repo_root / "frontend" / "config-forge.mjs"
    res = subprocess.run(
        [
            node, "--input-type=module", "-e",
            f"import {{ buildConfig }} from {json.dumps(forge_path.as_uri())}; "
            "const out = buildConfig('https://example.com/', ['dom_xss', 'cloud_config', 'port_scan'], {concurrency: 4, rate: 2}); "
            "console.log(JSON.stringify({yaml: out.yaml, warnings: out.warnings || []}));",
        ],
        capture_output=True, text=True, check=True,
    )
    payload = json.loads(res.stdout)
    parsed = yaml.safe_load(payload["yaml"])
    dom_params = parsed["checks"]["dom_xss"]["parameters"]
    assert isinstance(dom_params, list) and len(dom_params) >= 4
    assert "q" in dom_params

    warnings = payload["warnings"]
    assert any("cloud_config" in w.lower() for w in warnings)
    assert any("port_scan" in w.lower() for w in warnings)
    assert "cloud_config" in res.stderr.lower()
    assert "port_scan" in res.stderr.lower()

    scan_jsx = (repo_root / "frontend" / "src" / "pages" / "Scan.jsx").read_text(encoding="utf-8")
    assert "job.warnings" in scan_jsx
    assert "cloud_config" in scan_jsx and "port_scan" in scan_jsx
