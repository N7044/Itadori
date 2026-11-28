"""Tests for hosted UI forge, upload staging, capabilities, and SPA serving."""

import io
import json
import threading
import urllib.error
import urllib.request
import zipfile

import pytest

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
