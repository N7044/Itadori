"""Phase 2b tests for unified mobile-scan (apk-scan + ipa-scan)."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from challenger.apkscan import run_apk_scan
from challenger.cli import app
from challenger.ipascan import run_ipa_scan
from challenger.mobilescan import (
    MobileScanError,
    _audit_root_detection_absence,
    run_mobile_scan,
    write_reports,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "weapons"
runner = CliRunner()


def test_mobile_scan_android_apk(tmp_path: Path):
    target = FIXTURES / "sample.apk"
    report = run_mobile_scan(str(target))
    apk_report = run_apk_scan(str(target))
    assert report["tool"] == "challenger-mobile-scan"
    assert report["platform"] == "android"
    assert report["report_id"].startswith("mobile-scan-")
    assert report["app"]["package"] == "com.example.goldendemo"
    assert report["counts_by_severity"] == apk_report["counts_by_severity"]
    assert report["counts_by_kind"] == apk_report["counts_by_kind"]
    assert [(f["rule"], f["file"]) for f in report["findings"]] == [
        (f["rule"], f["file"]) for f in apk_report["findings"]
    ]
    paths = write_reports(report, tmp_path)
    assert Path(paths["json"]).is_file()
    assert Path(paths["markdown"]).is_file()
    assert Path(paths["txt"]).is_file()


def test_mobile_scan_ios_ipa(tmp_path: Path):
    target = FIXTURES / "sample.ipa"
    report = run_mobile_scan(str(target))
    ipa_report = run_ipa_scan(str(target))
    assert report["tool"] == "challenger-mobile-scan"
    assert report["platform"] == "ios"
    assert report["report_id"].startswith("mobile-scan-")
    assert report["app"]["bundle_id"] == "com.example.goldendemo"
    assert report["counts_by_severity"] == ipa_report["counts_by_severity"]
    assert report["counts_by_kind"] == ipa_report["counts_by_kind"]
    assert [(f["rule"], f["file"]) for f in report["findings"]] == [
        (f["rule"], f["file"]) for f in ipa_report["findings"]
    ]
    paths = write_reports(report, tmp_path)
    assert Path(paths["json"]).is_file()
    assert Path(paths["markdown"]).is_file()
    assert Path(paths["txt"]).is_file()


def test_mobile_scan_rejects_unknown_input(tmp_path: Path):
    bogus = tmp_path / "notes.txt"
    bogus.write_text("hello", encoding="utf-8")
    with pytest.raises(MobileScanError):
        run_mobile_scan(str(bogus))


def test_cli_mobile_scan_and_legacy_aliases(tmp_path: Path):
    res_apk = runner.invoke(app, ["mobile-scan", str(FIXTURES / "sample.apk"), "-o", str(tmp_path / "apk")])
    assert res_apk.exit_code == 1
    assert "MOBILE SECURITY SCAN" in res_apk.output
    assert "android" in res_apk.output

    res_ipa = runner.invoke(app, ["mobile-scan", str(FIXTURES / "sample.ipa"), "-o", str(tmp_path / "ipa")])
    assert res_ipa.exit_code == 1
    assert "MOBILE SECURITY SCAN" in res_ipa.output
    assert "ios" in res_ipa.output

    # Legacy aliases continue working unchanged
    res_apk_alias = runner.invoke(app, ["apk-scan", str(FIXTURES / "sample.apk"), "-o", str(tmp_path / "apk_legacy")])
    assert res_apk_alias.exit_code == 1
    assert list((tmp_path / "apk_legacy").glob("apk-scan-*.json"))

    res_ipa_alias = runner.invoke(app, ["ipa-scan", str(FIXTURES / "sample.ipa"), "-o", str(tmp_path / "ipa_legacy")])
    assert res_ipa_alias.exit_code == 1
    assert list((tmp_path / "ipa_legacy").glob("ipa-scan-*.json"))


# ---------------------------------------------------------------- root-detection absence

def test_root_detection_absent_for_security_sensitive_package(tmp_path: Path):
    rec_out = tmp_path / "rec"
    pkg_dir = rec_out / "sources" / "com" / "example" / "banking"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "Login.java").write_text("public class Login { }\n")
    finding = _audit_root_detection_absence("com.example.banking", rec_out)
    assert finding is not None
    assert finding["rule"] == "mobile.recovery.root-detection-absent"
    assert finding["severity"] == "low"


def test_root_detection_present_no_finding(tmp_path: Path):
    rec_out = tmp_path / "rec"
    pkg_dir = rec_out / "sources" / "com" / "example" / "banking"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "Login.java").write_text(
        'if (SafetyNetApi.attest(mGoogleApiClient, nonce) == success) { }\n'
    )
    assert _audit_root_detection_absence("com.example.banking", rec_out) is None


def test_root_detection_non_sensitive_package_no_finding(tmp_path: Path):
    rec_out = tmp_path / "rec"
    pkg_dir = rec_out / "sources" / "com" / "example" / "game"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "Login.java").write_text("public class Login { }\n")
    assert _audit_root_detection_absence("com.example.game", rec_out) is None


def test_root_detection_ignores_framework_libraries(tmp_path: Path):
    rec_out = tmp_path / "rec"
    app_dir = rec_out / "sources" / "com" / "example" / "banking"
    app_dir.mkdir(parents=True)
    (app_dir / "Login.java").write_text("public class Login { }\n")
    # Framework file with a root-check-looking string must not suppress finding
    framework_dir = rec_out / "sources" / "com" / "google" / "android" / "gms"
    framework_dir.mkdir(parents=True)
    (framework_dir / "SafetyNet.java").write_text("SafetyNetApi.attest(...);\n")
    finding = _audit_root_detection_absence("com.example.banking", rec_out)
    assert finding is not None
    assert finding["rule"] == "mobile.recovery.root-detection-absent"
