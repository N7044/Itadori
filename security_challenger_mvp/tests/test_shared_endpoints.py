"""Unit tests for challenger.shared.endpoints (Phase 1 extraction)."""

from __future__ import annotations

from pathlib import Path

from challenger.reposcan import SourceFile
from challenger.shared.endpoints import (
    APK_BENIGN_HOSTS,
    DESKTOP_BENIGN_HOSTS,
    IPA_BENIGN_HOSTS,
    extract_endpoints,
)


def _sf(text: str, relpath: str = "strings") -> SourceFile:
    return SourceFile(relpath, Path(relpath), text)


def test_extract_endpoints_apk_profile():
    corpus = [
        _sf(
            "https://schemas.android.com/apk/res/android "
            "http://api.apk-test.internal/login "
            "45.33.32.156 10.0.0.5 5.1.0.0"
        )
    ]
    findings, inventory = extract_endpoints(
        corpus,
        rule_prefix="apk",
        file_label="dex-strings",
        ip_description="Hardcoded IP address in DEX strings — possible pinned backend/C2 (CWE-798)",
        benign_hosts=APK_BENIGN_HOSTS,
    )
    assert inventory == ["http://api.apk-test.internal/login", "45.33.32.156"]
    assert [f["rule"] for f in findings] == [
        "apk.endpoint.cleartext-http",
        "apk.endpoint.hardcoded-ip",
    ]
    assert all(f["file"] == "dex-strings" for f in findings)


def test_extract_endpoints_ipa_and_desktop_profiles():
    corpus = [_sf("https://developer.apple.com/docs http://msdn.microsoft.com/x http://c2.example.internal/a")]
    _, ipa_inv = extract_endpoints(corpus, rule_prefix="ipa", benign_hosts=IPA_BENIGN_HOSTS)
    assert "developer.apple.com" not in str(ipa_inv)
    assert "msdn.microsoft.com" in str(ipa_inv)

    findings, desk_inv = extract_endpoints(
        corpus,
        rule_prefix="desktop",
        benign_hosts=DESKTOP_BENIGN_HOSTS,
    )
    assert "msdn.microsoft.com" not in str(desk_inv)
    assert any(f["rule"] == "desktop.endpoint.cleartext-http" for f in findings)
