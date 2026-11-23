"""Tests for challenger.ipascan — Weapon 8 (iOS static analysis).

Fixtures are fully synthetic: a fake IPA zip is built in-test with a binary
Info.plist (plistlib), a CMS-wrapped provisioning profile, a fake Mach-O
blob with planted strings, and bundled JS with a planted secret.
"""

from __future__ import annotations

import io
import json
import plistlib
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from challenger.ipascan import (
    IpaFacts,
    IpaScanError,
    audit_plist,
    extract_endpoints,
    extract_facts,
    run_ipa_scan,
    scan_api_sinks,
    _parse_mobileprovision,
)
from challenger.reposcan import SourceFile


# ---------------------------------------------------------------- builders

def build_ipa(*, info: dict | None = None, exe_strings: bytes = b"",
              provision: dict | None = None,
              extra_files: dict[str, bytes] | None = None) -> bytes:
    info = info or {}
    info.setdefault("CFBundleIdentifier", "com.example.demo")
    info.setdefault("CFBundleShortVersionString", "1.0")
    info.setdefault("CFBundleVersion", "42")
    info.setdefault("CFBundleExecutable", "DemoApp")
    info.setdefault("MinimumOSVersion", "15.0")
    plist_bytes = plistlib.dumps(info, fmt=plistlib.FMT_BINARY)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", plist_bytes)
        zf.writestr("Payload/Demo.app/DemoApp", exe_strings or b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
        if provision is not None:
            inner = plistlib.dumps(provision, fmt=plistlib.FMT_XML)
            # fake CMS envelope: random padding around the XML plist
            zf.writestr("Payload/Demo.app/embedded.mobileprovision",
                        b"\x30\x82CMSJUNK\x00\x00" + inner + b"\x00" * 32)
        for name, content in (extra_files or {}).items():
            zf.writestr(f"Payload/Demo.app/{name}", content)
    return buf.getvalue()


# ---------------------------------------------------------------- facts extraction

def test_extract_facts_binary_plist(tmp_path: Path):
    p = tmp_path / "demo.ipa"
    p.write_bytes(build_ipa(info={
        "CFBundleIdentifier": "com.acme.bank",
        "CFBundleShortVersionString": "3.2.1",
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["acmebank", "acme-auth"]}],
        "NSLocationAlwaysUsageDescription": "we watch you",
    }))
    facts, corpus, stats = extract_facts(p)
    assert facts.bundle_id == "com.acme.bank"
    assert facts.version == "3.2.1"
    assert facts.url_schemes == ["acmebank", "acme-auth"]
    assert "NSLocationAlwaysUsageDescription" in facts.permission_keys
    assert stats["bundle_files"] >= 2
    assert any(f.relpath == "Info.plist" for f in corpus)
    assert any(f.relpath == "strings/DemoApp" for f in corpus)


def test_extract_facts_rejects_non_zip(tmp_path: Path):
    p = tmp_path / "junk.ipa"
    p.write_bytes(b"not a zip at all")
    with pytest.raises(IpaScanError):
        extract_facts(p)


def test_extract_facts_rejects_missing_infoplist(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("random.txt", b"hi")
    p = tmp_path / "bad.ipa"
    p.write_bytes(buf.getvalue())
    with pytest.raises(IpaScanError):
        extract_facts(p)


def test_parse_mobileprovision_extracts_entitlements():
    prov = {"Name": "Dev Profile", "Entitlements": {"get-task-allow": True},
            "ExpirationDate": datetime(2027, 1, 1, tzinfo=timezone.utc)}
    inner = plistlib.dumps(prov, fmt=plistlib.FMT_XML)
    blob = b"\x30\x82fake" + inner + b"\x00" * 16
    parsed = _parse_mobileprovision(blob)
    assert parsed["Entitlements"]["get-task-allow"] is True
    assert parsed["Name"] == "Dev Profile"


# ---------------------------------------------------------------- plist lens

def test_audit_plist_ats_arbitrary_loads_high():
    facts = IpaFacts(ats={"NSAllowsArbitraryLoads": True})
    findings = audit_plist(facts)
    f = next(f for f in findings if f["rule"] == "ipa.plist.ats-arbitrary-loads")
    assert f["severity"] == "high"


def test_audit_plist_ats_exception_domain():
    facts = IpaFacts(ats={"NSExceptionDomains": {
        "cdn.oldvendor.com": {"NSExceptionAllowsInsecureHTTPLoads": True}}})
    findings = audit_plist(facts)
    assert any(f["rule"] == "ipa.plist.ats-exception-domain"
               and "cdn.oldvendor.com" in f["excerpt"] for f in findings)


def test_audit_plist_get_task_allow_is_debuggable():
    facts = IpaFacts(get_task_allow=True, profile_name="Dev")
    findings = audit_plist(facts)
    f = next(f for f in findings if f["rule"] == "ipa.provision.get-task-allow")
    assert f["severity"] == "high"
    assert "Dev" in f["excerpt"]


def test_audit_plist_file_sharing_and_permissions():
    facts = IpaFacts(file_sharing=True,
                     permission_keys=["NSLocationAlwaysUsageDescription",
                                      "NSCameraUsageDescription"])
    findings = audit_plist(facts)
    rules = {f["rule"] for f in findings}
    assert "ipa.plist.file-sharing-enabled" in rules
    assert "ipa.plist.sensitive-permission" in rules
    loc = next(f for f in findings if "Location" in f["excerpt"])
    assert loc["severity"] == "medium"


def test_audit_plist_clean_profile_absent_note():
    findings = audit_plist(IpaFacts())
    assert [f["rule"] for f in findings] == ["ipa.provision.missing"]


# ---------------------------------------------------------------- sinks/endpoints

def test_scan_api_sinks_tls_bypass():
    corpus = [SourceFile("strings/App", Path("App"),
                         "setAllowsAnyHTTPSCertificate:forHost:\nNSLog\nUIWebView")]
    findings = scan_api_sinks(corpus)
    rules = {f["rule"] for f in findings}
    assert "ipa.api.tls-validation-disabled" in rules
    assert rules & {"ipa.api.deprecated-webview", "ipa.api.sensitive-logging"}
    tls = next(f for f in findings if f["rule"] == "ipa.api.tls-validation-disabled")
    assert tls["severity"] == "high"


def test_scan_api_sinks_clean():
    corpus = [SourceFile("strings/App", Path("App"), "WKWebView evaluateJavaScript")]
    assert scan_api_sinks(corpus) == []


def test_extract_endpoints_filters_versions_and_benign():
    corpus = [SourceFile("s", Path("s"),
                         "https://www.apple.com/legal "
                         "http://api.staging.internal:8080/v1 "
                         "1.3.6.1 5.1.0.0 45.33.32.156")]
    findings, inventory = extract_endpoints(corpus)
    assert "http://api.staging.internal:8080/v1" in inventory
    assert "45.33.32.156" in inventory
    assert not any("apple.com" in u for u in inventory)
    assert "5.1.0.0" not in inventory
    assert any(f["rule"] == "ipa.endpoint.cleartext-http" for f in findings)


# ---------------------------------------------------------------- end to end

def test_run_ipa_scan_end_to_end(tmp_path: Path):
    p = tmp_path / "vuln.ipa"
    p.write_bytes(build_ipa(
        info={
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            "UIFileSharingEnabled": True,
            "NSLocationAlwaysUsageDescription": "track",
        },
        exe_strings=(b"\xcf\xfa\xed\xfe fake mach-o header padding! "
                     b"setAllowsAnyHTTPSCertificate http://api.insecure.internal/login "
                     b"kSecAttrAccessibleAlways " + b"\x00" * 32),
        provision={"Name": "InHouse", "Entitlements": {"get-task-allow": True}},
        extra_files={"main.js": b"const k = 'AKIAIOSFODNN7EXAMPLE';\n"},
    ))
    report = run_ipa_scan(str(p))
    assert report["report_id"].startswith("ipa-scan-")
    kinds = {f["kind"] for f in report["findings"]}
    assert {"plist", "api_sink", "secret"} <= kinds
    sev = report["counts_by_severity"]
    assert sev.get("high", 0) >= 2  # ATS arbitrary loads + get-task-allow
    # raw secret must never appear in the report
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(report)
    # endpoints lens found the planted cleartext URL
    assert any("api.insecure.internal" in e for e in report["endpoints"])


def test_run_ipa_scan_missing_file(tmp_path: Path):
    with pytest.raises(IpaScanError):
        run_ipa_scan(str(tmp_path / "nope.ipa"))
