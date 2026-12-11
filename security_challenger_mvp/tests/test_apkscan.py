"""Unit tests for challenger.apkscan — pure lenses over synthetic facts/corpus.

No real APK fixture required: the androguard adapter (extract_facts) is thin and
validated separately against real APKs; the analysis lenses are pure functions.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from challenger.apkscan import (
    ApkScanError,
    ManifestFacts,
    audit_manifest,
    build_report,
    extract_endpoints,
    render_markdown,
    resolve_input,
    run_apk_scan,
    scan_api_sinks,
)
from challenger.reposcan import SourceFile, load_builtin_secret_rules, scan_secrets


def _sf(text: str, relpath: str = "dex-strings/classes.dex") -> SourceFile:
    return SourceFile(relpath, Path(relpath), text)


# ---------------------------------------------------------------- manifest audit

def test_audit_manifest_debuggable_is_high():
    facts = ManifestFacts(package="com.example", debuggable=True)
    rules = {f["rule"] for f in audit_manifest(facts)}
    assert "apk.manifest.debuggable" in rules
    sev = {f["rule"]: f["severity"] for f in audit_manifest(facts)}
    assert sev["apk.manifest.debuggable"] == "high"


def test_audit_manifest_clean_app_minimal_findings():
    facts = ManifestFacts(
        package="com.example", target_sdk="34",
        allow_backup=False, cleartext_traffic=False,
        has_network_security_config=True,
        components=[("activity", "MainActivity", False, False, False)],
    )
    findings = audit_manifest(facts)
    assert findings == []


def test_audit_manifest_allow_backup_and_cleartext():
    facts = ManifestFacts(allow_backup=True, cleartext_traffic=True,
                          has_network_security_config=True)
    sev = {f["rule"]: f["severity"] for f in audit_manifest(facts)}
    assert sev["apk.manifest.allow-backup"] == "medium"
    assert sev["apk.manifest.cleartext-traffic"] == "medium"


def test_audit_manifest_missing_nsc_is_informational():
    facts = ManifestFacts(has_network_security_config=False)
    sev = {f["rule"]: f["severity"] for f in audit_manifest(facts)}
    assert sev["apk.manifest.no-network-security-config"] == "informational"


def test_audit_manifest_exported_without_permission():
    facts = ManifestFacts(
        components=[
            ("activity", "com.example.ExportMe", True, False, True),   # finding
            ("activity", "com.example.Guarded", True, True, True),     # permission-guarded: no
            ("service", "com.example.Private", False, False, False),   # not exported: no
            ("receiver", "com.example.Implied", True, False, True),    # filter-implied export
        ],
    )
    findings = [f for f in audit_manifest(facts)
                if f["rule"] == "apk.manifest.exported-no-permission"]
    assert len(findings) == 2
    assert all(f["severity"] == "medium" for f in findings)
    assert any("ExportMe" in f["excerpt"] for f in findings)


def test_audit_manifest_dangerous_permissions():
    facts = ManifestFacts(
        permissions=[
            "android.permission.READ_SMS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.INTERNET",  # not dangerous: no finding
        ],
        has_network_security_config=True,
    )
    findings = [f for f in audit_manifest(facts)
                if f["rule"] == "apk.manifest.dangerous-permission"]
    assert len(findings) == 2
    assert all("INTERNET" not in f["excerpt"] for f in findings)


def test_audit_manifest_legacy_target_sdk():
    facts = ManifestFacts(target_sdk="21", has_network_security_config=True)
    rules = {f["rule"] for f in audit_manifest(facts)}
    assert "apk.manifest.legacy-target-sdk" in rules


# ---------------------------------------------------------------- endpoints

def test_extract_endpoints_cleartext_flagged_https_not():
    corpus = [_sf("https://api.example.com/v1\nhttp://insecure.example.com/login\n")]
    findings, inventory = extract_endpoints(corpus)
    assert "https://api.example.com/v1" in inventory
    assert "http://insecure.example.com/login" in inventory
    clear = [f for f in findings if f["rule"] == "apk.endpoint.cleartext-http"]
    assert len(clear) == 1
    assert "http://insecure.example.com/login" == clear[0]["excerpt"]
    assert all("https://" not in f["excerpt"] for f in clear)


def test_extract_endpoints_public_ip_flagged_private_skipped():
    corpus = [_sf("connect 8.8.8.8:53 or 10.0.0.1 or 192.168.1.5 or 127.0.0.1")]
    findings, inventory = extract_endpoints(corpus)
    ip_findings = [f for f in findings if f["rule"] == "apk.endpoint.hardcoded-ip"]
    assert [f["excerpt"] for f in ip_findings] == ["8.8.8.8:53"]
    assert "10.0.0.1" not in inventory


def test_extract_endpoints_dedupes():
    corpus = [_sf("https://dup.example.net " * 5)]
    _findings, inventory = extract_endpoints(corpus)
    assert inventory.count("https://dup.example.net") == 1


def test_extract_endpoints_filters_namespace_noise():
    corpus = [_sf("http://schema.org/ActivateAction\nhttp://www.w3.org/2001/XMLSchema\n"
                  "https://real-api.bank.com/v2/transfer\n")]
    findings, inventory = extract_endpoints(corpus)
    assert inventory == ["https://real-api.bank.com/v2/transfer"]
    assert all("schema.org" not in f["excerpt"] for f in findings)


# ---------------------------------------------------------------- api sinks

def test_api_sinks_trust_all_and_weak_crypto():
    corpus = [_sf("org/apache/http/conn/ssl/AllowAllHostnameVerifier\nDESede/CBC/PKCS5Padding\n")]
    findings = scan_api_sinks(corpus)
    rules = {f["rule"] for f in findings}
    assert "apk.api.trust-all-hostname-verifier" in rules
    assert "apk.api.weak-crypto-des" in rules


def test_api_sinks_world_readable():
    corpus = [_sf("MODE_WORLD_READABLE")]
    rules = {f["rule"] for f in scan_api_sinks(corpus)}
    assert "apk.api.world-readable-file" in rules


def test_api_sinks_clean_corpus_no_findings():
    corpus = [_sf("hello world\ncom/example/MainActivity\nLorem ipsum dolor sit amet\n")]
    assert scan_api_sinks(corpus) == []


def test_api_sinks_match_cap():
    corpus = [_sf("X509TrustManager\n" * 500)]
    findings = [f for f in scan_api_sinks(corpus)
                if f["rule"] == "apk.api.custom-trust-manager"]
    assert len(findings) <= 25


# ---------------------------------------------------------------- report

def test_build_report_sorts_and_counts():
    facts = ManifestFacts(package="com.example", version_name="1.0")
    stats = {"apk_sha256": "x", "apk_bytes": 10, "dex_files": 1,
             "dex_strings": 1, "corpus_files": 1}
    hi = {"kind": "manifest", "rule": "r.high", "severity": "high",
          "confidence": "high", "description": "d", "file": "f", "line": 0, "excerpt": ""}
    low = {"kind": "endpoint", "rule": "r.low", "severity": "low",
           "confidence": "high", "description": "d", "file": "f", "line": 0, "excerpt": ""}
    report = build_report(target="t.apk", facts=facts, stats=stats, duration_s=0.1,
                          manifest_findings=[low], secret_findings=[],
                          endpoint_findings=[], endpoints=[], sink_findings=[hi])
    assert report["findings"][0]["rule"] == "r.high"
    assert report["counts_by_severity"] == {"low": 1, "high": 1}
    assert report["counts_by_kind"] == {"manifest": 1, "endpoint": 1}
    md = render_markdown(report)
    assert "APK Scan — t.apk" in md
    assert "r.high" in md


# ---------------------------------------------------------------- error paths

def test_resolve_input_missing_file(tmp_path):
    with pytest.raises(ApkScanError):
        resolve_input(str(tmp_path / "nope.apk"), tmp_path)


def test_run_apk_scan_rejects_non_apk(tmp_path):
    junk = tmp_path / "junk.apk"
    junk.write_text("not a zip at all")
    with pytest.raises(ApkScanError):
        run_apk_scan(str(junk))


def test_resolve_input_url_fetch_failure(tmp_path):
    def boom(*a, **k):
        raise RuntimeError("network down")

    with pytest.raises(ApkScanError):
        resolve_input("https://example.com/app.apk", tmp_path, get=boom)


# ------------------------------------------- dex credential literals (audit gap fix)
# Ground truth: InsecureShop stores userCreds["shopuser"] = "!ns3csh0p" in Kotlin
# code; compiled DEX string pools hold such credentials as ISOLATED literals with
# no assignment context, so context-anchored secret rules can never match them.

_DEX_BENIGN_NOISE = "\n".join([
    "hijackFocus",                    # camelCase method name, no digit
    "Lcom/insecureshop/Util;",        # DEX type descriptor
    "MainActivity$1",                 # synthetic inner-class name
    "aGVsbG8gd29ybGQ=",               # base64 blob with padding
    "https://api.example.com/v1",     # URL
    "welcome_title",                  # resource identifier
    "setJavaScriptEnabled",           # method name, no digit
    "%1$s",                           # format string (too short)
    # shapes observed in a real 51k-string DEX pool audit (all must stay silent):
    "$i$f$filter-jgv0xPQ",            # Kotlin inline-function metadata
    "$i$a$-let-StringsKt__StringsJVMKt$repeat$2",
    "copy-RFiDyg4$default",           # Kotlin mangled function name
    "$this$component1",               # Kotlin lambda parameter metadata
    "kotlin.sequences.SequencesKt___SequencesKt$scan$1",
    "(?:one|[0-9]+([a-z](?=[^a-z]|$)|st|nd|rd|th)?)",  # embedded regex fragment
    "cpu[0-9]+",                      # bracketed pattern
    "geo:0,0?q=",                     # URI-scheme shape
    "\x00\x08\x00\x182\x020\x01B\x15\x12\x06",  # binary proto blob
    # shapes observed in the InsecureBankv2 40k-string audit:
    "android.support.v7.mediarouter:MediaRouteChooserDialogFragment",
    "max-stale=3600",                 # HTTP cache directive
    "hit_first_send_time=0",          # config key=value pair
    "&v=a65833898",                   # query-string fragment
])


def test_dex_credential_literal_rule_catches_password_shaped_strings():
    corpus = [_sf("!ns3csh0p\nJack@123$\n" + _DEX_BENIGN_NOISE)]
    findings = scan_secrets(corpus, load_builtin_secret_rules())
    hits = [f for f in findings if f["rule"] == "android-dex-credential-literal"]
    assert len(hits) == 2, hits
    assert all(f["file"] == "dex-strings/classes.dex" for f in hits)
    assert all(f["kind"] == "secret" for f in hits)
    # raw secrets are never stored - excerpts must be masked
    joined = " ".join(f["excerpt"] for f in hits)
    assert "!ns3csh0p" not in joined
    assert "Jack@123$" not in joined


def test_dex_credential_literal_rule_rejects_benign_dex_strings():
    corpus = [_sf(_DEX_BENIGN_NOISE)]
    findings = scan_secrets(corpus, load_builtin_secret_rules())
    hits = [f for f in findings if f["rule"] == "android-dex-credential-literal"]
    assert hits == [], hits


def test_dex_credential_literal_rule_scoped_away_from_repo_paths():
    # include_paths gate: the rule must never run on normal source files,
    # where assignment-context rules already apply (FP protection for reposcan).
    corpus = [_sf("!ns3csh0p\nJack@123$\n", relpath="src/main/java/com/x/Login.java")]
    findings = scan_secrets(corpus, load_builtin_secret_rules())
    hits = [f for f in findings if f["rule"] == "android-dex-credential-literal"]
    assert hits == []


# ------------------------------------------- webview settings sinks (audit gap fix)
# Ground truth: InsecureShop enables dangerous WebView settings but has NO
# addJavascriptInterface - the bridge rule was right to stay silent; the gap was
# missing sinks for the settings themselves (present as method-name strings).

def test_api_sinks_webview_settings_rules():
    corpus = [_sf("setJavaScriptEnabled\nsetAllowUniversalAccessFromFileURLs\n"
                  "onReceivedSslError\nproceed\n")]
    rules = {f["rule"] for f in scan_api_sinks(corpus)}
    assert "apk.api.webview-js-enabled" in rules
    assert "apk.api.webview-file-universal-access" in rules
    assert "apk.api.webview-ssl-error-handler" in rules
    # no bridge marker present - bridge rule must stay silent (no false positive)
    assert "apk.api.webview-js-bridge" not in rules


def test_api_sinks_webview_settings_absent_on_clean_corpus():
    corpus = [_sf("getString\nfindViewById\nonCreate\n")]
    rules = {f["rule"] for f in scan_api_sinks(corpus)}
    assert "apk.api.webview-js-enabled" not in rules
    assert "apk.api.webview-file-universal-access" not in rules
    assert "apk.api.webview-ssl-error-handler" not in rules
