"""Android APK security scanning: .apk file or URL -> report.

Fourth weapon beside DAST, repo-scan, and git-scan. Four lenses:
  1. manifest — AndroidManifest.xml audit (debuggable, backup, cleartext,
     exported components, dangerous permissions)
  2. secrets  — the battle-tested challenger secrets engine over every DEX
     string constant and bundled resource string
  3. endpoints — hardcoded URLs / hosts / IPs extracted from DEX strings
  4. api_sinks — dangerous API / class-reference patterns (trust-all TLS,
     weak crypto constants, world-readable files, ...)

Analysis is fully static and offline; the APK is never executed. Static
findings are candidates, not confirmations — confidence is labeled honestly.
"""

from __future__ import annotations

import hashlib
import io
import re
import shutil
import tempfile
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import httpx

from challenger.reposcan import (
    SourceFile,
    load_builtin_secret_rules,
    scan_secrets,
)

TOOL = "challenger-apk-scan"

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


class ApkScanError(Exception):
    """User-facing failure: bad input, fetch failure, corrupt/unparseable APK."""


def _require_androguard():
    try:
        from androguard.core.apk import APK  # noqa: F401
        from androguard.core.dex import DEX  # noqa: F401
    except ImportError as exc:
        raise ApkScanError(
            "APK analysis requires the optional 'apk' extra: "
            "uv sync --extra apk  (or: pip install androguard)"
        ) from exc


# ---------------------------------------------------------------- input

_URL_INPUT_RE = re.compile(r"^https?://", re.IGNORECASE)


def resolve_input(target: str, dest_dir: Path, *,
                  get: Callable[..., Any] = httpx.get) -> tuple[Path, str]:
    """Return (local_apk_path, source_label) for a local path or http(s) URL."""
    if _URL_INPUT_RE.match(target.strip()):
        url = target.strip()
        try:
            resp = get(url, timeout=60.0, follow_redirects=True,
                       headers={"User-Agent": "security-challenger/apk-scan"})
            resp.raise_for_status()
        except Exception as exc:
            raise ApkScanError(f"failed to fetch {url}: {exc}") from exc
        local = dest_dir / "target.apk"
        local.write_bytes(resp.content)
        return local, url
    local = Path(target)
    if not local.is_file():
        raise ApkScanError(f"not an APK file or http(s) URL: {target!r}")
    return local, str(local)


# ---------------------------------------------------------------- extraction

@dataclass
class ManifestFacts:
    package: str = ""
    version_name: str = ""
    version_code: str = ""
    min_sdk: str = ""
    target_sdk: str = ""
    debuggable: bool = False
    allow_backup: bool | None = None
    cleartext_traffic: bool | None = None
    has_network_security_config: bool = False
    permissions: list[str] = field(default_factory=list)
    # (kind, name, exported, has_permission, has_intent_filter)
    components: list[tuple[str, str, bool, bool, bool]] = field(default_factory=list)


_MAX_CORPUS_CHARS = 4 * 1024 * 1024  # per pseudo-file


def _cap(text_parts: list[str], cap: int = _MAX_CORPUS_CHARS) -> str:
    out, total = [], 0
    for part in text_parts:
        if total >= cap:
            break
        out.append(part)
        total += len(part) + 1
    return "\n".join(out)


def extract_facts(apk_path: Path) -> tuple[ManifestFacts, list[SourceFile], dict]:
    """Parse the APK. Returns (manifest facts, text corpus pseudo-files, stats).

    The corpus is what the secrets/sinks lenses run over: DEX string constants
    plus resource strings, one pseudo-file each.
    """
    _require_androguard()
    from androguard.core.apk import APK
    from androguard.core.dex import DEX

    raw = apk_path.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    if not zipfile.is_zipfile(io.BytesIO(raw)):
        raise ApkScanError(f"not a valid APK (zip) file: {apk_path}")

    try:
        a = APK(apk_path)
    except Exception as exc:
        raise ApkScanError(f"failed to parse APK: {exc}") from exc
    if not a.is_valid_APK():
        raise ApkScanError(f"not a valid APK: {apk_path}")

    facts = ManifestFacts(
        package=a.get_package() or "",
        version_name=a.get_androidversion_name() or "",
        version_code=str(a.get_androidversion_code() or ""),
        min_sdk=str(a.get_min_sdk_version() or ""),
        target_sdk=str(a.get_target_sdk_version() or ""),
    )
    facts.permissions = list(a.get_permissions() or [])

    try:
        manifest = a.get_android_manifest_axml().get_xml_obj()
        app = manifest.find("application")
        if app is not None:
            facts.debuggable = app.get(f"{_ANDROID_NS}debuggable") == "true"
            ab = app.get(f"{_ANDROID_NS}allowBackup")
            facts.allow_backup = None if ab is None else ab == "true"
            ct = app.get(f"{_ANDROID_NS}usesCleartextTraffic")
            facts.cleartext_traffic = None if ct is None else ct == "true"
            facts.has_network_security_config = (
                app.get(f"{_ANDROID_NS}networkSecurityConfig") is not None
            )
            for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
                for el in app.findall(kind):
                    name = el.get(f"{_ANDROID_NS}name") or "?"
                    exported_attr = el.get(f"{_ANDROID_NS}exported")
                    has_filter = el.find("intent-filter") is not None
                    # Android 12+: exported defaults to true iff intent-filter present;
                    # pre-31 defaults vary — treat explicit true or filter-implied as exported.
                    if exported_attr is not None:
                        exported = exported_attr == "true"
                    else:
                        exported = has_filter
                    has_perm = el.get(f"{_ANDROID_NS}permission") is not None
                    facts.components.append((kind, name, exported, has_perm, has_filter))
    except Exception:
        pass  # manifest audit degrades to permission-only findings

    # ---- corpus: DEX string constants + resource strings
    corpus: list[SourceFile] = []
    dex_names = list(a.get_dex_names() or [])
    total_strings = 0
    for i, dex_raw in enumerate(a.get_all_dex()):
        name = dex_names[i] if i < len(dex_names) else f"classes{i + 1}.dex"
        try:
            strings = [s for s in DEX(dex_raw).get_strings() if s and s.strip()]
        except Exception:
            continue
        total_strings += len(strings)
        corpus.append(SourceFile(f"dex-strings/{name}", Path(name), _cap(sorted(strings))))

    try:
        arsc = a.get_android_resources()
        if arsc is not None:
            res_strings: list[str] = []
            for pkg in arsc.get_packages_names():
                try:
                    res_strings.append(arsc.get_string_resources(pkg))
                except Exception:
                    continue
            if res_strings:
                corpus.append(SourceFile("resources.arsc", Path("resources.arsc"),
                                         _cap(res_strings)))
    except Exception:
        pass

    stats = {
        "apk_sha256": sha256,
        "apk_bytes": len(raw),
        "dex_files": len(dex_names),
        "dex_strings": total_strings,
        "corpus_files": len(corpus),
    }
    return facts, corpus, stats


# ---------------------------------------------------------------- lens 1: manifest

_DANGEROUS_PERMISSIONS: dict[str, tuple[str, str]] = {
    # permission -> (severity, why)
    "android.permission.READ_SMS": ("medium", "can read SMS — OTP theft risk (CWE-200)"),
    "android.permission.SEND_SMS": ("medium", "can send SMS — toll fraud risk (CWE-200)"),
    "android.permission.RECORD_AUDIO": ("low", "can record audio (CWE-200)"),
    "android.permission.CAMERA": ("low", "can access camera (CWE-200)"),
    "android.permission.ACCESS_FINE_LOCATION": ("low", "precise location tracking (CWE-200)"),
    "android.permission.READ_CONTACTS": ("low", "can read contacts (CWE-200)"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "medium", "accessibility service — full UI control / overlay abuse risk (CWE-200)"),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "medium", "can install other APKs — dropper risk (CWE-200)"),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "low", "can draw overlays — tapjacking/phishing risk (CWE-200)"),
}

_MAX_EXPORTED_FINDINGS = 50


def audit_manifest(facts: ManifestFacts) -> list[dict]:
    findings: list[dict] = []

    def add(severity: str, rule: str, description: str, excerpt: str,
            confidence: str = "high") -> None:
        findings.append({
            "kind": "manifest", "rule": rule, "severity": severity,
            "confidence": confidence, "description": description,
            "file": "AndroidManifest.xml", "line": 0, "excerpt": excerpt[:240],
        })

    if facts.debuggable:
        add("high", "apk.manifest.debuggable",
            "Application is debuggable — attackers can attach debuggers, inspect memory, "
            "and bypass runtime protections (CWE-489)",
            f'<application android:debuggable="true" package="{facts.package}">')
    if facts.allow_backup is True:
        add("medium", "apk.manifest.allow-backup",
            "android:allowBackup=true — app data extractable via adb backup on "
            "unlocked devices (CWE-200)",
            '<application android:allowBackup="true">')
    if facts.cleartext_traffic is True:
        add("medium", "apk.manifest.cleartext-traffic",
            "usesCleartextTraffic=true — app may send/receive unencrypted HTTP (CWE-319)",
            '<application android:usesCleartextTraffic="true">')
    if not facts.has_network_security_config:
        add("informational", "apk.manifest.no-network-security-config",
            "No networkSecurityConfig — no declarative cert pinning or cleartext policy",
            "<application> (no android:networkSecurityConfig)", confidence="high")

    exported_count = 0
    for kind, name, exported, has_perm, _has_filter in facts.components:
        if exported and not has_perm:
            exported_count += 1
            if exported_count <= _MAX_EXPORTED_FINDINGS:
                add("medium", "apk.manifest.exported-no-permission",
                    f"Exported {kind} with no permission guard — any app on the device "
                    f"can invoke it (CWE-926)",
                    f"<{kind} android:name=\"{name}\" android:exported=\"true\">",
                    confidence="medium")

    for perm in facts.permissions:
        hit = _DANGEROUS_PERMISSIONS.get(perm)
        if hit:
            sev, why = hit
            add(sev, "apk.manifest.dangerous-permission",
                f"Requests {perm.split('.')[-1]}: {why}", f'<uses-permission android:name="{perm}">')

    try:
        if facts.target_sdk and int(facts.target_sdk) < 23:
            add("low", "apk.manifest.legacy-target-sdk",
                f"targetSdk={facts.target_sdk} < 23 — no runtime permission model; all "
                "permissions granted at install time (CWE-250)",
                f"targetSdkVersion={facts.target_sdk}")
    except ValueError:
        pass
    return findings


# ---------------------------------------------------------------- lens 3: endpoints

_URL_RE = re.compile(r"https?://[^\s\"'<>)\\]{4,}", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?!(?:0|127|255)\.)\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")
_PRIVATE_IP_RE = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")
# version-number shapes (x.y.0.0) masquerade as IPs in string tables
_VERSION_LIKE_IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.0\.0(?::\d+)?$")

_MAX_ENDPOINTS = 300

# XML-namespace / schema hosts bundled libs embed as constants — never real
# backend endpoints; keeping them out kills the classic apkleaks noise class.
_BENIGN_ENDPOINT_HOSTS = {
    "schema.org", "w3.org", "www.w3.org", "schemas.android.com",
    "schemas.microsoft.com", "ns.adobe.com", "purl.org", "apache.org",
    "www.apache.org", "localhost", "example.com", "example.org",
    "android.com", "www.android.com", "opensource.google.com",
    "googleapis.com", "www.googleapis.com", "gooogle.com",
}


def _endpoint_host(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def extract_endpoints(corpus: list[SourceFile]) -> tuple[list[dict], list[str]]:
    """Hardcoded URLs/hosts from DEX strings. Returns (findings, inventory)."""
    urls: set[str] = set()
    ips: set[str] = set()
    for f in corpus:
        for m in _URL_RE.finditer(f.text):
            url = m.group(0).rstrip(".,;:!?]\"'")
            host = _endpoint_host(url)
            if len(url) < 200 and host and host not in _BENIGN_ENDPOINT_HOSTS:
                urls.add(url)
            if len(urls) >= _MAX_ENDPOINTS:
                break
        for m in _IP_RE.finditer(f.text):
            ip = m.group(0)
            if not _PRIVATE_IP_RE.match(ip) and not _VERSION_LIKE_IP_RE.match(ip):
                ips.add(ip)

    findings: list[dict] = []
    cleartext = sorted(u for u in urls if u.lower().startswith("http://"))
    for url in cleartext[:50]:
        findings.append({
            "kind": "endpoint", "rule": "apk.endpoint.cleartext-http",
            "severity": "low", "confidence": "high",
            "description": "Hardcoded cleartext HTTP endpoint — traffic interceptable (CWE-319)",
            "file": "dex-strings", "line": 0, "excerpt": url[:240],
        })
    for ip in sorted(ips)[:50]:
        findings.append({
            "kind": "endpoint", "rule": "apk.endpoint.hardcoded-ip",
            "severity": "low", "confidence": "medium",
            "description": "Hardcoded IP address in DEX strings — possible pinned backend/C2 (CWE-798)",
            "file": "dex-strings", "line": 0, "excerpt": ip,
        })
    inventory = sorted(urls) + sorted(ips)
    return findings, inventory[:_MAX_ENDPOINTS]


# ---------------------------------------------------------------- lens 4: api sinks

@dataclass(frozen=True)
class ApiSinkRule:
    id: str
    severity: str
    confidence: str
    description: str
    # string constant regex (applied to corpus) — candidate evidence only
    pattern: str
    cwe: str


API_SINK_RULES: list[ApiSinkRule] = [
    ApiSinkRule("apk.api.trust-all-hostname-verifier", "high", "medium",
                "AllowAllHostnameVerifier referenced — TLS hostname verification likely "
                "disabled (CWE-295)",
                r"AllowAllHostnameVerifier", "CWE-295"),
    ApiSinkRule("apk.api.custom-trust-manager", "medium", "low",
                "X509TrustManager implementation present — verify it does not accept all "
                "certificates (CWE-295)",
                r"X509TrustManager", "CWE-295"),
    ApiSinkRule("apk.api.weak-crypto-des", "medium", "medium",
                "DES/RC4 cipher constant in strings — weak cryptography (CWE-327)",
                r"(?<![A-Za-z0-9])(?:DESede|DES|RC4|RC2)(?:/|\b)", "CWE-327"),
    ApiSinkRule("apk.api.weak-hash-md5", "low", "medium",
                "MD5 digest constant in strings — weak hash (CWE-327)",
                r"(?<![A-Za-z0-9])MD5(?![A-Za-z0-9])", "CWE-327"),
    ApiSinkRule("apk.api.world-readable-file", "medium", "medium",
                "MODE_WORLD_READABLE / MODE_WORLD_WRITEABLE constant — file exposed to "
                "all apps (CWE-732)",
                r"MODE_WORLD_(?:READABLE|WRITEABLE)", "CWE-732"),
    ApiSinkRule("apk.api.webview-js-bridge", "medium", "low",
                "JavascriptInterface bridge marker — WebView JS-to-native bridge exposes "
                "app code to web content (CWE-749)",
                r"addJavascriptInterface|JavascriptInterface", "CWE-749"),
    ApiSinkRule("apk.api.runtime-exec", "medium", "low",
                "Runtime exec marker — app may execute shell commands (CWE-78)",
                r"java\.lang\.Runtime|getRuntime", "CWE-78"),
    ApiSinkRule("apk.api.dynamic-code-loading", "medium", "medium",
                "DexClassLoader/PathClassLoader marker — dynamic code loading can load "
                "unverified code (CWE-494)",
                r"DexClassLoader|PathClassLoader", "CWE-494"),
    ApiSinkRule("apk.api.external-storage-path", "low", "low",
                "External storage path constant — data on shared storage is world-readable "
                "on older devices (CWE-200)",
                r"/sdcard/|Android/data", "CWE-200"),
    ApiSinkRule("apk.api.telephony-identifiers", "low", "low",
                "Device identifier constant (IMEI/IMSI/device id) — hardware tracking (CWE-200)",
                r"\b(?:getDeviceId|getImei|getImsi)\b", "CWE-200"),
]

_MAX_SINK_MATCHES_PER_RULE = 25


def scan_api_sinks(corpus: list[SourceFile]) -> list[dict]:
    """Dangerous-API markers over the DEX string corpus.

    Method references and string constants both survive compilation into the
    DEX string pool, so marker presence means the app references the API —
    a candidate finding, not proof of the vulnerable code path.
    """
    findings: list[dict] = []
    compiled = [(r, re.compile(r.pattern)) for r in API_SINK_RULES]
    for rule, pattern in compiled:
        count = 0
        for f in corpus:
            for m in pattern.finditer(f.text):
                line_start = f.text.rfind("\n", 0, m.start()) + 1
                line_end = f.text.find("\n", m.end())
                excerpt = f.text[line_start: line_end if line_end != -1 else len(f.text)]
                findings.append({
                    "kind": "api_sink", "rule": rule.id, "severity": rule.severity,
                    "confidence": rule.confidence, "description": rule.description,
                    "cwe": rule.cwe, "file": f.relpath, "line": 0,
                    "excerpt": excerpt.strip()[:240],
                })
                count += 1
                if count >= _MAX_SINK_MATCHES_PER_RULE:
                    break
            if count >= _MAX_SINK_MATCHES_PER_RULE:
                break
    return findings


# ---------------------------------------------------------------- report

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def build_report(*, target: str, facts: ManifestFacts, stats: dict,
                 duration_s: float, manifest_findings: list[dict],
                 secret_findings: list[dict], endpoint_findings: list[dict],
                 endpoints: list[str], sink_findings: list[dict]) -> dict:
    findings = manifest_findings + secret_findings + endpoint_findings + sink_findings
    findings.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 9),
                                 f.get("file", ""), f.get("rule", "")))
    by_sev: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1
    return {
        "tool": TOOL,
        "target": target,
        "app": {
            "package": facts.package,
            "version_name": facts.version_name,
            "version_code": facts.version_code,
            "min_sdk": facts.min_sdk,
            "target_sdk": facts.target_sdk,
            "permissions": facts.permissions,
        },
        "stats": {**stats, "duration_seconds": round(duration_s, 2),
                  "api_sink_rules": len(API_SINK_RULES)},
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "endpoints": endpoints,
        "findings": findings,
    }


def render_markdown(report: dict) -> str:
    app = report["app"]
    lines = [
        f"# APK Scan — {report['target']}",
        "",
        f"- tool: `{report['tool']}`",
        f"- app: `{app['package']}` v{app['version_name']} ({app['version_code']}) · "
        f"minSdk {app['min_sdk']} · targetSdk {app['target_sdk']}",
        f"- size: {report['stats']['apk_bytes']:,} bytes · "
        f"dex files: {report['stats']['dex_files']} · "
        f"dex strings: {report['stats']['dex_strings']:,} · "
        f"duration: {report['stats']['duration_seconds']}s",
        f"- findings by severity: "
        + ", ".join(f"{k}={v}" for k, v in sorted(report["counts_by_severity"].items(),
                                                 key=lambda kv: _SEV_ORDER.get(kv[0], 9)))
        if report["counts_by_severity"] else "- findings: none",
        "",
        "> Static APK findings are candidates for review, not confirmed exploits.",
        "",
    ]
    if report["findings"]:
        lines += ["| severity | kind | rule | detail |",
                  "|---|---|---|---|"]
        for f in report["findings"]:
            loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
            detail = f"{f['description']} — `{f['excerpt']}`" if f.get("excerpt") else f["description"]
            lines.append(f"| {f['severity']} | {f['kind']} | {f['rule']} | {loc}: {detail} |")
    else:
        lines.append("No findings.")
    if report.get("endpoints"):
        lines += ["", f"## Hardcoded endpoints ({len(report['endpoints'])})", ""]
        lines += [f"- `{e}`" for e in report["endpoints"][:100]]
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict, out_dir: Path) -> dict[str, str]:
    import json as _json

    out_dir.mkdir(parents=True, exist_ok=True)
    base = out_dir / report["report_id"]
    paths = {}
    (p := base.with_suffix(".json")).write_text(_json.dumps(report, indent=2), encoding="utf-8")
    paths["json"] = str(p)
    (p := base.with_suffix(".md")).write_text(render_markdown(report), encoding="utf-8")
    paths["markdown"] = str(p)
    (p := base.with_suffix(".txt")).write_text(
        f"apk scan {report['report_id']} — {report['target']}\n"
        f"app {report['app']['package']} v{report['app']['version_name']} · "
        f"findings {len(report['findings'])} "
        f"({', '.join(f'{k}:{v}' for k, v in report['counts_by_severity'].items()) or 'clean'})\n",
        encoding="utf-8")
    paths["txt"] = str(p)
    return paths


# ---------------------------------------------------------------- orchestrate

def run_apk_scan(
    target: str,
    *,
    http_get: Callable[..., Any] | None = None,
) -> dict:
    """Scan a local .apk file or an http(s) APK URL. Returns the report dict."""
    t0 = time.time()
    tmp: Path | None = None
    try:
        from loguru import logger as _loguru
        _loguru.disable("androguard")  # silence DEBUG AXML/DEX parser spam
    except Exception:
        pass
    try:
        work = Path(tempfile.mkdtemp(prefix="challenger-apk-"))
        tmp = work
        kwargs = {"get": http_get} if http_get is not None else {}
        apk_path, source = resolve_input(target, work, **kwargs)

        facts, corpus, stats = extract_facts(apk_path)

        manifest_findings = audit_manifest(facts)
        secret_findings = scan_secrets(corpus, load_builtin_secret_rules())
        endpoint_findings, endpoints = extract_endpoints(corpus)
        sink_findings = scan_api_sinks(corpus)

        report = build_report(
            target=source, facts=facts, stats=stats,
            duration_s=time.time() - t0,
            manifest_findings=manifest_findings,
            secret_findings=secret_findings,
            endpoint_findings=endpoint_findings,
            endpoints=endpoints,
            sink_findings=sink_findings,
        )
        report["report_id"] = f"apk-scan-{uuid.uuid4().hex[:12]}"
        return report
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
