"""iOS IPA security scanning: .ipa file -> report.

Eighth weapon. An IPA is a zip with a passport: Payload/<App>.app/Info.plist
plus the Mach-O executable, the embedded provisioning profile, and every
bundled resource (hybrid apps ship full JS bundles inside). Four lenses:

  1. plist      — Info.plist + embedded.mobileprovision audit: App Transport
                  Security exceptions, get-task-allow (debuggable builds),
                  file-sharing flags, registered URL schemes, sensitive
                  permission purposes
  2. secrets    — the battle-tested challenger secrets engine over executable
                  strings, plist values, and bundled JS/JSON/HTML resources
  3. endpoints  — hardcoded URLs / hosts / IPs from the same corpora
  4. api_sinks  — dangerous API markers in binary strings (TLS-validation
                  killers, deprecated WebViews, keychain misuse, ...)

Analysis is fully static and offline; the app is never executed. Static
findings are candidates, not confirmations — confidence is labeled honestly.
Nothing external is invoked: plistlib decodes the plists, strings are swept
natively.
"""

from __future__ import annotations

import hashlib
import io
import plistlib
import re
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from challenger.reposcan import (
    SourceFile,
    load_builtin_secret_rules,
    scan_secrets,
)

TOOL = "challenger-ipa-scan"


class IpaScanError(Exception):
    """User-facing failure: bad input, corrupt/unparseable IPA."""


# ---------------------------------------------------------------- facts

@dataclass
class IpaFacts:
    bundle_id: str = ""
    version: str = ""
    build: str = ""
    executable: str = ""
    min_os: str = ""
    ats: dict = field(default_factory=dict)          # NSAppTransportSecurity block
    file_sharing: bool = False
    opening_in_place: bool = False
    url_schemes: list[str] = field(default_factory=list)
    query_schemes: list[str] = field(default_factory=list)
    permission_keys: list[str] = field(default_factory=list)
    # provisioning profile
    get_task_allow: bool | None = None               # None = no profile found
    profile_name: str = ""
    profile_expiry: str = ""


_MAX_FILE_BYTES = 512 * 1024 * 1024
_MAX_CORPUS_CHARS = 4 * 1024 * 1024
_TEXT_EXT = (".js", ".json", ".html", ".htm", ".ts", ".mjs", ".cjs", ".css",
             ".txt", ".xml", ".yaml", ".yml", ".env", ".config", ".plist",
             ".strings", ".pem", ".key", ".properties")


def _plist_bytes_to_text(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            _plist_bytes_to_text(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _plist_bytes_to_text(v, out)


def _parse_mobileprovision(blob: bytes) -> dict:
    """A provisioning profile is a CMS envelope wrapping an XML plist."""
    try:
        start = blob.index(b"<?xml")
        end = blob.index(b"</plist>") + len(b"</plist>")
        return plistlib.loads(blob[start:end])
    except (ValueError, plistlib.InvalidFileException):
        return {}


def extract_facts(ipa_path: Path) -> tuple[IpaFacts, list[SourceFile], dict]:
    raw = ipa_path.read_bytes()
    if len(raw) > _MAX_FILE_BYTES:
        raise IpaScanError(f"file too large ({len(raw)} bytes): {ipa_path}")
    sha256 = hashlib.sha256(raw).hexdigest()
    if not zipfile.is_zipfile(io.BytesIO(raw)):
        raise IpaScanError(f"not a valid IPA (zip) file: {ipa_path}")

    facts = IpaFacts()
    corpus: list[SourceFile] = []
    n_files = 0

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as exc:
        raise IpaScanError(f"failed to read IPA zip: {exc}") from exc

    with zf:
        names = zf.namelist()
        n_files = len(names)

        # ---- Info.plist (binary or XML)
        info_name = next((n for n in names
                          if n.startswith("Payload/") and n.endswith(".app/Info.plist")), None)
        if not info_name:
            raise IpaScanError("no Payload/*.app/Info.plist — not an iOS app archive")
        info_blob = zf.read(info_name)
        try:
            info = plistlib.loads(info_blob)
        except plistlib.InvalidFileException as exc:
            raise IpaScanError(f"Info.plist is not a valid plist: {exc}") from exc

        facts.bundle_id = str(info.get("CFBundleIdentifier", ""))
        facts.version = str(info.get("CFBundleShortVersionString", ""))
        facts.build = str(info.get("CFBundleVersion", ""))
        facts.executable = str(info.get("CFBundleExecutable", ""))
        facts.min_os = str(info.get("MinimumOSVersion", ""))
        facts.ats = info.get("NSAppTransportSecurity") or {}
        facts.file_sharing = bool(info.get("UIFileSharingEnabled"))
        facts.opening_in_place = bool(info.get("LSSupportsOpeningDocumentsInPlace"))
        for t in info.get("CFBundleURLTypes") or []:
            for scheme in t.get("CFBundleURLSchemes") or []:
                facts.url_schemes.append(str(scheme))
        for s in info.get("LSApplicationQueriesSchemes") or []:
            facts.query_schemes.append(str(s))
        facts.permission_keys = sorted(k for k in info if k.endswith("UsageDescription"))

        # plist text joins the corpus (values often hide keys/endpoints)
        plist_text: list[str] = []
        _plist_bytes_to_text(info, plist_text)
        corpus.append(SourceFile("Info.plist", Path("Info.plist"),
                                 "\n".join(plist_text)[:_MAX_CORPUS_CHARS]))

        # ---- provisioning profile (debug entitlements)
        prov_name = next((n for n in names if n.endswith("embedded.mobileprovision")), None)
        if prov_name:
            prov = _parse_mobileprovision(zf.read(prov_name))
            if prov:
                ents = prov.get("Entitlements") or {}
                facts.get_task_allow = bool(ents.get("get-task-allow", False))
                facts.profile_name = str(prov.get("Name", ""))
                exp = prov.get("ExpirationDate")
                facts.profile_expiry = exp.isoformat() if exp else ""
                prov_text: list[str] = []
                _plist_bytes_to_text(prov, prov_text)
                corpus.append(SourceFile("embedded.mobileprovision",
                                         Path("embedded.mobileprovision"),
                                         "\n".join(prov_text)[:_MAX_CORPUS_CHARS]))

        # ---- executable strings + bundled text resources
        app_prefix = info_name.rsplit("/", 1)[0] + "/"
        exe_name = app_prefix + facts.executable if facts.executable else None
        for n in names:
            if not n.startswith(app_prefix) or n.endswith("/"):
                continue
            ext = Path(n).suffix.lower()
            if n == exe_name or ext in (".dylib", ".framework"):
                blob = zf.read(n)
                corpus.append(SourceFile(f"strings/{Path(n).name}", Path(n),
                                         _sweep_strings(blob)))
            elif ext in _TEXT_EXT:
                blob = zf.read(n)
                if len(blob) > _MAX_CORPUS_CHARS:
                    continue
                corpus.append(SourceFile(n, Path(n),
                                         blob.decode("utf-8", "replace")))

    stats = {
        "ipa_sha256": sha256,
        "ipa_bytes": len(raw),
        "bundle_files": n_files,
        "corpus_files": len(corpus),
    }
    return facts, corpus, stats


_MIN_STRING_LEN = 6


def _sweep_strings(blob: bytes) -> str:
    """ASCII + UTF-16LE printable strings from a binary, capped."""
    out: list[str] = []
    total = 0
    cur = bytearray()
    for b in blob:
        if 0x20 <= b < 0x7F or b == 0x09:
            cur.append(b)
        else:
            if len(cur) >= _MIN_STRING_LEN:
                s = cur.decode("ascii")
                out.append(s)
                total += len(s) + 1
                if total >= _MAX_CORPUS_CHARS:
                    break
            cur = bytearray()
    if total < _MAX_CORPUS_CHARS and len(cur) >= _MIN_STRING_LEN:
        out.append(cur.decode("ascii"))
        total += len(cur) + 1
    if total < _MAX_CORPUS_CHARS:
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % _MIN_STRING_LEN, blob):
            s = m.group(0).decode("utf-16-le")
            out.append(s)
            total += len(s) + 1
            if total >= _MAX_CORPUS_CHARS:
                break
    return "\n".join(out)


# ---------------------------------------------------------------- lens 1: plist

_SENSITIVE_PERMISSIONS: dict[str, tuple[str, str]] = {
    "NSLocationAlwaysUsageDescription": (
        "medium", "always-on location tracking — background surveillance risk (CWE-200)"),
    "NSContactsUsageDescription": ("low", "reads the address book (CWE-200)"),
    "NSMicrophoneUsageDescription": ("low", "can record audio (CWE-200)"),
    "NSCameraUsageDescription": ("low", "can access the camera (CWE-200)"),
    "NSPhotoLibraryUsageDescription": ("low", "reads the photo library (CWE-200)"),
    "NSFaceIDUsageDescription": ("low", "biometric prompt usage (CWE-200)"),
    "NSHealthShareUsageDescription": (
        "medium", "reads Health data — highly sensitive personal data (CWE-200)"),
}


def audit_plist(facts: IpaFacts) -> list[dict]:
    findings: list[dict] = []

    def add(severity: str, rule: str, description: str, excerpt: str,
            confidence: str = "high") -> None:
        findings.append({
            "kind": "plist", "rule": rule, "severity": severity,
            "confidence": confidence, "description": description,
            "file": "Info.plist", "line": 0, "excerpt": excerpt[:240],
        })

    ats = facts.ats
    if ats.get("NSAllowsArbitraryLoads") is True:
        add("high", "ipa.plist.ats-arbitrary-loads",
            "NSAllowsArbitraryLoads=true — App Transport Security disabled globally; "
            "the app may speak cleartext HTTP anywhere (CWE-319)",
            "NSAppTransportSecurity/NSAllowsArbitraryLoads = true")
    for media_key in ("NSAllowsArbitraryLoadsForMedia", "NSAllowsArbitraryLoadsInWebContent"):
        if ats.get(media_key) is True:
            add("medium", "ipa.plist.ats-partial-bypass",
                f"{media_key}=true — ATS relaxed for {media_key.replace('NSAllowsArbitraryLoadsFor', '').lower()} "
                "(CWE-319)", f"{media_key} = true")
    if ats.get("NSAllowsLocalNetworking") is True:
        add("informational", "ipa.plist.ats-local-networking",
            "NSAllowsLocalNetworking=true — cleartext allowed on local networks",
            "NSAllowsLocalNetworking = true")
    for domain, cfg in (ats.get("NSExceptionDomains") or {}).items():
        if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads"):
            add("medium", "ipa.plist.ats-exception-domain",
                f"ATS exception allows insecure HTTP for {domain} (CWE-319)",
                f"NSExceptionDomains/{domain}/NSExceptionAllowsInsecureHTTPLoads = true")

    if facts.get_task_allow is True:
        add("high", "ipa.provision.get-task-allow",
            "Provisioning profile grants get-task-allow — this build is DEBUGGABLE; "
            "anyone can attach a debugger and inspect memory (CWE-489)",
            f"embedded.mobileprovision ({facts.profile_name}): get-task-allow = true")
    elif facts.get_task_allow is None:
        add("informational", "ipa.provision.missing",
            "No embedded.mobileprovision — cannot audit signing entitlements",
            "profile absent", confidence="high")

    if facts.file_sharing:
        add("medium", "ipa.plist.file-sharing-enabled",
            "UIFileSharingEnabled=true — app documents are browsable/extractable via "
            "Finder/iTunes file sharing (CWE-200)", "UIFileSharingEnabled = true")
    if facts.opening_in_place:
        add("low", "ipa.plist.open-in-place",
            "LSSupportsOpeningDocumentsInPlace=true — external apps can open this app's "
            "documents in place (CWE-200)", "LSSupportsOpeningDocumentsInPlace = true")

    for key in facts.permission_keys:
        hit = _SENSITIVE_PERMISSIONS.get(key)
        if hit:
            sev, why = hit
            add(sev, "ipa.plist.sensitive-permission",
                f"Requests {key[:-16]}: {why}", f"<key>{key}</key>")

    if facts.url_schemes:
        add("informational", "ipa.plist.url-schemes",
            "Registers custom URL scheme(s) — hijack surface if another app claims "
            "the same scheme first (CWE-939)",
            ", ".join(facts.url_schemes[:10]))
    return findings


# ---------------------------------------------------------------- lens 3: endpoints

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]\\]{4,}", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?!(?:0|127|255)\.)\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")
_PRIVATE_IP_RE = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")
# version-number shapes (x.y.0.0) masquerade as IPs in string tables
_VERSION_LIKE_IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.0\.0(?::\d+)?$")

_MAX_ENDPOINTS = 300

_BENIGN_ENDPOINT_HOSTS = {
    "schema.org", "w3.org", "www.w3.org", "schemas.android.com",
    "schemas.microsoft.com", "ns.adobe.com", "purl.org", "apache.org",
    "www.apache.org", "localhost", "example.com", "example.org",
    "apple.com", "www.apple.com", "developer.apple.com", "itunes.apple.com",
    "microsoft.com", "www.microsoft.com", "go.microsoft.com",
    "googleapis.com", "www.googleapis.com",
}


def _endpoint_host(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def extract_endpoints(corpus: list[SourceFile]) -> tuple[list[dict], list[str]]:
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
    for url in sorted(u for u in urls if u.lower().startswith("http://"))[:50]:
        findings.append({
            "kind": "endpoint", "rule": "ipa.endpoint.cleartext-http",
            "severity": "low", "confidence": "high",
            "description": "Hardcoded cleartext HTTP endpoint — traffic interceptable (CWE-319)",
            "file": "strings", "line": 0, "excerpt": url[:240],
        })
    for ip in sorted(ips)[:50]:
        findings.append({
            "kind": "endpoint", "rule": "ipa.endpoint.hardcoded-ip",
            "severity": "low", "confidence": "medium",
            "description": "Hardcoded IP address in strings — possible pinned backend (CWE-798)",
            "file": "strings", "line": 0, "excerpt": ip,
        })
    inventory = sorted(urls) + sorted(ips)
    return findings, inventory[:_MAX_ENDPOINTS]


# ---------------------------------------------------------------- lens 4: api sinks

# (id, severity, confidence, string regex, why, cwe)
IOS_SINK_RULES: list[tuple[str, str, str, str, str, str]] = [
    ("ipa.api.tls-validation-disabled", "high", "medium",
     r"setAllowsAnyHTTPSCertificate|allowsAnyHTTPSCertificate|SSLPinningModeNone|"
     r"kCFStreamSSLAllowsAnyRoot|kCFStreamSSLAllowsExpiredCertificates|"
     r"didReceiveAuthenticationChallenge",
     "TLS-validation bypass marker in binary strings — certificate checks may be "
     "disabled or overridable (CWE-295)", "CWE-295"),
    ("ipa.api.deprecated-webview", "medium", "medium",
     r"\bUIWebView\b",
     "UIWebView referenced — deprecated webview with known JS-bridge and "
     "data-leak issues, rejected by App Store since 2020 (CWE-749)", "CWE-749"),
    ("ipa.api.keychain-accessibility", "medium", "medium",
     r"kSecAttrAccessibleAlways\b",
     "kSecAttrAccessibleAlways — keychain items readable even when the device is "
     "locked (CWE-522)", "CWE-522"),
    ("ipa.api.file-protection-none", "medium", "medium",
     r"NSFileProtectionNone",
     "NSFileProtectionNone marker — files unencrypted at rest on locked devices "
     "(CWE-312)", "CWE-312"),
    ("ipa.api.sensitive-logging", "low", "low",
     r"\bNSLog\b",
     "NSLog referenced — logs land in the device console/syslog; sensitive data "
     "often leaks there (CWE-532)", "CWE-532"),
    ("ipa.api.insecure-random", "medium", "low",
     r"\bsrandom\b|\brand\s*\(|[^a-zA-Z_]random\s*\(",
     "rand()/random() marker — non-cryptographic PRNG; tokens/keys need "
     "SecRandomCopyBytes (CWE-338)", "CWE-338"),
    ("ipa.api.pasteboard", "low", "low",
     r"UIPasteboard",
     "Pasteboard usage marker — clipboard contents are readable by other apps "
     "on older iOS (CWE-200)", "CWE-200"),
]

_MAX_SINK_MATCHES_PER_RULE = 25


def scan_api_sinks(corpus: list[SourceFile]) -> list[dict]:
    findings: list[dict] = []
    compiled = [(r[0], r[1], r[2], re.compile(r[3]), r[4], r[5]) for r in IOS_SINK_RULES]
    for rid, sev, conf, pattern, why, cwe in compiled:
        count = 0
        for f in corpus:
            for m in pattern.finditer(f.text):
                line_start = f.text.rfind("\n", 0, m.start()) + 1
                line_end = f.text.find("\n", m.end())
                excerpt = f.text[line_start: line_end if line_end != -1 else len(f.text)]
                findings.append({
                    "kind": "api_sink", "rule": rid, "severity": sev,
                    "confidence": conf, "description": f"{why} ({cwe})",
                    "cwe": cwe, "file": f.relpath, "line": 0,
                    "excerpt": excerpt.strip()[:240],
                })
                count += 1
                if count >= _MAX_SINK_MATCHES_PER_RULE:
                    break
            if count >= _MAX_SINK_MATCHES_PER_RULE:
                break
    # one finding per rule per pseudo-file (keep richest excerpt)
    collapsed: dict[tuple[str, str], dict] = {}
    for f in findings:
        key = (f["rule"], f["file"])
        if key not in collapsed or len(f["excerpt"]) > len(collapsed[key]["excerpt"]):
            collapsed[key] = f
    return list(collapsed.values())


# ---------------------------------------------------------------- report

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def build_report(*, target: str, facts: IpaFacts, stats: dict,
                 duration_s: float, plist_findings: list[dict],
                 secret_findings: list[dict], endpoint_findings: list[dict],
                 endpoints: list[str], sink_findings: list[dict]) -> dict:
    findings = plist_findings + secret_findings + endpoint_findings + sink_findings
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
            "bundle_id": facts.bundle_id,
            "version": facts.version,
            "build": facts.build,
            "min_os": facts.min_os,
            "executable": facts.executable,
            "url_schemes": facts.url_schemes,
        },
        "stats": {**stats, "duration_seconds": round(duration_s, 2),
                  "api_sink_rules": len(IOS_SINK_RULES)},
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "endpoints": endpoints,
        "findings": findings,
    }


def render_markdown(report: dict) -> str:
    app = report["app"]
    lines = [
        f"# IPA Scan — {report['target']}",
        "",
        f"- tool: `{report['tool']}`",
        f"- app: `{app['bundle_id']}` v{app['version']} ({app['build']}) · "
        f"min iOS {app['min_os']}",
        f"- size: {report['stats']['ipa_bytes']:,} bytes · "
        f"bundle files: {report['stats']['bundle_files']} · "
        f"duration: {report['stats']['duration_seconds']}s",
        f"- findings by severity: "
        + ", ".join(f"{k}={v}" for k, v in sorted(report["counts_by_severity"].items(),
                                                 key=lambda kv: _SEV_ORDER.get(kv[0], 9)))
        if report["counts_by_severity"] else "- findings: none",
        "",
        "> Static IPA findings are candidates for review, not confirmed exploits.",
        "",
    ]
    if report["findings"]:
        lines += ["| severity | kind | rule | detail |", "|---|---|---|---|"]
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
        f"ipa scan {report['report_id']} — {report['target']}\n"
        f"app {report['app']['bundle_id']} v{report['app']['version']} · "
        f"findings {len(report['findings'])} "
        f"({', '.join(f'{k}:{v}' for k, v in report['counts_by_severity'].items()) or 'clean'})\n",
        encoding="utf-8")
    paths["txt"] = str(p)
    return paths


# ---------------------------------------------------------------- orchestrate

def run_ipa_scan(target: str) -> dict:
    """Scan a local .ipa file. Returns the report dict."""
    t0 = time.time()
    p = Path(target)
    if not p.is_file():
        raise IpaScanError(f"not an IPA file: {target!r}")
    facts, corpus, stats = extract_facts(p)

    plist_findings = audit_plist(facts)
    secret_findings = scan_secrets(corpus, load_builtin_secret_rules())
    endpoint_findings, endpoints = extract_endpoints(corpus)
    sink_findings = scan_api_sinks(corpus)

    report = build_report(
        target=str(p), facts=facts, stats=stats, duration_s=time.time() - t0,
        plist_findings=plist_findings, secret_findings=secret_findings,
        endpoint_findings=endpoint_findings, endpoints=endpoints,
        sink_findings=sink_findings,
    )
    report["report_id"] = f"ipa-scan-{uuid.uuid4().hex[:12]}"
    return report
