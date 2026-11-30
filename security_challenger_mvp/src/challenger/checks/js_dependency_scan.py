"""JavaScript dependency static CVE scanner.

Parses <script src=...> tags from HTML responses to extract library names and versions,
matching them against an embedded static table of known-vulnerable library ranges.

LIMITATION:
This check uses a static embedded CVE lookup table. It is NOT a live vulnerability
feed and will become outdated over time.
"""

from collections.abc import Callable
from datetime import datetime, timezone
import re
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation

# Regex patterns to detect library and version in script URLs/filenames
LIBRARY_VERSION_PATTERNS: list[tuple[str, re.Pattern]] = [
    (
        "jquery",
        re.compile(r"jquery[.-]([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE),
    ),
    (
        "lodash",
        re.compile(r"lodash[.-]([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE),
    ),
    (
        "bootstrap",
        re.compile(r"bootstrap[.-]([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE),
    ),
    (
        "angular",
        re.compile(r"angular(?:js)?[.-]([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE),
    ),
    (
        "react",
        re.compile(r"react[.-]([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE),
    ),
    (
        "vue",
        re.compile(r"vue[.-]([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE),
    ),
]

# Static database of known vulnerable version thresholds
# Tuple format: (max_vulnerable_exclusive_version, cve_id, severity, description)
KNOWN_VULNERABILITIES: dict[str, list[tuple[tuple[int, ...], str, str, str]]] = {
    "jquery": [
        ((3, 5, 0), "CVE-2020-11022", "medium", "XSS in jQuery.htmlPrefilter regex"),
        ((3, 4, 0), "CVE-2019-11358", "medium", "Prototype pollution in jQuery.extend"),
        ((3, 0, 0), "CVE-2015-9251", "medium", "Cross-domain script execution in $.ajax"),
    ],
    "lodash": [
        ((4, 17, 21), "CVE-2021-23337", "high", "Command injection via template"),
        ((4, 17, 12), "CVE-2019-10744", "high", "Prototype pollution in defaultsDeep"),
    ],
    "bootstrap": [
        ((4, 3, 1), "CVE-2019-8331", "medium", "XSS in tooltip/popover data-template"),
    ],
    "angular": [
        ((1, 8, 0), "CVE-2020-7676", "medium", "XSS via jqlite"),
    ],
    "react": [
        ((16, 13, 1), "CVE-2020-15168", "medium", "Server-side rendering denial of service"),
    ],
    "vue": [
        ((2, 6, 14), "CVE-2024-21529", "medium", "Template injection via client-side compilation"),
    ],
}


def _parse_version(v_str: str) -> tuple[int, ...]:
    """Parse a semantic version string into a tuple of integers."""
    parts = []
    for chunk in v_str.split("."):
        try:
            parts.append(int(chunk))
        except ValueError:
            break
    return tuple(parts) if parts else (0,)


def _extract_script_srcs(html_text: str) -> list[str]:
    """Extract src attribute URLs from <script> tags."""
    srcs = []
    for match in re.finditer(r'<script\b[^>]*\bsrc=[\'"]([^\'"]+)[\'"]', html_text, re.IGNORECASE):
        srcs.append(match.group(1))
    return srcs


_JS_BANNER_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("jquery", re.compile(r"\bjQuery(?:\s+JavaScript\s+Library)?\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b", re.IGNORECASE)),
    ("lodash", re.compile(r"\blodash\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b", re.IGNORECASE)),
    ("bootstrap", re.compile(r"\bBootstrap\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b", re.IGNORECASE)),
    ("angular", re.compile(r"\bAngularJS\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b", re.IGNORECASE)),
    ("react", re.compile(r"\bReact(?:\.development|\.production\.min)?\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b", re.IGNORECASE)),
    ("vue", re.compile(r"\bVue(?:\.js)?\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b", re.IGNORECASE)),
]


class JSDependencyScanCheck:
    """Check for known-vulnerable JavaScript client dependencies."""

    name = "js_dependency_scan"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        observations: list[Observation] = []

        cfg = getattr(ctx.config.checks, "js_dependency_scan", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        if not ctx.response or not ctx.response.body:
            return CheckResult()

        body_str = ctx.response.body.decode("utf-8", errors="replace")
        script_srcs = _extract_script_srcs(body_str)

        detected_libs: list[dict[str, str]] = []
        seen_lib_vers: set[tuple[str, str]] = set()

        def _record_lib(lib_name: str, ver_str: str, source: str) -> None:
            key = (lib_name, ver_str)
            if key in seen_lib_vers:
                return
            seen_lib_vers.add(key)
            detected_libs.append({
                "library": lib_name,
                "version": ver_str,
                "src": source[:150],
            })

        for src in script_srcs:
            for lib_name, pattern in LIBRARY_VERSION_PATTERNS:
                m = pattern.search(src)
                if m:
                    _record_lib(lib_name, m.group(1), src)

        ct = next(
            (v for k, v in (ctx.response.headers or []) if k.lower() == "content-type"),
            "",
        ).lower()
        target_path = ctx.target.path or ""
        is_js_asset = "javascript" in ct or target_path.lower().endswith(".js")
        if is_js_asset:
            asset_label = f"{target_path}?{ctx.target.query}" if ctx.target.query else target_path
            for lib_name, pattern in LIBRARY_VERSION_PATTERNS:
                m = pattern.search(asset_label)
                if m:
                    _record_lib(lib_name, m.group(1), asset_label)
            banner_head = body_str[:4096]
            for lib_name, pattern in _JS_BANNER_PATTERNS:
                m = pattern.search(banner_head)
                if m:
                    _record_lib(lib_name, m.group(1), asset_label or "js_banner")

        obs_id = f"{ctx.run_id}-obs-js-deps-{uuid.uuid4().hex[:8]}"
        obs = Observation(
            id=obs_id,
            run_id=ctx.run_id,
            check=self.name,
            timestamp=ctx.current_iso_timestamp,
            kind="js_dependency_detection",
            evidence={
                "scripts_found_count": len(script_srcs),
                "detected_libraries": detected_libs,
            },
            body_truncated=False,
        )
        observations.append(obs)

        if not detected_libs:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-js-none-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="vulnerable_js_library",
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale="No third-party JavaScript libraries with identifiable versions detected.",
                    reason_code="no_vulnerable_libraries_detected",
                    verification_predicate="len(detected_libraries) == 0",
                    references=["CWE-1104", "OWASP-A06:2021"],
                    target_origin=ctx.target.origin,
                    stable_key="no_libraries_detected",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )
            return CheckResult(observations=observations, findings=findings)

        for item in detected_libs:
            lib = item["library"]
            ver_str = item["version"]
            ver_tuple = _parse_version(ver_str)
            vuln_rules = KNOWN_VULNERABILITIES.get(lib, [])

            matched_cve = None
            for max_ver, cve, sev, desc in vuln_rules:
                if ver_tuple < max_ver:
                    matched_cve = (cve, sev, desc)
                    break

            if matched_cve:
                cve, sev, desc = matched_cve
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-js-{lib}-{uuid.uuid4().hex[:8]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="vulnerable_js_library",
                        status=FindingStatus.confirmed,
                        severity=sev,
                        confidence=Confidence.high,
                        rationale=(
                            f"JavaScript library '{lib}' version {ver_str} matches {cve} ({desc}). "
                            "Note: Static CVE table is not a live feed and may be outdated."
                        ),
                        reason_code="vulnerable_library_version_detected",
                        verification_predicate=f"version('{lib}') < threshold",
                        references=["CWE-1104", "OWASP-A06:2021", cve],
                        target_origin=ctx.target.origin,
                        stable_key=f"{lib}_{ver_str}",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-js-{lib}-{uuid.uuid4().hex[:8]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="vulnerable_js_library",
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"Detected {lib} version {ver_str} is not known to be vulnerable in static table.",
                        reason_code="library_version_safe",
                        verification_predicate=f"version('{lib}') >= threshold",
                        references=["CWE-1104", "OWASP-A06:2021"],
                        target_origin=ctx.target.origin,
                        stable_key=f"{lib}_{ver_str}",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
