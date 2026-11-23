"""Sensitive path exposure check.

Tests a configurable list of well-known paths (e.g. .git/config, .env, backups)
using single normal GET requests through PinnedTransport.
"""

from collections.abc import Callable
from datetime import datetime, timezone
import re
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.config import DEFAULT_SENSITIVE_PATHS
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.transport import Target

HIGH_SEVERITY_PREFIXES = (
    ".git/",
    ".env",
    ".htpasswd",
    ".aws/",
)


def _is_html_spa_or_custom_404(body: bytes, content_type: str | None) -> bool:
    """Detect if an HTTP 200 response is actually a SPA fallback or custom 404 page."""
    ct = (content_type or "").lower()
    is_html = "text/html" in ct or "application/xhtml+xml" in ct
    lower_body = body[:2048].lower()

    if is_html or lower_body.startswith(b"<!doctype html") or lower_body.startswith(b"<html"):
        for indicator in (
            b"404 not found",
            b"page not found",
            b"cannot find",
            b"not exist",
            b"page doesn't exist",
            b"<div id=\"root\">",
            b"<app-root>",
        ):
            if indicator in lower_body:
                return True
        return True
    return False


def _verify_file_signature(path: str, body: bytes) -> bool:
    """Verify that file contents match expected file type rather than random text."""
    if not body or len(body.strip()) == 0:
        return False

    norm_path = path.lower()
    if ".git/config" in norm_path:
        return b"[core]" in body or b"repositoryformatversion" in body or b"[remote" in body
    if ".git/head" in norm_path:
        return b"ref: refs/" in body or bool(re.match(rb"^[0-9a-f]{40}", body.strip()))
    if ".env" in norm_path:
        return b"=" in body and not b"<html" in body.lower()
    if ".htpasswd" in norm_path:
        return b":" in body and not b"<html" in body.lower()
    if "docker-compose" in norm_path:
        return b"services:" in body or b"version:" in body
    if ".aws/credentials" in norm_path:
        return b"[" in body and (b"aws_access_key_id" in body or b"default" in body)
    if ".ds_store" in norm_path:
        return body.startswith(b"\x00\x00\x00\x01bud1") or len(body) >= 120

    # Backups or other text files
    return not _is_html_spa_or_custom_404(body, None)


def _sanitize_snippet(path: str, body: bytes) -> str:
    """Sanitize and truncate evidence snippet to <= 200 chars without secrets."""
    text = body[:300].decode("utf-8", errors="replace")
    norm_path = path.lower()
    if ".env" in norm_path or "credentials" in norm_path or ".htpasswd" in norm_path:
        text = re.sub(r"([:=])\s*[^\s\r\n]+", r"\1 [REDACTED]", text)
    snippet = text.strip()[:200]
    return snippet


class SensitivePathsCheck:
    """Check for exposed sensitive files, credentials, and backup paths."""

    name = "sensitive_paths"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        observations: list[Observation] = []

        cfg = getattr(ctx.config.checks, "sensitive_paths", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        if not ctx.transport:
            return CheckResult()

        paths_to_test = getattr(cfg, "paths", None) or DEFAULT_SENSITIVE_PATHS

        for path in paths_to_test:
            clean_path = path.lstrip("/")
            test_target = Target(
                scheme=ctx.target.scheme,
                hostname=ctx.target.hostname,
                port=ctx.target.port,
                path=f"/{clean_path}",
            )

            try:
                resp = ctx.transport.request("GET", test_target)
            except Exception:
                continue

            status = resp.status_code
            body = resp.body or b""
            ct_list = resp.get_all("Content-Type")
            content_type = ct_list[0] if ct_list else None

            # Special case: .well-known/security.txt is an informational observation
            if "security.txt" in clean_path:
                is_present = status == 200 and b"contact:" in body.lower()
                obs = Observation(
                    id=f"{ctx.run_id}-obs-security-txt",
                    run_id=ctx.run_id,
                    check=self.name,
                    timestamp=ctx.current_iso_timestamp,
                    kind="security_txt_presence",
                    evidence={
                        "path": clean_path,
                        "present": is_present,
                        "status_code": status,
                        "snippet": _sanitize_snippet(clean_path, body) if is_present else None,
                    },
                    body_truncated=False,
                )
                observations.append(obs)
                continue

            is_exposed = (
                status == 200
                and not _is_html_spa_or_custom_404(body, content_type)
                and _verify_file_signature(clean_path, body)
            )

            obs_id = f"{ctx.run_id}-obs-path-{uuid.uuid4().hex[:8]}"
            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                timestamp=ctx.current_iso_timestamp,
                kind="sensitive_path_probe",
                evidence={
                    "path": clean_path,
                    "status_code": status,
                    "content_length": len(body),
                    "content_type": content_type,
                    "snippet": _sanitize_snippet(clean_path, body) if is_exposed else None,
                },
                body_truncated=len(body) > 200,
            )
            observations.append(obs)

            if is_exposed:
                is_high = any(clean_path.startswith(pfx) for pfx in HIGH_SEVERITY_PREFIXES)
                severity = "high" if is_high else "medium"
                finding_id = f"{ctx.run_id}-find-sensitive-path-{uuid.uuid4().hex[:8]}"
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="sensitive_path_exposed",
                        status=FindingStatus.confirmed,
                        severity=severity,
                        confidence=Confidence.high,
                        rationale=f"Sensitive path '{clean_path}' is publicly accessible (HTTP 200)",
                        reason_code="path_exposed",
                        verification_predicate=f"path_accessible('{clean_path}') == True",
                        references=["CWE-200", "CWE-538", "OWASP-A01:2021"],
                        target_origin=ctx.target.origin,
                        stable_key=clean_path,
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )
            else:
                finding_id = f"{ctx.run_id}-find-sensitive-path-{uuid.uuid4().hex[:8]}"
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="sensitive_path_exposed",
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"Sensitive path '{clean_path}' is not exposed (HTTP {status})",
                        reason_code="path_not_exposed",
                        verification_predicate=f"path_accessible('{clean_path}') == False",
                        references=["CWE-200", "CWE-538", "OWASP-A01:2021"],
                        target_origin=ctx.target.origin,
                        stable_key=clean_path,
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
