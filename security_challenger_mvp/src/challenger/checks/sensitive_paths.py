"""Sensitive path exposure check.

Tests a configurable list of well-known paths (e.g. .git/config, .env, backups)
using single normal GET requests through PinnedTransport.
"""

from collections.abc import Callable
from datetime import datetime, timezone
import hashlib
import json
import re
import urllib.parse
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.config import DEFAULT_SENSITIVE_PATHS
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.policy import normalize_hostname
from challenger.net.soft404 import Soft404Cache
from challenger.net.transport import Target

HIGH_SEVERITY_PREFIXES = (
    ".git",
    ".env",
    ".htpasswd",
    ".aws/",
    "actuator/env",
)

_HIGH_SEVERITY_SUFFIXES = (".sql", ".zip", ".tar", ".gz", ".tgz", ".log", ".key", ".pem", ".bak", ".old", ".orig", ".conf")
_BACKUP_DISCOVERED_EXTS = (
    ".bak",
    ".old",
    ".orig",
    ".sql",
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".log",
    ".conf",
    ".key",
    ".pem",
    ".env",
)
_LOW_SEVERITY_PATHS = frozenset({"swagger.json", "openapi.json", "api-docs"})
_STRUCTURED_NON_DIR_PATHS = frozenset({
    "metrics",
    "actuator",
    "actuator/env",
    "swagger.json",
    "openapi.json",
    "api-docs",
})

_PROMETHEUS_RE = re.compile(rb"(?m)^#\s*(?:HELP|TYPE)\s+[A-Za-z_:][A-Za-z0-9_:]*")
_ENV_LINE_RE = re.compile(rb"(?m)^[A-Za-z_][A-Za-z0-9_]*=")
_SQL_MARKER_RE = re.compile(
    rb"(?i)(?:\bCREATE\s+TABLE\b|\bINSERT\s+INTO\b|\bDROP\s+TABLE\b|--\s*(?:MySQL|PostgreSQL)\b)"
)
_LOG_LINE_RE = re.compile(
    rb"(?m)(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|\[(?:INFO|WARN|WARNING|ERROR|DEBUG|FATAL|CRITICAL)\]|level=(?:info|warn|error|debug))"
)


def _is_directory_listing(body: bytes) -> bool:
    """Detect real web-server autoindex or Express serve-index directory listings."""
    head = body[:4096].lower()
    if b'<div id="root">' in head or b"<app-root>" in head:
        return False
    if b"<title>index of /" in head or b"<h1>index of /" in head or b"directory listing for /" in head:
        return True
    if b"<title>listing directory " in head and b'id="files"' in head:
        return True
    if b'<ul id="files"' in head and b"<a href=" in head:
        return True
    return False


def _is_server_status(body: bytes) -> bool:
    """Detect Apache mod_status / server-status output."""
    head = body[:8192].lower()
    if b'<div id="root">' in head or b"<app-root>" in head:
        return False
    return b"apache server status" in head or (b"total accesses:" in head and b"scoreboard:" in head)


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
            b'<div id="root">',
            b"<app-root>",
        ):
            if indicator in lower_body:
                return True
        return True
    return False


def _parse_json_dict(body: bytes) -> dict | None:
    try:
        parsed = json.loads(body[:65536].decode("utf-8", errors="strict"))
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _is_exposed_response(clean_path: str, body: bytes, content_type: str | None) -> bool:
    """Run path-specific content verification so SPA/generic 200s never false-positive."""
    if not body or len(body.strip()) == 0:
        return False

    norm_path = clean_path.lower().rstrip("/")
    is_dir_shape = clean_path.endswith("/") or norm_path == ".git" or (
        "." not in norm_path.rsplit("/", 1)[-1] and norm_path not in _STRUCTURED_NON_DIR_PATHS
    )

    # 1. HTML-capable endpoints MUST verify before the generic HTML catch-all rejection.
    if norm_path == "server-status" or norm_path.endswith("/server-status"):
        return _is_server_status(body)

    if norm_path == ".git":
        if _is_directory_listing(body):
            return True
        return b"[core]" in body or b"ref: refs/" in body

    if is_dir_shape and _is_directory_listing(body):
        return True

    # 2. Reject any remaining HTML catch-all / custom 404 pages.
    if _is_html_spa_or_custom_404(body, content_type):
        return False

    return _verify_file_signature(clean_path, body)


def _verify_file_signature(path: str, body: bytes) -> bool:
    """Verify non-HTML file contents match expected artifact type."""
    if not body or len(body.strip()) == 0:
        return False

    norm_path = path.lower().rstrip("/")
    if ".git/config" in norm_path:
        return b"[core]" in body or b"repositoryformatversion" in body or b"[remote" in body
    if ".git/head" in norm_path:
        return b"ref: refs/" in body or bool(re.match(rb"^[0-9a-f]{40}$", body.strip()))
    if ".env" in norm_path:
        return bool(_ENV_LINE_RE.search(body[:8192])) and b"<html" not in body.lower()
    if ".htpasswd" in norm_path:
        return b":" in body and b"<html" not in body.lower()
    if "docker-compose" in norm_path:
        return b"services:" in body or b"version:" in body
    if ".aws/credentials" in norm_path:
        return b"[" in body and (b"aws_access_key_id" in body or b"default" in body)
    if ".ds_store" in norm_path:
        return body.startswith(b"\x00\x00\x00\x01Bud1") or body.startswith(b"\x00\x00\x00\x01bud1") or len(body) >= 120

    if norm_path == "metrics" or norm_path.endswith("/metrics"):
        return bool(_PROMETHEUS_RE.search(body[:16384]))

    if norm_path == "actuator/env" or norm_path.endswith("/actuator/env"):
        data = _parse_json_dict(body)
        return data is not None and ("propertySources" in data or "activeProfiles" in data)

    if norm_path == "actuator" or norm_path.endswith("/actuator"):
        data = _parse_json_dict(body)
        return data is not None and isinstance(data.get("_links"), dict)

    if norm_path in ("swagger.json", "openapi.json", "api-docs") or norm_path.endswith(
        ("/swagger.json", "/openapi.json", "/api-docs")
    ):
        data = _parse_json_dict(body)
        if data is not None:
            return ("openapi" in data or "swagger" in data) and ("paths" in data or "info" in data)
        lower_text = body[:4096].lstrip().lower()
        return (lower_text.startswith(b"openapi:") or lower_text.startswith(b"swagger:")) and b"paths:" in lower_text

    if norm_path.endswith(".sql") or norm_path.endswith(".sql.bak"):
        return bool(_SQL_MARKER_RE.search(body[:16384])) or body.startswith(b"\x1f\x8b\x08")

    if norm_path.endswith((".zip", ".tar.gz", ".tgz", ".gz")):
        return body.startswith(b"PK\x03\x04") or body.startswith(b"PK\x05\x06") or body.startswith(b"\x1f\x8b\x08")

    if norm_path.endswith(".log") or norm_path.endswith("/logs") or "/logs/" in norm_path:
        return bool(_LOG_LINE_RE.search(body[:16384]))

    if norm_path.endswith(".php.bak"):
        lower_text = body[:4096].lower()
        return b"<?php" in lower_text or b"define(" in lower_text or b"db_password" in lower_text

    if norm_path.endswith(".json.bak"):
        return _parse_json_dict(body) is not None

    if norm_path.endswith(".tar"):
        return (len(body) >= 263 and body[257:262] == b"ustar") or not _is_html_spa_or_custom_404(body, None)

    if norm_path.endswith((".key", ".pem")):
        return b"-----BEGIN " in body[:4096] and b"<html" not in body[:4096].lower()

    if norm_path.endswith(".conf"):
        head = body[:4096]
        if _is_html_spa_or_custom_404(head, None):
            return False
        return any(tok in head for tok in (b"=", b":", b"[", b"{"))

    # Generic backup/config fallback (strictly non-HTML)
    return not _is_html_spa_or_custom_404(body, None)


def _severity_for_path(clean_path: str) -> str:
    norm_path = clean_path.lower().rstrip("/")
    if norm_path in _LOW_SEVERITY_PATHS or norm_path.endswith(("/swagger.json", "/openapi.json", "/api-docs")):
        return "low"
    if any(norm_path.startswith(pfx) for pfx in HIGH_SEVERITY_PREFIXES):
        return "high"
    if norm_path.endswith(_HIGH_SEVERITY_SUFFIXES) or "/logs" in norm_path or "encryptionkey" in norm_path:
        return "high"
    return "medium"


def _sanitize_snippet(path: str, body: bytes) -> str:
    """Return a short redacted marker, never unredacted secrets or full file contents."""
    norm_path = path.lower().rstrip("/")
    if (
        norm_path.endswith((".zip", ".tar.gz", ".tgz", ".gz"))
        or ".ds_store" in norm_path
        or body.startswith((b"PK\x03\x04", b"\x1f\x8b\x08", b"\x00\x00\x00\x01"))
    ):
        return f"[binary signature verified, {len(body)} bytes]"

    if _is_directory_listing(body):
        return f"[directory listing verified, {len(body)} bytes]"
    if norm_path == "server-status" or norm_path.endswith("/server-status"):
        return f"[server-status output verified, {len(body)} bytes]"

    text = body[:180].decode("utf-8", errors="replace")
    # Redact JSON string values for secret/env endpoints, key=value, key: value, and SQL quoted literals
    text = re.sub(r'("value"\s*:\s*")[^"]*(")', r'\1[REDACTED]\2', text)
    text = re.sub(r"([:=])\s*[^\s,\r\n}]+", r"\1 [REDACTED]", text)
    text = re.sub(r"'[^'\r\n]{2,}'", "'[REDACTED]'", text)
    compact = " ".join(text.split())
    return f"[verified marker: {compact[:100]}]"


def _is_backup_filename(clean_path: str) -> bool:
    norm = clean_path.lower().rstrip("/")
    basename = norm.rsplit("/", 1)[-1]
    if basename.startswith(".env"):
        return True
    return norm.endswith(_BACKUP_DISCOVERED_EXTS)


def _discovered_candidates(ctx: CheckContext, fixed_seen: set[str]) -> list[str]:
    """Filter crawler/JS-discovered URLs to same-origin backup files and directory candidates."""
    candidates: list[str] = []
    seen = set(fixed_seen)
    for raw_url in getattr(ctx, "discovered_urls", ()) or ():
        try:
            parsed = urllib.parse.urlsplit(str(raw_url))
            if not parsed.scheme or not parsed.hostname:
                continue
            if parsed.scheme.lower() != ctx.target.scheme.lower():
                continue
            if normalize_hostname(parsed.hostname) != ctx.target.hostname:
                continue
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            if port != ctx.target.port:
                continue
        except Exception:
            continue

        clean = (parsed.path or "").lstrip("/")
        if not clean or clean in seen:
            continue
        basename = clean.rsplit("/", 1)[-1].lower()
        looks_backup = _is_backup_filename(clean)
        looks_dir = clean.endswith("/") or "." not in basename
        if looks_backup or looks_dir:
            seen.add(clean)
            candidates.append(clean)
    return candidates


def _verify_discovered_response(
    clean_path: str, body: bytes, content_type: str | None
) -> str | None:
    """Verify discovered path is an exposed directory listing or non-HTML backup artifact.

    Returns 'directory_listing', 'backup_artifact', or None.
    """
    if not body or len(body.strip()) == 0:
        return None
    ct_lower = (content_type or "").lower()
    if _is_directory_listing(body):
        return "directory_listing"
    if not _is_backup_filename(clean_path):
        return None
    if "text/html" in ct_lower or "application/xhtml+xml" in ct_lower:
        return None
    if _is_html_spa_or_custom_404(body, content_type):
        return None
    norm = clean_path.lower().rstrip("/")
    if norm.endswith((".gz", ".tgz")):
        if not body.startswith(b"\x1f\x8b\x08"):
            return None
        return "backup_artifact"
    if norm.endswith(".zip"):
        if not body.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            return None
        return "backup_artifact"
    if norm.endswith(".tar"):
        if not ((len(body) >= 263 and body[257:262] == b"ustar") or "tar" in ct_lower):
            return None
        return "backup_artifact"
    if not _verify_file_signature(clean_path, body):
        return None
    return "backup_artifact"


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

        soft_404_cache = (
            ctx.soft_404_cache if getattr(ctx, "soft_404_cache", None) is not None else Soft404Cache()
        )
        paths_to_test = list(getattr(cfg, "paths", None) or DEFAULT_SENSITIVE_PATHS)
        fixed_clean = {p.lstrip("/") for p in paths_to_test}
        discovered_clean = _discovered_candidates(ctx, fixed_clean)

        probe_queue: list[tuple[str, bool]] = [(p, False) for p in paths_to_test] + [
            (p, True) for p in discovered_clean
        ]

        base_netloc = (
            ctx.target.hostname
            if (ctx.target.scheme == "https" and ctx.target.port == 443)
            or (ctx.target.scheme == "http" and ctx.target.port == 80)
            else f"{ctx.target.hostname}:{ctx.target.port}"
        )
        base_url_prefix = f"{ctx.target.scheme}://{base_netloc}"

        for path, is_discovered in probe_queue:
            clean_path = path.lstrip("/")
            full_target_url = f"{base_url_prefix}/{clean_path}"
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
            first_bytes_sha256 = hashlib.sha256(body[:4096]).hexdigest()

            # Special case: .well-known/security.txt is an informational observation
            if not is_discovered and "security.txt" in clean_path:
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
                        "first_bytes_sha256": first_bytes_sha256,
                        "snippet": _sanitize_snippet(clean_path, body) if is_present else None,
                    },
                    target_url=full_target_url,
                    body_truncated=False,
                )
                observations.append(obs)
                continue

            discovered_kind: str | None = None
            if is_discovered:
                discovered_kind = (
                    _verify_discovered_response(clean_path, body, content_type)
                    if status == 200
                    else None
                )
                is_exposed = discovered_kind is not None
            else:
                is_exposed = status == 200 and _is_exposed_response(clean_path, body, content_type)

            if is_exposed:
                baseline = soft_404_cache.get_or_fetch(ctx.target, ctx.transport)
                if baseline.matches_response(status, body, probed_path=f"/{clean_path}"):
                    is_exposed = False
                    discovered_kind = None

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
                    "first_bytes_sha256": first_bytes_sha256,
                    "discovered": is_discovered,
                    "snippet": (
                        None
                        if is_discovered
                        else (_sanitize_snippet(clean_path, body) if is_exposed else None)
                    ),
                },
                target_url=full_target_url,
                body_truncated=len(body) > 120,
            )
            observations.append(obs)

            if is_exposed:
                if (
                    clean_path.lower().rstrip("/").endswith(("swagger.json", "openapi.json", "api-docs", "openapi.yaml", "swagger.yaml"))
                    and getattr(ctx, "openapi_docs", None) is not None
                ):
                    ctx.openapi_docs.append((full_target_url, body.decode("utf-8", errors="replace")))
                severity = (
                    "medium"
                    if discovered_kind == "directory_listing"
                    else _severity_for_path(clean_path)
                )
                rule_id = (
                    "directory_listing_exposed"
                    if discovered_kind == "directory_listing"
                    else "sensitive_path_exposed"
                )
                refs = (
                    ["CWE-548", "CWE-200", "OWASP-A01:2021"]
                    if discovered_kind == "directory_listing"
                    else ["CWE-200", "CWE-538", "OWASP-A01:2021"]
                )
                finding_id = f"{ctx.run_id}-find-sensitive-path-{uuid.uuid4().hex[:8]}"
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id=rule_id,
                        status=FindingStatus.confirmed,
                        severity=severity,
                        confidence=Confidence.high,
                        rationale=(
                            f"Directory listing at '{clean_path}' is publicly accessible (HTTP 200)"
                            if discovered_kind == "directory_listing"
                            else f"Sensitive path '{clean_path}' is publicly accessible (HTTP 200)"
                        ),
                        reason_code=(
                            "directory_listing_exposed"
                            if discovered_kind == "directory_listing"
                            else "path_exposed"
                        ),
                        verification_predicate=f"path_accessible('{clean_path}') == True",
                        references=refs,
                        target_origin=ctx.target.origin,
                        target_url=full_target_url,
                        stable_key=clean_path,
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )
            elif not is_discovered:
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
                        target_url=full_target_url,
                        stable_key=clean_path,
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
