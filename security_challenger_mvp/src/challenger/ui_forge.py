"""Backend config-forge, artifact upload staging, and side-weapon job runner.

Replaces the Vite-only dev middleware (frontend/config-forge.mjs) so both local
dev mode and hosted/production deployments run through the Python backend.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_logger = logging.getLogger(__name__)
DEFAULT_MAX_UPLOAD_BYTES = int(os.environ.get("CHALLENGER_MAX_UPLOAD_MB", "100")) * 1024 * 1024
_MAX_ZIP_ENTRIES = 20_000
_MAX_ZIP_UNCOMPRESSED_RATIO = 4

_UI_TO_CONFIG_CHECK = {
    "secrets_scan": "secrets",
    "prober_enrichment": "prober",
}

_CHECK_BLOCKS: list[tuple[str, list[str]]] = [
    # ---- Reconnaissance ----
    ("fingerprint_tech", ["use_builtin_dataset: true"]),
    ("waf_fingerprint", []),
    ("js_dependency_scan", []),
    ("dns_email_security", []),
    ("subdomain_takeover", ["enumerate_subdomains: true"]),
    ("tls_certificate", []),
    ("sensitive_paths", []),
    ("http_methods", []),
    ("jwt_analysis", []),
    ("secrets", ["use_builtin: true", "strict: true"]),
    ("prober", [
        "favicon: true", "redirect_chain: true", "timing: true",
        "cdn: true", "tls_probe: true", "timing_samples: 2",
    ]),
    ("dependency_audit", ["probe_remote: true", "max_dependencies: 200"]),
    ("port_scan", ["ports: [443]", "max_ports: 64", "connect_timeout_seconds: 1.5"]),
    ("cloud_config", ["enumerate_buckets: false", "probe_metadata: false"]),
    # ---- Delivery ----
    ("headers", ["accepted_absent: []"]),
    ("cookies", []),
    ("cors", []),
    ("open_redirect", ["parameters: [next, url, redirect, return, returnUrl]"]),
    ("graphql_introspection", []),
    ("cache_poisoning_headers", []),
    ("rule_engine", ["use_builtin: true", "strict: true", "max_rule_requests: 10"]),
    ("host_header_injection", ["parameters: []"]),
    ("csrf", ["parameters: []"]),
    ("session_security", ["sample_count: 2"]),
    # ---- Exploitation confirmation ----
    ("xss", ["parameters: [q, search, query]", "stored_check_enabled: false"]),
    ("sqli", [
        "parameters: [id, q, query]", "boolean_pair_enabled: true",
        "timing_probe_enabled: true", "timing_delay_seconds: 2.0",
    ]),
    ("ssrf", [
        "parameters: [webhook_url, image_url, callback, url]",
        "timeout_seconds: 2.0", "callback_host: 127.0.0.1",
    ]),
    ("ssti", ["parameters: [q, search, query, name, template]"]),
    ("lfi", ["parameters: [file, path, page, include, template]"]),
    ("crlf_injection", ["parameters: [q, search, redirect, url, next]"]),
    ("jwt_security", ["parameters: [token, jwt, access_token, id_token]"]),
    ("nosqli", ["parameters: [q, search, query, id]"]),
    ("xxe", ["parameters: []"]),
    ("cmdi", ["parameters: [q, cmd, host, ip, ping]"]),
    ("xpath_injection", ["parameters: [q, search, query, id]"]),
    ("idor", ["parameters: [id, user, account, order]"]),
    ("websocket_injection", ["endpoints: []"]),
    ("grpc_security", []),
    ("iast_correlation", ['probe_paths: ["/"]']),
    ("request_smuggling", []),
    ("race_condition", ["path: null", "method: POST", "requests: 5", "expect_single_success: false"]),
    ("cache_deception", []),
    ("reset_poisoning", ["username_value: test@example.com"]),
    ("dom_xss", ["parameters: [q, search, query, name, next, callback]", "probe_hash: true"]),
    ("multi_account_idor", ["path: null", "account_a_headers: {}", "account_b_headers: {}"]),
    ("llm_security", ["endpoints: []", "canary_probe: true", "leakage_probe: true"]),
]

_KNOWN_KEYS = {k for k, _ in _CHECK_BLOCKS}
_LOOPBACK_RE = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+)$", re.IGNORECASE)
_UPLOAD_TOKEN_RE = re.compile(r"^upload://([0-9a-f]{8,32})/([A-Za-z0-9._-]+)$")
_UI_REPORT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_RUN_ID_LINE_RE = re.compile(r"Run ID:\s*(\S+)")

_UI_REPORT_FORMATS: dict[str, tuple[str, str]] = {
    "json": (".json", "application/json; charset=utf-8"),
    "md": (".md", "text/markdown; charset=utf-8"),
    "markdown": (".md", "text/markdown; charset=utf-8"),
    "txt": (".txt", "text/plain; charset=utf-8"),
}


class ForgeError(ValueError):
    """Validation error for custom scan forging or side-weapon launch."""


def is_private_or_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return True
    if h in ("localhost", "ip6-localhost") or h.endswith((".localhost", ".local", ".internal")):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return (
            ip.is_loopback
            or ip.is_private
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _normalize_limits(limits: dict[str, Any] | None) -> dict[str, Any]:
    lim = limits or {}
    raw_conc = 8 if lim.get("concurrency") is None else lim.get("concurrency")
    raw_rate = 8 if lim.get("rate") is None else lim.get("rate")
    try:
        concurrency = int(raw_conc)
    except (TypeError, ValueError) as exc:
        raise ForgeError("concurrency must be an integer between 1 and 64") from exc
    if isinstance(raw_conc, bool) or concurrency < 1 or concurrency > 64:
        raise ForgeError("concurrency must be an integer between 1 and 64")
    try:
        rate = float(raw_rate)
    except (TypeError, ValueError) as exc:
        raise ForgeError("rate must be between 0.1 and 100 requests/second") from exc
    if isinstance(raw_rate, bool) or rate <= 0 or rate > 100:
        raise ForgeError("rate must be between 0.1 and 100 requests/second")
    burst = max(1, min(100, int(-(-rate // 1))))  # ceil(rate)
    return {"concurrency": concurrency, "rate": rate, "burst": burst}


def is_playwright_chromium_available() -> bool:
    """Return True when playwright is importable and a Chromium browser dir exists."""
    if importlib.util.find_spec("playwright") is None:
        return False
    env_root = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    if env_root:
        roots = [Path(env_root)]
    else:
        roots = [
            Path(r"D:\Apps\ms-playwright"),
            Path.home() / "AppData" / "Local" / "ms-playwright",
            Path.home() / ".cache" / "ms-playwright",
        ]
    for base in roots:
        if not base.is_dir():
            continue
        if any(base.glob("chromium-*")) or any(base.glob("chromium_headless_shell-*")):
            return True
    return False


def custom_config_warnings(target: str, checks: list[str]) -> list[str]:
    """Return user-visible warnings when forged check defaults make a check a no-op."""
    cleaned = (target or "").strip()
    if cleaned and "://" not in cleaned:
        cleaned = "https://" + cleaned
    port = 443
    try:
        parsed = urlsplit(cleaned)
        if parsed.port:
            port = parsed.port
    except ValueError:
        port = 443
    selected = {_UI_TO_CONFIG_CHECK.get(c, c) for c in (checks or [])}
    warnings: list[str] = []
    if "cloud_config" in selected:
        warnings.append(
            "cloud_config defaults keep enumerate_buckets=false and probe_metadata=false — "
            "the check will be a no-op until you enable one of those flags in the generated YAML."
        )
    if "port_scan" in selected and port == 443:
        warnings.append(
            "port_scan defaults to ports=[443], which matches the target web port only — "
            "the check will be a no-op until you clear ports: [] for common defaults or add non-web ports."
        )
    return warnings


def build_custom_config(
    target: str,
    checks: list[str],
    limits: dict[str, Any] | None = None,
    *,
    hosted: bool = False,
) -> tuple[str, str]:
    """Build config.ui.<host>.yaml matching the challenger schema."""
    lim = _normalize_limits(limits)
    cleaned = (target or "").strip()
    if not cleaned:
        raise ForgeError("target is required")
    if "://" not in cleaned:
        cleaned = "https://" + cleaned
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise ForgeError("target scheme must be https://")
    if parsed.username or parsed.password:
        raise ForgeError("target URL must not contain userinfo")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ForgeError("target URL must contain a hostname")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ForgeError("invalid port in target URL") from exc
    if port < 1 or port > 65535:
        raise ForgeError("invalid port in target URL")
    path_part = parsed.path or "/"

    if hosted and is_private_or_loopback_host(host):
        raise ForgeError("private or loopback target hosts are disabled in hosted mode")

    if not isinstance(checks, list) or not checks:
        raise ForgeError("checks must be a non-empty list")

    selected: set[str] = set()
    unknown: list[str] = []
    for c in checks:
        key = _UI_TO_CONFIG_CHECK.get(c, c)
        if key in _KNOWN_KEYS:
            selected.add(key)
        else:
            unknown.append(str(c))
    if unknown:
        raise ForgeError("unknown techniques: " + ", ".join(sorted(set(unknown))))

    lab = (not hosted) and bool(_LOOPBACK_RE.match(host))
    fname_host = re.sub(r"[^A-Za-z0-9.-]", "-", host)
    fname = f"config.ui.{fname_host}" + ("" if port == 443 else f"-{port}") + ".yaml"
    target_url = f"https://{host}" + ("" if port == 443 else f":{port}") + path_part

    lines = [
        "# Generated by itadori scan console — safe to edit or delete.",
        f"# target {target_url} · {len(selected)} of {len(_CHECK_BLOCKS)} techniques armed · {lim['concurrency']}x concurrency · {lim['rate']} req/s",
        "authorization:",
        "  acknowledged: true",
        "",
        "scope:",
        "  allowed_hosts:",
        f"    - {host}",
        "  allowed_schemes:",
        "    - https",
        "  allowed_ports_by_scheme:",
        "    https:",
        f"      - {port}",
        "",
        "lab:",
        f"  enabled: {str(lab).lower()}",
        f"  allow_loopback: {str(lab).lower()}",
    ]
    if lab:
        lines.extend([
            "  allowed_hosts:",
            f"    - {host}",
            "  allowed_ports_by_scheme:",
            "    https:",
            f"      - {port}",
        ])
    lines.extend([
        "",
        "limits:",
        "  timeout_seconds: 15.0",
        "  connect_timeout_seconds: 5.0",
        "  max_response_bytes: 2097152",
        "  max_header_bytes: 65536",
        "  max_redirects: 5",
        f"  requests_per_second: {lim['rate']}",
        f"  burst: {lim['burst']}",
        "  global_requests_per_second: 16.0",
        f"  max_concurrent_targets: {lim['concurrency']}",
        "",
        "kill_chain:",
        "  max_phase: exploitation_confirmation",
        "",
        "checks:",
    ])
    warnings = custom_config_warnings(target_url, sorted(selected))
    for w in warnings:
        _logger.warning(w)
    warn_by_check = {
        "cloud_config": next((w for w in warnings if w.startswith("cloud_config")), None),
        "port_scan": next((w for w in warnings if w.startswith("port_scan")), None),
    }

    for key, extra in _CHECK_BLOCKS:
        lines.append(f"  {key}:")
        lines.append(f"    enabled: {str(key in selected).lower()}")
        if key in warn_by_check and warn_by_check[key]:
            lines.append(f"    # WARNING: {warn_by_check[key]}")
        for opt in extra:
            lines.append(f"    {opt}")
    headless = is_playwright_chromium_available()
    crawler_lines = [
        "",
        "crawler:",
        "  enabled: true",
    ]
    if not headless:
        _logger.warning(
            "Playwright/Chromium not available; falling back to headless: false — SPA coverage is reduced."
        )
        crawler_lines.append(
            "  # WARNING: Playwright/Chromium unavailable; falling back to static crawl — SPA coverage is reduced."
        )
    crawler_lines.extend([
        f"  headless: {str(headless).lower()}",
        "  max_pages: 30",
        "  max_depth: 2",
        "  same_host_only: true",
        "  strategy: breadth-first",
        "  filter_similar: true",
        "  promotion_threshold: 5",
        "  content_similarity: true",
        "  known_files: true",
        "  js_mining: true",
        "  collect_forms: true",
        "  extension_filter: [css, png, jpg, jpeg, gif, svg, ico, woff, woff2, ttf]",
        "",
        "storage:",
        "  directory: ./data",
        "  database: ./data/scans.sqlite3",
        "",
        "reporting:",
        "  severity_threshold: informational",
        "  formats:",
        "    - json",
        "    - html",
        "    - sarif",
        "    - markdown",
        "    - txt",
        "    - pdf",
        "",
        "verification:",
        "  refute_votes_enabled: true",
        "  timing_reverify_enabled: true",
        "  retries: 1",
        "  backoff_seconds: 0.5",
        "",
        "ai:",
        "  enabled: false",
        "",
        "intel:",
        "  enabled: false",
        "",
        "targets:",
        f"  - {target_url}",
        "",
    ])
    lines.extend(crawler_lines)
    return fname, "\n".join(lines)


class UploadStore:
    """Stores user-uploaded target artifacts inside data/uploads/<id>/."""

    def __init__(self, uploads_dir: Path, max_bytes: int = DEFAULT_MAX_UPLOAD_BYTES):
        self.uploads_dir = uploads_dir.resolve()
        self.max_bytes = max_bytes

    def save(self, raw_filename: str, data: bytes) -> dict[str, Any]:
        if not data:
            raise ForgeError("uploaded file is empty")
        if len(data) > self.max_bytes:
            raise ForgeError(f"uploaded file exceeds {self.max_bytes // (1024 * 1024)} MB limit")

        base = Path(raw_filename or "artifact.bin").name
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
        if not safe:
            safe = "artifact.bin"

        upload_id = uuid.uuid4().hex[:16]
        slot = (self.uploads_dir / upload_id).resolve()
        if self.uploads_dir not in slot.parents:
            raise ForgeError("invalid upload slot")
        slot.mkdir(parents=True, exist_ok=True)
        dest = (slot / safe).resolve()
        if slot not in dest.parents:
            raise ForgeError("invalid upload filename")
        dest.write_bytes(data)

        return {
            "upload_id": upload_id,
            "filename": safe,
            "size_bytes": len(data),
            "token": f"upload://{upload_id}/{safe}",
        }

    def resolve(
        self,
        token: str,
        *,
        extract_zip_for_dir: bool = False,
    ) -> tuple[Path, Path]:
        """Resolve upload://<id>/<filename> -> (target_path, slot_dir_to_cleanup)."""
        m = _UPLOAD_TOKEN_RE.match((token or "").strip())
        if not m:
            raise ForgeError("invalid upload token")
        upload_id, filename = m.group(1), m.group(2)
        slot = (self.uploads_dir / upload_id).resolve()
        file_path = (slot / filename).resolve()
        if self.uploads_dir not in slot.parents or slot not in file_path.parents:
            raise ForgeError("invalid upload path")
        if not file_path.is_file():
            raise ForgeError("uploaded artifact not found or already cleaned up")

        if extract_zip_for_dir and file_path.suffix.lower() == ".zip":
            extract_dir = (slot / "extracted").resolve()
            self._safe_extract_zip(file_path, extract_dir)
            children = [p for p in extract_dir.iterdir() if p.is_dir()]
            files_root = [p for p in extract_dir.iterdir() if p.is_file()]
            if len(children) == 1 and not files_root:
                return children[0], slot
            return extract_dir, slot
        return file_path, slot

    def list_slots(self) -> list[dict[str, Any]]:
        if not self.uploads_dir.exists():
            return []
        items: list[dict[str, Any]] = []
        for slot in self.uploads_dir.iterdir():
            if not slot.is_dir():
                continue
            total = 0
            files: list[str] = []
            mtime = 0.0
            try:
                for p in slot.rglob("*"):
                    if p.is_file():
                        st = p.stat()
                        total += st.st_size
                        mtime = max(mtime, st.st_mtime)
                        if p.parent == slot:
                            files.append(p.name)
            except OSError:
                continue
            items.append({
                "upload_id": slot.name,
                "filename": files[0] if files else slot.name,
                "size_bytes": total,
                "mtime_epoch": mtime or slot.stat().st_mtime,
            })
        items.sort(key=lambda x: x["mtime_epoch"], reverse=True)
        return items

    def purge_all(self) -> int:
        if not self.uploads_dir.exists():
            return 0
        removed = 0
        for slot in list(self.uploads_dir.iterdir()):
            if slot.is_dir():
                shutil.rmtree(slot, ignore_errors=True)
                removed += 1
        return removed

    def _safe_extract_zip(self, zip_path: Path, dest_dir: Path) -> None:
        dest_dir.mkdir(parents=True, exist_ok=True)
        max_uncompressed = self.max_bytes * _MAX_ZIP_UNCOMPRESSED_RATIO
        total_bytes = 0
        try:
            with zipfile.ZipFile(zip_path) as zf:
                infos = zf.infolist()
                if len(infos) > _MAX_ZIP_ENTRIES:
                    raise ForgeError("zip archive contains too many entries")
                for info in infos:
                    if info.file_size > max_uncompressed:
                        raise ForgeError("zip archive entry exceeds size limit")
                    target = (dest_dir / info.filename).resolve()
                    if dest_dir != target and dest_dir not in target.parents:
                        continue  # zip-slip guard
                    if info.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    total_bytes += info.file_size
                    if total_bytes > max_uncompressed:
                        raise ForgeError("zip archive uncompressed size exceeds limit")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        except zipfile.BadZipFile as exc:
            raise ForgeError("uploaded file is not a valid zip archive") from exc


def _extract_run_id(log_text: str) -> str | None:
    m = _RUN_ID_LINE_RE.search(log_text or "")
    return m.group(1).strip() if m else None


class UiJobManager:
    """Tracks side-weapon CLI subprocesses launched from the UI."""

    def __init__(self, cwd: Path, data_dir: Path, uploads: UploadStore, *, hosted: bool = False):
        self.cwd = cwd
        self.data_dir = data_dir
        self.log_dir = data_dir / "jobs"
        self.uploads = uploads
        self.hosted = hosted
        self.jobs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def _resolve_path_or_upload(
        self,
        raw: str,
        *,
        allow_url: bool = False,
        url_check: Any = None,
        extract_zip_for_dir: bool = False,
        must_exist_dir: bool = False,
        must_exist_file: bool = False,
        suffix: str | None = None,
        require_git: bool = False,
        missing_msg: str = "target is required",
    ) -> tuple[str, Path | None]:
        val = (raw or "").strip()
        if not val:
            raise ForgeError(missing_msg)

        if val.startswith("upload://"):
            resolved, cleanup_dir = self.uploads.resolve(val, extract_zip_for_dir=extract_zip_for_dir)
            if suffix and resolved.suffix.lower() != suffix.lower():
                shutil.rmtree(cleanup_dir, ignore_errors=True)
                raise ForgeError(f"not a {suffix} file: {resolved.name}")
            if must_exist_file and not resolved.is_file():
                shutil.rmtree(cleanup_dir, ignore_errors=True)
                raise ForgeError(f"not a file: {resolved.name}")
            if require_git and not (resolved / ".git").exists():
                shutil.rmtree(cleanup_dir, ignore_errors=True)
                raise ForgeError("uploaded archive does not contain a .git directory")
            return str(resolved), cleanup_dir

        if "://" in val:
            if not allow_url:
                raise ForgeError("URLs are not supported for this weapon")
            if url_check is not None:
                url_check(val)
            return val, None

        if self.hosted:
            raise ForgeError("local server paths are disabled in hosted mode — upload a file/archive or provide a URL")

        p = Path(val)
        if not p.exists():
            raise ForgeError(f"path not found: {val}")
        if must_exist_file and not p.is_file():
            raise ForgeError(f"not a file: {val}")
        if must_exist_dir and not p.is_dir():
            raise ForgeError(f"not a directory: {val}")
        if suffix and p.suffix.lower() != suffix.lower():
            raise ForgeError(f"not a {suffix} file: {val}")
        if require_git and not (p / ".git").exists():
            raise ForgeError(f"not a git repository (no .git): {val}")
        return val, None

    def start_weapon(self, weapon: str, payload: dict[str, Any], *, owner: str = "system") -> dict[str, Any]:
        cleanup_dir: Path | None = None
        args: list[str]

        try:
            if weapon == "source-scan":
                history = bool(payload.get("history", False))
                raw_target = str(payload.get("target") or payload.get("repo_path") or "")
                if history:
                    def _check_git_url(u: str) -> None:
                        if not re.match(r"^https?://", u, re.IGNORECASE):
                            raise ForgeError("source-scan --history URLs must start with http:// or https://")
                    target, cleanup_dir = self._resolve_path_or_upload(
                        raw_target,
                        allow_url=True,
                        url_check=_check_git_url,
                        extract_zip_for_dir=True,
                        require_git=True,
                        missing_msg="target is required (git URL, uploaded .zip with .git, or local repo)",
                    )
                    raw_mc = 200 if payload.get("max_commits") is None else payload.get("max_commits")
                    try:
                        max_commits = int(raw_mc)
                    except (TypeError, ValueError) as exc:
                        raise ForgeError("max_commits must be an integer between 1 and 10000") from exc
                    if max_commits < 1 or max_commits > 10000:
                        raise ForgeError("max_commits must be an integer between 1 and 10000")
                    args = ["source-scan", target, "--history", "--max-commits", str(max_commits)]
                else:
                    def _check_gh(u: str) -> None:
                        if "github.com" not in u.lower():
                            raise ForgeError("source-scan tree URLs must be GitHub repository URLs (https://github.com/<owner>/<repo>)")
                    target, cleanup_dir = self._resolve_path_or_upload(
                        raw_target,
                        allow_url=True,
                        url_check=_check_gh,
                        extract_zip_for_dir=True,
                        missing_msg="target is required (GitHub URL, local directory, or uploaded .zip)",
                    )
                    args = ["source-scan", target]
                    if payload.get("ref"):
                        args.extend(["--ref", str(payload["ref"])])
                    if payload.get("intel") is False:
                        args.append("--no-intel")
                    if payload.get("max_file_bytes") is not None:
                        try:
                            mfb = int(payload["max_file_bytes"])
                        except (TypeError, ValueError) as exc:
                            raise ForgeError("max_file_bytes must be an integer >= 1024") from exc
                        if mfb < 1024:
                            raise ForgeError("max_file_bytes must be an integer >= 1024")
                        args.extend(["--max-file-bytes", str(mfb)])

            elif weapon == "repo-scan":
                def _check_gh(u: str) -> None:
                    if "github.com" not in u.lower():
                        raise ForgeError("repo-scan URLs must be GitHub repository URLs (https://github.com/<owner>/<repo>)")
                target, cleanup_dir = self._resolve_path_or_upload(
                    str(payload.get("target") or ""),
                    allow_url=True,
                    url_check=_check_gh,
                    extract_zip_for_dir=True,
                    missing_msg="target is required (GitHub URL, local directory, or uploaded .zip)",
                )
                args = ["repo-scan", target]
                if payload.get("ref"):
                    args.extend(["--ref", str(payload["ref"])])
                if payload.get("intel") is False:
                    args.append("--no-intel")
                if payload.get("max_file_bytes") is not None:
                    try:
                        mfb = int(payload["max_file_bytes"])
                    except (TypeError, ValueError) as exc:
                        raise ForgeError("max_file_bytes must be an integer >= 1024") from exc
                    if mfb < 1024:
                        raise ForgeError("max_file_bytes must be an integer >= 1024")
                    args.extend(["--max-file-bytes", str(mfb)])

            elif weapon == "git-scan":
                def _check_git_url(u: str) -> None:
                    if not re.match(r"^https?://", u, re.IGNORECASE):
                        raise ForgeError("git-scan URLs must start with http:// or https://")
                repo_target, cleanup_dir = self._resolve_path_or_upload(
                    str(payload.get("repo_path") or ""),
                    allow_url=True,
                    url_check=_check_git_url,
                    extract_zip_for_dir=True,
                    require_git=True,
                    missing_msg="repo_path is required (git URL, uploaded .zip with .git, or local repo)",
                )
                raw_mc = 200 if payload.get("max_commits") is None else payload.get("max_commits")
                try:
                    max_commits = int(raw_mc)
                except (TypeError, ValueError) as exc:
                    raise ForgeError("max_commits must be an integer between 1 and 10000") from exc
                if max_commits < 1 or max_commits > 10000:
                    raise ForgeError("max_commits must be an integer between 1 and 10000")
                args = ["git-scan", repo_target, "--max-commits", str(max_commits)]

            elif weapon == "mobile-scan":
                def _check_mobile_http(u: str) -> None:
                    if not re.match(r"^https?://", u, re.IGNORECASE):
                        raise ForgeError("mobile-scan URLs must be http(s):// URLs to an .apk file")
                raw_m = str(payload.get("target") or payload.get("apk_path") or payload.get("ipa_path") or "")
                suffix_hint = ".ipa" if raw_m.lower().endswith(".ipa") else ".apk"
                m_target, cleanup_dir = self._resolve_path_or_upload(
                    raw_m,
                    allow_url=True,
                    url_check=_check_mobile_http,
                    suffix=suffix_hint,
                    missing_msg="target is required (uploaded .apk/.ipa or http(s) URL)",
                )
                args = ["mobile-scan", m_target]
                if payload.get("recover") is True:
                    args.append("--recover")

            elif weapon == "apk-scan":
                def _check_http(u: str) -> None:
                    if not re.match(r"^https?://", u, re.IGNORECASE):
                        raise ForgeError("apk-scan URLs must be http(s):// URLs to an .apk file")
                apk_target, cleanup_dir = self._resolve_path_or_upload(
                    str(payload.get("apk_path") or ""),
                    allow_url=True,
                    url_check=_check_http,
                    suffix=".apk",
                    missing_msg="apk_path is required (uploaded .apk or http(s) URL)",
                )
                args = ["apk-scan", apk_target]

            elif weapon == "binary-scan":
                bin_target, cleanup_dir = self._resolve_path_or_upload(
                    str(payload.get("path") or payload.get("target") or ""),
                    extract_zip_for_dir=True,
                    missing_msg="path is required (uploaded .exe/.dll/.asar/.zip or local binary)",
                )
                args = ["binary-scan", bin_target]
                if payload.get("stage"):
                    args.extend(["--stage", str(payload["stage"])])
                if payload.get("recover") is True:
                    args.append("--recover")
                if payload.get("nofloss") is True:
                    args.append("--no-floss")
                if payload.get("nodecompile") is True:
                    args.append("--no-decompile")

            elif weapon == "desktop-scan":
                desk_target, cleanup_dir = self._resolve_path_or_upload(
                    str(payload.get("path") or ""),
                    extract_zip_for_dir=True,
                    missing_msg="path is required (uploaded .exe/.dll/.asar/.zip or local path)",
                )
                args = ["desktop-scan", desk_target]

            elif weapon == "deep-scan":
                deep_target, cleanup_dir = self._resolve_path_or_upload(
                    str(payload.get("path") or ""),
                    must_exist_file=True,
                    missing_msg="path is required (PE/ELF/Mach-O binary)",
                )
                args = ["deep-scan", deep_target]

            elif weapon == "runtime-scan":
                if self.hosted:
                    raise PermissionError("runtime-scan executes binaries natively and is disabled in hosted mode; use emu-scan instead")
                spawn_cmd = str(payload.get("spawn") or "").strip()
                if not spawn_cmd:
                    raise ForgeError("spawn is required (command line to run under instrumentation)")
                if payload.get("pid") is not None:
                    raise ForgeError("runtime-scan via the UI supports spawn only")
                raw_dur = 20 if payload.get("duration") is None else payload.get("duration")
                try:
                    duration = float(raw_dur)
                except (TypeError, ValueError) as exc:
                    raise ForgeError("duration must be between 2 and 300 seconds") from exc
                if duration < 2 or duration > 300:
                    raise ForgeError("duration must be between 2 and 300 seconds")
                args = ["runtime-scan", "--spawn", spawn_cmd, "--duration", str(duration)]

            elif weapon == "ipa-scan":
                ipa_target, cleanup_dir = self._resolve_path_or_upload(
                    str(payload.get("ipa_path") or ""),
                    suffix=".ipa",
                    missing_msg="ipa_path is required (.ipa file)",
                )
                args = ["ipa-scan", ipa_target]

            elif weapon == "emu-scan":
                emu_target, cleanup_dir = self._resolve_path_or_upload(
                    str(payload.get("path") or ""),
                    must_exist_file=True,
                    missing_msg="path is required (PE .exe/.dll or Linux ELF binary)",
                )
                raw_to = 30 if payload.get("timeout") is None else payload.get("timeout")
                try:
                    timeout = float(raw_to)
                except (TypeError, ValueError) as exc:
                    raise ForgeError("timeout must be between 2 and 600 seconds") from exc
                if timeout < 2 or timeout > 600:
                    raise ForgeError("timeout must be between 2 and 600 seconds")
                args = ["emu-scan", emu_target, "--timeout", str(timeout)]

            elif weapon == "rev-scan":
                rev_target, cleanup_dir = self._resolve_path_or_upload(
                    str(payload.get("path") or ""),
                    must_exist_file=True,
                    missing_msg="path is required (PE .exe/.dll, ELF, or Mach-O binary)",
                )
                raw_fn = 12 if payload.get("functions") is None else payload.get("functions")
                try:
                    funcs = int(raw_fn)
                except (TypeError, ValueError) as exc:
                    raise ForgeError("functions must be an integer between 1 and 24") from exc
                if funcs < 1 or funcs > 24:
                    raise ForgeError("functions must be an integer between 1 and 24")
                args = ["rev-scan", rev_target, "--functions", str(funcs)]
                if payload.get("nofloss") is True:
                    args.append("--no-floss")

            elif weapon == "mission":
                def _check_mission_url(u: str) -> None:
                    if not re.match(r"^https?://", u, re.IGNORECASE):
                        raise ForgeError("mission URLs must be http(s):// URLs")
                m_target, cleanup_dir = self._resolve_path_or_upload(
                    str(payload.get("target") or ""),
                    allow_url=True,
                    url_check=_check_mission_url,
                    extract_zip_for_dir=True,
                    missing_msg="target is required (http(s) URL, GitHub URL, uploaded archive/package, or local path)",
                )
                args = ["mission", m_target]
                if payload.get("web") is True:
                    args.append("--web")
                if payload.get("emu") is True:
                    args.append("--emu")
                if payload.get("probe") is True:
                    args.append("--probe")
                if payload.get("probe_max") is not None:
                    try:
                        pm = int(payload["probe_max"])
                    except (TypeError, ValueError) as exc:
                        raise ForgeError("probe_max must be an integer between 1 and 100") from exc
                    if pm < 1 or pm > 100:
                        raise ForgeError("probe_max must be an integer between 1 and 100")
                    args.extend(["--probe-max", str(pm)])
                if payload.get("max_commits") is not None:
                    try:
                        mc = int(payload["max_commits"])
                    except (TypeError, ValueError) as exc:
                        raise ForgeError("max_commits must be an integer between 1 and 10000") from exc
                    if mc < 1 or mc > 10000:
                        raise ForgeError("max_commits must be an integer between 1 and 10000")
                    args.extend(["--max-commits", str(mc)])
                if payload.get("intel") is False:
                    args.append("--no-intel")
            else:
                raise ForgeError(f"unknown weapon: {weapon}")
        except Exception:
            if cleanup_dir is not None:
                shutil.rmtree(cleanup_dir, ignore_errors=True)
            raise

        job_id = uuid.uuid4().hex[:12]
        self.log_dir.mkdir(parents=True, exist_ok=True)
        log_path = self.log_dir / f"ui-{weapon}-{job_id}.log"
        argv = [sys.executable, "-u", "-m", "challenger", *args]

        log_fh = open(log_path, "ab")
        header = f"$ {' '.join(argv)}\n[ui-job {job_id}] started {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n"
        log_fh.write(header.encode("utf-8"))
        log_fh.flush()

        proc = subprocess.Popen(
            argv,
            cwd=str(self.cwd),
            stdout=log_fh,
            stderr=subprocess.STDOUT,
        )
        job: dict[str, Any] = {
            "job_id": job_id,
            "weapon": weapon,
            "owner": owner,
            "status": "running",
            "exit_code": None,
            "killed": False,
            "started_epoch": time.time(),
            "log_file": str(log_path),
            "command": " ".join(argv),
            "proc": proc,
            "log_fh": log_fh,
            "cleanup_dir": cleanup_dir,
        }
        with self._lock:
            self.jobs[job_id] = job

        t = threading.Thread(target=self._wait_and_cleanup, args=(job,), daemon=True)
        t.start()

        out = self._describe_job(job)
        out.pop("log_tail", None)
        return out

    def _wait_and_cleanup(self, job: dict[str, Any]) -> None:
        proc: subprocess.Popen = job["proc"]
        rc = proc.wait()
        job["exit_code"] = rc
        job["status"] = "aborted" if job.get("killed") else ("finished" if rc == 0 else f"exit_{rc}")
        try:
            job["log_fh"].write(f"\n[ui-job {job['job_id']}] {job['status']} (exit {rc})\n".encode("utf-8"))
            job["log_fh"].close()
        except OSError:
            pass
        cdir = job.get("cleanup_dir")
        if cdir is not None:
            shutil.rmtree(cdir, ignore_errors=True)
            job["cleanup_dir"] = None

    def describe(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self.jobs.get(job_id)
        return self._describe_job(job) if job is not None else None

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            jobs = list(self.jobs.values())
        return [self._describe_job(j) for j in jobs]

    def abort(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self.jobs.get(job_id)
        if job is None:
            return None
        proc: subprocess.Popen = job["proc"]
        if proc.poll() is None:
            job["killed"] = True
            try:
                proc.terminate()
            except OSError:
                pass
        return self._describe_job(job)

    def _describe_job(self, job: dict[str, Any]) -> dict[str, Any]:
        proc: subprocess.Popen = job["proc"]
        rc = proc.poll()
        if rc is None:
            status = "running"
        else:
            status = "aborted" if job.get("killed") else ("finished" if rc == 0 else f"exit_{rc}")
        log_text = ""
        log_tail = ""
        try:
            raw = Path(job["log_file"]).read_bytes()
            log_text = raw[-4 * 1024 * 1024:].decode("utf-8", errors="replace")
            log_tail = raw[-4000:].decode("utf-8", errors="replace")
        except OSError:
            pass
        run_id = _extract_run_id(log_text)
        reports = self.report_files(run_id) if (rc is not None and run_id) else None
        return {
            "job_id": job["job_id"],
            "weapon": job["weapon"],
            "owner": job.get("owner") or "system",
            "status": status,
            "exit_code": rc,
            "started_epoch": job["started_epoch"],
            "elapsed_seconds": round(time.time() - job["started_epoch"], 1),
            "command": job["command"],
            "log_tail": log_tail,
            "log_file": job["log_file"],
            "run_id": run_id,
            "reports": reports,
        }

    def report_files(self, report_id: str) -> dict[str, bool] | None:
        if not report_id or not _UI_REPORT_ID_RE.match(report_id):
            return None
        return {
            fmt: (self.data_dir / f"{report_id}{ext}").is_file()
            for fmt, (ext, _) in (("json", (".json", "")), ("md", (".md", "")), ("txt", (".txt", "")))
        }

    def read_report_file(self, report_id: str, fmt: str = "json") -> tuple[bytes, str] | None:
        if not report_id or not _UI_REPORT_ID_RE.match(report_id):
            raise ForgeError("invalid report id")
        spec = _UI_REPORT_FORMATS.get((fmt or "json").lower())
        if spec is None:
            raise ForgeError(f"unsupported format '{fmt}'")
        ext, ctype = spec
        data_root = self.data_dir.resolve()
        target = (data_root / f"{report_id}{ext}").resolve()
        if data_root not in target.parents:
            raise ForgeError("invalid report path")
        if not target.is_file():
            return None
        return target.read_bytes(), ctype
