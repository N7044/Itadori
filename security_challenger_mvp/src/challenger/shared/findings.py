"""Shared finding deduplication and cross-weapon grouping helpers."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_URL_RE = re.compile(r"https?://[^\s\"'<>`]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_WEAK_ALG_RE = re.compile(
    r"(?<![a-z0-9])(desede|3des|rc4|rc2|md5|md4|sha1|sha-1|des|ecb)(?![a-z0-9])",
    re.IGNORECASE,
)

_WEAPON_RULE_PREFIXES = (
    "desktop.imports.",
    "desktop.pe.",
    "desktop.dotnet.",
    "desktop.electron.",
    "desktop.endpoint.",
    "deep.sink.",
    "deep.",
    "rev.crypto.",
    "rev.antidebug.",
    "rev.endpoint.",
    "rev.decompile.",
    "apk.manifest.",
    "apk.api.",
    "apk.endpoint.",
    "ipa.plist.",
    "ipa.ats.",
    "ipa.provisioning.",
    "ipa.api.",
    "ipa.endpoint.",
    "emu.net.",
    "emu.crypto.",
    "emu.file.",
    "emu.inject.",
    "emu.persist.",
    "runtime.net.",
    "runtime.crypto.",
    "sink.py.",
    "sink.js.",
    "sink.ts.",
    "sink.go.",
    "sink.java.",
    "sink.php.",
    "sink.rb.",
    "sink.",
)

_CANONICAL_BINARY_TOPICS = {
    "process-injection": "process-injection",
    "remote-thread-injection": "process-injection",
    "shell-exec": "shell-exec",
    "subprocess-shell": "shell-exec",
    "child-process-exec": "shell-exec",
    "buffer-unsafe": "buffer-unsafe",
    "unsafe-strcpy": "buffer-unsafe",
    "format-string": "format-string",
    "dynamic-load": "dynamic-load",
    "load-library": "dynamic-load",
    "trust-all-hostname-verifier": "tls-trust-all",
    "tls-trust-all": "tls-trust-all",
    "disable-tls-validation": "tls-trust-all",
}

_PLACEHOLDER_FILES = {"", "emulated", "strings", "binary"}


def _strip_weapon_prefix(rule: str) -> str:
    low = rule.strip().lower()
    for prefix in _WEAPON_RULE_PREFIXES:
        if low.startswith(prefix):
            return low[len(prefix):]
    return low


def _normalize_url_target(text: str) -> str:
    m = _URL_RE.search(text)
    raw_url = m.group(0) if m else text.strip()
    parsed = urlparse(raw_url)
    if parsed.scheme and parsed.netloc:
        path = parsed.path.rstrip("/")
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}"
    return raw_url.strip().rstrip("/").lower()


def _normalize_weak_alg(rule: str, excerpt: str, description: str) -> str | None:
    low_rule = rule.lower()
    if not (
        "crypto" in low_rule
        or "weak-hash" in low_rule
        or "weak-cipher" in low_rule
        or "weak-alg" in low_rule
    ):
        return None
    for blob in (low_rule, excerpt, description):
        m = _WEAK_ALG_RE.search(blob)
        if m:
            alg = m.group(1).lower()
            if alg == "desede":
                return "3des"
            if alg == "sha-1":
                return "sha1"
            return alg
    return None


def _hash_group(material: str) -> str:
    digest = hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"grp-{digest}"


def compute_group_id(finding: dict[str, Any]) -> str:
    """Compute a derived cross-weapon grouping ID for any finding type.

    Never alters ``finding['fingerprint']``; two weapons flagging the same
    underlying issue (secrets, cleartext endpoints, hardcoded IPs, weak
    crypto, or equivalent binary/code sinks) produce the same ``group_id``.
    """
    kind = str(finding.get("kind") or finding.get("check") or "unknown").lower()
    rule = str(finding.get("rule") or finding.get("rule_id") or "").strip()
    low_rule = rule.lower()
    file_part = str(finding.get("file") or finding.get("target_url") or finding.get("target_origin") or "").strip()
    line = int(finding.get("line") or 0)
    excerpt = str(finding.get("excerpt") or "").strip()
    description = str(finding.get("description") or "").strip()
    sha = str(finding.get("sha256") or "").strip()

    # 1. Secrets deduplicate by rule + secret digest across locations/history.
    if kind == "secret":
        if sha:
            return _hash_group(f"secret|{low_rule}|{sha}")
        loc = f"{file_part}:{line}" if line else file_part
        return _hash_group(f"secret|{low_rule}|{loc}|{excerpt[:80]}")

    # 2. Cleartext HTTP across static endpoint lenses and behavioral net hooks.
    if "cleartext-http" in low_rule:
        target = _normalize_url_target(excerpt or file_part or description)
        return _hash_group(f"cleartext-http|{target}")

    # 3. Hardcoded / observed IP endpoints.
    if "hardcoded-ip" in low_rule or low_rule.endswith(".ip-observed"):
        m = _IPV4_RE.search(f"{excerpt} {file_part} {description}")
        if m:
            return _hash_group(f"hardcoded-ip|{m.group(0)}")

    # 4. Weak crypto algorithms across rev-scan, emu-scan, runtime-scan, mobile.
    weak_alg = _normalize_weak_alg(low_rule, excerpt, description)
    if weak_alg is not None:
        return _hash_group(f"weak-crypto|{weak_alg}")

    # 5. Cross-weapon canonical binary / API topics (when binary-level, line == 0).
    stripped = _strip_weapon_prefix(low_rule)
    canon = _CANONICAL_BINARY_TOPICS.get(stripped)
    norm_file = file_part.lower()
    if canon is not None and line == 0 and (
        norm_file in _PLACEHOLDER_FILES
        or norm_file.endswith((".exe", ".dll", ".so", ".elf", ".dylib", ".bin"))
        or "dex-strings" in norm_file
    ):
        return _hash_group(f"topic|{canon}")

    # 6. General fallback: preserve explicit source file:line granularity.
    loc = f"{file_part}:{line}" if line else file_part
    return _hash_group(f"finding|{kind}|{low_rule}|{loc}|{excerpt[:80]}")


def dedupe_findings(findings: list[dict]) -> list[dict]:
    """Return findings with identical ``(rule, file, excerpt)`` entries collapsed, preserving order."""
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict] = []
    for f in findings:
        key = (f["rule"], f.get("file", ""), f.get("excerpt", ""))
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped
