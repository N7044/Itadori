"""Shared runtime/emulated behavior events, weak-crypto tables, and lenses."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit


@dataclass
class BehaviorEvent:
    kind: str
    data: dict
    ts: float = field(default_factory=time.time)


WEAK_CRYPTO: dict[str, tuple[str, str]] = {
    "DES": ("high", "DES cipher observed in use — 56-bit key, broken (CWE-327)"),
    "3DES": ("medium", "Triple-DES observed in use — deprecated, 64-bit block "
             "Sweet32 exposure (CWE-327)"),
    "DESEDE": ("medium", "Triple-DES observed in use — deprecated (CWE-327)"),
    "RC4": ("high", "RC4 stream cipher observed in use — biased keystream, "
            "broken (CWE-327)"),
    "RC2": ("medium", "RC2 observed in use — legacy weak cipher (CWE-327)"),
    "MD2": ("medium", "MD2 hash observed in use (CWE-327)"),
    "MD4": ("medium", "MD4 hash observed in use — collision-broken (CWE-327)"),
    "MD5": ("medium", "MD5 hash observed in use — collision-broken (CWE-327)"),
    "SHA1": ("low", "SHA-1 observed in use — collision attacks exist; "
             "deprecated for signatures (CWE-327)"),
}

CALG_NAMES: dict[int, str] = {
    0x8001: "MD2",
    0x8002: "MD4",
    0x8003: "MD5",
    0x8004: "SHA1",
    0x6601: "DES",
    0x6602: "RC2",
    0x6603: "3DES",
    0x6801: "RC4",
    0x8009: "SHA256",
    0x800A: "SHA384",
    0x800B: "SHA512",
    0x660E: "AES-128",
    0x660F: "AES-192",
    0x6610: "AES-256",
}

LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def norm_alg(alg: str) -> str:
    a = alg.upper().replace("-", "").replace("_", "")
    if "DESEDE" in a:
        return "DESEDE"
    if a.startswith("DES"):
        return "DES"
    if a.startswith("AES"):
        return "AES"
    for k in ("RC4", "RC2", "MD2", "MD4", "MD5", "SHA1"):
        if a.startswith(k):
            return k
    return a


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def lens_network(
    events: list[BehaviorEvent],
    *,
    kind: str,
    rule_prefix: str,
    file_label: str,
    context_phrase: str,
    include_downloads: bool = False,
) -> tuple[list[dict], list[str]]:
    """Observed network activity -> findings + sorted endpoint inventory."""
    findings: list[dict] = []
    endpoints: set[str] = set()
    seen_http_hosts: set[str] = set()
    seen_downloads: set[str] = set()
    for ev in events:
        if ev.kind == "net.url":
            url = str(ev.data.get("url", ""))[:200]
            if not url:
                continue
            endpoints.add(url)
            host = url_host(url)
            if (url.lower().startswith("http://")
                    and host not in LOOPBACK_HOSTS
                    and host not in seen_http_hosts):
                seen_http_hosts.add(host)
                findings.append({
                    "kind": kind,
                    "rule": f"{rule_prefix}.net.cleartext-http-observed",
                    "severity": "high",
                    "confidence": "high",
                    "description": (
                        f"Cleartext HTTP traffic OBSERVED {context_phrase} — "
                        "credentials/content interceptable on the wire (CWE-319)"
                    ),
                    "file": file_label,
                    "line": 0,
                    "excerpt": f"{url} (via {ev.data.get('api', '?')})",
                })
        elif include_downloads and ev.kind == "net.download":
            url = str(ev.data.get("url", ""))[:200]
            if not url or url in seen_downloads:
                continue
            seen_downloads.add(url)
            endpoints.add(url)
            findings.append({
                "kind": kind,
                "rule": f"{rule_prefix}.net.download-observed",
                "severity": "medium",
                "confidence": "high",
                "description": (
                    "File download from a remote URL OBSERVED during "
                    "emulation — classic dropper/stager behavior (CWE-506)"
                ),
                "file": file_label,
                "line": 0,
                "excerpt": f"{url} -> {ev.data.get('path', '?')}",
            })
        elif ev.kind == "net.connect":
            ip, port = ev.data.get("ip"), ev.data.get("port")
            if ip:
                endpoints.add(f"{ip}:{port}")
        elif ev.kind == "net.host":
            host, port = ev.data.get("host"), ev.data.get("port")
            if host:
                endpoints.add(f"{host}:{port}")
    return findings, sorted(endpoints)


def lens_crypto(
    events: list[BehaviorEvent],
    *,
    kind: str,
    rule_prefix: str,
    file_label: str,
) -> list[dict]:
    """Observed cryptographic algorithms/modes -> weak-crypto findings."""
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for ev in events:
        if ev.kind != "crypto.alg":
            continue
        raw = str(ev.data.get("alg", ""))
        api = str(ev.data.get("api", "?"))
        norm = norm_alg(raw)
        hit = WEAK_CRYPTO.get(norm)
        if "/ECB/" in raw.upper():
            key = ("ECB", api)
            if key not in seen:
                seen.add(key)
                findings.append({
                    "kind": kind,
                    "rule": f"{rule_prefix}.crypto.ecb-mode-observed",
                    "severity": "medium",
                    "confidence": "high",
                    "description": (
                        f"ECB mode OBSERVED in use ({raw}) — identical blocks "
                        "encrypt to identical ciphertext (CWE-327)"
                    ),
                    "file": file_label,
                    "line": 0,
                    "excerpt": f"{raw} (via {api})",
                })
        if hit and (norm, api) not in seen:
            seen.add((norm, api))
            sev, why = hit
            findings.append({
                "kind": kind,
                "rule": f"{rule_prefix}.crypto.weak-alg-observed",
                "severity": sev,
                "confidence": "high",
                "description": why,
                "file": file_label,
                "line": 0,
                "excerpt": f"{raw} (via {api})",
            })
    return findings
