"""Shared URL and public IP endpoint extraction for static weapon corpora."""

from __future__ import annotations

import re
from collections.abc import Set as AbstractSet
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from challenger.reposcan import SourceFile

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]\\]{4,}", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?!(?:0|127|255)\.)\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")
_PRIVATE_IP_RE = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")
# version-number shapes (x.y.0.0) masquerade as IPs in string tables
_VERSION_LIKE_IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.0\.0(?::\d+)?$")

_MAX_ENDPOINTS = 300

COMMON_BENIGN_HOSTS: frozenset[str] = frozenset({
    "schema.org", "w3.org", "www.w3.org", "schemas.android.com",
    "schemas.microsoft.com", "ns.adobe.com", "purl.org", "apache.org",
    "www.apache.org", "localhost", "example.com", "example.org",
    "googleapis.com", "www.googleapis.com",
})

APK_BENIGN_HOSTS: frozenset[str] = COMMON_BENIGN_HOSTS | frozenset({
    "android.com", "www.android.com", "opensource.google.com", "gooogle.com",
})

IPA_BENIGN_HOSTS: frozenset[str] = COMMON_BENIGN_HOSTS | frozenset({
    "apple.com", "www.apple.com", "developer.apple.com", "itunes.apple.com",
    "microsoft.com", "www.microsoft.com", "go.microsoft.com",
})

DESKTOP_BENIGN_HOSTS: frozenset[str] = COMMON_BENIGN_HOSTS | frozenset({
    "microsoft.com", "www.microsoft.com", "go.microsoft.com",
    "msdn.microsoft.com", "learn.microsoft.com", "aka.ms",
    "opensource.org", "gnu.org", "www.gnu.org",
})


def _endpoint_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def extract_endpoints(
    corpus: list[SourceFile],
    *,
    rule_prefix: str,
    file_label: str = "strings",
    ip_description: str = "Hardcoded IP address in strings — possible pinned backend/C2 (CWE-798)",
    benign_hosts: AbstractSet[str] = COMMON_BENIGN_HOSTS,
) -> tuple[list[dict], list[str]]:
    """Extract hardcoded URLs and non-private IPs from a text corpus.

    Returns ``(findings, inventory)``.
    """
    urls: set[str] = set()
    ips: set[str] = set()
    for f in corpus:
        for m in _URL_RE.finditer(f.text):
            url = m.group(0).rstrip(".,;:!?]\"'")
            host = _endpoint_host(url)
            if len(url) < 200 and host and host not in benign_hosts:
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
            "kind": "endpoint",
            "rule": f"{rule_prefix}.endpoint.cleartext-http",
            "severity": "low",
            "confidence": "high",
            "description": "Hardcoded cleartext HTTP endpoint — traffic interceptable (CWE-319)",
            "file": file_label,
            "line": 0,
            "excerpt": url[:240],
        })
    for ip in sorted(ips)[:50]:
        findings.append({
            "kind": "endpoint",
            "rule": f"{rule_prefix}.endpoint.hardcoded-ip",
            "severity": "low",
            "confidence": "medium",
            "description": ip_description,
            "file": file_label,
            "line": 0,
            "excerpt": ip,
        })
    inventory = sorted(urls) + sorted(ips)
    return findings, inventory[:_MAX_ENDPOINTS]
