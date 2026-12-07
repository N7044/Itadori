"""Passive subdomain enumeration via public Certificate Transparency logs.

Queries the crt.sh JSON API for certificates issued to *.<domain> and extracts
the unique hostname set. This is fully passive reconnaissance: no packets are
sent to the target itself, so it is safe to run before any active probing.

The network call is isolated behind an injectable `fetch` callable so tests
run fully offline (same pattern as the threat-intel clients).
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any, Callable

from publicsuffixlist import PublicSuffixList

# Offline bundled Public Suffix List snapshots (zero network fetches).
_PSL = PublicSuffixList()
_PSL_ICANN = PublicSuffixList(only_icann=True)

FetchFn = Callable[[str, dict[str, str]], Any]

CRTSH_URL_TEMPLATE = "https://crt.sh/?q=%25.{domain}&output=json"

USER_AGENT = "security-challenger-discovery/1.0"


def default_fetch(url: str, headers: dict[str, str]) -> Any:
    """Live HTTP GET -> parsed JSON. Isolated here so tests inject a fake."""
    import httpx

    resp = httpx.get(url, headers=headers, timeout=30.0, follow_redirects=True)
    resp.raise_for_status()
    return resp.json()


def _normalize_host(hostname: str) -> str:
    return (hostname or "").strip().lower().rstrip(".")


def is_local_or_ip_host(hostname: str) -> bool:
    """True when hostname is empty, an IP address, single-label, or .localhost."""
    host = _normalize_host(hostname)
    if not host or host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return "." not in host


def is_shared_platform_domain(hostname: str) -> bool:
    """True when hostname sits under a PSL private suffix (e.g. herokuapp.com, github.io)."""
    host = _normalize_host(hostname)
    if is_local_or_ip_host(host):
        return False
    psl_pub = _PSL.publicsuffix(host)
    icann_pub = _PSL_ICANN.publicsuffix(host)
    return bool(psl_pub and icann_pub and psl_pub != icann_pub)


def is_enumerable_domain(hostname: str) -> bool:
    """True when hostname is an own public DNS name worth enumerating via crt.sh."""
    host = _normalize_host(hostname)
    if is_local_or_ip_host(host):
        return False
    if is_shared_platform_domain(host):
        return False
    return True


def registrable_domain(hostname: str) -> str:
    """Extract the registrable domain using the offline bundled Public Suffix List."""
    host = _normalize_host(hostname)
    if is_local_or_ip_host(host):
        return host
    private = _PSL.privatesuffix(host)
    return private or host


def parse_crtsh_entries(data: Any, domain: str) -> list[str]:
    """Extract in-scope subdomains from a crt.sh JSON response body."""
    apex = domain.strip().lower().rstrip(".")
    if not apex or not isinstance(data, list):
        return []
    found: set[str] = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        name_value = entry.get("name_value", "")
        if not isinstance(name_value, str):
            continue
        for raw_name in name_value.splitlines():
            name = raw_name.strip().lower().rstrip(".")
            if not name or name.startswith("*"):
                # strip wildcard prefix but keep the concrete suffix
                name = name.lstrip("*.")
            if name == apex or name.endswith("." + apex):
                found.add(name)
    return sorted(found)


def enumerate_subdomains(
    domain: str,
    fetch: FetchFn | None = None,
    timeout_seconds: float = 30.0,
) -> list[str]:
    """Return sorted unique subdomains for *domain* from Certificate
    Transparency logs. Returns an empty list on any fetch/parse failure —
    enumeration is best-effort and must never abort a scan."""
    apex = domain.strip().lower().rstrip(".")
    if not is_enumerable_domain(apex):
        return []
    fetch_fn = fetch or default_fetch
    url = CRTSH_URL_TEMPLATE.format(domain=apex)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    try:
        data = fetch_fn(url, headers)
    except Exception:
        return []
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except (ValueError, TypeError):
            return []
    return parse_crtsh_entries(data, apex)
