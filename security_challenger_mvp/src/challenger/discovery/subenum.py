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

FetchFn = Callable[[str, dict[str, str]], Any]

CRTSH_URL_TEMPLATE = "https://crt.sh/?q=%25.{domain}&output=json"

USER_AGENT = "security-challenger-discovery/1.0"


def default_fetch(url: str, headers: dict[str, str]) -> Any:
    """Live HTTP GET -> parsed JSON. Isolated here so tests inject a fake."""
    import httpx

    resp = httpx.get(url, headers=headers, timeout=30.0, follow_redirects=True)
    resp.raise_for_status()
    return resp.json()


def is_enumerable_domain(hostname: str) -> bool:
    """True when hostname is a DNS name worth enumerating (not IP/localhost)."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host or host == "localhost":
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    return "." in host


def registrable_domain(hostname: str) -> str:
    """Best-effort registrable domain (last two labels).

    Naive by design: multi-part public suffixes (co.uk etc.) are not resolved
    without bundling a suffix list. Callers should pass an apex domain when
    they know it.
    """
    host = (hostname or "").strip().lower().rstrip(".")
    labels = [p for p in host.split(".") if p]
    if len(labels) <= 2:
        return host
    return ".".join(labels[-2:])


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
