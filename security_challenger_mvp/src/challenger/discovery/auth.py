"""Authenticated session bootstrap: form login via the pinned transport.

Posts the configured credentials to the login endpoint, harvests the session
cookies from the response, and hands the crawler a Cookie header to thread
through every subsequent request. Privacy discipline: the returned evidence
never contains the password or cookie VALUES — cookie names only. The raw
Cookie header lives only in memory for the duration of the crawl.
"""

from dataclasses import dataclass, field
import re
import urllib.parse

from challenger.config import AppConfig, AuthConfig, normalize_hostname
from challenger.net.policy import check_target
from challenger.net.transport import PinnedTransport, Target


@dataclass
class AuthSession:
    """Result of a login attempt. cookie_header holds the raw session — it is
    request material, NOT evidence, and must never enter observations."""

    success: bool
    detail: str
    cookie_header: str = ""
    cookie_names: list[str] = field(default_factory=list)
    status_code: int | None = None
    final_url: str | None = None

    def evidence(self) -> dict:
        """Safe-to-store summary: names and outcomes, never values."""
        return {
            "mode": "form_post",
            "success": self.success,
            "detail": self.detail,
            "cookie_names": sorted(self.cookie_names),
            "cookies_obtained": len(self.cookie_names),
            "status_code": self.status_code,
            "final_url": self.final_url,
        }


def cookie_header_value(set_cookie_headers: list[str]) -> tuple[str, list[str]]:
    """Build a Cookie request header from Set-Cookie response headers.

    Returns (header_value, cookie_names). Attributes (Path, HttpOnly, ...)
    are stripped; only name=value pairs are carried forward.
    """
    pairs: list[str] = []
    names: list[str] = []
    seen: set[str] = set()
    for header in set_cookie_headers:
        first = header.split(";", 1)[0].strip()
        if "=" not in first:
            continue
        name, value = first.split("=", 1)
        name = name.strip()
        if not name or name in seen:
            continue
        seen.add(name)
        names.append(name)
        pairs.append(f"{name}={value.strip()}")
    return "; ".join(pairs), names


def login_target_from_url(login_url: str, config: AppConfig) -> Target:
    parsed = urllib.parse.urlsplit(login_url)
    target = Target(
        scheme=parsed.scheme or "https",
        hostname=normalize_hostname(parsed.hostname or ""),
        port=parsed.port or (443 if (parsed.scheme or "https") == "https" else 80),
        path=parsed.path or "/",
        query=parsed.query or "",
    )
    # The login endpoint is part of the authorized surface: it must pass the
    # same scope/policy gate as every other request before any socket use.
    check_target(target, config)
    return target


def perform_form_login(
    transport: PinnedTransport,
    auth: AuthConfig,
) -> AuthSession:
    """POST the login form and harvest session cookies.

    On any failure (network, policy, rejection) returns AuthSession with
    success=False and an honest detail string; callers then crawl
    unauthenticated rather than aborting the scan.
    """
    config = transport.config
    try:
        target = login_target_from_url(auth.login_url, config)
    except Exception as exc:
        return AuthSession(success=False, detail=f"login target rejected: {exc}")

    form_fields = {
        auth.username_field: auth.username,
        auth.password_field: auth.password,
        **auth.extra_fields,
    }
    body = urllib.parse.urlencode(form_fields).encode("utf-8")
    headers = {"Content-Type": "application/x-www-form-urlencoded"}

    try:
        response = transport.request(
            "POST", target, headers=headers, body=body, follow_redirects=True
        )
    except Exception as exc:
        return AuthSession(success=False, detail=f"login request failed: {type(exc).__name__}")

    cookie_header, cookie_names = cookie_header_value(response.get_all("Set-Cookie"))

    if auth.success_regex is not None:
        haystacks = [response.final_url or "", response.body.decode("utf-8", errors="replace")]
        success = any(re.search(auth.success_regex, h) for h in haystacks)
        detail = "success indicator matched" if success else "success indicator not found"
        if success and not cookie_header:
            detail += " (no cookies set; sessionless login — header auth not supported)"
    else:
        success = bool(cookie_header)
        detail = (
            f"session cookies received ({len(cookie_names)})"
            if success
            else "no session cookies set by login response"
        )

    return AuthSession(
        success=success,
        detail=detail,
        cookie_header=cookie_header if success else "",
        cookie_names=cookie_names,
        status_code=response.status_code,
        final_url=response.final_url or None,
    )
