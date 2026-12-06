"""Authenticated session bootstrap: form, CSRF pre-fetch, JSON/API, and origin-scoped replay.

Supports classic form login, DVWA-style GET-then-extract-CSRF-then-POST pre-fetch,
and JSON/API login (body templates + token_json_path / response-header extraction).
Privacy discipline: returned evidence and observations NEVER carry passwords,
cookies, or raw tokens — live credentials live solely in memory inside
AuthSession / OriginSessionRegistry for the duration of run_scan().
"""

from __future__ import annotations

from dataclasses import dataclass, field
import html as _html
import json
import re
from typing import Any
import urllib.parse

from challenger.config import AppConfig, AuthIdentityConfig, normalize_hostname
from challenger.discovery.forms import FormExtractor
from challenger.net.policy import check_target
from challenger.net.transport import PinnedTransport, Target
from challenger.secrets.redact import redact_secret

_DEFAULT_TOKEN_JSON_CANDIDATES = ("token", "access_token", "jwt", "id_token", "auth_token")


def _extract_cookie_pairs(cookie_header: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for segment in (cookie_header or "").split(";"):
        part = segment.strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k:
            pairs[k] = v.strip()
    return pairs


def _merge_cookie_headers(*headers: str) -> tuple[str, list[str]]:
    merged: dict[str, str] = {}
    for hdr in headers:
        for k, v in _extract_cookie_pairs(hdr).items():
            merged[k] = v
    names = list(merged.keys())
    combined = "; ".join(f"{k}={v}" for k, v in merged.items())
    return combined, names


@dataclass
class AuthSession:
    """In-memory result of a login attempt. Raw cookie_header, auth_headers, and
    captured_token are request material, NOT evidence, and must never enter reports."""

    success: bool
    detail: str
    mode: str = "form_post"
    origin: str = ""
    cookie_header: str = ""
    cookie_names: list[str] = field(default_factory=list)
    auth_headers: dict[str, str] = field(default_factory=dict)
    captured_token: str | None = None
    token_source: str | None = None
    storage_keys_found: list[str] = field(default_factory=list)
    status_code: int | None = None
    final_url: str | None = None

    def all_secrets(self) -> set[str]:
        """Return non-trivial secret literals carried by this session for redaction."""
        secrets: set[str] = set()
        if self.cookie_header:
            secrets.add(self.cookie_header)
        for val in _extract_cookie_pairs(self.cookie_header).values():
            if len(val) >= 4:
                secrets.add(val)
        if self.captured_token and len(self.captured_token) >= 4:
            secrets.add(self.captured_token)
        for val in self.auth_headers.values():
            if val and len(val) >= 4:
                secrets.add(val)
        return secrets

    def request_headers(self) -> dict[str, str]:
        hdrs = dict(self.auth_headers)
        if self.cookie_header and "Cookie" not in hdrs and "cookie" not in hdrs:
            hdrs["Cookie"] = self.cookie_header
        return hdrs

    def evidence(self) -> dict[str, Any]:
        """Safe-to-store summary: names, digests, and outcomes — NEVER secret values."""
        ev: dict[str, Any] = {
            "mode": self.mode,
            "origin": self.origin,
            "success": self.success,
            "detail": self.detail,
            "cookie_names": sorted(self.cookie_names),
            "cookies_obtained": len(self.cookie_names),
            "auth_header_names": sorted(self.auth_headers.keys()),
            "token_source": self.token_source,
            "storage_keys_found": list(self.storage_keys_found),
            "status_code": self.status_code,
            "final_url": self.final_url,
        }
        if self.captured_token:
            ev["token_redacted"] = redact_secret(self.captured_token)
        return ev


class OriginSessionRegistry:
    """Origin-keyed in-memory store for active (and failed) AuthSessions."""

    def __init__(self) -> None:
        self.by_origin: dict[str, dict[str, AuthSession]] = {}
        self.all_by_origin: dict[str, dict[str, AuthSession]] = {}
        self.extra_secrets: set[str] = set()

    def add_secret_literals(self, *values: str | None) -> None:
        for val in values:
            if val and len(val) >= 4:
                self.extra_secrets.add(val)

    def register(self, origin: str, session: AuthSession, *, identity: str = "account_a") -> None:
        norm_origin = origin.rstrip("/")
        self.all_by_origin.setdefault(norm_origin, {})[identity] = session
        self.extra_secrets.update(session.all_secrets())
        if session.success:
            self.by_origin.setdefault(norm_origin, {})[identity] = session

    def session_for(
        self,
        origin: str,
        identity: str = "account_a",
        *,
        include_failed: bool = False,
    ) -> AuthSession | None:
        norm_origin = origin.rstrip("/")
        bucket = (self.all_by_origin if include_failed else self.by_origin).get(norm_origin, {})
        return bucket.get(identity)

    def headers_for(self, origin: str, identity: str = "account_a") -> dict[str, str]:
        sess = self.session_for(origin, identity)
        if sess is None or not sess.success:
            return {}
        return sess.request_headers()

    def active_origins(self) -> set[str]:
        return {origin for origin, idents in self.by_origin.items() if any(s.success for s in idents.values())}

    def active_secrets(self) -> set[str]:
        all_s = set(self.extra_secrets)
        for idents in self.all_by_origin.values():
            for sess in idents.values():
                all_s.update(sess.all_secrets())
        return all_s


class SessionAwareTransport:
    """Thin origin-scoped transport wrapper injecting AuthSession headers per matching origin."""

    def __init__(
        self,
        inner: PinnedTransport | Any,
        sessions: OriginSessionRegistry,
        *,
        identity: str = "account_a",
    ) -> None:
        self._inner = inner
        self.sessions = sessions
        self.identity = identity
        self.config = getattr(inner, "config", None)
        self.resolver = getattr(inner, "resolver", None)
        self.audit_log = getattr(inner, "audit_log", None)
        self.ssl_context_factory = getattr(inner, "ssl_context_factory", None)

    def resolve_pinned_ip(self, target: Target) -> str:
        return self._inner.resolve_pinned_ip(target)

    def inspect_tls(self, target: Target) -> Any:
        return self._inner.inspect_tls(target)

    def request(
        self,
        method: str,
        target: Target,
        *,
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = False,
        unauthenticated: bool = False,
    ):
        caller_items: list[tuple[str, str]] = (
            list(headers.items()) if isinstance(headers, dict) else list(headers or [])
        )
        caller_lower = {k.lower() for k, _ in caller_items}

        merged_headers: list[tuple[str, str]] | None = list(caller_items) if caller_items else None
        if not unauthenticated:
            sess_headers = self.sessions.headers_for(target.origin, self.identity)
            if sess_headers:
                combined = list(caller_items)
                for hk, hv in sess_headers.items():
                    if hk.lower() not in caller_lower:
                        combined.append((hk, hv))
                merged_headers = combined

        return self._inner.request(
            method,
            target,
            headers=merged_headers,
            body=body,
            follow_redirects=follow_redirects,
        )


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


def extract_csrf_token(html_text: str, base_url: str, csrf_field: str) -> str | None:
    """Extract hidden/form CSRF token matching csrf_field using FormExtractor with regex fallback."""
    if not html_text or not csrf_field:
        return None
    try:
        extractor = FormExtractor(base_url, base_url)
        extractor.feed(html_text)
        extractor.close()
        base_path = urllib.parse.urlsplit(base_url).path or "/"
        ordered_forms = sorted(
            extractor.forms,
            key=lambda f: 0 if urllib.parse.urlsplit(f.action).path == base_path else 1,
        )
        for form in ordered_forms:
            for inp in form.inputs:
                if inp.name == csrf_field and inp.value:
                    return inp.value
    except Exception:
        pass

    escaped = re.escape(csrf_field)
    for pattern in (
        rf"""<input\b[^>]*\bname\s*=\s*["']{escaped}["'][^>]*\bvalue\s*=\s*["']([^"']*)["']""",
        rf"""<input\b[^>]*\bvalue\s*=\s*["']([^"']*)["'][^>]*\bname\s*=\s*["']{escaped}["']""",
    ):
        m = re.search(pattern, html_text, re.IGNORECASE | re.DOTALL)
        if m and m.group(1):
            return _html.unescape(m.group(1))
    return None


def extract_json_path(data: Any, dotted_path: str) -> str | None:
    """Resolve dotted JSON path (supports dict keys and numeric list indices) into scalar string."""
    if not dotted_path:
        return None
    cur = data
    for segment in dotted_path.split("."):
        if isinstance(cur, dict) and segment in cur:
            cur = cur[segment]
        elif isinstance(cur, list) and segment.isdigit():
            idx = int(segment)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
    if isinstance(cur, (str, int, float)) and str(cur):
        return str(cur)
    return None


def _substitute_template(node: Any, ctx_vars: dict[str, Any]) -> Any:
    if isinstance(node, dict):
        return {k: _substitute_template(v, ctx_vars) for k, v in node.items()}
    if isinstance(node, list):
        return [_substitute_template(item, ctx_vars) for item in node]
    if isinstance(node, str):
        if node in ctx_vars:
            return ctx_vars[node]
        rendered = node
        for k, v in ctx_vars.items():
            if k in rendered:
                rendered = rendered.replace(k, "" if v is None else str(v))
        return rendered
    return node


def _build_json_login_payload(auth: AuthIdentityConfig, csrf_token: str | None) -> bytes:
    ctx_vars: dict[str, Any] = {
        "${username}": auth.username,
        "${password}": auth.password,
        "${csrf_token}": csrf_token or "",
    }
    for ek, ev in (auth.extra_fields or {}).items():
        ctx_vars[f"${{extra_fields.{ek}}}"] = ev

    tpl = auth.body_template
    if tpl is None:
        obj: dict[str, Any] = {
            auth.username_field: auth.username,
            auth.password_field: auth.password,
            **dict(auth.extra_fields or {}),
        }
        if csrf_token and auth.csrf_field and not auth.csrf_header_name:
            obj[auth.csrf_field] = csrf_token
        return json.dumps(obj, separators=(",", ":")).encode("utf-8")

    if isinstance(tpl, dict):
        rendered = _substitute_template(tpl, ctx_vars)
        if csrf_token and auth.csrf_field and not auth.csrf_header_name and isinstance(rendered, dict):
            rendered.setdefault(auth.csrf_field, csrf_token)
        return json.dumps(rendered, separators=(",", ":")).encode("utf-8")

    # String template: parse JSON if valid so quotes in password are JSON-escaped cleanly
    try:
        parsed_tpl = json.loads(tpl)
        rendered_obj = _substitute_template(parsed_tpl, ctx_vars)
        return json.dumps(rendered_obj, separators=(",", ":")).encode("utf-8")
    except Exception:
        def _esc(val: Any) -> str:
            return json.dumps("" if val is None else str(val))[1:-1]

        out = tpl
        for k, v in ctx_vars.items():
            if k in out:
                out = out.replace(k, _esc(v))
        return out.encode("utf-8")


def perform_login(
    transport: PinnedTransport,
    auth: AuthIdentityConfig,
) -> AuthSession:
    """Authenticate using form POST, optional GET->CSRF->POST pre-fetch, or JSON API login.

    On any failure returns AuthSession(success=False, detail=...) so scans degrade
    honestly instead of crashing.
    """
    config = transport.config
    try:
        target = login_target_from_url(auth.login_url, config)
    except Exception as exc:
        return AuthSession(success=False, detail=f"login target rejected: {exc}")

    mode_kind = auth.effective_mode() if hasattr(auth, "effective_mode") else "form"
    session_mode = "json_api" if mode_kind == "json" else "form_post"

    pre_cookie_header = ""
    csrf_token: str | None = None

    # Committed DVWA/CSRF mechanism: deterministic HTTP GET -> FormExtractor -> POST
    csrf_field = getattr(auth, "csrf_field", None)
    if csrf_field:
        csrf_url = getattr(auth, "csrf_url", None) or auth.login_url
        try:
            csrf_target = login_target_from_url(csrf_url, config)
            csrf_resp = transport.request("GET", csrf_target, follow_redirects=True)
        except Exception as exc:
            return AuthSession(
                success=False,
                mode=session_mode,
                origin=target.origin,
                detail=f"csrf pre-fetch failed: {type(exc).__name__}",
            )
        pre_cookie_header, _ = cookie_header_value(csrf_resp.get_all("Set-Cookie"))
        csrf_html = csrf_resp.body.decode("utf-8", errors="replace")
        csrf_token = extract_csrf_token(
            csrf_html, csrf_resp.final_url or csrf_url, csrf_field
        )
        if not csrf_token:
            return AuthSession(
                success=False,
                mode=session_mode,
                origin=target.origin,
                status_code=csrf_resp.status_code,
                detail=f"csrf field '{csrf_field}' not found on login page",
            )

    req_headers: dict[str, str] = {}
    if pre_cookie_header:
        req_headers["Cookie"] = pre_cookie_header
    if csrf_token and getattr(auth, "csrf_header_name", None):
        req_headers[auth.csrf_header_name] = csrf_token

    if mode_kind == "json":
        req_headers["Content-Type"] = "application/json"
        req_headers["Accept"] = "application/json"
        body = _build_json_login_payload(auth, csrf_token)
        method = getattr(auth, "method", "POST") or "POST"
    else:
        form_fields: dict[str, Any] = {
            auth.username_field: auth.username,
            auth.password_field: auth.password,
            **{k: str(v) for k, v in (auth.extra_fields or {}).items()},
        }
        if csrf_token and csrf_field and not getattr(auth, "csrf_header_name", None):
            form_fields[csrf_field] = csrf_token
        body = urllib.parse.urlencode(form_fields).encode("utf-8")
        req_headers["Content-Type"] = "application/x-www-form-urlencoded"
        method = "POST"

    try:
        response = transport.request(
            method, target, headers=req_headers, body=body, follow_redirects=False
        )
    except Exception as exc:
        return AuthSession(
            success=False,
            mode=session_mode,
            origin=target.origin,
            detail=f"login request failed: {type(exc).__name__}",
        )

    post_cookie_header, _ = cookie_header_value(response.get_all("Set-Cookie"))
    cookie_header, cookie_names = _merge_cookie_headers(pre_cookie_header, post_cookie_header)

    # Follow classic Post/Redirect/Get (301/302/303/307/308) redirects manually with GET
    # while carrying accumulated Set-Cookie headers cleanly (PinnedTransport strips cookies on auto-redirects).
    landing_response = response
    cur_url = response.final_url or auth.login_url
    for _ in range(3):
        if not (300 <= landing_response.status_code < 400):
            break
        locs = landing_response.get_all("Location")
        if not locs or not locs[0].strip():
            break
        next_url = urllib.parse.urljoin(cur_url, locs[0].strip())
        try:
            next_target = login_target_from_url(next_url, config)
        except Exception:
            break
        if next_target.origin != target.origin:
            break
        hop_headers = {"Cookie": cookie_header} if cookie_header else None
        try:
            landing_response = transport.request(
                "GET", next_target, headers=hop_headers, follow_redirects=False
            )
        except Exception:
            break
        cur_url = landing_response.final_url or next_url
        hop_cookie, _ = cookie_header_value(landing_response.get_all("Set-Cookie"))
        if hop_cookie:
            cookie_header, cookie_names = _merge_cookie_headers(cookie_header, hop_cookie)

    captured_token: str | None = None
    token_source: str | None = None
    auth_headers: dict[str, str] = {}
    token_hdr_name = getattr(auth, "token_header_name", "Authorization") or "Authorization"
    token_prefix = getattr(auth, "token_prefix", "Bearer ")
    if token_prefix is None:
        token_prefix = ""

    body_text = landing_response.body.decode("utf-8", errors="replace")
    post_body_text = response.body.decode("utf-8", errors="replace")
    token_json_path = getattr(auth, "token_json_path", None)
    token_resp_hdr = getattr(auth, "token_response_header", None)

    if mode_kind == "json" or token_json_path:
        for candidate_txt in (post_body_text, body_text):
            try:
                parsed_json = json.loads(candidate_txt)
            except Exception:
                parsed_json = None
            if isinstance(parsed_json, (dict, list)):
                if token_json_path:
                    tok = extract_json_path(parsed_json, token_json_path)
                    if tok:
                        captured_token = tok
                        token_source = f"json:{token_json_path}"
                        break
                elif isinstance(parsed_json, dict):
                    for cand_key in _DEFAULT_TOKEN_JSON_CANDIDATES:
                        tok = extract_json_path(parsed_json, cand_key)
                        if tok:
                            captured_token = tok
                            token_source = f"json:{cand_key}"
                            break
                    if captured_token:
                        break

    if not captured_token and token_resp_hdr:
        hdr_vals = response.get_all(token_resp_hdr) or landing_response.get_all(token_resp_hdr)
        if hdr_vals:
            raw_hv = hdr_vals[0].strip()
            if token_prefix and raw_hv.lower().startswith(token_prefix.lower()):
                captured_token = raw_hv[len(token_prefix):].strip()
            else:
                captured_token = raw_hv
            if captured_token:
                token_source = f"header:{token_resp_hdr}"

    if captured_token:
        header_val = (
            captured_token
            if (token_prefix and captured_token.lower().startswith(token_prefix.lower()))
            else f"{token_prefix}{captured_token}"
        )
        auth_headers[token_hdr_name] = header_val

    if auth.success_regex is not None:
        haystacks = [
            landing_response.final_url or cur_url or "",
            body_text,
            post_body_text,
        ]
        success = landing_response.status_code < 400 and any(
            re.search(auth.success_regex, h) for h in haystacks
        )
        detail = "success indicator matched" if success else "success indicator not found"
        if success and not cookie_header and not auth_headers:
            detail += " (no cookies or token captured)"
    elif mode_kind == "json":
        has_cred = bool(captured_token or cookie_header)
        success = 200 <= response.status_code < 400 and has_cred
        if success:
            detail = f"json login succeeded ({token_source or 'cookie'})"
        elif response.status_code >= 400:
            detail = f"json login rejected (HTTP {response.status_code})"
        else:
            detail = "no token or session cookie captured from json login response"
    else:
        success = landing_response.status_code < 400 and bool(cookie_header)
        detail = (
            f"session cookies received ({len(cookie_names)})"
            if success
            else "no session cookies set by login response"
        )

    return AuthSession(
        success=success,
        detail=detail,
        mode=session_mode,
        origin=target.origin,
        cookie_header=cookie_header if success else "",
        cookie_names=cookie_names if success else [],
        auth_headers=auth_headers if success else {},
        captured_token=captured_token if success else None,
        token_source=token_source if success else None,
        status_code=landing_response.status_code,
        final_url=landing_response.final_url or cur_url or None,
    )


def perform_form_login(
    transport: PinnedTransport,
    auth: AuthIdentityConfig,
) -> AuthSession:
    """Backward-compatible entry point delegating to perform_login()."""
    return perform_login(transport, auth)
