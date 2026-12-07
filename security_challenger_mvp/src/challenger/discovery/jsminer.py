"""JavaScript bundle mining: extract endpoint candidates from JS source.

Regex-based extraction over quoted strings (the 80/20 of AST-based miners):
absolute URLs, root-relative paths, and relative API-style paths are collected,
filtered for plausibility, and resolved against the script's own URL.
"""

import re
from typing import Any
import urllib.parse

from challenger.discovery.params import extract_query_params

_QUOTED_RE = re.compile(r"""["'`]([^"'`]{1,2048})["'`]""")

# Strings that are clearly not endpoints
_MIME_RE = re.compile(r"^[a-z]+/[a-z0-9.+-]+$", re.IGNORECASE)  # e.g. text/css (no leading slash)
_REGEX_FLAGS_RE = re.compile(r"^/[dgimsuyv]{1,4},?$")
_STATIC_EXT_RE = re.compile(
    r"\.(?:css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|map|txt|xml|pdf|zip)$",
    re.IGNORECASE,
)
_RELATIVE_API_RE = re.compile(r"^(?:api|v\d+|graphql|rest|svc|backend|service)/[\w./-]*", re.IGNORECASE)
# Template/placeholder artifacts observed in real scans: quoted JS strings like
# "/${e}", "/ROOT/${e??", "$", "&" got promoted to scan targets and wasted
# probe budget. Anything containing template-expression markers, angle
# brackets, or a path with no alphanumeric character is not a real endpoint.
_TEMPLATE_MARKERS = ("${", "{", "}", "%24%7b", "%7b", "%7d", "<", ">", "`", "??")
_BAD_PATH_CHARS = frozenset(",;\\*+()[]{}^$|<>`'\"")
_BAD_ANYWHERE_CHARS = frozenset(",;\\()[]{}^$|<>`'\"")
_MAX_ENDPOINT_LEN = 512
_MAX_PATH_LEN = 256
_ALNUM_RE = re.compile(r"[a-z0-9]", re.IGNORECASE)

_FETCH_START_RE = re.compile(
    r"""\bfetch\s*\(\s*(["'`])([^"'`\r\n]{1,512})\1(?:\s*,\s*(\{))?""",
    re.IGNORECASE,
)
_FETCH_METHOD_RE = re.compile(r"""\bmethod\s*:\s*(["'])([A-Za-z]+)\1""", re.IGNORECASE)
_FETCH_BODY_RE = re.compile(
    r"""\bbody\s*:\s*(?:JSON\.stringify\s*\(\s*(\{[\s\S]{0,400}?\})\s*\)|new\s+URLSearchParams\s*\(\s*(\{[\s\S]{0,400}?\})\s*\)|(\{[\s\S]{0,400}?\})|(["'`])([^"'`\r\n]{1,300})\4)""",
    re.IGNORECASE,
)
_AXIOS_METHOD_RE = re.compile(
    r"""\baxios\.(get|post|put|delete|patch|head|options)\s*\(\s*(["'`])([^"'`\r\n]{1,512})\2(?:\s*,\s*(\{[\s\S]{0,500}?\}|["'`][^"'`\r\n]{1,300}["'`]))?""",
    re.IGNORECASE,
)
_AXIOS_CONFIG_RE = re.compile(
    r"""\baxios\s*\(\s*(\{[\s\S]{0,600}?\})\s*\)""",
    re.IGNORECASE,
)
_AXIOS_URL_RE = re.compile(r"""\burl\s*:\s*(["'`])([^"'`\r\n]{1,512})\1""", re.IGNORECASE)
_AXIOS_DATA_OR_PARAMS_RE = re.compile(
    r"""\b(?:data|params)\s*:\s*(\{[\s\S]{0,400}?\})""", re.IGNORECASE
)
_XHR_OPEN_RE = re.compile(
    r"""\.open\s*\(\s*(["'`])([A-Za-z]+)\1\s*,\s*(["'`])([^"'`\r\n]{1,512})\3""",
    re.IGNORECASE,
)
_XHR_SEND_RE = re.compile(
    r"""\.send\s*\(\s*(?:JSON\.stringify\s*\(\s*(\{[\s\S]{0,300}?\})\s*\)|(\{[\s\S]{0,300}?\})|(["'`])([^"'`\r\n]{1,300})\3)""",
    re.IGNORECASE,
)
_OBJ_KEY_RE = re.compile(r"""(?:^|[{,])\s*(?:["']([A-Za-z_][\w.-]{0,63})["']|([A-Za-z_][\w-]{0,63}))\s*(?::|(?=[,}]))""")
_KV_BODY_RE = re.compile(r"""(?:^|&)([A-Za-z_][\w.-]{0,63})=""")


def _plausible_path(value: str) -> bool:
    if len(value) > _MAX_ENDPOINT_LEN:
        return False
    if any(ch.isspace() or ord(ch) < 32 or ch in _BAD_ANYWHERE_CHARS for ch in value):
        return False
    path = value.split("?", 1)[0].split("#", 1)[0]
    if len(path) > _MAX_PATH_LEN:
        return False
    if any(ch in _BAD_PATH_CHARS for ch in path):
        return False
    lowered = path.lower()
    if any(m in lowered for m in _TEMPLATE_MARKERS):
        return False
    return bool(_ALNUM_RE.search(path))


def _candidate(value: str) -> str | None:
    value = value.strip()
    if not value or len(value) > _MAX_ENDPOINT_LEN or any(ch.isspace() or ord(ch) < 32 for ch in value):
        return None
    if value.startswith("//"):
        return None  # protocol-relative: off-origin noise
    if value.startswith(("http://", "https://")):
        return value if _plausible_path(urllib.parse.urlsplit(value).path or "/") else None
    if value.startswith("/"):
        if _REGEX_FLAGS_RE.match(value):
            return None
        if _STATIC_EXT_RE.search(value.split("?", 1)[0]):
            return None
        if not _plausible_path(value):
            return None
        return value
    if _MIME_RE.match(value):
        return None
    if _RELATIVE_API_RE.match(value):
        return value if _plausible_path(value) else None
    return None


def _extract_object_keys(obj_text: str) -> list[str]:
    keys: list[str] = []
    for m in _OBJ_KEY_RE.finditer(obj_text):
        key = m.group(1) or m.group(2)
        if key and key not in keys:
            keys.append(key)
    return keys


def _extract_kv_keys(form_text: str) -> list[str]:
    keys: list[str] = []
    for m in _KV_BODY_RE.finditer(form_text):
        key = m.group(1)
        if key and key not in keys:
            keys.append(key)
    return keys


def _resolve_candidate(raw: str, base_url: str) -> str | None:
    cand = _candidate(raw)
    if cand is None:
        return None
    try:
        return urllib.parse.urljoin(base_url, cand)
    except Exception:
        return None


def _extract_balanced_brace_block(text: str, open_idx: int, max_len: int = 1200) -> str:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "{":
        return ""
    depth = 0
    end_limit = min(len(text), open_idx + max_len)
    for i in range(open_idx, end_limit):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx: i + 1]
    return text[open_idx:end_limit]


def extract_js_endpoint_details(js_text: str, base_url: str) -> list[dict[str, Any]]:
    """Extract deduplicated endpoint records {url, method, params} from JS source."""
    records: list[dict[str, Any]] = []
    index: dict[tuple[str, str | None], dict[str, Any]] = {}

    def _add(
        resolved: str | None,
        method: str | None,
        extra_params: list[str],
        content_type: str | None = None,
    ) -> None:
        if not resolved:
            return
        q_params = extract_query_params(resolved)
        base_ep = resolved.split("?", 1)[0].split("#", 1)[0]
        norm_method = method.upper() if method else None
        key = (base_ep, norm_method)
        rec = index.get(key)
        if rec is None:
            rec = {
                "url": base_ep,
                "method": norm_method,
                "params": [],
                "query_params": [],
                "body_params": [],
                "content_type": content_type,
            }
            index[key] = rec
            records.append(rec)
        elif content_type and not rec.get("content_type"):
            rec["content_type"] = content_type
        for p in q_params:
            if p and p not in rec["query_params"]:
                rec["query_params"].append(p)
        for p in extra_params:
            if p and p not in rec["body_params"]:
                rec["body_params"].append(p)
        for p in [*q_params, *extra_params]:
            if p and p not in rec["params"]:
                rec["params"].append(p)

    # 1. fetch(url, opts)
    for m in _FETCH_START_RE.finditer(js_text):
        resolved = _resolve_candidate(m.group(2), base_url)
        opts = _extract_balanced_brace_block(js_text, m.start(3)) if m.group(3) else ""
        method = "GET"
        if opts:
            mm = _FETCH_METHOD_RE.search(opts)
            if mm:
                method = mm.group(2).upper()
        body_params: list[str] = []
        body_ct: str | None = None
        if opts:
            bm = _FETCH_BODY_RE.search(opts)
            if bm:
                obj_txt = bm.group(1) or bm.group(2) or bm.group(3)
                str_txt = bm.group(5)
                if bm.group(1) or bm.group(3):
                    body_ct = "application/json"
                elif bm.group(2) or str_txt:
                    body_ct = "application/x-www-form-urlencoded"
                if obj_txt:
                    body_params.extend(_extract_object_keys(obj_txt))
                elif str_txt:
                    body_params.extend(_extract_kv_keys(str_txt))
        _add(resolved, method, body_params, content_type=body_ct)

    # 2. axios.<method>(url, data) and axios({ method, url, data/params })
    for m in _AXIOS_METHOD_RE.finditer(js_text):
        method = m.group(1).upper()
        resolved = _resolve_candidate(m.group(3), base_url)
        arg2 = m.group(4) or ""
        body_params = []
        body_ct = None
        if arg2.startswith("{"):
            body_params.extend(_extract_object_keys(arg2))
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                body_ct = "application/json"
        elif arg2 and len(arg2) >= 2 and arg2[0] in ("'", '"', "`"):
            body_params.extend(_extract_kv_keys(arg2[1:-1]))
            body_ct = "application/x-www-form-urlencoded"
        _add(resolved, method, body_params, content_type=body_ct)

    for m in _AXIOS_CONFIG_RE.finditer(js_text):
        cfg_txt = m.group(1)
        um = _AXIOS_URL_RE.search(cfg_txt)
        if not um:
            continue
        resolved = _resolve_candidate(um.group(2), base_url)
        mm = _FETCH_METHOD_RE.search(cfg_txt)
        method = mm.group(2).upper() if mm else "GET"
        body_params = []
        body_ct = None
        for dm in _AXIOS_DATA_OR_PARAMS_RE.finditer(cfg_txt):
            body_params.extend(_extract_object_keys(dm.group(1)))
            if "data" in dm.group(0).lower() and method in ("POST", "PUT", "PATCH", "DELETE"):
                body_ct = "application/json"
        _add(resolved, method, body_params, content_type=body_ct)

    # 3. xhr.open("METHOD", url) + nearby .send(...)
    for m in _XHR_OPEN_RE.finditer(js_text):
        method = m.group(2).upper()
        resolved = _resolve_candidate(m.group(4), base_url)
        lookahead = js_text[m.end(): m.end() + 250]
        next_open = lookahead.find(".open(")
        if next_open != -1:
            lookahead = lookahead[:next_open]
        body_params = []
        body_ct = None
        sm = _XHR_SEND_RE.search(lookahead)
        if sm:
            obj_txt = sm.group(1) or sm.group(2)
            str_txt = sm.group(4)
            if obj_txt:
                body_params.extend(_extract_object_keys(obj_txt))
                body_ct = "application/json"
            elif str_txt:
                body_params.extend(_extract_kv_keys(str_txt))
                body_ct = "application/x-www-form-urlencoded"
        _add(resolved, method, body_params, content_type=body_ct)

    # 4. Generic quoted string endpoints not yet paired with a method
    known_urls = {r["url"] for r in records}
    for match in _QUOTED_RE.finditer(js_text):
        resolved = _resolve_candidate(match.group(1), base_url)
        if not resolved:
            continue
        base_ep = resolved.split("?", 1)[0].split("#", 1)[0]
        if base_ep not in known_urls:
            known_urls.add(base_ep)
            _add(resolved, None, [])

    return records


def extract_js_endpoints(js_text: str, base_url: str) -> list[str]:
    """Return ordered, deduplicated absolute endpoint URLs found in JS source."""
    endpoints: list[str] = []
    for match in _QUOTED_RE.finditer(js_text):
        cand = _candidate(match.group(1))
        if cand is None:
            continue
        try:
            resolved = urllib.parse.urljoin(base_url, cand)
        except Exception:
            continue
        if resolved not in endpoints:
            endpoints.append(resolved)
    return endpoints
