"""JavaScript bundle mining: extract endpoint candidates from JS source.

Regex-based extraction over quoted strings (the 80/20 of AST-based miners):
absolute URLs, root-relative paths, and relative API-style paths are collected,
filtered for plausibility, and resolved against the script's own URL.
"""

import re
import urllib.parse

_QUOTED_RE = re.compile(r"""["'`]([^"'`]{1,2048})["'`]""")

# Strings that are clearly not endpoints
_MIME_RE = re.compile(r"^[a-z]+/[a-z0-9.+-]+$", re.IGNORECASE)  # e.g. text/css (no leading slash)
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
