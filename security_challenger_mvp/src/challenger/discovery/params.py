"""Query-parameter harvesting helpers for injection-point discovery."""

import urllib.parse


def extract_query_params(url: str) -> list[str]:
    """Return the deduplicated query-parameter names present in a URL, in order."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except Exception:
        return []
    if not parsed.query:
        return []
    names: list[str] = []
    for key, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if key and key not in names:
            names.append(key)
    return names


def param_bearing_url(url: str, params: list[str]) -> str:
    """Return the URL with the given parameter names added as blank query values.

    Existing query parameters are preserved. Used to synthesize probe targets
    from discovered GET forms so active checks pick the params up naturally.
    """
    parsed = urllib.parse.urlsplit(url)
    existing = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    have = {k for k, _ in existing}
    merged = list(existing) + [(p, "") for p in params if p not in have]
    query = urllib.parse.urlencode(merged)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", query, ""))
