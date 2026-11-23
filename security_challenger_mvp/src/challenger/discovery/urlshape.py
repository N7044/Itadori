"""URL-shape normalization for crawl deduplication.

Treats parameter-like path segments (numeric IDs, UUIDs, hashes, dates) as
variables so /users/123 and /users/456 collapse to one shape. Optionally
learns repeating path positions at runtime: when more than a threshold of
distinct values appears at the same position of the same route skeleton,
that position is promoted to a variable.
"""

from collections import defaultdict
import re
import urllib.parse

VAR = "{var}"

_RE_NUMERIC = re.compile(r"^\d+$")
_RE_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_RE_LONG_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_RE_DATE_DASHED = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_RE_DATE_COMPACT = re.compile(r"^\d{8}$")


def _is_variable_segment(segment: str) -> bool:
    if not segment:
        return False
    return bool(
        _RE_NUMERIC.match(segment)
        or _RE_UUID.match(segment)
        or _RE_LONG_HEX.match(segment)
        or _RE_DATE_DASHED.match(segment)
        or _RE_DATE_COMPACT.match(segment)
    )


def _sorted_query_names(query: str) -> str:
    names = sorted({k for k, _ in urllib.parse.parse_qsl(query, keep_blank_values=True) if k})
    return "&".join(names)


def url_shape(url: str) -> str:
    """Static shape of a URL: scheme, host, variable-normalized path, sorted query keys."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except Exception:
        return url
    segments = [VAR if _is_variable_segment(s) else s for s in (parsed.path or "/").split("/")]
    path = "/".join(segments) or "/"
    shape = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, _sorted_query_names(parsed.query), ""))
    return shape


class URLShapeNormalizer:
    """Stateful dedup filter combining static patterns with runtime learning."""

    def __init__(self, promotion_threshold: int = 10) -> None:
        self.promotion_threshold = max(1, promotion_threshold)
        self._seen_shapes: set[str] = set()
        self._values: dict[tuple, set[str]] = defaultdict(set)
        self._hits: dict[tuple, int] = defaultdict(int)
        self._promoted: set[tuple] = set()

    @staticmethod
    def _learn_key(segments: list[str], index: int) -> tuple:
        others = tuple(seg if j != index else "" for j, seg in enumerate(segments))
        return (len(segments), index, others)

    def shape(self, url: str) -> tuple[str, list[tuple]]:
        """Return (shape, matched_promoted_keys) applying static + learned rules."""
        try:
            parsed = urllib.parse.urlsplit(url)
        except Exception:
            return url, []
        segments = (parsed.path or "/").split("/")
        out: list[str] = []
        matched_promoted: list[tuple] = []
        for i, seg in enumerate(segments):
            if _is_variable_segment(seg):
                out.append(VAR)
                continue
            key = self._learn_key(segments, i)
            if key in self._promoted:
                out.append(VAR)
                matched_promoted.append(key)
                continue
            self._values[key].add(seg)
            self._hits[key] += 1
            if len(self._values[key]) > self.promotion_threshold:
                self._promoted.add(key)
                out.append(VAR)
                matched_promoted.append(key)
            else:
                out.append(seg)
        path = "/".join(out) or "/"
        shape = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, path, _sorted_query_names(parsed.query), "")
        )
        return shape, matched_promoted

    def is_new(self, url: str) -> bool:
        """True if this URL's shape has not been crawled before."""
        shape, matched_promoted = self.shape(url)
        if shape in self._seen_shapes:
            return False
        # A freshly promoted position means earlier literal URLs are the same
        # endpoint: the current URL is a repeat of an already-crawled shape.
        if matched_promoted and any(self._hits[key] > 1 for key in matched_promoted):
            self._seen_shapes.add(shape)
            return False
        self._seen_shapes.add(shape)
        return True
