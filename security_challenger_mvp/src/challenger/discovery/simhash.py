"""Simhash near-duplicate content detection (stdlib-only).

Produces a 64-bit fingerprint per page body; pages whose fingerprints differ
by at most `max_distance` bits are treated as duplicates and skipped. This is
the classic Charikar simhash over word tokens with md5-derived token hashes.
"""

import hashlib
import re

_TOKEN_RE = re.compile(r"\w+")
_NOISE_BLOCKS_RE = re.compile(
    r"<!--.*?-->|<(script|style|noscript|svg|header|nav|footer|aside)\b[^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)
_MAIN_RE = re.compile(r"<main\b[^>]*>(.*?)</main>", re.IGNORECASE | re.DOTALL)
_TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


def extract_html_text_for_simhash(raw_text: str) -> str:
    """Strip layout chrome, scripts, and styles from HTML before SimHash.

    Plain-text inputs are returned unchanged. When HTML contains a substantive
    <main> landmark (>= 5 words), fingerprint <title> + <main> so shared site
    chrome outside <main> never collapses distinct templated pages onto the seed
    while catch-all fallback pages still deduplicate within max_distance.
    """
    if "<" not in raw_text or ">" not in raw_text:
        return raw_text
    cleaned = _NOISE_BLOCKS_RE.sub(" ", raw_text)
    main_matches = _MAIN_RE.findall(cleaned)
    if main_matches:
        main_raw = " ".join(main_matches)
        main_visible = _TAG_RE.sub(" ", main_raw)
        if len(_TOKEN_RE.findall(main_visible)) >= 5:
            titles = " ".join(_TITLE_RE.findall(cleaned))
            return f"{titles} {main_raw}".strip()
    return cleaned


def _token_hash(token: str) -> int:
    return int.from_bytes(hashlib.md5(token.encode("utf-8")).digest()[:8], "big")


def simhash64(text: str) -> int:
    normalized = extract_html_text_for_simhash(text)
    tokens = _TOKEN_RE.findall(normalized.lower())
    if not tokens:
        return 0
    vector = [0] * 64
    for token in tokens:
        h = _token_hash(token)
        for i in range(64):
            if h >> i & 1:
                vector[i] += 1
            else:
                vector[i] -= 1
    fingerprint = 0
    for i, v in enumerate(vector):
        if v > 0:
            fingerprint |= 1 << i
    return fingerprint


def hamming_distance(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


class SimilarityFilter:
    """Tracks seen page fingerprints and flags near-duplicates."""

    def __init__(self, max_distance: int = 3) -> None:
        self.max_distance = max_distance
        self._hashes: list[int] = []

    def is_duplicate(self, text: str) -> bool:
        h = simhash64(text)
        for seen in self._hashes:
            if hamming_distance(h, seen) <= self.max_distance:
                return True
        self._hashes.append(h)
        return False
