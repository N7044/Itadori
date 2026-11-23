"""Favicon helpers: declared-icon extraction from HTML and correlation hashing."""

import base64
import hashlib
import re

from challenger.prober.mmh3 import murmur3_x86_32

DEFAULT_ICON_PATH = "/favicon.ico"
MAX_ICON_BYTES = 262_144

_LINK_TAG_RE = re.compile(rb"<link\b[^>]*>", re.IGNORECASE)
_REL_ATTR_RE = re.compile(rb"rel\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_HREF_ATTR_RE = re.compile(rb"href\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_ICON_REL_TOKENS = {"icon", "apple-touch-icon", "apple-touch-icon-precomposed", "mask-icon"}


def extract_icon_href(html: bytes) -> str | None:
    """Return the href of the first declared icon <link> tag in an HTML body.

    Matches rel tokens: icon, shortcut icon, apple-touch-icon(-precomposed),
    mask-icon. Returns None when no icon link is declared.
    """
    for tag in _LINK_TAG_RE.findall(html):
        rel_match = _REL_ATTR_RE.search(tag)
        if not rel_match:
            continue
        tokens = {
            t.strip().lower()
            for t in rel_match.group(1).decode("latin-1", errors="ignore").split()
        }
        if not tokens & _ICON_REL_TOKENS:
            continue
        href_match = _HREF_ATTR_RE.search(tag)
        if href_match:
            href = href_match.group(1).decode("latin-1", errors="ignore").strip()
            if href:
                return href
    return None


def correlation_hash(content: bytes) -> int:
    """Stable asset-correlation hash for a favicon.

    Hashes the MIME-base64 form of the content (76-column line wrapping, the
    established convention for favicon correlation) with MurmurHash3 x86-32,
    so byte-identical icons hash identically regardless of the serving host.
    """
    return murmur3_x86_32(base64.encodebytes(content))


def sha256_hex(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()
