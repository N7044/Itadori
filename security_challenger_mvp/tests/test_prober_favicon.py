"""Favicon helpers: declared-icon extraction and correlation hashing."""

import base64

from challenger.prober.favicon import correlation_hash, extract_icon_href, sha256_hex
from challenger.prober.mmh3 import murmur3_x86_32


def test_extract_simple_icon():
    html = b'<html><head><link rel="icon" href="/favicon.ico"></head></html>'
    assert extract_icon_href(html) == "/favicon.ico"


def test_extract_shortcut_icon():
    html = b'<link rel="shortcut icon" href="/assets/favicon.ico">'
    assert extract_icon_href(html) == "/assets/favicon.ico"


def test_extract_apple_touch_icon():
    html = b'<link rel="apple-touch-icon" sizes="180x180" href="/apple.png">'
    assert extract_icon_href(html) == "/apple.png"


def test_extract_case_insensitive_and_single_quotes():
    html = b"<LINK REL='ICON' HREF='/Up.PNG'>"
    assert extract_icon_href(html) == "/Up.PNG"


def test_non_icon_links_ignored():
    html = b'<link rel="stylesheet" href="/app.css"><link rel="preconnect" href="https://cdn.example">'
    assert extract_icon_href(html) is None


def test_no_link_tags():
    assert extract_icon_href(b"<html><body>nothing</body></html>") is None
    assert extract_icon_href(b"") is None


def test_absolute_icon_href_preserved():
    html = b'<link rel="icon" href="https://static.example.com/favicon.ico">'
    assert extract_icon_href(html) == "https://static.example.com/favicon.ico"


def test_correlation_hash_matches_base64_murmur_convention():
    content = b"\x00\x00\x01\x00fake-ico-content"
    assert correlation_hash(content) == murmur3_x86_32(base64.encodebytes(content))


def test_correlation_hash_discriminates_content():
    assert correlation_hash(b"icon-a") != correlation_hash(b"icon-b")


def test_sha256_hex():
    import hashlib
    assert sha256_hex(b"abc") == hashlib.sha256(b"abc").hexdigest()
