"""CDN detection: header signals, header-value signals, CNAME suffixes."""

from challenger.prober.cdn import detect_cdn


def test_no_signals():
    result = detect_cdn([("Content-Type", "text/html"), ("Server", "nginx")], None)
    assert result["detected"] is False
    assert result["providers"] == []
    assert result["signals"] == []
    assert result["cname"] is None


def test_header_presence_signal():
    result = detect_cdn([("CF-RAY", "8abc123-FRA"), ("Server", "cloudflare")], None)
    assert result["detected"] is True
    assert result["providers"] == ["Cloudflare"]
    assert "header:cf-ray" in result["signals"]
    assert "header-value:server~cloudflare" in result["signals"]


def test_cloudfront_value_signal():
    result = detect_cdn(
        [("X-Cache", "Hit from cloudfront"), ("Via", "1.1 abc123.cloudfront.net (CloudFront)")],
        None,
    )
    assert result["providers"] == ["Amazon CloudFront"]
    assert any(s.startswith("header-value:x-cache") for s in result["signals"])
    assert any(s.startswith("header-value:via") for s in result["signals"])


def test_fastly_served_by():
    result = detect_cdn([("X-Served-By", "cache-fra-etou8220063-FRA")], None)
    assert result["providers"] == ["Fastly"]


def test_cname_suffix_match():
    result = detect_cdn([], "d111111abcdef8.cloudfront.net")
    assert result["detected"] is True
    assert result["providers"] == ["Amazon CloudFront"]
    assert result["cname"] == "d111111abcdef8.cloudfront.net"
    assert "cname:d111111abcdef8.cloudfront.net" in result["signals"]


def test_cname_trailing_dot_normalized():
    result = detect_cdn([], "www.example.akamaiedge.net.")
    assert result["providers"] == ["Akamai"]


def test_cname_non_matching():
    result = detect_cdn([], "origin.internal.example.com")
    assert result["detected"] is False
    assert result["cname"] == "origin.internal.example.com"


def test_multiple_providers_sorted_and_deduped():
    result = detect_cdn(
        [("CF-RAY", "x"), ("X-Vercel-Id", "y"), ("cf-cache-status", "HIT")],
        None,
    )
    assert result["providers"] == ["Cloudflare", "Vercel"]
    # Provider deduped across two Cloudflare signals
    assert result["providers"].count("Cloudflare") == 1
    assert len(result["signals"]) == 3
