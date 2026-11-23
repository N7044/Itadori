"""CDN / edge-proxy detection from response headers and DNS CNAME records."""

from collections.abc import Iterable

# Presence-based header signals: the header existing identifies the provider.
HEADER_SIGNALS: list[tuple[str, str]] = [
    ("cf-ray", "Cloudflare"),
    ("cf-cache-status", "Cloudflare"),
    ("x-amz-cf-id", "Amazon CloudFront"),
    ("x-amz-cf-pop", "Amazon CloudFront"),
    ("x-fastly-request-id", "Fastly"),
    ("fastly-restarts", "Fastly"),
    ("x-azure-ref", "Azure Front Door"),
    ("x-fd-int-roxy-purgeid", "Azure Front Door"),
    ("x-vercel-id", "Vercel"),
    ("x-vercel-cache", "Vercel"),
    ("x-github-request-id", "GitHub Pages"),
    ("x-nf-request-id", "Netlify"),
    ("x-cdn77", "CDN77"),
    ("x-bunny-cache", "Bunny CDN"),
]

# Value-based signals: (header name, lowercase substring, provider).
VALUE_SIGNALS: list[tuple[str, str, str]] = [
    ("server", "cloudflare", "Cloudflare"),
    ("server", "akamaighost", "Akamai"),
    ("server", "ecs", "Edgecast"),
    ("server", "gws", "Google Front End"),
    ("server", "gfe", "Google Front End"),
    ("via", "cloudfront", "Amazon CloudFront"),
    ("via", "akamai", "Akamai"),
    ("via", "varnish", "Varnish Cache"),
    ("x-cache", "cloudfront", "Amazon CloudFront"),
    ("x-cache", "varnish", "Varnish Cache"),
    ("x-served-by", "cache-", "Fastly"),
    ("x-served-by", "cloudfront", "Amazon CloudFront"),
]

# DNS CNAME suffix signals: hostname aliased into the provider's edge domain.
CNAME_SUFFIXES: list[tuple[str, str]] = [
    ("cloudfront.net", "Amazon CloudFront"),
    ("fastly.net", "Fastly"),
    ("fastlylb.net", "Fastly"),
    ("akamaiedge.net", "Akamai"),
    ("akamai.net", "Akamai"),
    ("edgesuite.net", "Akamai"),
    ("edgekey.net", "Akamai"),
    ("azureedge.net", "Azure CDN"),
    ("azurefd.net", "Azure Front Door"),
    ("edgecastcdn.net", "Edgecast"),
    ("cdn.cloudflare.net", "Cloudflare"),
    ("b-cdn.net", "Bunny CDN"),
    ("stackpathdns.com", "StackPath"),
    ("worldssl.net", "StackPath"),
    ("cdn77.org", "CDN77"),
    ("hwcdn.net", "Highwinds"),
    ("kxcdn.com", "KeyCDN"),
]


def detect_cdn(headers: Iterable[tuple[str, str]], cname: str | None) -> dict:
    """Detect CDN/edge providers from response headers and a DNS CNAME.

    Returns an evidence dict: detected flag, sorted provider list, the raw
    signals that fired (for audit), and the CNAME observed (or None).
    """
    header_list = [(k.lower(), v) for k, v in headers]
    providers: list[str] = []
    signals: list[str] = []

    def add(provider: str, signal: str) -> None:
        if provider not in providers:
            providers.append(provider)
        signals.append(signal)

    for name, provider in HEADER_SIGNALS:
        if any(k == name for k, _ in header_list):
            add(provider, f"header:{name}")

    for name, needle, provider in VALUE_SIGNALS:
        for k, v in header_list:
            if k == name and needle in v.lower():
                add(provider, f"header-value:{k}~{needle}")
                break

    if cname:
        cname_l = cname.lower().rstrip(".")
        for suffix, provider in CNAME_SUFFIXES:
            if cname_l == suffix or cname_l.endswith("." + suffix):
                add(provider, f"cname:{cname_l}")
                break

    return {
        "detected": bool(providers),
        "providers": sorted(providers),
        "signals": signals,
        "cname": cname,
    }
