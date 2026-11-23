"""CPE 2.3 generation from detected technology names.

Tech fingerprints rarely include exact versions, so most CPEs are emitted with
version '*' (product-level exposure query). When js_dependency_scan or a
versioned fingerprint supplies one, it is embedded in the CPE.
"""

from __future__ import annotations

import re

# Normalized tech name (lowercase) -> (cpe part, vendor, product).
# Only entries where the NVD CPE dictionary naming is well-known.
_TECH_TO_CPE: dict[str, tuple[str, str, str]] = {
    "nginx": ("a", "nginx", "nginx"),
    "apache http server": ("a", "apache", "http_server"),
    "apache": ("a", "apache", "http_server"),
    "wordpress": ("a", "wordpress", "wordpress"),
    "drupal": ("a", "drupal", "drupal"),
    "joomla": ("a", "joomla", "joomla"),
    "laravel": ("a", "laravel", "laravel"),
    "django": ("a", "django", "django"),
    "ruby on rails": ("a", "rubyonrails", "rails"),
    "express": ("a", "expressjs", "express"),
    "next.js": ("a", "vercel", "next.js"),
    "react": ("a", "facebook", "react"),
    "angular": ("a", "angular", "angular"),
    "vue.js": ("a", "vuejs", "vue.js"),
    "jquery": ("a", "jquery", "jquery"),
    "php": ("a", "php", "php"),
    "openssl": ("a", "openssl", "openssl"),
    "microsoft iis": ("a", "microsoft", "internet_information_services"),
    "tomcat": ("a", "apache", "tomcat"),
    "jetty": ("a", "eclipse", "jetty"),
    "spring boot": ("a", "vmware", "spring_boot"),
    "spring framework": ("a", "vmware", "spring_framework"),
    "flask": ("a", "palletsprojects", "flask"),
    "jenkins": ("a", "jenkins", "jenkins"),
    "grafana": ("a", "grafana", "grafana"),
    "kibana": ("a", "elastic", "kibana"),
    "elasticsearch": ("a", "elastic", "elasticsearch"),
    "redis": ("a", "redis", "redis"),
    "mongodb": ("a", "mongodb", "mongodb"),
    "mysql": ("a", "oracle", "mysql"),
    "postgresql": ("a", "postgresql", "postgresql"),
    "node.js": ("a", "nodejs", "node.js"),
    "bootstrap": ("a", "getbootstrap", "bootstrap"),
    "lodash": ("a", "lodash", "lodash"),
    "moment.js": ("a", "momentjs", "moment"),
    "axios": ("a", "axios", "axios"),
    "cloudflare": ("a", "cloudflare", "cloudflare"),
    "keycloak": ("a", "redhat", "keycloak"),
    "struts": ("a", "apache", "struts"),
    "rails": ("a", "rubyonrails", "rails"),
}

_VERSION_RE = re.compile(r"(\d+(?:\.\d+){0,3})")


def _normalize_name(name: str) -> str:
    """Strip decoration from dataset display names: 'Next.js (React)' -> 'next.js',
    'Ruby (implied by Ruby on Rails)' -> 'ruby'."""
    base = re.sub(r"\s*\(.*?\)\s*$", "", name).strip().lower()
    return base


def extract_version(text: str) -> str | None:
    if not text:
        return None
    match = _VERSION_RE.search(text)
    return match.group(1) if match else None


def cpe_for_tech(name: str, version: str | None = None) -> str | None:
    """Return a CPE 2.3 string for a detected tech name, or None if unknown."""
    norm = _normalize_name(name)
    entry = _TECH_TO_CPE.get(norm)
    if entry is None:
        return None
    part, vendor, product = entry
    ver = version or "*"
    ver = re.sub(r"[^0-9A-Za-z.\-_]", "", ver) or "*"
    return f"cpe:2.3:{part}:{vendor}:{product}:{ver}:*:*:*:*:*:*:*"


def keyword_for_tech(name: str, version: str | None = None) -> str:
    """Free-text NVD keyword fallback when no CPE mapping exists."""
    norm = _normalize_name(name)
    return f"{norm} {version}".strip() if version else norm
