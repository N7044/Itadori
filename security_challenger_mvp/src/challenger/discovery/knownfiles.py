"""Known-files mining: robots.txt and sitemap.xml as crawl seeds.

Attackers read robots.txt for the paths operators asked crawlers to avoid,
and sitemaps for the canonical URL inventory. Both are parsed here into
candidate paths/URLs for the crawler.
"""

from dataclasses import dataclass, field
import xml.etree.ElementTree as ET


@dataclass
class RobotsResult:
    paths: list[str] = field(default_factory=list)
    sitemaps: list[str] = field(default_factory=list)


def parse_robots_txt(text: str) -> RobotsResult:
    """Extract Disallow/Allow paths and Sitemap references from robots.txt."""
    result = RobotsResult()
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not value:
            continue
        if key in ("disallow", "allow"):
            if value not in result.paths:
                result.paths.append(value)
        elif key == "sitemap":
            if value not in result.sitemaps:
                result.sitemaps.append(value)
    return result


def parse_sitemap_xml(text: str) -> list[str]:
    """Extract <loc> URLs from a sitemap or sitemap-index document."""
    if not text.strip():
        return []
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError):
        return []
    urls: list[str] = []
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1].lower()  # namespace-agnostic
        if tag == "loc" and elem.text:
            url = elem.text.strip()
            if url and url not in urls:
                urls.append(url)
    return urls
