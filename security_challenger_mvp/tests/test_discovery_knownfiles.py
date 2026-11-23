"""Tests for known-files mining (robots.txt, sitemap.xml)."""

from challenger.discovery.knownfiles import parse_robots_txt, parse_sitemap_xml


ROBOTS = """\
User-agent: *
Disallow: /admin/
Disallow: /internal/api
Allow: /public
Crawl-delay: 2

User-agent: badbot
Disallow: /

Sitemap: https://lab.test/sitemap.xml
Sitemap: https://lab.test/news-sitemap.xml
"""

SITEMAP = """\
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://lab.test/</loc></url>
  <url><loc>https://lab.test/about</loc></url>
  <url><loc>https://lab.test/login?next=/dashboard</loc></url>
</urlset>
"""

SITEMAP_INDEX = """\
<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://lab.test/sitemap-pages.xml</loc></sitemap>
  <sitemap><loc>https://lab.test/sitemap-posts.xml</loc></sitemap>
</sitemapindex>
"""


def test_robots_disallow_paths_extracted():
    res = parse_robots_txt(ROBOTS)
    assert "/admin/" in res.paths
    assert "/internal/api" in res.paths
    assert "/public" in res.paths
    assert "/" in res.paths  # badbot blanket disallow is still attack surface


def test_robots_sitemaps_extracted():
    res = parse_robots_txt(ROBOTS)
    assert res.sitemaps == [
        "https://lab.test/sitemap.xml",
        "https://lab.test/news-sitemap.xml",
    ]


def test_robots_empty_and_comment_handling():
    res = parse_robots_txt("# comment only\n\nUser-agent: *\n")
    assert res.paths == []
    assert res.sitemaps == []


def test_sitemap_urls_extracted():
    urls = parse_sitemap_xml(SITEMAP)
    assert urls == [
        "https://lab.test/",
        "https://lab.test/about",
        "https://lab.test/login?next=/dashboard",
    ]


def test_sitemap_index_extracts_child_sitemaps():
    urls = parse_sitemap_xml(SITEMAP_INDEX)
    assert urls == [
        "https://lab.test/sitemap-pages.xml",
        "https://lab.test/sitemap-posts.xml",
    ]


def test_sitemap_invalid_xml_returns_empty():
    assert parse_sitemap_xml("not xml at all <<<") == []
    assert parse_sitemap_xml("") == []
