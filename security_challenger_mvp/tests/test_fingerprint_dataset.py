"""Technology fingerprint dataset schema, loader, and matcher tests."""

from pathlib import Path

import pytest

from challenger.tech_dataset.dataset import (
    SIGNAL_KINDS,
    TechEntry,
    builtin_dataset_directory,
    load_dataset,
    match_response,
    parse_tech_dataset,
)

ONE_ENTRY = """
name: Example CMS
slug: example-cms
category: cms
meta_generator:
  - '^Example'
body_regex:
  - 'example-static/'
"""

WORDPRESS_HTML = """<!doctype html>
<html>
<head>
<meta name="generator" content="WordPress 6.5.2" />
<link rel="stylesheet" href="https://blog.example.test/wp-content/themes/twenty/style.css" />
<script src="https://blog.example.test/wp-includes/js/jquery/jquery.min.js"></script>
</head>
<body><p>hello</p></body>
</html>
"""


def _entry(**overrides) -> TechEntry:
    data = {
        "name": "Example CMS",
        "slug": "example-cms",
        "category": "cms",
        "body_regex": ["example-static/"],
    }
    data.update(overrides)
    return TechEntry.model_validate(data)


# ---- schema validation ----------------------------------------------------


def test_parse_single_mapping_entry():
    entries = parse_tech_dataset(ONE_ENTRY)
    assert len(entries) == 1
    assert entries[0].slug == "example-cms"
    assert entries[0].category == "cms"
    assert entries[0].implies == []
    assert entries[0].website == ""


def test_parse_technologies_document():
    text = "technologies:\n" + "\n".join(
        f"  - name: T{n}\n    slug: tech-{n}\n    category: other\n"
        f"    body_regex: ['sig{n}']"
        for n in range(3)
    )
    entries = parse_tech_dataset(text)
    assert [e.slug for e in entries] == ["tech-0", "tech-1", "tech-2"]


def test_rejects_non_mapping():
    with pytest.raises(ValueError, match="mapping or list"):
        parse_tech_dataset("42")


def test_rejects_bad_slug():
    with pytest.raises(ValueError, match="lowercase slug"):
        _entry(slug="WordPress")


def test_rejects_bad_slug_in_implies():
    with pytest.raises(ValueError, match="lowercase slug"):
        _entry(implies=["PHP"])


def test_rejects_bad_category():
    with pytest.raises(ValueError):
        _entry(category="not-a-category")


def test_rejects_unknown_field():
    with pytest.raises(ValueError):
        _entry(dom_selectors=["#app"])


def test_rejects_bad_body_regex():
    with pytest.raises(ValueError, match="body_regex"):
        _entry(body_regex=["([unclosed"])


def test_rejects_bad_cookie_regex():
    with pytest.raises(ValueError, match="cookies"):
        _entry(cookies=["([unclosed"])


def test_rejects_bad_script_src_regex():
    with pytest.raises(ValueError, match="script_src"):
        _entry(script_src=["([unclosed"])


def test_rejects_bad_meta_generator_regex():
    with pytest.raises(ValueError, match="meta_generator"):
        _entry(meta_generator=["([unclosed"])


def test_rejects_bad_header_value_regex():
    with pytest.raises(ValueError, match="headers regex"):
        _entry(headers={"server": "([unclosed"})


def test_rejects_bad_header_name():
    with pytest.raises(ValueError, match="invalid header name"):
        _entry(headers={"bad header name": "x"})


def test_rejects_entry_without_signals():
    with pytest.raises(ValueError, match="at least one detection signal"):
        _entry(body_regex=[])


# ---- loader ----------------------------------------------------------------


def test_load_dataset_dedupes_slugs(tmp_path: Path):
    (tmp_path / "a.yaml").write_text(
        "technologies:\n"
        "  - name: One\n    slug: dup\n    category: cms\n    body_regex: ['one']\n",
        encoding="utf-8",
    )
    (tmp_path / "b.yaml").write_text(
        "technologies:\n"
        "  - name: Two\n    slug: dup\n    category: cms\n    body_regex: ['two']\n"
        "  - name: Three\n    slug: unique\n    category: cms\n    body_regex: ['three']\n",
        encoding="utf-8",
    )
    entries, errors = load_dataset([tmp_path])
    assert [e.slug for e in entries] == ["dup", "unique"]
    assert entries[0].name == "One"  # first definition wins
    assert len(errors) == 1
    assert "duplicate technology slug 'dup'" in errors[0].error
    assert errors[0].path.endswith("b.yaml")


def test_load_dataset_collects_file_errors(tmp_path: Path):
    (tmp_path / "broken.yaml").write_text(
        "technologies:\n  - name: Bad\n    slug: BadSlug\n    category: cms\n",
        encoding="utf-8",
    )
    (tmp_path / "good.yaml").write_text(ONE_ENTRY, encoding="utf-8")
    entries, errors = load_dataset([tmp_path])
    assert [e.slug for e in entries] == ["example-cms"]
    assert len(errors) == 1
    assert "broken.yaml" in errors[0].path
    assert "lowercase slug" in errors[0].error


def test_load_dataset_missing_path_is_noop(tmp_path: Path):
    entries, errors = load_dataset([tmp_path / "does-not-exist"])
    assert entries == []
    assert errors == []


# ---- builtin dataset ---------------------------------------------------------


def test_builtin_dataset_loads_clean():
    entries, errors = load_dataset([builtin_dataset_directory()])
    assert errors == []
    assert len(entries) >= 100
    slugs = [e.slug for e in entries]
    assert len(slugs) == len(set(slugs))


def test_builtin_dataset_core_slugs_present():
    entries, _ = load_dataset([builtin_dataset_directory()])
    slugs = {e.slug for e in entries}
    for required in (
        "wordpress", "react", "nextjs", "jquery", "nginx", "apache",
        "cloudflare", "php", "woocommerce", "drupal", "google-analytics",
    ):
        assert required in slugs


def test_builtin_implies_reference_known_slugs():
    entries, errors = load_dataset([builtin_dataset_directory()])
    assert errors == []
    slugs = {e.slug for e in entries}
    for entry in entries:
        for implied in entry.implies:
            assert implied in slugs, f"{entry.slug} implies unknown slug {implied}"


# ---- matcher ------------------------------------------------------------------


def _no_signals() -> dict:
    return {"headers": [], "cookies": [], "body_text": "", "script_srcs": [], "generator": None}


def test_match_headers_signal():
    entry = _entry(
        slug="cloudflare",
        category="cdn",
        headers={"cf-ray": ".", "server": "^cloudflare$"},
    )
    matched = match_response(
        entry, **{**_no_signals(), "headers": [("Server", "cloudflare"), ("CF-RAY", "9abc-SJC")]}
    )
    assert matched == ["headers"]


def test_match_headers_no_match():
    entry = _entry(headers={"server": "^nginx$"})
    matched = match_response(entry, **{**_no_signals(), "headers": [("Server", "Apache/2.4")]})
    assert matched == []


def test_match_cookies_signal():
    entry = _entry(cookies=["^laravel_session$"])
    matched = match_response(
        entry, **{**_no_signals(), "cookies": ["LARAVEL_SESSION", "other"]}
    )
    assert matched == ["cookies"]


def test_match_body_signal():
    entry = _entry(body_regex=["wp-content/"])
    matched = match_response(
        entry, **{**_no_signals(), "body_text": '<link href="/WP-CONTENT/themes/x.css">'}
    )
    assert matched == ["body_regex"]


def test_match_script_src_signal():
    entry = _entry(script_src=["googletagmanager\\.com/gtm\\.js"])
    matched = match_response(
        entry,
        **{**_no_signals(), "script_srcs": ["https://www.googletagmanager.com/gtm.js?id=GTM-X"]},
    )
    assert matched == ["script_src"]


def test_match_meta_generator_signal():
    entry = _entry(meta_generator=["^WordPress"])
    matched = match_response(entry, **{**_no_signals(), "generator": "WordPress 6.5.2"})
    assert matched == ["meta_generator"]


def test_match_generator_none_never_matches():
    entry = _entry(meta_generator=["."])
    matched = match_response(entry, **_no_signals())
    assert matched == []


def test_match_multiple_kinds_in_canonical_order():
    entry = _entry(
        headers={"x-powered-by": "Example"},
        body_regex=["example-static/"],
        meta_generator=["^Example"],
    )
    matched = match_response(
        entry,
        headers=[("X-Powered-By", "Example/1.0")],
        cookies=[],
        body_text="see /example-static/app.js",
        script_srcs=[],
        generator="Example 1.0",
    )
    assert matched == ["headers", "body_regex", "meta_generator"]
    assert matched == [k for k in SIGNAL_KINDS if k in matched]


# ---- synthetic-response integration -------------------------------------------


def test_synthetic_wordpress_page_matches_and_implies_php():
    entries, errors = load_dataset([builtin_dataset_directory()])
    assert errors == []

    signals = {
        "headers": [("Server", "nginx/1.24.0")],
        "cookies": [],
        "body_text": WORDPRESS_HTML,
        "script_srcs": ["https://blog.example.test/wp-includes/js/jquery/jquery.min.js"],
        "generator": "WordPress 6.5.2",
    }
    matched_by_slug = {
        entry.slug: match_response(entry, **signals) for entry in entries
    }
    matched_by_slug = {slug: kinds for slug, kinds in matched_by_slug.items() if kinds}

    wordpress = next(e for e in entries if e.slug == "wordpress")
    assert "wordpress" in matched_by_slug
    assert set(matched_by_slug["wordpress"]) == {"body_regex", "meta_generator"}
    assert "php" in wordpress.implies

    # The bundled jQuery under wp-includes is also fingerprinted.
    assert "jquery" in matched_by_slug
    assert matched_by_slug["jquery"] == ["script_src"]

    # nginx via the Server header value.
    assert "nginx" in matched_by_slug
