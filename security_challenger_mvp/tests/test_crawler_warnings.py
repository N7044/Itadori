"""C3 tests: crawler exceptions logged and surfaced as report warnings with URL & error class."""

from __future__ import annotations

import logging
from pathlib import Path
from unittest.mock import MagicMock

from challenger.audit import AuditLog
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    CrawlerConfig,
    ScopeConfig,
    ToggleCheckConfig,
)
from challenger.crawler import crawl
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport
from challenger.report import render_html, render_markdown, render_sarif, render_txt, write_pdf
from challenger.runner import run_scan


def _cfg(tmp_path: Path) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["app.example"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        crawler=CrawlerConfig(enabled=True, max_pages=5, max_depth=1, known_files=True, js_mining=True),
        checks=ChecksConfig(
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
        ),
        storage={"directory": str(tmp_path), "database": str(tmp_path / "scans.sqlite3")},
        targets=["https://app.example/"],
    )


def test_crawler_subrequest_exception_is_logged_and_recorded(caplog, tmp_path: Path):
    cfg = _cfg(tmp_path)
    transport = MagicMock(spec=PinnedTransport)
    transport.config = cfg
    transport.resolver = FakeResolver({"app.example": ["93.184.216.34"]})
    transport.audit_log = AuditLog()
    transport.ssl_context_factory = None

    def _req(method, target, **kw):
        if target.path == "/robots.txt":
            raise TimeoutError("robots timed out")
        if target.path == "/app.js":
            raise ConnectionError("js asset dropped")
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=b'<html><script src="/app.js"></script><a href="/about">about</a></html>',
            final_url="https://app.example/",
        )

    transport.request.side_effect = _req

    with caplog.at_level(logging.WARNING):
        res = crawl(
            "https://app.example/",
            transport,
            max_pages=5,
            max_depth=1,
            known_files=True,
            js_mining=True,
        )

    assert len(res.warnings) >= 2
    urls = " ".join(w["url"] for w in res.warnings)
    errs = {w["error_class"] for w in res.warnings}
    assert "robots.txt" in urls
    assert "app.js" in urls
    assert "TimeoutError" in errs
    assert "ConnectionError" in errs
    log_text = " ".join(r.message for r in caplog.records)
    assert "TimeoutError" in log_text and "robots.txt" in log_text


def test_runner_crawl_exception_logged_and_surfaced_in_all_reports(monkeypatch, caplog, tmp_path: Path):
    cfg = _cfg(tmp_path)
    transport = MagicMock(spec=PinnedTransport)
    transport.resolver = FakeResolver({"app.example": ["93.184.216.34"]})
    transport.audit_log = AuditLog()
    transport.ssl_context_factory = None
    transport.request.return_value = NetworkResponse(
        status_code=200,
        headers=[("Content-Type", "text/html")],
        body=b"<html><body>clean</body></html>",
        final_url="https://app.example/",
    )

    def _boom_crawl(*args, **kwargs):
        raise RuntimeError("boom crawl")

    import challenger.crawler as crawler_mod

    monkeypatch.setattr(crawler_mod, "crawl", _boom_crawl)

    with caplog.at_level(logging.WARNING):
        report = run_scan(cfg, transport=transport, run_id="run-c3-warn")

    assert any(
        "RuntimeError" in r.message and "https://app.example/" in r.message
        for r in caplog.records
    )

    warnings = report.config_summary.get("warnings") or []
    assert warnings, "Crawler exception must be surfaced as a report warning"
    assert any(
        w.get("url") == "https://app.example/" and w.get("error_class") == "RuntimeError"
        for w in warnings
    )

    html = render_html(report)
    assert "https://app.example/" in html and "RuntimeError" in html
    sarif = render_sarif(report)
    assert sarif["runs"][0]["properties"]["warnings"] == warnings
    md = render_markdown(report)
    assert "https://app.example/" in md and "RuntimeError" in md
    txt = render_txt(report)
    assert "https://app.example/" in txt and "RuntimeError" in txt
    pdf_path = write_pdf(report, tmp_path / "c3.pdf", storage_directory=tmp_path)
    assert pdf_path.exists() and pdf_path.stat().st_size > 1000
