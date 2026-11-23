"""Prober enrichment engine: sub-probes, evidence honesty, bounded budget."""

from pathlib import Path
import ssl
import tempfile

import pytest

from challenger.checks.base import CheckContext
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    ProberConfig,
    ScopeConfig,
)
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport, Target
from challenger.prober.engine import ProberEnrichmentCheck
from challenger.prober.favicon import correlation_hash, sha256_hex
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def _cfg(**prober_kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(prober=ProberConfig(enabled=True, **prober_kwargs)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg: AppConfig, response: NetworkResponse | None, transport=None, resolver=None) -> CheckContext:
    return CheckContext(
        run_id="test-prober",
        target=Target("https", "lab.test", 443, "/"),
        response=response,
        config=cfg,
        transport=transport,
        resolver=resolver,
    )


def _kinds(result):
    return {o.kind for o in result.observations}


# --- Config coercion ---

def test_prober_config_coerce_bool():
    cfg = AppConfig.model_validate(
        {
            "authorization": {"acknowledged": True},
            "scope": {"allowed_hosts": ["lab.test"]},
            "checks": {"prober": True},
            "targets": ["https://lab.test/"],
        }
    )
    assert cfg.checks.prober.enabled is True
    assert cfg.checks.prober.timing_samples == 2


def test_prober_config_disabled_by_default():
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        targets=["https://lab.test/"],
    )
    assert cfg.checks.prober.enabled is False


def test_prober_timing_samples_bounded():
    with pytest.raises(ValueError):
        ProberConfig(enabled=True, timing_samples=9)


def test_disabled_config_returns_empty():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"prober": ProberConfig(enabled=False)})}
    )
    res = ProberEnrichmentCheck().run(_ctx(cfg, None))
    assert res.findings == [] and res.observations == []


# --- Unit level (no transport) ---

def test_no_transport_no_response_emits_passive_observations_only():
    res = ProberEnrichmentCheck().run(_ctx(_cfg(), None))
    assert res.findings == []  # invariant: never findings
    assert _kinds(res) == {"timing_profile", "cdn_detection"}
    timing = next(o for o in res.observations if o.kind == "timing_profile")
    assert timing.evidence["sample_count"] == 0
    assert timing.evidence["baseline_sample_included"] is False


def test_baseline_elapsed_used_for_timing():
    resp = NetworkResponse(
        status_code=200, headers=[], body=b"OK", final_url="https://lab.test/", elapsed_ms=42.5
    )
    res = ProberEnrichmentCheck().run(_ctx(_cfg(timing_samples=0), resp))
    timing = next(o for o in res.observations if o.kind == "timing_profile")
    assert timing.evidence["sample_count"] == 1
    assert timing.evidence["min_ms"] == 42.5
    assert timing.evidence["baseline_sample_included"] is True


def test_cdn_observation_uses_headers_and_resolver():
    resp = NetworkResponse(
        status_code=200,
        headers=[("CF-RAY", "8abc-FRA")],
        body=b"OK",
        final_url="https://lab.test/",
    )
    resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
    resolver.set_cname_answers("lab.test", "d111.cloudfront.net")
    res = ProberEnrichmentCheck().run(_ctx(_cfg(), resp, resolver=resolver))
    cdn = next(o for o in res.observations if o.kind == "cdn_detection")
    assert cdn.evidence["detected"] is True
    assert cdn.evidence["providers"] == ["Amazon CloudFront", "Cloudflare"]
    assert cdn.evidence["cname"] == "d111.cloudfront.net"


def test_observations_tagged_reconnaissance():
    res = ProberEnrichmentCheck().run(_ctx(_cfg(), None))
    assert res.observations
    for obs in res.observations:
        assert obs.kill_chain_phase.value == "reconnaissance"


# --- End to end over TLS ---

@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def _lab_cfg(port: int, **prober_kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["lab.test"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        checks=ChecksConfig(prober=ProberConfig(enabled=True, **prober_kwargs)),
        targets=[f"https://lab.test:{port}/"],
    )


def _transport(cfg: AppConfig, pki, resolver: FakeResolver) -> PinnedTransport:
    return PinnedTransport(
        cfg,
        resolver=resolver,
        ssl_context_factory=lambda: ssl.create_default_context(cafile=str(pki.ca_cert_path)),
    )


def test_prober_end_to_end_over_tls(pki):
    """Full path: favicon declared in HTML, CDN headers, timing, bounded budget."""

    html = b'<html><head><link rel="icon" href="/icon.png"></head><body>app</body></html>'

    def router(method, path):
        if path == "/":
            return 200, [("Content-Type", "text/html"), ("CF-RAY", "8abc-FRA")], html
        if path == "/icon.png":
            return 200, [("Content-Type", "image/png")], PNG_BYTES
        return 404, [("Content-Type", "text/plain")], b"nope"

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        cfg = _lab_cfg(srv.port)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        resolver.set_cname_answers("lab.test", "cdn.cloudflare.net")
        transport = _transport(cfg, pki, resolver)
        target = Target("https", "lab.test", srv.port, "/")
        resp = transport.request("GET", target)
        requests_before = len(srv.raw_requests_received)

        ctx = CheckContext(
            run_id="test-prober-tls",
            target=target,
            response=resp,
            config=cfg,
            transport=transport,
            resolver=resolver,
        )
        res = ProberEnrichmentCheck().run(ctx)

        assert res.findings == []
        assert _kinds(res) == {"timing_profile", "redirect_chain", "favicon_hash", "cdn_detection", "tls_probe_fingerprint"}

        tls_probe = next(o for o in res.observations if o.kind == "tls_probe_fingerprint")
        assert tls_probe.evidence["fingerprint"] is not None
        assert len(tls_probe.evidence["fingerprint"]) == 62
        assert tls_probe.evidence["probes_answered"] >= 1

        fav = next(o for o in res.observations if o.kind == "favicon_hash")
        assert fav.evidence["fetched"] is True
        assert fav.evidence["declared_in_html"] is True
        assert fav.evidence["bytes"] == len(PNG_BYTES)
        assert fav.evidence["sha256"] == sha256_hex(PNG_BYTES)
        assert fav.evidence["correlation_hash"] == correlation_hash(PNG_BYTES)

        timing = next(o for o in res.observations if o.kind == "timing_profile")
        assert timing.evidence["sample_count"] == 3  # baseline + 2 samples
        assert timing.evidence["sample_errors"] == 0
        assert timing.evidence["min_ms"] <= timing.evidence["mean_ms"] <= timing.evidence["max_ms"]

        redirect = next(o for o in res.observations if o.kind == "redirect_chain")
        assert redirect.evidence["redirected"] is False
        assert redirect.evidence["hop_count"] == 0

        cdn = next(o for o in res.observations if o.kind == "cdn_detection")
        assert cdn.evidence["providers"] == ["Cloudflare"]

        # Bounded request budget: 2 timing samples + 1 redirect-chain + 1 favicon.
        prober_requests = len(srv.raw_requests_received) - requests_before
        assert prober_requests == 4
    finally:
        srv.close()


def test_redirect_chain_recorded_over_tls(pki):
    def router(method, path):
        if path == "/old":
            return 301, [("Location", "/"), ("Content-Type", "text/plain")], b""
        return 200, [("Content-Type", "text/html")], b"<html>home</html>"

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        cfg = _lab_cfg(srv.port, favicon=False, timing=False, cdn=False, tls_probe=False)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = _transport(cfg, pki, resolver)
        target = Target("https", "lab.test", srv.port, "/old")
        resp = transport.request("GET", target)  # baseline: 301, not followed
        assert resp.status_code == 301

        ctx = CheckContext(
            run_id="test-prober-redir",
            target=target,
            response=resp,
            config=cfg,
            transport=transport,
            resolver=resolver,
        )
        res = ProberEnrichmentCheck().run(ctx)

        assert _kinds(res) == {"redirect_chain"}
        chain = res.observations[0].evidence
        assert chain["redirected"] is True
        assert chain["hop_count"] == 1
        assert chain["hops"] == [{"status": 301, "location": "/"}]
        assert chain["final_url"] == f"https://lab.test:{srv.port}/"
    finally:
        srv.close()


def test_off_origin_declared_icon_not_fetched(pki):
    html = b'<link rel="icon" href="https://cdn.other.test/icon.png">'

    def router(method, path):
        return 200, [("Content-Type", "text/html")], html

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        cfg = _lab_cfg(srv.port, timing=False, redirect_chain=False, cdn=False, tls_probe=False)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = _transport(cfg, pki, resolver)
        target = Target("https", "lab.test", srv.port, "/")
        resp = transport.request("GET", target)
        requests_before = len(srv.raw_requests_received)

        ctx = CheckContext(
            run_id="test-prober-offorigin",
            target=target,
            response=resp,
            config=cfg,
            transport=transport,
            resolver=resolver,
        )
        res = ProberEnrichmentCheck().run(ctx)

        fav = next(o for o in res.observations if o.kind == "favicon_hash")
        assert fav.evidence["fetched"] is False
        assert fav.evidence["reason"] == "declared_icon_off_origin"
        # Zero requests spent on the off-origin icon.
        assert len(srv.raw_requests_received) == requests_before
    finally:
        srv.close()


def test_missing_favicon_recorded_not_fatal(pki):
    def router(method, path):
        if path == "/favicon.ico":
            return 404, [("Content-Type", "text/plain")], b"nope"
        return 200, [("Content-Type", "text/html")], b"<html>no icon declared</html>"

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        cfg = _lab_cfg(srv.port, timing=False, redirect_chain=False, cdn=False, tls_probe=False)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = _transport(cfg, pki, resolver)
        target = Target("https", "lab.test", srv.port, "/")
        resp = transport.request("GET", target)

        ctx = CheckContext(
            run_id="test-prober-404",
            target=target,
            response=resp,
            config=cfg,
            transport=transport,
            resolver=resolver,
        )
        res = ProberEnrichmentCheck().run(ctx)

        fav = next(o for o in res.observations if o.kind == "favicon_hash")
        assert fav.evidence["fetched"] is False
        assert fav.evidence["reason"] == "icon_not_available"
        assert fav.evidence["status_code"] == 404
    finally:
        srv.close()
