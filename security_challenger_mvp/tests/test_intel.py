"""Tests for the threat-intel enrichment layer. All offline: every network
call is replaced by an injected fake fetcher."""

import time
from pathlib import Path

import pytest

from challenger.intel.cache import IntelCache
from challenger.intel.client import _parse_nvd_cve, epss_scores, kev_catalog
from challenger.intel.compliance import compliance_for_owasp
from challenger.intel.cpe import cpe_for_tech, extract_version, keyword_for_tech
from challenger.intel.enrich import Enricher
from challenger.intel.scoring import score_priority
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.report import ScanReport


# ---------------------------------------------------------------- cache


def test_cache_fresh_hit_and_expiry(tmp_path: Path):
    cache = IntelCache(tmp_path, ttl_hours=1.0)
    cache.put("k", {"a": 1})
    assert cache.get("k") == {"a": 1}
    # force expiry
    blob_path = next(tmp_path.glob("*.json"))
    import json

    blob = json.loads(blob_path.read_text())
    blob["fetched_at"] = time.time() - 7200
    blob_path.write_text(json.dumps(blob))
    assert cache.get("k") is None  # expired
    assert cache.get("k", allow_stale=True) == {"a": 1}  # stale allowed


def test_cache_miss_and_corrupt(tmp_path: Path):
    cache = IntelCache(tmp_path, ttl_hours=1.0)
    assert cache.get("nope") is None
    cache.put("bad", {"x": 1})
    next(tmp_path.glob("*.json")).write_text("{not json")
    assert cache.get("bad") is None


# ---------------------------------------------------------------- cpe


def test_cpe_known_tech_with_version():
    assert (
        cpe_for_tech("nginx", "1.25.3")
        == "cpe:2.3:a:nginx:nginx:1.25.3:*:*:*:*:*:*:*"
    )


def test_cpe_normalizes_display_names():
    assert cpe_for_tech("Next.js (React)", None) == "cpe:2.3:a:vercel:next.js:*:*:*:*:*:*:*:*"
    assert cpe_for_tech("Ruby on Rails", None) == "cpe:2.3:a:rubyonrails:rails:*:*:*:*:*:*:*:*"


def test_cpe_unknown_tech_returns_none_and_keyword_fallback():
    assert cpe_for_tech("ObscureFramework9000") is None
    assert keyword_for_tech("ObscureFramework9000", "2.1") == "obscureframework9000 2.1"


def test_extract_version():
    assert extract_version("jQuery 3.4.1 min") == "3.4.1"
    assert extract_version("no version here") is None
    assert extract_version("") is None


# ---------------------------------------------------------------- parsing


_NVD_ITEM = {
    "cve": {
        "id": "CVE-2024-12345",
        "published": "2024-05-01T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "Test vuln"}],
        "metrics": {
            "cvssMetricV31": [
                {"cvssData": {"baseScore": 9.8}, "baseSeverity": "CRITICAL"}
            ]
        },
        "weaknesses": [{"description": [{"value": "CWE-79"}]}],
        "references": [{"url": "https://example.com/adv"}],
    }
}


def test_nvd_parsing():
    rec = _parse_nvd_cve(_NVD_ITEM)
    assert rec["cve_id"] == "CVE-2024-12345"
    assert rec["cvss_score"] == 9.8
    assert rec["cvss_severity"] == "CRITICAL"
    assert rec["cwe_ids"] == ["CWE-79"]
    assert rec["references"] == ["https://example.com/adv"]


def test_kev_catalog_parse():
    def fake_fetch(url, headers):
        return {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2024-12345",
                    "dueDate": "2024-06-01",
                    "dateAdded": "2024-05-10",
                    "requiredAction": "Patch now",
                    "vulnerabilityName": "Test",
                }
            ]
        }

    catalog = kev_catalog(fake_fetch)
    assert catalog["CVE-2024-12345"]["due_date"] == "2024-06-01"


def test_epss_parsing_and_empty():
    def fake_fetch(url, headers):
        assert "CVE-2024-12345" in url
        return {"data": [{"cve": "CVE-2024-12345", "epss": "0.71", "percentile": "0.98"}]}

    scores = epss_scores(fake_fetch, ["CVE-2024-12345"])
    assert scores["CVE-2024-12345"]["epss_score"] == pytest.approx(0.71)
    assert epss_scores(fake_fetch, []) == {}


# ---------------------------------------------------------------- scoring


def test_priority_ladder():
    assert score_priority(in_kev=True, max_epss=None, max_cvss=None, finding_confirmed=False) == ("P1", 72)
    assert score_priority(in_kev=False, max_epss=0.6, max_cvss=None, finding_confirmed=False)[0] == "P2"
    assert score_priority(in_kev=False, max_epss=None, max_cvss=9.5, finding_confirmed=False)[0] == "P2"
    assert score_priority(in_kev=False, max_epss=0.2, max_cvss=None, finding_confirmed=False)[0] == "P3"
    assert score_priority(in_kev=False, max_epss=None, max_cvss=7.5, finding_confirmed=False)[0] == "P3"
    assert score_priority(in_kev=False, max_epss=None, max_cvss=None, finding_confirmed=True)[0] == "P3"
    assert score_priority(in_kev=False, max_epss=0.01, max_cvss=3.0, finding_confirmed=False) == ("P4", 2160)


# ---------------------------------------------------------------- compliance


def test_compliance_mapping():
    controls = compliance_for_owasp("A03:2021 - Injection")
    assert "CC7.1" in controls["soc2"]
    assert "A.8.25" in controls["iso27001"]
    assert compliance_for_owasp("A99:2021 - Nonexistent") == {}


# ---------------------------------------------------------------- enrich e2e


def _report_with_tech() -> ScanReport:
    obs = Observation(
        id="o1",
        run_id="run-x",
        check="fingerprint_tech",
        kind="technology_fingerprint",
        timestamp="t",
        evidence={"categories": {"web_servers": ["nginx"]}},
    )
    finding = Finding(
        id="f1",
        run_id="run-x",
        check="xss",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="marker reflected",
        verification_predicate="marker_reflected == True",
        observation_ids=["o1"],
        reason_code="xss_marker_reflected",
        timestamp="t",
        rule_id="xss_reflected",
        target_origin="https://lab.test:443",
        stable_key="xss_q",
    )
    return ScanReport(
        run_id="run-x",
        started_at="t",
        finished_at="t",
        targets_scanned=["https://lab.test/"],
        observations=[obs],
        findings=[finding],
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        limitations=[],
        config_summary={},
    )


def _fake_fetch_factory():
    calls: list[str] = []

    def fetch(url, headers):
        calls.append(url)
        if "cisa.gov" in url:
            return {
                "vulnerabilities": [
                    {"cveID": "CVE-2024-12345", "dueDate": "2024-06-01"}
                ]
            }
        if "first.org" in url:
            return {
                "data": [{"cve": "CVE-2024-12345", "epss": "0.80", "percentile": "0.99"}]
            }
        # NVD: respond with one CVE for any query
        return {"vulnerabilities": [_NVD_ITEM]}

    return fetch, calls


def test_enricher_end_to_end(tmp_path: Path):
    fetch, calls = _fake_fetch_factory()
    enricher = Enricher(cache_dir=tmp_path, fetch=fetch)
    intel = enricher.run(_report_with_tech())

    assert intel.sources["nvd"] == "live"
    assert intel.sources["kev"] == "live"
    assert intel.sources["epss"] == "live"

    exposure = next(e for e in intel.tech_exposures if e.tech_name == "nginx")
    assert exposure.match_method == "cpe"
    assert exposure.cves[0].cve_id == "CVE-2024-12345"
    assert exposure.cves[0].in_kev is True
    assert exposure.cves[0].epss_score == pytest.approx(0.80)

    enr = intel.finding_enrichments[0]
    assert enr.cwe_ids == ["CWE-79"]
    assert enr.in_kev is True
    assert enr.priority == "P1"  # KEV trumps everything
    assert enr.sla_hours == 72
    assert "CC7.1" in enr.compliance["soc2"]
    assert intel.kev_hits == ["CVE-2024-12345"]

    # second run: everything from cache, no new fetch calls
    n_calls = len(calls)
    enricher2 = Enricher(cache_dir=tmp_path, fetch=fetch)
    intel2 = enricher2.run(_report_with_tech())
    assert len(calls) == n_calls
    assert set(intel2.sources.values()) == {"cache"}


def test_enricher_offline_never_fetches(tmp_path: Path):
    def exploding_fetch(url, headers):
        raise AssertionError("network call in offline mode")

    enricher = Enricher(cache_dir=tmp_path, offline=True, fetch=exploding_fetch)
    intel = enricher.run(_report_with_tech())
    assert intel.offline is True
    assert intel.sources.get("nvd") in (None, "unavailable")
    # enrichment still produced from taxonomy/compliance alone
    assert intel.finding_enrichments[0].cwe_ids == ["CWE-79"]
    assert intel.finding_enrichments[0].priority == "P3"  # confirmed, no intel


def test_enricher_failure_degrades(tmp_path: Path):
    def broken_fetch(url, headers):
        raise ConnectionError("boom")

    enricher = Enricher(cache_dir=tmp_path, fetch=broken_fetch)
    intel = enricher.run(_report_with_tech())
    assert intel.sources["nvd"] == "unavailable"
    assert any("nvd" in n for n in intel.notes)
    # findings still scored on what we know (confirmed -> P3)
    assert intel.finding_enrichments[0].priority == "P3"


# ---------------------------------------------------------------- runner wiring


def _runner_config(tmp_path: Path, intel_enabled: bool, offline: bool = True):
    from unittest.mock import MagicMock

    from challenger.config import (
        AppConfig,
        AuthorizationConfig,
        ChecksConfig,
        HeaderCheckConfig,
        IntelConfig,
        ScopeConfig,
        ToggleCheckConfig,
    )
    from challenger.net.transport import NetworkResponse, PinnedTransport

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=True),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
        ),
        intel=IntelConfig(
            enabled=intel_enabled, offline=True, cache_dir=str(tmp_path)
        ),
        targets=["https://lab.test/"],
    )
    resp = NetworkResponse(
        status_code=200, headers=[], body=b"OK", final_url="https://lab.test/"
    )
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.request.return_value = resp
    return config, transport_mock


def test_runner_attaches_enrichment_when_enabled(tmp_path: Path):
    from challenger.runner import run_scan

    config, transport = _runner_config(tmp_path, intel_enabled=True)
    report = run_scan(config, transport=transport)
    assert report.enrichment is not None
    assert report.enrichment["offline"] is True
    # every finding got an enrichment record (taxonomy+compliance work offline)
    assert len(report.enrichment["finding_enrichments"]) == len(report.findings)


def test_runner_no_enrichment_by_default(tmp_path: Path):
    from challenger.runner import run_scan

    config, transport = _runner_config(tmp_path, intel_enabled=False)
    report = run_scan(config, transport=transport)
    assert report.enrichment is None


def test_promote_tech_exposures_exact_cpe_top5_and_candidate_only(tmp_path: Path):
    """Item 2.4: Exact CPE+version promotes 1 candidate finding with top-5 CVEs ranked KEV > EPSS > CVSS."""
    from challenger.intel.enrich import promote_tech_exposures_to_findings
    from challenger.intel.models import CVERecord, IntelReport, TechExposure

    report = ScanReport(
        run_id="run-promo",
        started_at="2026-11-30T00:00:00Z",
        finished_at="2026-11-30T00:00:01Z",
        targets_scanned=["https://lab.test/"],
        observations=[
            Observation(
                id="obs-fp-1",
                run_id="run-promo",
                check="fingerprint_tech",
                kind="technology_fingerprint",
                timestamp="2026-11-30T00:00:00Z",
                target_url="https://lab.test/",
                evidence={
                    "detected_technologies": ["Nginx", "Apache HTTP Server", "ObscureTech"],
                    "categories": {
                        "web_servers": ["Nginx (nginx/1.18.0)", "Apache HTTP Server"],
                        "frameworks_runtimes": ["ObscureTech 2.0"],
                    },
                },
            )
        ],
        findings=[],
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        limitations=[],
        config_summary={},
    )

    cves = [
        CVERecord(cve_id="CVE-2020-0001", cvss_score=9.8, epss_score=0.10, in_kev=False),
        CVERecord(cve_id="CVE-2020-0002", cvss_score=5.0, epss_score=0.95, in_kev=False),
        CVERecord(cve_id="CVE-2020-0003", cvss_score=6.5, epss_score=0.20, in_kev=True),
        CVERecord(cve_id="CVE-2020-0004", cvss_score=7.5, epss_score=0.50, in_kev=False),
        CVERecord(cve_id="CVE-2020-0005", cvss_score=8.0, epss_score=0.50, in_kev=False),
        CVERecord(cve_id="CVE-2020-0006", cvss_score=9.0, epss_score=0.05, in_kev=False),
        CVERecord(cve_id="CVE-2020-0007", cvss_score=4.0, epss_score=0.01, in_kev=False),
    ]
    intel = IntelReport(
        generated_at="2026-11-30T00:00:00Z",
        tech_exposures=[
            # Exact CPE + version -> SHOULD promote 1 candidate finding (top 5 ranked)
            TechExposure(
                tech_name="Nginx (nginx/1.18.0)",
                version="1.18.0",
                cpe="cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*",
                match_method="cpe",
                cves=cves,
            ),
            # Wildcard versionless CPE -> must stay in enrichment only
            TechExposure(
                tech_name="Apache HTTP Server",
                version=None,
                cpe="cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                match_method="cpe",
                cves=[CVERecord(cve_id="CVE-2021-9999", cvss_score=9.8, in_kev=True)],
            ),
            # Keyword-only match -> must stay in enrichment only
            TechExposure(
                tech_name="ObscureTech 2.0",
                version="2.0",
                cpe=None,
                match_method="keyword",
                cves=[CVERecord(cve_id="CVE-2022-8888", cvss_score=9.8, in_kev=True)],
            ),
        ],
    )

    promoted = promote_tech_exposures_to_findings(report, intel)
    assert len(promoted) == 1
    f = promoted[0]
    assert f.status == FindingStatus.candidate
    assert f.reason_code == "known_vulnerable_version_candidate"
    assert f.auth_context == "unauthenticated"
    assert "inferred" in f.rationale.lower()
    assert "backported" in f.rationale.lower()
    assert "spoofed" in f.rationale.lower()
    assert "high priority" in f.rationale.lower()

    # Exact top 5 order: KEV first (0003), then EPSS (0002=0.95, 0005=0.50/cvss 8.0, 0004=0.50/cvss 7.5, 0001=0.10)
    assert "CVE-2020-0003" in f.rationale
    assert "CVE-2020-0002" in f.rationale
    assert "CVE-2020-0005" in f.rationale
    assert "CVE-2020-0004" in f.rationale
    assert "CVE-2020-0001" in f.rationale
    assert "CVE-2020-0006" not in f.rationale
    assert "CVE-2020-0007" not in f.rationale
    assert f.rationale.index("CVE-2020-0003") < f.rationale.index("CVE-2020-0002") < f.rationale.index("CVE-2020-0005")
    assert "CVE-2021-9999" not in f.rationale
    assert "CVE-2022-8888" not in f.rationale


def test_runner_intel_offline_promotes_candidate_finding_from_cache(tmp_path: Path):
    """Item 2.4 offline scan: cached CPE/KEV/EPSS becomes candidate finding; unversioned target yields zero."""
    from unittest.mock import MagicMock
    from challenger.config import (
        AppConfig,
        AuthorizationConfig,
        ChecksConfig,
        FingerprintTechConfig,
        IntelConfig,
        ScopeConfig,
        ToggleCheckConfig,
    )
    from challenger.net.transport import NetworkResponse, PinnedTransport
    from challenger.runner import run_scan

    cache = IntelCache(tmp_path / "intel-cache", ttl_hours=24.0)
    cpe = "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"
    cache.put(
        f"nvd:cpe:{cpe}",
        [
            {
                "cve_id": "CVE-2021-23017",
                "description": "DNS resolver off-by-one",
                "cvss_score": 7.7,
                "cvss_severity": "HIGH",
                "cwe_ids": ["CWE-193"],
                "published": "2021-06-01",
                "references": [],
            }
        ],
    )
    cache.put("kev:catalog", {"CVE-2021-23017": {"due_date": "2021-11-03"}})
    cache.put("epss:CVE-2021-23017", {"CVE-2021-23017": {"epss_score": 0.91, "epss_percentile": 0.99}})

    def _run_with_server_header(headers):
        cfg = AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"], allowed_ports_by_scheme={"https": [443]}),
            checks=ChecksConfig(
                cookies=ToggleCheckConfig(enabled=False),
                cors=ToggleCheckConfig(enabled=False),
                tls_certificate=ToggleCheckConfig(enabled=False),
                fingerprint_tech=FingerprintTechConfig(enabled=True),
            ),
            intel=IntelConfig(enabled=True, offline=True, cache_dir=str(tmp_path / "intel-cache")),
            targets=["https://lab.test/"],
        )
        t = MagicMock(spec=PinnedTransport)
        t.audit_log = MagicMock(events=[])
        t.ssl_context_factory = None
        t.request.return_value = NetworkResponse(
            status_code=200,
            headers=headers,
            body=b"<html><body><div id='root'>SPA</div></body></html>",
            final_url="https://lab.test/",
        )
        return run_scan(cfg, transport=t)

    # Positive: Server: nginx/1.18.0 promotes cached CVE as candidate
    rep_pos = _run_with_server_header([("Content-Type", "text/html"), ("Server", "nginx/1.18.0")])
    cands = [f for f in rep_pos.findings if f.reason_code == "known_vulnerable_version_candidate"]
    assert len(cands) == 1
    assert cands[0].status == FindingStatus.candidate
    assert "CVE-2021-23017" in cands[0].rationale
    assert "backported or spoofed" in cands[0].rationale.lower()
    assert rep_pos.kill_chain["phases"]["reconnaissance"]["findings"]["candidate"] == 1

    # Negative (catch-all without versioned Server header): zero candidate CVE findings
    rep_neg = _run_with_server_header([("Content-Type", "text/html")])
    assert [f for f in rep_neg.findings if f.reason_code == "known_vulnerable_version_candidate"] == []

