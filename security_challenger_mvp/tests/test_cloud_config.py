"""Tests for cloud configuration scanning (#8)."""

from challenger.checks.base import CheckContext
from challenger.checks.cloud_config import (
    CloudConfigCheck,
    candidate_bucket_names,
    probe_bucket,
)
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    CloudConfigConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target

LISTABLE_XML = '<?xml version="1.0"?><ListBucketResult><Name>example</Name></ListBucketResult>'
DENIED_XML = '<?xml version="1.0"?><Error><Code>AccessDenied</Code></Error>'
MISSING_XML = '<?xml version="1.0"?><Error><Code>NoSuchBucket</Code></Error>'


def test_candidate_bucket_names():
    names = candidate_bucket_names("example.com", ["custom-bucket"])
    assert "example" in names
    assert "example-com" in names
    assert "example-assets" in names
    assert "custom-bucket" in names
    assert len(names) == len(set(names))


def test_probe_bucket_states():
    assert probe_bucket("x", lambda u, h: LISTABLE_XML)["state"] == "listable"
    assert probe_bucket("x", lambda u, h: DENIED_XML)["state"] == "exists_private"
    assert probe_bucket("x", lambda u, h: MISSING_XML)["state"] == "missing"
    assert probe_bucket("x", lambda u, h: "")["state"] == "unknown"


def _ctx(cloud_fetch=None, transport=None, query="") -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["www.example.com", "example.com"]),
        checks=ChecksConfig(
            cloud_config=CloudConfigConfig(
                enabled=True,
                enumerate_buckets=True,
                probe_metadata=True,
                max_buckets=6,
            )
        ),
        targets=["https://www.example.com"],
    )
    return CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="www.example.com", port=443, path="/", query=query),
        response=None,
        config=cfg,
        transport=transport,
        cloud_fetch=cloud_fetch,
    )


def test_listable_bucket_confirmed():
    def fetch(url, headers):
        if "example-assets" in url and "amazonaws" in url:
            return LISTABLE_XML
        return MISSING_XML

    result = CloudConfigCheck().run(_ctx(cloud_fetch=fetch))
    confirmed = [f for f in result.findings if f.status == FindingStatus.confirmed]
    assert confirmed, [(f.reason_code,) for f in result.findings]
    assert confirmed[0].reason_code == "bucket_publicly_listable"


def test_private_bucket_inconclusive():
    def fetch(url, headers):
        return DENIED_XML if "amazonaws" in url else MISSING_XML

    result = CloudConfigCheck().run(_ctx(cloud_fetch=fetch))
    assert result.findings
    assert all(f.status == FindingStatus.inconclusive for f in result.findings)
    assert all(f.reason_code == "bucket_exists_private" for f in result.findings)


def test_no_buckets_no_findings():
    result = CloudConfigCheck().run(_ctx(cloud_fetch=lambda u, h: MISSING_XML))
    assert result.findings == [] and result.observations == []


class MetadataTransport:
    def __init__(self, vulnerable: bool):
        self.vulnerable = vulnerable
        self.queries: list[str] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        self.queries.append(target.query or "")
        if self.vulnerable and "169.254.169.254" in (target.query or ""):
            return NetworkResponse(
                status_code=200, headers=[],
                body=b"ami-id\nami-launch-index\ninstance-id\nlocal-hostname\n",
                final_url="",
            )
        return NetworkResponse(status_code=200, headers=[], body=b"ok", final_url="")

    def inspect_tls(self, target):
        return None


def test_metadata_ssrf_confirmed():
    transport = MetadataTransport(vulnerable=True)
    result = CloudConfigCheck().run(_ctx(cloud_fetch=lambda u, h: MISSING_XML,
                                         transport=transport, query="url=home"))
    meta = [f for f in result.findings if f.rule_id == "cloud_metadata_ssrf"]
    assert meta and meta[0].status == FindingStatus.confirmed
    assert meta[0].severity == "critical"


def test_metadata_no_markers_no_finding():
    transport = MetadataTransport(vulnerable=False)
    result = CloudConfigCheck().run(_ctx(cloud_fetch=lambda u, h: MISSING_XML,
                                         transport=transport, query="url=home"))
    assert not any(f.rule_id == "cloud_metadata_ssrf" for f in result.findings)
    assert transport.queries  # probe still sent


def test_disabled_by_default():
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["www.example.com", "example.com"]),
        targets=["https://www.example.com"],
    )
    ctx = CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="www.example.com", port=443, path="/"),
        response=None,
        config=cfg,
    )
    result = CloudConfigCheck().run(ctx)
    assert result.findings == [] and result.observations == []
