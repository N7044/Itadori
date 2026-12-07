"""Tests for passive Certificate Transparency subdomain enumeration."""

from challenger.checks.base import CheckContext
from challenger.checks.subdomain_takeover import SubdomainTakeoverCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    ScopeConfig,
    SubdomainTakeoverConfig,
)
from challenger.discovery.subenum import (
    enumerate_subdomains,
    is_enumerable_domain,
    parse_crtsh_entries,
    registrable_domain,
)
from challenger.net.resolver import FakeResolver
from challenger.net.transport import Target

CRTSH_SAMPLE = [
    {"name_value": "www.example.com"},
    {"name_value": "api.example.com\n*.example.com"},
    {"name_value": "example.com"},
    {"name_value": "unrelated.other.org"},
    {"name_value": "deep.api.example.com"},
    {"name_value": "WWW.EXAMPLE.COM."},
]


def test_parse_crtsh_entries_filters_and_dedupes():
    names = parse_crtsh_entries(CRTSH_SAMPLE, "example.com")
    assert names == [
        "api.example.com",
        "deep.api.example.com",
        "example.com",
        "www.example.com",
    ]


def test_parse_crtsh_entries_handles_garbage():
    assert parse_crtsh_entries(None, "example.com") == []
    assert parse_crtsh_entries({"not": "a list"}, "example.com") == []
    assert parse_crtsh_entries([{"no_name": 1}, "junk", 42], "example.com") == []


def test_registrable_domain_naive_last_two_labels():
    assert registrable_domain("www.api.example.com") == "example.com"
    assert registrable_domain("example.com") == "example.com"
    assert registrable_domain("localhost") == "localhost"


def test_is_enumerable_domain():
    assert is_enumerable_domain("example.com")
    assert not is_enumerable_domain("127.0.0.1")
    assert not is_enumerable_domain("localhost")
    assert not is_enumerable_domain("")
    assert not is_enumerable_domain("singlelabel")


def test_enumerate_subdomains_uses_injected_fetch():
    calls = []

    def fake_fetch(url, headers):
        calls.append(url)
        return CRTSH_SAMPLE

    names = enumerate_subdomains("example.com", fetch=fake_fetch)
    assert "www.example.com" in names
    assert calls and "crt.sh" in calls[0]


def test_enumerate_subdomains_swallows_fetch_errors():
    def boom(url, headers):
        raise RuntimeError("network down")

    assert enumerate_subdomains("example.com", fetch=boom) == []


def _ctx(config: AppConfig, **kwargs) -> CheckContext:
    target = Target(scheme="https", hostname="www.example.com", port=443, path="/")
    return CheckContext(
        run_id="run1",
        target=target,
        response=None,
        config=config,
        resolver=FakeResolver(cname_answers={}),
        **kwargs,
    )


def _config(enumerate_on: bool, subdomains: list[str]) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["www.example.com", "example.com"]),
        checks=ChecksConfig(
            subdomain_takeover=SubdomainTakeoverConfig(
                enabled=True,
                subdomains=subdomains,
                enumerate_subdomains=enumerate_on,
            )
        ),
        targets=["https://www.example.com"],
    )


def test_check_merges_enumerated_subdomains():
    captured = []

    def fake_fetch(url, headers):
        captured.append(url)
        return [{"name_value": "enum1.example.com"}]

    ctx = _ctx(_config(True, ["manual.example.com"]), subdomain_fetch=fake_fetch)
    result = SubdomainTakeoverCheck().run(ctx)
    tested = sorted(
        obs.evidence["subdomain"] for obs in result.observations
    )
    assert tested == ["enum1.example.com", "manual.example.com"]
    assert captured  # enumeration happened


def test_check_enumeration_off_by_default():
    def fake_fetch(url, headers):
        raise AssertionError("must not be called when enumeration is off")

    ctx = _ctx(_config(False, ["manual.example.com"]), subdomain_fetch=fake_fetch)
    result = SubdomainTakeoverCheck().run(ctx)
    assert [o.evidence["subdomain"] for o in result.observations] == [
        "manual.example.com"
    ]


def test_check_skips_enumeration_for_ip_targets():
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["127.0.0.1"]),
        lab=LabConfig(enabled=True, allow_loopback=True, allowed_hosts=["127.0.0.1"]),
        checks=ChecksConfig(
            subdomain_takeover=SubdomainTakeoverConfig(
                enabled=True,
                subdomains=["manual.example.com"],
                enumerate_subdomains=True,
            )
        ),
        targets=["https://127.0.0.1:8443"],
    )
    target = Target(scheme="https", hostname="127.0.0.1", port=8443, path="/")

    def fake_fetch(url, headers):
        raise AssertionError("must not enumerate for IP targets")

    ctx = CheckContext(
        run_id="run1",
        target=target,
        response=None,
        config=cfg,
        resolver=FakeResolver(cname_answers={}),
        subdomain_fetch=fake_fetch,
    )
    result = SubdomainTakeoverCheck().run(ctx)
    assert [o.evidence["subdomain"] for o in result.observations] == [
        "manual.example.com"
    ]


def test_registrable_domain_psl_multipart_suffix():
    assert registrable_domain("www.example.co.uk") == "example.co.uk"
    assert registrable_domain("portal.acme.com.my") == "acme.com.my"


def test_check_skips_crtsh_enumeration_for_shared_platform_domain():
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["myapp.herokuapp.com"]),
        checks=ChecksConfig(
            subdomain_takeover=SubdomainTakeoverConfig(
                enabled=True,
                subdomains=["sub.myapp.herokuapp.com"],
                enumerate_subdomains=True,
            )
        ),
        targets=["https://myapp.herokuapp.com"],
    )
    target = Target(scheme="https", hostname="myapp.herokuapp.com", port=443, path="/")

    called: list[str] = []

    def fake_fetch(url, headers):
        called.append(url)
        return []

    ctx = CheckContext(
        run_id="run1",
        target=target,
        response=None,
        config=cfg,
        resolver=FakeResolver(cname_answers={}),
        subdomain_fetch=fake_fetch,
    )
    result = SubdomainTakeoverCheck().run(ctx)
    assert called == []
    assert [o.evidence["subdomain"] for o in result.observations] == [
        "sub.myapp.herokuapp.com"
    ]
