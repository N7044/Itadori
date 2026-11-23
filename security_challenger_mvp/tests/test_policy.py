from pathlib import Path
import pytest

from challenger.config import AppConfig, LabConfig, ScopeConfig
from challenger.net.policy import (
    PolicyError,
    check_target,
    select_pinned_ip,
    validate_destination,
)
from challenger.net.transport import Target


@pytest.fixture
def default_config() -> AppConfig:
    return AppConfig(
        scope=ScopeConfig(
            allowed_hosts=["example.com", "lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        lab=LabConfig(enabled=False, allow_loopback=False, allowed_hosts=[]),
    )


@pytest.fixture
def lab_config() -> AppConfig:
    return AppConfig(
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["lab.test"],
            allowed_ports_by_scheme={"https": [8443]},
        ),
    )


def test_default_config_rejects_loopback(default_config):
    with pytest.raises(PolicyError) as exc_info:
        validate_destination("127.0.0.1", lab=default_config.lab, hostname="lab.test")
    assert exc_info.value.reason == "loopback_forbidden"


def test_lab_config_allows_only_configured_lab_hosts(lab_config):
    # Allowed host in lab mode succeeds
    validate_destination("127.0.0.1", lab=lab_config.lab, hostname="lab.test")

    # Unconfigured host with loopback fails
    with pytest.raises(PolicyError) as exc_info:
        validate_destination("127.0.0.1", lab=lab_config.lab, hostname="other.test")
    assert exc_info.value.reason == "loopback_forbidden"


def test_mixed_answers_rejects(default_config):
    # Public IP mixed with private IP
    answers = ["93.184.216.34", "10.0.0.1"]
    with pytest.raises(PolicyError) as exc_info:
        select_pinned_ip("example.com", answers, lab=default_config.lab)
    assert exc_info.value.reason == "non_global_ip"


def test_ipv4_mapped_loopback_rejected_by_default(default_config):
    # ::ffff:127.0.0.1 must normalize to 127.0.0.1 and be rejected
    with pytest.raises(PolicyError) as exc_info:
        validate_destination("::ffff:127.0.0.1", lab=default_config.lab, hostname="lab.test")
    assert exc_info.value.reason == "loopback_forbidden"


def test_metadata_rejected_in_lab_mode(lab_config):
    # 169.254.169.254 strictly prohibited even when lab mode is active
    with pytest.raises(PolicyError) as exc_info:
        validate_destination("169.254.169.254", lab=lab_config.lab, hostname="lab.test")
    assert exc_info.value.reason == "metadata_forbidden"

    # IPv6 AWS metadata strictly prohibited
    with pytest.raises(PolicyError) as exc_info_v6:
        validate_destination("fd00:ec2::254", lab=lab_config.lab, hostname="lab.test")
    assert exc_info_v6.value.reason == "metadata_forbidden"


def test_unauthorized_hostname_rejected(default_config):
    target = Target(scheme="https", hostname="evil.com", port=443)
    with pytest.raises(PolicyError) as exc_info:
        check_target(target, default_config)
    assert exc_info.value.reason == "host_not_in_scope"


def test_disallowed_port_rejected(default_config):
    target = Target(scheme="https", hostname="example.com", port=8080)
    with pytest.raises(PolicyError) as exc_info:
        check_target(target, default_config)
    assert exc_info.value.reason == "port_not_allowed"


def test_hostname_normalization_matches_only_if_allowlisted(default_config):
    # "Example.com." normalizes to "example.com" which is allowlisted
    target = Target(scheme="https", hostname="Example.com.", port=443)
    check_target(target, default_config)

    # "Other.com." normalizes to "other.com" which is not allowlisted
    target_unauthorized = Target(scheme="https", hostname="Other.com.", port=443)
    with pytest.raises(PolicyError) as exc_info:
        check_target(target_unauthorized, default_config)
    assert exc_info.value.reason == "host_not_in_scope"


def test_ipv6_zone_id_rejected(default_config):
    target = Target(scheme="https", hostname="fe80::1%eth0", port=443)
    with pytest.raises(PolicyError) as exc_info:
        check_target(target, default_config)
    assert exc_info.value.reason == "zone_id_forbidden"


def test_ip_literal_target_rejected_in_default_mode(default_config):
    target = Target(scheme="https", hostname="127.0.0.1", port=443)
    with pytest.raises(PolicyError) as exc_info:
        check_target(target, default_config)
    assert exc_info.value.reason == "ip_literal_forbidden"


def test_config_targets_validation():
    # Valid targets
    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        targets=["https://lab.test/api"],
    )
    assert config.targets == ["https://lab.test/api"]

    # Reject non-https scheme
    with pytest.raises(ValueError, match="must use https scheme"):
        AppConfig(
            scope=ScopeConfig(allowed_hosts=["lab.test"]),
            targets=["http://lab.test/"],
        )

    # Reject userinfo in targets
    with pytest.raises(ValueError, match="must not contain userinfo"):
        AppConfig(
            scope=ScopeConfig(allowed_hosts=["lab.test"]),
            targets=["https://admin:pass@lab.test/"],
        )

    # Reject target with host outside scope
    with pytest.raises(ValueError, match="not in scope.allowed_hosts"):
        AppConfig(
            scope=ScopeConfig(allowed_hosts=["lab.test"]),
            targets=["https://evil.com/"],
        )
