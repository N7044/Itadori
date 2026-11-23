from typing import Any
import ipaddress

from challenger.config import AppConfig, LabConfig, normalize_hostname


class PolicyError(Exception):
    """Raised when an address, target, or connection violates security policy."""

    def __init__(self, message: str, reason: str = "policy_violation") -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
}
LINK_LOCAL_NET = ipaddress.ip_network("169.254.0.0/16")


def validate_destination(ip: str, *, lab: LabConfig, hostname: str | None = None) -> None:
    """Validate that an IP address is an allowed outbound destination.

    Enforces:
    - ALLOWLIST approach: only is_global addresses are permitted by default.
    - IPv4-mapped IPv6 normalization before any checks.
    - Cloud metadata (169.254.169.254, fd00:ec2::254) strictly forbidden, even in lab mode.
    - Loopback permitted ONLY if lab.enabled and lab.allow_loopback, and only for hosts in the lab host list.
    """
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise PolicyError(f"Invalid IP address literal: {ip!r}", reason="invalid_ip") from exc

    # Normalize IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 -> 127.0.0.1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    # Explicitly reject cloud metadata even in lab mode
    if addr in METADATA_IPS:
        raise PolicyError(f"Cloud metadata IP {addr} is strictly prohibited", reason="metadata_forbidden")
    if isinstance(addr, ipaddress.IPv4Address) and addr in LINK_LOCAL_NET:
        raise PolicyError(f"Link-local IP {addr} is strictly prohibited", reason="metadata_forbidden")

    # Loopback evaluation
    if addr.is_loopback:
        if (
            lab.enabled
            and lab.allow_loopback
            and hostname is not None
            and normalize_hostname(hostname) in lab.allowed_hosts
        ):
            return
        raise PolicyError(f"Loopback IP {addr} is not permitted by policy", reason="loopback_forbidden")

    # Allowlist approach: strictly allow only globally routable addresses
    if not addr.is_global:
        raise PolicyError(f"Destination IP {addr} is not globally routable", reason="non_global_ip")


def select_pinned_ip(hostname: str, answers: list[str], *, lab: LabConfig) -> str:
    """Validate all resolved IP addresses and return one pinned IP.

    If ANY resolved IP fails policy validation, the entire hostname is rejected.
    Never falls back to an unvalidated address.
    """
    if not answers:
        raise PolicyError(f"No DNS answers found for hostname '{hostname}'", reason="no_dns_answers")

    # Validate EVERY address. If any address is prohibited, reject the whole target.
    for ip in answers:
        validate_destination(ip, lab=lab, hostname=hostname)

    return answers[0]


def check_target(target: Any, config: AppConfig) -> None:
    """Validate a target against scope, schemes, ports, and safety policies.

    Enforces:
    - Hostname must not contain IPv6 zone IDs.
    - Reject IP literal targets unless explicitly allowed in lab mode.
    - Exact normalized hostname must be in scope.allowed_hosts.
    - Scheme must be in scope.allowed_schemes.
    - Port must be in allowed_ports_by_scheme (or lab.allowed_ports_by_scheme for lab hosts).
    """
    raw_host = target.hostname

    # Reject IPv6 zone IDs
    if "%" in raw_host:
        raise PolicyError(f"IPv6 zone IDs are prohibited in target '{raw_host}'", reason="zone_id_forbidden")

    # Check for IP literal in target hostname
    is_ip_literal = False
    try:
        ipaddress.ip_address(raw_host)
        is_ip_literal = True
    except ValueError:
        pass

    if is_ip_literal:
        lab_allows = (
            config.lab.enabled
            and config.lab.allow_loopback
            and raw_host in config.lab.allowed_hosts
        )
        if not lab_allows:
            raise PolicyError(f"IP literal target '{raw_host}' is prohibited", reason="ip_literal_forbidden")

    norm_host = normalize_hostname(raw_host)

    # Check scope allowed hosts
    if norm_host not in config.scope.allowed_hosts:
        raise PolicyError(f"Hostname '{norm_host}' is not in scope.allowed_hosts", reason="host_not_in_scope")

    # Check allowed scheme
    if target.scheme not in config.scope.allowed_schemes:
        raise PolicyError(f"Scheme '{target.scheme}' is not permitted by scope", reason="scheme_not_allowed")

    # Check allowed ports
    allowed_ports = set(config.scope.allowed_ports_by_scheme.get(target.scheme, []))
    if config.lab.enabled and norm_host in config.lab.allowed_hosts:
        lab_ports = config.lab.allowed_ports_by_scheme.get(target.scheme, [])
        allowed_ports |= set(lab_ports)

    if target.port not in allowed_ports:
        raise PolicyError(
            f"Port {target.port} is not permitted for scheme '{target.scheme}'",
            reason="port_not_allowed",
        )
