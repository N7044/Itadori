from challenger.config import AppConfig
from challenger.models import FindingStatus, Severity
from challenger.report import ScanReport


class AuthorizationError(Exception):
    """Raised when scan authorization has not been explicitly acknowledged."""


EXIT_SUCCESS = 0
EXIT_FINDINGS_FOUND = 1
EXIT_INVALID_CONFIG = 2
EXIT_AUTHORIZATION_FAILURE = 3
EXIT_INTERNAL_ERROR = 4
EXIT_CHECK_ERROR_OR_UNSUPPORTED = 5

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.informational: 0,
    Severity.low: 1,
    Severity.medium: 2,
    Severity.high: 3,
    Severity.critical: 4,
}


def compute_exit_code(report: ScanReport, config: AppConfig) -> int:
    """Compute process exit code based on strict precedence hierarchy:

    Precedence:
    3 - Authorization / scope failure (handled at runner/CLI boundary)
    2 - Invalid arguments / configuration (handled at CLI boundary)
    4 - Fatal internal error (handled at CLI boundary)
    5 - An ENABLED required check returned error or was unsupported
    1 - All checks completed and confirmed finding severity >= severity_threshold
    0 - Otherwise
    """
    # Precedence 5: Check if an ENABLED required check returned error or was unsupported
    required_checks = {"headers", "cookies", "cors", "tls_certificate", "open_redirect"}

    enabled_required_unsupported = [
        chk
        for chk in report.unsupported_checks
        if chk in required_checks and getattr(config.checks, chk).enabled
    ]

    has_required_error = any(
        f.status == FindingStatus.error
        and f.check in required_checks
        and getattr(config.checks, f.check, None) is not None
        and getattr(config.checks, f.check).enabled
        for f in report.findings
    )

    if enabled_required_unsupported or has_required_error:
        return EXIT_CHECK_ERROR_OR_UNSUPPORTED

    # Precedence 1: Confirmed findings meeting or exceeding severity threshold
    threshold_rank = SEVERITY_ORDER.get(Severity(config.reporting.severity_threshold), 1)

    has_threshold_finding = any(
        f.status == FindingStatus.confirmed
        and f.severity is not None
        and SEVERITY_ORDER.get(f.severity, 0) >= threshold_rank
        for f in report.findings
    )

    if has_threshold_finding:
        return EXIT_FINDINGS_FOUND

    return EXIT_SUCCESS
