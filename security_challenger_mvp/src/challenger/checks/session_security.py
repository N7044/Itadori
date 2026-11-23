"""Session security analysis: session cookie identification, entropy
measurement, and cross-sample predictability.

Evidence discipline:
  - Session cookie VALUES are never stored. Evidence carries sha256 hashes and
    lengths only (same discipline as the secrets engine).
  - Passive by default: analyzes the cookies already present in the baseline
    response. checks.session_security.sample_count > 0 enables extra sampling
    requests (needed for sequential/predictable-id detection).
"""

from __future__ import annotations

import hashlib
import math
import re
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity

_SESSION_NAME_RE = re.compile(
    r"(session|sess|sid|phpsessid|jsessionid|aspsessionid|asp\.net_sessionid|"
    r"cfibergy|connect\.sid|laravel_session|_session)",
    re.IGNORECASE,
)

_MIN_ENTROPY_PER_CHAR = 3.5  # bits; secure random ids sit at 4.5+
_MIN_LENGTH = 16


def shannon_entropy_per_char(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _parse_set_cookies(response) -> list[tuple[str, str]]:
    """(name, value) pairs from Set-Cookie headers."""
    pairs: list[tuple[str, str]] = []
    for header in response.get_all("Set-Cookie"):
        first = header.split(";", 1)[0]
        if "=" in first:
            name, _, value = first.partition("=")
            name = name.strip()
            value = value.strip()
            if name and value:
                pairs.append((name, value))
    return pairs


def _looks_sequential(values: list[str]) -> bool:
    """Detect obviously predictable sequences: purely numeric ids that
    increment, or shared timestamp-like prefixes with counter suffixes."""
    if len(values) < 2:
        return False
    if all(v.isdigit() for v in values):
        nums = sorted(int(v) for v in values)
        diffs = [b - a for a, b in zip(nums, nums[1:])]
        return all(0 < d <= 1000 for d in diffs)
    # common prefix covering >= 60% of the shortest id suggests a fixed
    # timestamp/seed prefix with a small varying suffix
    shortest = min(len(v) for v in values)
    if shortest >= 8:
        prefix_len = 0
        for chars in zip(*values):
            if len(set(chars)) == 1:
                prefix_len += 1
            else:
                break
        return prefix_len >= int(shortest * 0.6)
    return False


class SessionSecurityCheck(Check):
    name: str = "session_security"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "session_security", None)
        if cfg is None or not cfg.enabled:
            return CheckResult()
        if ctx.response is None or ctx.transport is None:
            return CheckResult()

        sample_count = max(0, getattr(cfg, "sample_count", 0))
        responses = [ctx.response]
        for _ in range(sample_count):
            try:
                responses.append(ctx.transport.request("GET", ctx.target))
            except Exception:
                break  # sampling is best-effort; analyze what we have

        # Collect values per cookie name across all sampled responses.
        by_name: dict[str, list[str]] = {}
        for resp in responses:
            for name, value in _parse_set_cookies(resp):
                if _SESSION_NAME_RE.search(name):
                    by_name.setdefault(name, []).append(value)

        observations: list[Observation] = []
        findings: list[Finding] = []

        for name, values in sorted(by_name.items()):
            first = values[0]
            entropy = shannon_entropy_per_char(first)
            sequential = _looks_sequential(values)
            weak_entropy = entropy < _MIN_ENTROPY_PER_CHAR
            too_short = len(first) < _MIN_LENGTH
            vulnerable = weak_entropy or too_short or sequential

            reasons = []
            if weak_entropy:
                reasons.append(f"entropy {entropy:.2f} bits/char (< {_MIN_ENTROPY_PER_CHAR})")
            if too_short:
                reasons.append(f"length {len(first)} (< {_MIN_LENGTH})")
            if sequential:
                reasons.append(f"predictable sequence across {len(values)} samples")

            obs_id = f"{ctx.run_id}-obs-session-{name}-{uuid.uuid4().hex[:6]}"
            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="session_cookie_analysis",
                evidence={
                    "cookie_name": name,
                    "value_sha256": _hash(first),
                    "value_length": len(first),
                    "entropy_bits_per_char": round(entropy, 3),
                    "samples_collected": len(values),
                    "sample_sha256": [_hash(v) for v in values],
                    "sequential_pattern": sequential,
                },
                timestamp=ctx.current_iso_timestamp,
            )
            observations.append(obs)

            if vulnerable:
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-session-{name}",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.medium,
                        confidence=Confidence.high,
                        rationale=(
                            f"Session cookie '{name}' is weak: {'; '.join(reasons)}. "
                            "Predictable session identifiers allow session hijacking."
                        ),
                        verification_predicate="entropy_bits_per_char >= 3.5 AND length >= 16 AND sequential == False",
                        observation_ids=[obs_id],
                        reason_code="weak_session_identifier",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="session_security_weak_id",
                        target_origin=ctx.target.origin,
                        stable_key=f"session_{name}",
                        references=["CWE-330", "CWE-613", "OWASP-A07:2021"],
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-session-{name}",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            f"Session cookie '{name}' shows adequate entropy "
                            f"({entropy:.2f} bits/char, length {len(first)})"
                            + (f" across {len(values)} samples" if len(values) > 1 else "")
                        ),
                        verification_predicate="entropy_bits_per_char >= 3.5 AND length >= 16 AND sequential == False",
                        observation_ids=[obs_id],
                        reason_code="session_identifier_adequate",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="session_security_weak_id",
                        target_origin=ctx.target.origin,
                        stable_key=f"session_{name}",
                        references=["CWE-330", "OWASP-A07:2021"],
                    )
                )

        return CheckResult(observations=observations, findings=findings)
