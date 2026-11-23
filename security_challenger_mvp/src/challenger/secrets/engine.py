"""Secrets engine check: hunts leaked credentials in fetched web content.

Scope (Phase C, web-surface first): the body of every response the scanner
already fetched for the target — pages, JS bundles, exposed files. No new
requests are made; this check is purely passive analysis, so it maps to
reconnaissance in the kill chain.

Verification pipeline per rule: keyword pre-filter -> regex -> capture group
-> allowlist stopwords -> Shannon entropy floor. Evidence is redacted always:
preview edges + SHA-256 fingerprint + length, never the raw value.
"""

from pathlib import Path
from typing import Any
import re
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.secrets.entropy import shannon_entropy
from challenger.secrets.model import (
    SecretRule,
    SecretRuleLoadError,
    builtin_secret_rules_directory,
    load_secret_rules,
    rule_applies_to_path,
)
from challenger.secrets.redact import redact_line_multi, redact_secret

_MAX_MATCHES_PER_RULE = 20
_MAX_CANDIDATE_LENGTH = 4096
_PLACEHOLDER_SHAPES = re.compile(
    r"(?i)^(x+|<.*>|\$?\{.*\}|your[-_ ].*|example.*|sample.*|dummy.*|test[-_ ]?key.*|"
    r"changeme|placeholder|redacted|\*+|\.{3,}|none|null|undefined)$"
)


def collect_rule_matches(rule: SecretRule, text: str) -> list[dict[str, Any]]:
    """Run the full verification pipeline for one rule against a text body.

    regex -> capture group -> stopwords -> placeholder shapes -> entropy floor.
    Raw candidates appear ONLY in the '_raw'/'line_redacted' keys of the
    returned dicts; callers must mask every known secret and drop '_raw'
    before anything is stored (two-pass evidence build).
    """
    compiled = re.compile(rule.regex)
    matches: list[dict[str, Any]] = []
    seen_fingerprints: set[str] = set()

    for match in compiled.finditer(text):
        candidate = match.group(rule.secret_group) if rule.secret_group else match.group(0)
        if not candidate or len(candidate) > _MAX_CANDIDATE_LENGTH:
            continue
        lowered = candidate.lower()
        if any(stopword.lower() in lowered for stopword in rule.allowlist.stopwords):
            continue
        if any(re.search(pattern, candidate) for pattern in rule.allowlist.regexes):
            continue
        if _PLACEHOLDER_SHAPES.match(candidate.strip()):
            continue
        entropy = shannon_entropy(candidate)
        if entropy < rule.entropy_floor:
            continue

        redacted = redact_secret(candidate)
        if redacted["sha256"] in seen_fingerprints:
            continue
        seen_fingerprints.add(redacted["sha256"])

        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.end())
        line = text[line_start: line_end if line_end != -1 else len(text)]
        matches.append(
            {
                **redacted,
                "entropy": round(entropy, 3),
                "line": text.count("\n", 0, match.start()) + 1,
                # Raw line + raw candidate are INTERNAL ONLY: pass 2 masks
                # every known secret on the line, then drops these keys.
                "line_redacted": line,
                "_raw": candidate,
            }
        )
        if len(matches) >= _MAX_MATCHES_PER_RULE:
            break

    return matches


class SecretsScanCheck:
    """Passive secret detection over already-fetched response content."""

    name = "secrets_scan"
    required = False

    def __init__(
        self,
        rules: list[SecretRule] | None = None,
        load_errors: list[SecretRuleLoadError] | None = None,
    ) -> None:
        self._injected_rules = rules
        self._injected_errors = load_errors

    def _load(self, ctx: CheckContext) -> tuple[list[SecretRule], list[SecretRuleLoadError]]:
        if self._injected_rules is not None:
            return self._injected_rules, list(self._injected_errors or [])
        cfg = ctx.config.checks.secrets
        paths: list[Path] = []
        if cfg.use_builtin:
            paths.append(builtin_secret_rules_directory())
        paths.extend(Path(p) for p in cfg.rule_paths)
        return load_secret_rules(paths)

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "secrets", None)
        if cfg is None or not cfg.enabled:
            return CheckResult()
        if ctx.response is None:
            # Nothing fetched for this target: nothing to analyze. Honest skip.
            return CheckResult()

        rules, load_errors = self._load(ctx)
        if cfg.strict and load_errors:
            details = "; ".join(f"{e.path}: {e.error}" for e in load_errors[:5])
            raise ValueError(
                f"secrets engine strict mode: {len(load_errors)} rule file(s) failed: {details}"
            )

        findings: list[Finding] = []
        observations: list[Observation] = []

        for error in load_errors:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-secrets-load-error-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.error,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=f"Secret rule file failed validation and was not used: {error.error}",
                    verification_predicate="rule_file_valid == True",
                    observation_ids=[],
                    reason_code="rule_load_error",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="rule_load_error",
                    target_origin=ctx.target.origin,
                    stable_key=error.path,
                )
            )

        text = ctx.response.body.decode("utf-8", errors="replace")
        text_lower = text.lower()
        path_allowlisted = self._path_allowlisted(rules, ctx.target.path)
        rules_evaluated = 0

        # Pass 1: evaluate every rule, keeping raw candidates ONLY in memory.
        per_rule: list[tuple[SecretRule, list[dict[str, Any]]]] = []
        mask_set: set[str] = set()
        for rule in rules:
            if ctx.target.path in path_allowlisted.get(rule.id, set()):
                continue
            if not rule_applies_to_path(rule, ctx.target.path):
                continue
            # Keyword pre-filter: skip the regex entirely when no keyword appears.
            if rule.keywords and not any(k.lower() in text_lower for k in rule.keywords):
                continue
            rules_evaluated += 1
            matches = collect_rule_matches(rule, text)
            if matches:
                per_rule.append((rule, matches))
                mask_set.update(m["_raw"] for m in matches)

        # Pass 2: build evidence with every known secret masked, then drop raw values.
        for rule, matches in per_rule:
            clean_matches: list[dict[str, Any]] = []
            for m in matches:
                clean = {k: v for k, v in m.items() if k != "_raw"}
                clean["line_redacted"] = redact_line_multi(m["line_redacted"], mask_set)
                clean_matches.append(clean)

            obs_id = f"{ctx.run_id}-obs-secret-{uuid.uuid4().hex[:8]}"
            observations.append(
                Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="secret_match",
                    timestamp=ctx.current_iso_timestamp,
                    evidence={
                        "rule_id": rule.id,
                        "path": ctx.target.path,
                        "match_count": len(clean_matches),
                        "matches": clean_matches,
                    },
                )
            )
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-secret-{rule.id}-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.confirmed,
                    severity=Severity(rule.severity),
                    confidence=Confidence(rule.confidence),
                    rationale=(
                        f"{rule.description} — {len(clean_matches)} match(es) in "
                        f"'{ctx.target.path}' (regex + entropy + allowlist verified)"
                    ),
                    verification_predicate=(
                        f"secret_present('{rule.id}', '{ctx.target.path}') == True"
                    ),
                    observation_ids=[obs_id],
                    reason_code="secret_exposed",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id=rule.id,
                    target_origin=ctx.target.origin,
                    stable_key=f"{rule.id}:{ctx.target.path}",
                    references=list(rule.references),
                )
            )

        confirmed_rules = len(per_rule)

        if confirmed_rules == 0 and rules_evaluated > 0:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-secrets-clean-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=(
                        f"No secrets detected in '{ctx.target.path}'; "
                        f"{rules_evaluated} rule(s) evaluated after keyword pre-filtering"
                    ),
                    verification_predicate=f"secret_present('*', '{ctx.target.path}') == False",
                    observation_ids=[],
                    reason_code="no_secret_found",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="secrets_scan_clean",
                    target_origin=ctx.target.origin,
                    stable_key=ctx.target.path,
                )
            )

        observations.append(
            Observation(
                id=f"{ctx.run_id}-obs-secrets-summary",
                run_id=ctx.run_id,
                check=self.name,
                kind="secrets_scan_summary",
                timestamp=ctx.current_iso_timestamp,
                evidence={
                    "path": ctx.target.path,
                    "content_length": len(text),
                    "rules_loaded": len(rules),
                    "rules_evaluated": rules_evaluated,
                    "rules_matched": confirmed_rules,
                    "load_errors": len(load_errors),
                },
            )
        )

        return CheckResult(observations=observations, findings=findings)

    @staticmethod
    def _path_allowlisted(
        rules: list[SecretRule], path: str
    ) -> dict[str, set[str]]:
        """Map rule id -> {path} when the target path is allowlisted for that rule."""

        result: dict[str, set[str]] = {}
        for rule in rules:
            for pattern in rule.allowlist.paths:
                if re.search(pattern, path):
                    result.setdefault(rule.id, set()).add(path)
        return result
