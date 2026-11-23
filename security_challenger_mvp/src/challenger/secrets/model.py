"""Secret rule schema and loader for the native secrets engine.

A secret rule is: regex + which capture group is the secret + Shannon entropy
floor + keyword pre-filter + allowlists. The curated ruleset — not the engine —
is where most of the value lives, so every rule is validated hard at load time.
"""

from pathlib import Path
import re
from typing import Any, Literal

import yaml
from pydantic import Field, field_validator, model_validator

from challenger.config import StrictModel

_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,127}$")


class SecretAllowlist(StrictModel):
    """Values and paths that must never be reported, even when they match."""

    stopwords: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)
    # Regexes matched against the extracted candidate itself (regexTarget=secret
    # semantics). Used heavily by ported rulesets to reject known-safe shapes.
    regexes: list[str] = Field(default_factory=list)

    @field_validator("paths", "regexes")
    @classmethod
    def validate_patterns(cls, values: list[str]) -> list[str]:
        for pattern in values:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid allowlist regex {pattern!r}: {exc}") from exc
        return values


class SecretRule(StrictModel):
    """One secret detection rule.

    Verification pipeline: keyword pre-filter -> regex -> capture group ->
    allowlist stopwords -> entropy floor. Only candidates passing every stage
    are reported, and only ever in redacted form.
    """

    id: str
    description: str = Field(min_length=1, max_length=300)
    severity: Literal["informational", "low", "medium", "high", "critical"] = "high"
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)

    regex: str
    secret_group: int = Field(default=0, ge=0)
    entropy_floor: float = Field(default=0.0, ge=0.0, le=8.0)
    keywords: list[str] = Field(default_factory=list)
    allowlist: SecretAllowlist = Field(default_factory=SecretAllowlist)
    confidence: Literal["low", "medium", "high"] = "high"
    # When non-empty, the rule only evaluates on targets whose path matches at
    # least one of these regexes (e.g. rules that only fire on .npmrc files).
    include_paths: list[str] = Field(default_factory=list)

    @field_validator("include_paths")
    @classmethod
    def validate_include_paths(cls, values: list[str]) -> list[str]:
        for pattern in values:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid include_paths regex {pattern!r}: {exc}") from exc
        return values

    @field_validator("id")
    @classmethod
    def validate_id(cls, value: str) -> str:
        if not _RULE_ID_RE.match(value):
            raise ValueError(
                f"rule id {value!r} must be lowercase slug chars (a-z 0-9 . _ -), 2-128 chars"
            )
        return value

    @field_validator("regex")
    @classmethod
    def validate_regex(cls, value: str) -> str:
        try:
            compiled = re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid rule regex: {exc}") from exc
        if compiled.groups == 0:
            # Allowed, but then the whole match is the candidate.
            return value
        return value

    @field_validator("keywords")
    @classmethod
    def validate_keywords(cls, values: list[str]) -> list[str]:
        if any(not v.strip() for v in values):
            raise ValueError("keywords must be non-empty strings")
        return values

    @model_validator(mode="after")
    def validate_secret_group(self) -> "SecretRule":
        compiled = re.compile(self.regex)
        if self.secret_group > compiled.groups:
            raise ValueError(
                f"secret_group {self.secret_group} exceeds capture groups ({compiled.groups})"
            )
        return self


def rule_applies_to_path(rule: SecretRule, path: str) -> bool:
    """True when the rule may evaluate against this target/file path.

    Rules with include_paths are gated: at least one pattern must match.
    Rules without include_paths apply everywhere.
    """
    if not rule.include_paths:
        return True
    return any(re.search(pattern, path) for pattern in rule.include_paths)


class SecretRuleLoadError(StrictModel):
    path: str
    error: str


def parse_secret_rules(text: str, *, source: str = "<string>") -> list[SecretRule]:
    """Parse one or many secret rules from YAML text.

    Accepts either a single mapping (one rule) or a {rules: [...]} document.
    """
    try:
        data: Any = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"YAML parse error in {source}: {exc}") from exc

    if isinstance(data, dict) and "rules" in data:
        entries = data["rules"]
        if not isinstance(entries, list):
            raise ValueError(f"'rules' must be a list in {source}")
    elif isinstance(data, dict):
        entries = [data]
    elif isinstance(data, list):
        entries = data
    else:
        raise ValueError(f"secret rule file {source} must contain a mapping or list")

    rules: list[SecretRule] = []
    for index, entry in enumerate(entries):
        try:
            rules.append(SecretRule.model_validate(entry))
        except Exception as exc:
            raise ValueError(f"rule #{index + 1} in {source}: {exc}") from exc
    return rules


def load_secret_rules(paths: list[Path]) -> tuple[list[SecretRule], list[SecretRuleLoadError]]:
    """Load every *.yaml / *.yml secret rule under the given files or directories."""

    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(sorted(path.rglob("*.yaml")))
            files.extend(sorted(path.rglob("*.yml")))
        elif path.is_file():
            files.append(path)

    rules: list[SecretRule] = []
    errors: list[SecretRuleLoadError] = []
    seen_ids: set[str] = set()

    for file_path in files:
        try:
            loaded = parse_secret_rules(file_path.read_text(encoding="utf-8"), source=str(file_path))
        except Exception as exc:
            errors.append(SecretRuleLoadError(path=str(file_path), error=str(exc)))
            continue
        for rule in loaded:
            if rule.id in seen_ids:
                errors.append(
                    SecretRuleLoadError(
                        path=str(file_path), error=f"duplicate rule id '{rule.id}' ignored"
                    )
                )
                continue
            seen_ids.add(rule.id)
            rules.append(rule)

    return rules, errors


def builtin_secret_rules_directory() -> Path:
    return Path(__file__).resolve().parent / "builtin"
