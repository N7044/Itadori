"""Rule file schema for the native rule engine.

Rules are YAML data files: id + info block + one or more request blocks with
matchers and extractors. Everything is validated with pydantic at load time so a
malformed rule fails loudly (strict mode) or is reported as an error finding.
"""

from pathlib import Path
import re
from typing import Any, Literal

import yaml
from pydantic import Field, field_validator, model_validator

from challenger.config import StrictModel
from challenger.killchain import KillChainPhase, parse_kill_chain_phase

_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,127}$")
_BASE_URL_TOKEN = "{{BaseURL}}"


class RuleInfo(StrictModel):
    """Descriptive metadata for a rule."""

    name: str = Field(min_length=1, max_length=200)
    severity: Literal["informational", "low", "medium", "high", "critical"]
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    cwe_id: str | None = None
    confidence: Literal["low", "medium", "high"] = "high"


class Matcher(StrictModel):
    """A single matcher evaluated against one part of a response."""

    type: Literal["word", "regex", "status", "size", "dsl"]
    part: Literal["body", "header", "raw"] = "body"
    condition: Literal["and", "or"] = "or"
    negative: bool = False
    name: str | None = None
    case_insensitive: bool = False

    words: list[str] = Field(default_factory=list)
    regex: list[str] = Field(default_factory=list)
    status: list[int] = Field(default_factory=list)
    size: list[int] = Field(default_factory=list)
    dsl: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_by_type(self) -> "Matcher":
        required = {
            "word": ("words", self.words),
            "regex": ("regex", self.regex),
            "status": ("status", self.status),
            "size": ("size", self.size),
            "dsl": ("dsl", self.dsl),
        }
        field_name, values = required[self.type]
        if not values:
            raise ValueError(f"matcher type '{self.type}' requires a non-empty '{field_name}' list")
        if self.type == "status":
            for code in self.status:
                if code < 100 or code > 599:
                    raise ValueError(f"invalid HTTP status code in matcher: {code}")
        if self.type == "regex":
            for pattern in self.regex:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    raise ValueError(f"invalid matcher regex {pattern!r}: {exc}") from exc
        if self.type == "dsl":
            from challenger.rules.dsl import validate_dsl

            for expression in self.dsl:
                try:
                    validate_dsl(expression)
                except Exception as exc:
                    raise ValueError(f"invalid dsl expression {expression!r}: {exc}") from exc
        return self


class Extractor(StrictModel):
    """Extracts a value from a response part via regex capture group."""

    type: Literal["regex"] = "regex"
    part: Literal["body", "header", "raw"] = "body"
    regex: list[str] = Field(min_length=1)
    group: int = Field(default=0, ge=0)
    name: str | None = None
    internal: bool = False

    @field_validator("regex")
    @classmethod
    def validate_patterns(cls, values: list[str]) -> list[str]:
        for pattern in values:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid extractor regex {pattern!r}: {exc}") from exc
        return values


class RuleRequest(StrictModel):
    """One request block inside a rule: what to send and how to judge the reply."""

    method: Literal["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] = "GET"
    paths: list[str] = Field(min_length=1, max_length=50)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    follow_redirects: bool = False
    matchers_condition: Literal["and", "or"] = "or"
    matchers: list[Matcher] = Field(default_factory=list)
    extractors: list[Extractor] = Field(default_factory=list)
    stop_at_first_match: bool = False
    # Optional payload fuzzing: {{marker}} placeholders in paths/body/headers
    # are substituted per the attack mode. Every variant is an independent
    # request counted against the rule's request budget.
    attack: Literal["sniper", "battering_ram", "pitchfork", "cluster_bomb"] | None = None
    payloads: dict[str, list[str]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_fuzzing(self) -> "RuleRequest":
        from challenger.rules.fuzzer import find_markers, validate_fuzzing_block

        markers = find_markers(
            *(self.paths), self.body, *(f"{k}:{v}" for k, v in self.headers.items())
        )
        validate_fuzzing_block(self.attack, markers, self.payloads)
        return self

    @field_validator("paths")
    @classmethod
    def validate_paths(cls, values: list[str]) -> list[str]:
        for path in values:
            if not (path.startswith(_BASE_URL_TOKEN) or path.startswith("/")):
                raise ValueError(
                    f"rule path {path!r} must start with '{{{{BaseURL}}}}' or '/' "
                    "(absolute URLs to other hosts are rejected by design)"
                )
            remainder = path[len(_BASE_URL_TOKEN):] if path.startswith(_BASE_URL_TOKEN) else path
            if remainder and not remainder.startswith("/"):
                raise ValueError(f"rule path {path!r} must resolve to an absolute path")
        return values

    @field_validator("headers")
    @classmethod
    def validate_headers(cls, values: dict[str, str]) -> dict[str, str]:
        for key, val in values.items():
            if any(c in key for c in "\r\n\0") or any(c in val for c in "\r\n\0"):
                raise ValueError(f"CR/LF or NUL in rule header {key!r}")
            if key.lower() in ("host", "connection", "content-length"):
                raise ValueError(f"rule header {key!r} is transport-managed and not allowed")
        return values


class Rule(StrictModel):
    """A complete rule: identity, metadata, request blocks, and a request budget."""

    id: str
    info: RuleInfo
    requests: list[RuleRequest] = Field(min_length=1)
    max_requests: int = Field(default=10, ge=1, le=100)
    phase: KillChainPhase = KillChainPhase.delivery

    @field_validator("id")
    @classmethod
    def validate_id(cls, value: str) -> str:
        if not _RULE_ID_RE.match(value):
            raise ValueError(
                f"rule id {value!r} must be lowercase slug chars (a-z 0-9 . _ -), 2-128 chars"
            )
        return value

    @field_validator("phase", mode="before")
    @classmethod
    def coerce_phase(cls, value: object) -> object:
        if isinstance(value, str):
            return parse_kill_chain_phase(value)
        return value


class RuleLoadError(StrictModel):
    """Diagnostic for a rule file that failed validation."""

    path: str
    error: str


def parse_rule(text: str, *, source: str = "<string>") -> Rule:
    """Parse and validate a single rule from YAML text."""
    try:
        data: Any = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"YAML parse error in {source}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"rule file {source} must contain a mapping at the top level")
    try:
        return Rule.model_validate(data)
    except Exception as exc:
        raise ValueError(f"rule validation error in {source}: {exc}") from exc


def load_rules_from_paths(paths: list[Path]) -> tuple[list[Rule], list[RuleLoadError]]:
    """Load every *.yaml / *.yml rule file under the given files or directories.

    Returns (rules, errors). Later duplicates of an id are dropped with an error
    entry so silent shadowing never happens.
    """

    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(sorted(path.rglob("*.yaml")))
            files.extend(sorted(path.rglob("*.yml")))
        elif path.is_file():
            files.append(path)

    rules: list[Rule] = []
    errors: list[RuleLoadError] = []
    seen_ids: set[str] = set()

    for file_path in files:
        try:
            rule = parse_rule(file_path.read_text(encoding="utf-8"), source=str(file_path))
        except Exception as exc:
            errors.append(RuleLoadError(path=str(file_path), error=str(exc)))
            continue
        if rule.id in seen_ids:
            errors.append(
                RuleLoadError(path=str(file_path), error=f"duplicate rule id '{rule.id}' ignored")
            )
            continue
        seen_ids.add(rule.id)
        rules.append(rule)

    return rules, errors


def builtin_rules_directory() -> Path:
    """Directory containing the rule set shipped with the tool."""

    return Path(__file__).resolve().parent / "builtin"
