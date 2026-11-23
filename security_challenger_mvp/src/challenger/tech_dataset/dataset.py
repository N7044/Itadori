"""Technology fingerprint dataset: schema, loader, and passive matcher.

A technology entry is: name + slug + category + any number of passive
detection signals (header values, cookie names, body patterns, script source
URLs, meta generator content). The curated dataset — not the engine — is
where most of the value lives, so every entry is validated hard at load time.

Matching is case-insensitive and purely passive: signals are evaluated
against an already-fetched response. This module never sends probes.
"""

from pathlib import Path
import re
from typing import Any, Literal

import yaml
from pydantic import Field, field_validator, model_validator

from challenger.config import StrictModel

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,127}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

TechCategory = Literal[
    "server",
    "framework",
    "cms",
    "js_library",
    "analytics",
    "cdn",
    "platform",
    "database",
    "language",
    "security",
    "ecommerce",
    "ci",
    "font",
    "map",
    "video",
    "comment",
    "search",
    "payment",
    "hosting",
    "other",
]

# Canonical order of signal kinds returned by match_response. An entry matches
# overall when ANY kind matches; multiple kinds mean stronger evidence.
SIGNAL_KINDS: tuple[str, ...] = (
    "headers",
    "cookies",
    "body_regex",
    "script_src",
    "meta_generator",
)


def _validate_regex_list(values: list[str], label: str) -> list[str]:
    for pattern in values:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"invalid {label} regex {pattern!r}: {exc}") from exc
    return values


class TechEntry(StrictModel):
    """One technology fingerprint entry.

    Signal semantics:
    - headers: mapping of header NAME -> regex matched against the header VALUE.
    - cookies: regexes matched against cookie NAMES (values never inspected).
    - body_regex: regexes searched in the response body text.
    - script_src: regexes matched against <script src> URLs.
    - meta_generator: regexes matched against <meta name="generator"> content.
    """

    name: str = Field(min_length=1, max_length=120)
    slug: str
    category: TechCategory
    implies: list[str] = Field(default_factory=list)
    website: str = ""

    headers: dict[str, str] = Field(default_factory=dict)
    cookies: list[str] = Field(default_factory=list)
    body_regex: list[str] = Field(default_factory=list)
    script_src: list[str] = Field(default_factory=list)
    meta_generator: list[str] = Field(default_factory=list)

    @field_validator("slug")
    @classmethod
    def validate_slug(cls, value: str) -> str:
        if not _SLUG_RE.match(value):
            raise ValueError(
                f"slug {value!r} must be lowercase slug chars (a-z 0-9 . _ -), 2-128 chars"
            )
        return value

    @field_validator("implies")
    @classmethod
    def validate_implies(cls, values: list[str]) -> list[str]:
        for value in values:
            if not _SLUG_RE.match(value):
                raise ValueError(f"implied slug {value!r} must be a lowercase slug")
        return values

    @field_validator("headers")
    @classmethod
    def validate_headers(cls, value: dict[str, str]) -> dict[str, str]:
        for header_name, pattern in value.items():
            if not _HEADER_NAME_RE.match(header_name):
                raise ValueError(f"invalid header name {header_name!r}")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"invalid headers regex for {header_name!r}: {exc}"
                ) from exc
        return value

    @field_validator("cookies")
    @classmethod
    def validate_cookies(cls, values: list[str]) -> list[str]:
        return _validate_regex_list(values, "cookies")

    @field_validator("body_regex")
    @classmethod
    def validate_body_regex(cls, values: list[str]) -> list[str]:
        return _validate_regex_list(values, "body_regex")

    @field_validator("script_src")
    @classmethod
    def validate_script_src(cls, values: list[str]) -> list[str]:
        return _validate_regex_list(values, "script_src")

    @field_validator("meta_generator")
    @classmethod
    def validate_meta_generator(cls, values: list[str]) -> list[str]:
        return _validate_regex_list(values, "meta_generator")

    @model_validator(mode="after")
    def require_at_least_one_signal(self) -> "TechEntry":
        if not any(
            [self.headers, self.cookies, self.body_regex, self.script_src, self.meta_generator]
        ):
            raise ValueError(
                f"technology {self.slug!r} must define at least one detection signal"
            )
        return self


class TechLoadError(StrictModel):
    path: str
    error: str


def parse_tech_dataset(text: str, *, source: str = "<string>") -> list[TechEntry]:
    """Parse one or many technology entries from YAML text.

    Accepts either a single mapping (one entry), a {technologies: [...]}
    document, or a bare list of entry mappings.
    """
    try:
        data: Any = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"YAML parse error in {source}: {exc}") from exc

    if isinstance(data, dict) and "technologies" in data:
        entries = data["technologies"]
        if not isinstance(entries, list):
            raise ValueError(f"'technologies' must be a list in {source}")
    elif isinstance(data, dict):
        entries = [data]
    elif isinstance(data, list):
        entries = data
    else:
        raise ValueError(f"technology dataset {source} must contain a mapping or list")

    technologies: list[TechEntry] = []
    for index, entry in enumerate(entries):
        try:
            technologies.append(TechEntry.model_validate(entry))
        except Exception as exc:
            raise ValueError(f"technology #{index + 1} in {source}: {exc}") from exc
    return technologies


def load_dataset(paths: list[Path]) -> tuple[list[TechEntry], list[TechLoadError]]:
    """Load every *.yaml / *.yml technology dataset under the given files or directories.

    Slugs are deduped across all files: first definition wins, later
    duplicates are collected as errors. Per-file parse failures are collected
    as errors and never abort the load.
    """

    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(sorted(path.rglob("*.yaml")))
            files.extend(sorted(path.rglob("*.yml")))
        elif path.is_file():
            files.append(path)

    technologies: list[TechEntry] = []
    errors: list[TechLoadError] = []
    seen_slugs: set[str] = set()

    for file_path in files:
        try:
            loaded = parse_tech_dataset(
                file_path.read_text(encoding="utf-8"), source=str(file_path)
            )
        except Exception as exc:
            errors.append(TechLoadError(path=str(file_path), error=str(exc)))
            continue
        for entry in loaded:
            if entry.slug in seen_slugs:
                errors.append(
                    TechLoadError(
                        path=str(file_path),
                        error=f"duplicate technology slug '{entry.slug}' ignored",
                    )
                )
                continue
            seen_slugs.add(entry.slug)
            technologies.append(entry)

    return technologies, errors


def builtin_dataset_directory() -> Path:
    return Path(__file__).resolve().parent / "builtin"


def match_response(
    entry: TechEntry,
    *,
    headers: list[tuple[str, str]],
    cookies: list[str],
    body_text: str,
    script_srcs: list[str],
    generator: str | None,
) -> list[str]:
    """Return which signal kinds matched for this entry (e.g. ['headers', 'body_regex']).

    All matching is case-insensitive. Header names compare case-insensitively;
    header regexes are searched against header VALUES. Cookie regexes are
    searched against cookie NAMES only. The result follows SIGNAL_KINDS order.
    An entry matches overall when the returned list is non-empty; more kinds
    mean stronger evidence (the caller decides how to weigh them).
    """
    matched: list[str] = []
    flags = re.IGNORECASE

    if entry.headers and headers:
        by_name: dict[str, list[str]] = {}
        for name, value in headers:
            by_name.setdefault(name.lower(), []).append(value)
        hit = False
        for header_name, pattern in entry.headers.items():
            for value in by_name.get(header_name.lower(), []):
                if re.search(pattern, value, flags):
                    hit = True
                    break
            if hit:
                break
        if hit:
            matched.append("headers")

    if entry.cookies and cookies:
        if any(
            re.search(pattern, cookie_name, flags)
            for pattern in entry.cookies
            for cookie_name in cookies
        ):
            matched.append("cookies")

    if entry.body_regex and body_text:
        if any(re.search(pattern, body_text, flags) for pattern in entry.body_regex):
            matched.append("body_regex")

    if entry.script_src and script_srcs:
        if any(
            re.search(pattern, src, flags)
            for pattern in entry.script_src
            for src in script_srcs
        ):
            matched.append("script_src")

    if entry.meta_generator and generator is not None:
        if any(re.search(pattern, generator, flags) for pattern in entry.meta_generator):
            matched.append("meta_generator")

    return matched
