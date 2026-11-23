"""Dependency manifest parsers: turn lockfiles into (name, version, ecosystem).

Pure text parsing, no network. Supported formats:
  - requirements.txt (PyPI)
  - package-lock.json (npm, lockfileVersion 1/2/3)
  - go.mod (Go modules)

Each parser is tolerant: malformed lines are skipped, never fatal — a partial
inventory is more useful than an aborted audit.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str | None
    ecosystem: str  # "pypi" | "npm" | "golang"


_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:==\s*([^\s;#]+))?"
)


def parse_requirements_txt(text: str) -> list[Dependency]:
    """Parse pip requirements lines: 'name==1.2.3', 'name', 'name>=1.0' (version
    only recorded for exact pins — ranges are not a single installed version)."""
    deps: list[Dependency] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        line = line.split("#", 1)[0].strip()
        match = _REQ_LINE_RE.match(line)
        if not match:
            continue
        name, version = match.group(1), match.group(2)
        deps.append(Dependency(name=name.lower(), version=version, ecosystem="pypi"))
    return deps


def parse_package_lock(text: str) -> list[Dependency]:
    """Parse npm package-lock.json. Handles lockfileVersion 1 (nested
    'dependencies') and 2/3 (flat 'packages' map)."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    deps: dict[str, Dependency] = {}

    packages = data.get("packages")
    if isinstance(packages, dict):
        for path_key, info in packages.items():
            if not path_key or not isinstance(info, dict):
                continue
            # "node_modules/foo" or "node_modules/@scope/foo" (possibly nested)
            marker = "node_modules/"
            idx = path_key.rfind(marker)
            if idx == -1:
                continue
            name = path_key[idx + len(marker):]
            version = info.get("version")
            if name and isinstance(version, str):
                deps.setdefault(
                    name, Dependency(name=name.lower(), version=version, ecosystem="npm")
                )

    def _walk_legacy(node: dict) -> None:
        for name, info in (node or {}).items():
            if not isinstance(info, dict):
                continue
            version = info.get("version")
            if isinstance(version, str):
                deps.setdefault(
                    name, Dependency(name=name.lower(), version=version, ecosystem="npm")
                )
            _walk_legacy(info.get("dependencies"))

    legacy = data.get("dependencies")
    if isinstance(legacy, dict):
        _walk_legacy(legacy)
    return sorted(deps.values(), key=lambda d: d.name)


_GO_MODULE_RE = re.compile(r"^\s*module\s+(\S+)")
_GO_REQUIRE_RE = re.compile(r"^\s*([A-Za-z0-9][\w./~+-]*)\s+(v[^\s]+)")


def parse_go_mod(text: str) -> list[Dependency]:
    """Parse go.mod require entries (single-line and block form)."""
    deps: list[Dependency] = []
    in_block = False
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):]
        elif not in_block:
            continue
        match = _GO_REQUIRE_RE.match(line)
        if match:
            name, version = match.group(1), match.group(2)
            deps.append(Dependency(name=name.lower(), version=version, ecosystem="golang"))
    return deps


def parse_manifest(filename: str, text: str) -> list[Dependency]:
    """Dispatch on manifest filename. Unknown formats yield an empty list."""
    base = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base in ("requirements.txt",) or base.endswith(".requirements.txt"):
        return parse_requirements_txt(text)
    if base == "package-lock.json":
        return parse_package_lock(text)
    if base == "go.mod":
        return parse_go_mod(text)
    return []


# Remote probe locations (origin-relative) worth checking for exposed manifests.
REMOTE_MANIFEST_PATHS: tuple[str, ...] = (
    "/requirements.txt",
    "/package-lock.json",
    "/go.mod",
    "/Pipfile",
    "/composer.json",
)
