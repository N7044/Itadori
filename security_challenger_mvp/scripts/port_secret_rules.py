"""Port a researched TOML secret-ruleset (research/ artifact) into the native
secrets YAML schema.

Usage:
    python scripts/port_secret_rules.py <input.toml> <output.yaml>

Transformations applied:
  - Mid-pattern global flag groups like `foo(?i)bar` (legal in the source
    regex dialect) are hoisted to the pattern start, which Python requires.
  - `\\z` end-of-string anchors become Python's `\\Z`.
  - `entropy` strings are coerced to float and clamped to [0, 8].
  - `secretGroup` -> `secret_group`; `path` -> `include_paths`.
  - allowlist regexes/stopwords/paths are mapped onto the native allowlist.
  - Rules duplicating the curated core ruleset are skipped (core wins).
  - Every candidate rule is validated against SecretRule before writing;
    failures are skipped and reported, never silently dropped.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

import yaml

# Allow `import challenger` when run as a plain script from the repo.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from challenger.secrets.model import SecretRule  # noqa: E402

# Ids in the source ruleset that duplicate our curated core rules (same
# detection target). The hand-tuned core rule wins; the ported one is skipped.
SKIP_IDS = {
    "age-secret-key",
    "anthropic-api-key",
    "aws-access-token",
    "digitalocean-pat",
    "discord-api-token",
    "gcp-api-key",
    "generic-api-key",
    "github-app-token",
    "github-fine-grained-pat",
    "github-oauth",
    "github-pat",
    "github-refresh-token",
    "gitlab-pat",
    "heroku-api-key",
    "huggingface-access-token",
    "jwt",
    "mailgun-private-api-token",
    "npm-access-token",
    "openai-api-key",
    "private-key",
    "pypi-upload-token",
    "sendgrid-api-token",
    "shopify-access-token",
    "shopify-shared-secret",
    "slack-bot-token",
    "slack-user-token",
    "slack-webhook-url",
    "square-access-token",
    "stripe-access-token",
    "telegram-bot-api-token",
}

_FLAG_GROUP_RE = re.compile(r"\(\?([ims]+)\)")

# POSIX character classes are supported by the source regex dialect but NOT by
# Python's re (they silently become wrong nested classes). Translate them.
_POSIX_CLASS_MAP = {
    "[[:alnum:]]": "[A-Za-z0-9]",
    "[[:alpha:]]": "[A-Za-z]",
    "[[:digit:]]": "[0-9]",
    "[[:xdigit:]]": "[A-Fa-f0-9]",
    "[[:upper:]]": "[A-Z]",
    "[[:lower:]]": "[a-z]",
    "[[:space:]]": r"[\s]",
    "[[:blank:]]": "[ \\t]",
    "[[:cntrl:]]": "[\\x00-\\x1f\\x7f]",
    "[[:print:]]": "[\\x20-\\x7e]",
    "[[:graph:]]": "[\\x21-\\x7e]",
    "[[:punct:]]": r"[^\w\s]",
}


def fix_regex(pattern: str) -> tuple[str, list[str]]:
    """Make a source-dialect regex Python-compatible. Returns (regex, fixes)."""
    fixes: list[str] = []
    fixed = pattern.replace(r"\z", r"\Z")
    if fixed != pattern:
        fixes.append("anchor-z-to-Z")

    for posix, replacement in _POSIX_CLASS_MAP.items():
        if posix in fixed:
            fixed = fixed.replace(posix, replacement)
            fixes.append(f"posix-class-{posix.strip('[]:')}")

    # Hoist mid-pattern global flag groups to the start (Python requirement).
    matches = list(_FLAG_GROUP_RE.finditer(fixed))
    if matches and any(m.start() != 0 for m in matches):
        flags = "".join(sorted({c for m in matches for c in m.group(1)}))
        fixed = _FLAG_GROUP_RE.sub("", fixed)
        fixed = f"(?{flags})" + fixed
        fixes.append(f"hoisted-global-flags-{flags}")

    return fixed, fixes


def severity_for(rule_id: str) -> str:
    if "webhook" in rule_id:
        return "medium"
    if "client-id" in rule_id:
        return "low"
    return "high"


def convert_rule(raw: dict) -> tuple[dict | None, str | None, list[str]]:
    """Returns (rule_dict, skip_reason, fixes). Exactly one of the first two
    is None: rule_dict set on success, skip_reason set on skip."""
    rule_id = str(raw.get("id", "")).strip()
    if not rule_id:
        return None, "missing id", []
    if rule_id in SKIP_IDS:
        return None, "duplicates curated core rule", []

    regex = raw.get("regex")
    if not regex:
        return None, "no content regex (path-only rule)", []
    regex, fixes = fix_regex(str(regex))

    try:
        entropy = float(raw.get("entropy", 0.0))
    except (TypeError, ValueError):
        return None, f"unparseable entropy {raw.get('entropy')!r}", fixes
    entropy = max(0.0, min(8.0, entropy))

    keywords = [str(k) for k in (raw.get("keywords") or []) if str(k).strip()]

    allowlist: dict[str, list[str]] = {}
    for al in raw.get("allowlists") or []:
        if not isinstance(al, dict):
            continue
        for key, target in (("regexes", "regexes"), ("stopwords", "stopwords"), ("paths", "paths")):
            values = al.get(key) or []
            if values:
                allowlist.setdefault(target, []).extend(str(v) for v in values)

    rule: dict = {
        "id": rule_id,
        "description": str(raw.get("description", rule_id))[:300],
        "severity": severity_for(rule_id),
        "regex": regex,
        "secret_group": int(raw.get("secretGroup", 0) or 0),
        "entropy_floor": entropy,
        "keywords": keywords,
        "tags": [str(t) for t in (raw.get("tags") or [])],
        "references": ["CWE-798"],
    }
    if allowlist:
        rule["allowlist"] = allowlist
    path = raw.get("path")
    if path:
        rule["include_paths"] = [str(path)]

    try:
        SecretRule.model_validate(rule)
    except Exception as exc:
        return None, f"schema validation failed: {str(exc)[:120]}", fixes
    return rule, None, fixes


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    data = tomllib.loads(src.read_text(encoding="utf-8"))
    raw_rules = data.get("rules", [])

    ported: list[dict] = []
    skipped: list[tuple[str, str]] = []
    fixed_regexes: list[tuple[str, list[str]]] = []

    for raw in raw_rules:
        rule, reason, fixes = convert_rule(raw)
        if fixes:
            fixed_regexes.append((str(raw.get("id")), fixes))
        if rule is None:
            skipped.append((str(raw.get("id")), reason or "unknown"))
        else:
            ported.append(rule)

    ported.sort(key=lambda r: r["id"])

    header = (
        "# Extended secret-detection ruleset.\n"
        "# Ported from a researched public TOML ruleset (research/ artifact) into\n"
        "# the native schema. Regexes were mechanically adapted to Python syntax\n"
        "# (global-flag hoisting, \\Z anchors); curated core rules always win on\n"
        "# overlap. Same pipeline: keyword pre-filter -> regex -> capture group\n"
        "# -> allowlist -> entropy floor.\n"
    )
    dst.write_text(
        header + yaml.safe_dump({"rules": ported}, sort_keys=False, width=140),
        encoding="utf-8",
    )

    print(f"ported: {len(ported)}")
    print(f"skipped: {len(skipped)}")
    for rule_id, reason in skipped:
        print(f"  SKIP {rule_id}: {reason}")
    print(f"regex-fixed: {len(fixed_regexes)}")
    for rule_id, fixes in fixed_regexes:
        print(f"  FIX  {rule_id}: {', '.join(fixes)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
