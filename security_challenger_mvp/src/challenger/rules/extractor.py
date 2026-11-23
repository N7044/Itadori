"""Extractor execution for the rule engine.

Extractors pull proof values out of responses via regex capture groups. Values
are truncated and obvious credential material is redacted before it enters the
evidence record, mirroring the snippet-sanitizing discipline of existing checks.
"""

import re

from challenger.rules.matcher import ResponseView
from challenger.rules.model import Extractor

_MAX_VALUE_LENGTH = 200
_SECRET_SHAPES = (
    re.compile(r"(?i)(pass(word)?|token|secret|api[_-]?key|authorization)\s*[:=]\s*\S+"),
    re.compile(r"//[^/\s:]+:[^@\s]+@"),  # user:pass@ inside URLs
)


def sanitize_evidence_text(value: str) -> str:
    sanitized = value.strip()
    for shape in _SECRET_SHAPES:
        sanitized = shape.sub("[REDACTED]", sanitized)
    return sanitized[:_MAX_VALUE_LENGTH]


def run_extractors(
    extractors: list[Extractor],
    view: ResponseView,
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Run extractors against a response view.

    Returns (internal_results, output_results): internal values stay in the
    engine's working set only; output values are safe to embed in evidence.
    Both are sanitized and truncated.
    """

    internal: dict[str, list[str]] = {}
    output: dict[str, list[str]] = {}

    for index, extractor in enumerate(extractors):
        text = view.part_text(extractor.part)
        values: list[str] = []
        for pattern in extractor.regex:
            for match in re.finditer(pattern, text):
                if extractor.group > (match.lastindex or 0):
                    continue
                values.append(sanitize_evidence_text(match.group(extractor.group)))
                if len(values) >= 20:
                    break
        if not values:
            continue
        key = extractor.name or f"extractor_{index}"
        target = internal if extractor.internal else output
        target.setdefault(key, [])
        for value in values:
            if value not in target[key]:
                target[key].append(value)

    return internal, output
