"""Response view and matcher evaluation for the rule engine."""

from dataclasses import dataclass
import re
from typing import Any

from challenger.net.transport import NetworkResponse
from challenger.rules.dsl import DSLError, evaluate_dsl
from challenger.rules.model import Matcher


@dataclass(frozen=True)
class ResponseView:
    """A matcher-friendly projection of a NetworkResponse."""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes

    @classmethod
    def from_response(cls, response: NetworkResponse) -> "ResponseView":
        return cls(
            status_code=response.status_code,
            headers=tuple(response.headers),
            body=response.body or b"",
        )

    @property
    def body_text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def header_text(self) -> str:
        return "\r\n".join(f"{name}: {value}" for name, value in self.headers)

    @property
    def raw_text(self) -> str:
        status_line = f"HTTP/1.1 {self.status_code}"
        parts = [status_line]
        if self.header_text:
            parts.append(self.header_text)
        parts.append(self.body_text)
        return "\r\n".join(parts)

    def part_text(self, part: str) -> str:
        if part == "body":
            return self.body_text
        if part == "header":
            return self.header_text
        if part == "raw":
            return self.raw_text
        raise ValueError(f"unknown response part: {part!r}")

    def dsl_variables(self) -> dict[str, Any]:
        content_type = ""
        for name, value in self.headers:
            if name.lower() == "content-type":
                content_type = value
                break
        return {
            "status_code": self.status_code,
            "content_length": len(self.body),
            "content_type": content_type,
            "body": self.body_text,
            "body_hex": self.body[:4096].hex(),
            "header": self.header_text,
            "raw": self.raw_text,
        }


def evaluate_matcher(matcher: Matcher, view: ResponseView) -> bool:
    """Evaluate one matcher against a response view.

    Returns True when the matcher holds. ``negative`` inverts the result.
    DSL errors are treated as non-matches (honest negative, never a crash).
    """

    if matcher.type == "status":
        result = view.status_code in matcher.status

    elif matcher.type == "size":
        result = len(view.body) in matcher.size

    elif matcher.type == "word":
        text = view.part_text(matcher.part)
        if matcher.case_insensitive:
            text = text.lower()
            words = [w.lower() for w in matcher.words]
        else:
            words = matcher.words
        hits = [word in text for word in words]
        result = all(hits) if matcher.condition == "and" else any(hits)

    elif matcher.type == "regex":
        text = view.part_text(matcher.part)
        flags = re.IGNORECASE if matcher.case_insensitive else 0
        hits = [re.search(pattern, text, flags) is not None for pattern in matcher.regex]
        result = all(hits) if matcher.condition == "and" else any(hits)

    elif matcher.type == "dsl":
        variables = view.dsl_variables()
        hits = []
        for expression in matcher.dsl:
            try:
                hits.append(evaluate_dsl(expression, variables))
            except DSLError:
                hits.append(False)
        result = all(hits) if matcher.condition == "and" else any(hits)

    else:  # pragma: no cover - schema validation prevents this
        raise ValueError(f"unknown matcher type: {matcher.type!r}")

    return (not result) if matcher.negative else result


def evaluate_matchers(
    matchers: list[Matcher],
    view: ResponseView,
    *,
    condition: str,
) -> tuple[bool, list[str]]:
    """Evaluate a matcher block. Returns (matched, descriptions of hits)."""

    if not matchers:
        return False, []

    outcomes: list[bool] = []
    hits: list[str] = []
    for matcher in matchers:
        matched = evaluate_matcher(matcher, view)
        outcomes.append(matched)
        if matched:
            hits.append(describe_matcher(matcher))

    if condition == "and":
        return all(outcomes), hits
    return any(outcomes), hits


def describe_matcher(matcher: Matcher) -> str:
    """Short human-readable description of a matcher, for evidence records."""

    label = matcher.name or matcher.type
    if matcher.type == "word":
        detail = ",".join(matcher.words[:3])
    elif matcher.type == "regex":
        detail = ",".join(matcher.regex[:2])
    elif matcher.type == "status":
        detail = ",".join(str(s) for s in matcher.status)
    elif matcher.type == "size":
        detail = ",".join(str(s) for s in matcher.size)
    else:
        detail = matcher.dsl[0][:60] if matcher.dsl else ""
    neg = "!" if matcher.negative else ""
    return f"{neg}{label}[{matcher.part}:{detail}]"
