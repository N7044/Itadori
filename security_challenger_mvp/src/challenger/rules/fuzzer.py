"""Payload substitution modes for the rule engine.

A request block may mark positions with {{marker}} placeholders (any marker
name except the reserved BaseURL) and pair them with payload lists plus an
attack mode describing how values are substituted:

- sniper:        one marker; one request per payload value.
- battering_ram: one payload list; every marked position receives the SAME
                 value simultaneously (one request per value).
- pitchfork:     one payload list per marker; lists advance in lockstep
                 (zip). Requests = min(list lengths).
- cluster_bomb:  one payload list per marker; full cartesian product.

Every expanded variant is an independent request against the per-rule request
budget; matchers/extractors evaluate each response exactly like a static
request block.
"""

from itertools import product
import re
from typing import Any, Iterator, Literal

_MARKER_RE = re.compile(r"\{\{([A-Za-z0-9][A-Za-z0-9_-]{0,63})\}\}")
RESERVED_MARKERS = {"BaseURL", "CallbackURL"}

AttackMode = Literal["sniper", "battering_ram", "pitchfork", "cluster_bomb"]


def find_markers(*texts: str | None) -> list[str]:
    """All {{marker}} placeholders across the given texts, BaseURL excluded."""
    found: list[str] = []
    for text in texts:
        if not text:
            continue
        for name in _MARKER_RE.findall(text):
            if name not in RESERVED_MARKERS and name not in found:
                found.append(name)
    return found


def substitute(text: str | None, values: dict[str, str]) -> str | None:
    """Replace every {{marker}} in text with its payload value."""
    if text is None:
        return None

    def _repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in RESERVED_MARKERS:
            return match.group(0)  # resolved later by build_target
        return values.get(name, match.group(0))

    return _MARKER_RE.sub(_repl, text)


def payload_assignments(
    attack: AttackMode,
    markers: list[str],
    payloads: dict[str, list[str]],
) -> Iterator[dict[str, str]]:
    """Yield the marker->value assignment for each request variant."""
    if attack == "sniper":
        marker = markers[0]
        for value in payloads[marker]:
            yield {marker: value}
        return

    if attack == "battering_ram":
        values = payloads[markers[0]]
        for value in values:
            yield {marker: value for marker in markers}
        return

    if attack == "pitchfork":
        lists = [payloads[m] for m in markers]
        for combo in zip(*lists):
            yield dict(zip(markers, combo))
        return

    # cluster_bomb
    lists = [payloads[m] for m in markers]
    for combo in product(*lists):
        yield dict(zip(markers, combo))


def validate_fuzzing_block(
    attack: str | None,
    markers: list[str],
    payloads: dict[str, list[str]],
) -> None:
    """Cross-field validation shared by the rule model. Raises ValueError."""
    if attack is None:
        if payloads:
            raise ValueError("payloads require an attack mode")
        return
    if not markers:
        raise ValueError(f"attack mode '{attack}' set but no {{{{marker}}}} placeholders found")
    if not payloads:
        raise ValueError(f"attack mode '{attack}' requires payload lists")
    unknown = set(payloads) - set(markers)
    if unknown:
        raise ValueError(f"payload lists defined for markers not used in the request: {sorted(unknown)}")
    if attack == "sniper" and len(markers) != 1:
        raise ValueError("sniper mode requires exactly one marker")
    if attack == "battering_ram" and len(payloads) != 1:
        raise ValueError("battering_ram mode takes exactly one payload list (applied to all markers)")
    if attack in ("pitchfork", "cluster_bomb"):
        missing = [m for m in markers if m not in payloads]
        if missing:
            raise ValueError(f"attack mode '{attack}' requires a payload list per marker; missing: {missing}")
    for name, values in payloads.items():
        if not values:
            raise ValueError(f"payload list '{name}' must be non-empty")
        for value in values:
            if "\r" in value or "\n" in value or "\0" in value:
                raise ValueError(f"payload value in '{name}' contains CR/LF/NUL")


def expand_request_variants(request: Any) -> list[tuple[list[str], dict[str, str], str | None, str]]:
    """Expand a fuzzing request block into concrete variants.

    Returns a list of (paths, headers, body, label) tuples. For non-fuzzing
    blocks this is the single unmodified variant. The label summarizes the
    assignment for evidence (e.g. "id=1" or "user=admin,pass=x").
    """
    markers = find_markers(
        *(request.paths), request.body, *(f"{k}:{v}" for k, v in request.headers.items())
    )
    if request.attack is None:
        return [(list(request.paths), dict(request.headers), request.body, "")]

    variants: list[tuple[list[str], dict[str, str], str | None, str]] = []
    for assignment in payload_assignments(request.attack, markers, request.payloads):
        paths = [substitute(p, assignment) or "" for p in request.paths]
        headers = {k: substitute(v, assignment) or "" for k, v in request.headers.items()}
        body = substitute(request.body, assignment)
        label = ",".join(f"{k}={v}" for k, v in sorted(assignment.items()))
        variants.append((paths, headers, body, label))
    return variants
