"""Shannon entropy for secret candidate scoring.

High-entropy strings (API keys, tokens) are statistically distinguishable from
ordinary words; the per-rule entropy floor is the second verification stage
after the regex match, filtering out placeholder and example values.
"""

import math


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character for the given string."""

    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())
