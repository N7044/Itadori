"""Response-time sampling statistics."""


def summarize_samples(samples_ms: list[float]) -> dict:
    """Summarize response-time samples into min/mean/max/jitter statistics."""
    if not samples_ms:
        return {
            "sample_count": 0,
            "samples_ms": [],
            "min_ms": None,
            "mean_ms": None,
            "max_ms": None,
            "jitter_ms": None,
        }
    ordered = sorted(samples_ms)
    mean = sum(ordered) / len(ordered)
    return {
        "sample_count": len(ordered),
        "samples_ms": [round(s, 3) for s in samples_ms],
        "min_ms": round(ordered[0], 3),
        "mean_ms": round(mean, 3),
        "max_ms": round(ordered[-1], 3),
        "jitter_ms": round(ordered[-1] - ordered[0], 3),
    }
