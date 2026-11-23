"""Response-time statistics."""

from challenger.prober.timing import summarize_samples


def test_empty_samples():
    s = summarize_samples([])
    assert s["sample_count"] == 0
    assert s["min_ms"] is None
    assert s["mean_ms"] is None
    assert s["max_ms"] is None
    assert s["jitter_ms"] is None


def test_single_sample():
    s = summarize_samples([12.5])
    assert s["sample_count"] == 1
    assert s["min_ms"] == s["max_ms"] == s["mean_ms"] == 12.5
    assert s["jitter_ms"] == 0.0


def test_stats_math():
    s = summarize_samples([10.0, 30.0, 20.0])
    assert s["sample_count"] == 3
    assert s["min_ms"] == 10.0
    assert s["max_ms"] == 30.0
    assert s["mean_ms"] == 20.0
    assert s["jitter_ms"] == 20.0
    assert s["samples_ms"] == [10.0, 30.0, 20.0]  # original order preserved
