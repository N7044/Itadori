"""Tests for simhash near-duplicate content detection."""

from challenger.discovery.simhash import SimilarityFilter, hamming_distance, simhash64


LOREM_A = "the quick brown fox jumps over the lazy dog near the river bank today"
LOREM_B = "the quick brown fox jumps over the lazy dog near the river bank tomorrow"
DISTANT = "quantum entanglement enables nonlocal correlations between particles"


def test_identical_text_has_zero_distance():
    assert hamming_distance(simhash64(LOREM_A), simhash64(LOREM_A)) == 0


def test_near_identical_text_is_close():
    assert hamming_distance(simhash64(LOREM_A), simhash64(LOREM_B)) <= 3


def test_distant_text_is_far():
    assert hamming_distance(simhash64(LOREM_A), simhash64(DISTANT)) > 3


def test_similarity_filter_flags_near_duplicates():
    filt = SimilarityFilter(max_distance=3)
    assert filt.is_duplicate(LOREM_A) is False  # first sighting is kept
    assert filt.is_duplicate(LOREM_B) is True   # near-dup of the first
    assert filt.is_duplicate(DISTANT) is False  # genuinely different page


def test_similarity_filter_empty_text():
    filt = SimilarityFilter()
    assert filt.is_duplicate("") is False
    assert filt.is_duplicate("") is True  # second empty page is a dup


def test_simhash_is_64_bit():
    assert 0 <= simhash64(LOREM_A) < 2**64
