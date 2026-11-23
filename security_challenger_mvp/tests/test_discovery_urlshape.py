"""Tests for URL-shape normalization (crawl dedup of parameter-like paths)."""

from challenger.discovery.urlshape import URLShapeNormalizer, url_shape


def test_numeric_path_segment_is_normalized():
    assert url_shape("https://lab.test/users/123") == "https://lab.test/users/{var}"


def test_two_numeric_ids_share_one_shape():
    assert url_shape("https://lab.test/users/123") == url_shape("https://lab.test/users/456")


def test_uuid_segment_is_normalized():
    url = "https://lab.test/products/550e8400-e29b-41d4-a716-446655440000"
    assert url_shape(url) == "https://lab.test/products/{var}"


def test_long_hex_segment_is_normalized():
    url = "https://lab.test/files/9f86d081884c7d659a2feaa0c55ad015"
    assert url_shape(url) == "https://lab.test/files/{var}"


def test_date_segments_are_normalized():
    assert url_shape("https://lab.test/posts/2024-01-15") == "https://lab.test/posts/{var}"
    assert url_shape("https://lab.test/posts/20240115") == "https://lab.test/posts/{var}"


def test_plain_words_are_not_normalized():
    assert url_shape("https://lab.test/blog/hello-world") == "https://lab.test/blog/hello-world"


def test_query_param_names_are_part_of_shape_sorted():
    assert url_shape("https://lab.test/s?page=2&q=x") == url_shape("https://lab.test/s?q=y&page=1")


def test_different_query_param_names_are_different_shapes():
    assert url_shape("https://lab.test/s?q=1") != url_shape("https://lab.test/s?other=1")


def test_normalizer_dedupes_by_shape():
    norm = URLShapeNormalizer()
    assert norm.is_new("https://lab.test/users/1") is True
    assert norm.is_new("https://lab.test/users/2") is False
    assert norm.is_new("https://lab.test/about") is True


def test_normalizer_learns_repeating_path_positions():
    # With threshold 2, the third distinct value at the same position promotes
    # the segment to a variable.
    norm = URLShapeNormalizer(promotion_threshold=2)
    assert norm.is_new("https://lab.test/item/alpha") is True
    assert norm.is_new("https://lab.test/item/beta") is True
    assert norm.is_new("https://lab.test/item/gamma") is False  # position promoted
    assert norm.is_new("https://lab.test/item/delta") is False


def test_root_and_index_shapes():
    assert url_shape("https://lab.test/") == "https://lab.test/"
    assert url_shape("https://lab.test") == "https://lab.test/"
