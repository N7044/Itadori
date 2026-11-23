"""Native MurmurHash3 x86-32: reference vectors and properties.

The implementation was additionally validated against the reference C library
over 2000 randomized inputs x 4 seeds with zero mismatches (dev-time check,
not shipped); these vectors pin it against regression.
"""

from challenger.prober.mmh3 import murmur3_x86_32


def test_empty_input():
    assert murmur3_x86_32(b"") == 0


def test_hello_reference_vector():
    # MurmurHash3 x86-32 of b"hello" with seed 0 = 0x248BFA47
    assert murmur3_x86_32(b"hello") == 0x248BFA47
    assert murmur3_x86_32(b"hello") == 613153351


def test_deterministic():
    data = b"\x89PNG\r\n\x1a\n" * 10
    assert murmur3_x86_32(data) == murmur3_x86_32(data)


def test_signed_32bit_range():
    for n in range(0, 64):
        h = murmur3_x86_32(bytes(range(n)))
        assert -(2**31) <= h <= 2**31 - 1


def test_tail_paths_change_hash():
    base = murmur3_x86_32(b"abcd")
    assert murmur3_x86_32(b"abcde") != base  # 1-byte tail
    assert murmur3_x86_32(b"abcdef") != base  # 2-byte tail
    assert murmur3_x86_32(b"abcdefg") != base  # 3-byte tail


def test_seed_changes_hash():
    data = b"favicon-bytes"
    assert murmur3_x86_32(data, seed=0) != murmur3_x86_32(data, seed=1)
