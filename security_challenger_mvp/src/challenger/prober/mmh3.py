"""Pure-Python MurmurHash3 (x86, 32-bit) — stdlib-only, no external binaries.

Used for favicon correlation hashing: hashing the MIME-base64 encoded favicon
bytes yields a stable asset fingerprint that correlates identical icons across
hosts (shared-infrastructure and kit-reuse detection).
"""

_MASK = 0xFFFFFFFF


def _rotl32(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & _MASK


def _fmix32(h: int) -> int:
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK
    h ^= h >> 16
    return h


def murmur3_x86_32(data: bytes, seed: int = 0) -> int:
    """Return the signed 32-bit MurmurHash3 x86 digest of data."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    h = seed & _MASK
    length = len(data)
    rounded_end = length & ~3

    for i in range(0, rounded_end, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & _MASK
        k = _rotl32(k, 15)
        k = (k * c2) & _MASK
        h ^= k
        h = _rotl32(h, 13)
        h = (h * 5 + 0xE6546B64) & _MASK

    # Tail (remaining 1-3 bytes)
    k = 0
    tail = data[rounded_end:]
    if len(tail) == 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if tail:
        k ^= tail[0]
        k = (k * c1) & _MASK
        k = _rotl32(k, 15)
        k = (k * c2) & _MASK
        h ^= k

    h ^= length
    h = _fmix32(h)

    # Signed 32-bit interpretation (asset-correlation hashes are quoted signed).
    if h & 0x80000000:
        h -= 0x100000000
    return h
