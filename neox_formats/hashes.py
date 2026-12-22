"""Reference implementations of standard hash functions and path normalization."""

from __future__ import annotations

import struct

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF

# Standard xxHash32 primes (Yann Collet)
P32 = (0x9E3779B1, 0x85EBCA77, 0xC2B2AE3D, 0x27D4EB2F, 0x165667B1)

# Standard xxHash64 primes (Yann Collet)
P64 = (
    0x9E3779B185EBCA87,
    0xC2B2AE3D27D4EB4F,
    0x165667B19E3779F9,
    0x85EBCA77C2B2AE63,
    0x27D4EB2F165667C5,
)


def rotl32(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & M32


def rotl64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & M64


def xxh32(data: bytes, seed: int = 0) -> int:
    """Standard 32-bit xxHash."""
    n = len(data)
    p = 0
    if n >= 16:
        v1 = (seed + P32[0] + P32[1]) & M32
        v2 = (seed + P32[1]) & M32
        v3 = seed & M32
        v4 = (seed - P32[0]) & M32
        limit = n - 16
        while p <= limit:
            l1, l2, l3, l4 = struct.unpack_from("<4I", data, p)
            p += 16
            v1 = (rotl32((v1 + l1 * P32[1]) & M32, 13) * P32[0]) & M32
            v2 = (rotl32((v2 + l2 * P32[1]) & M32, 13) * P32[0]) & M32
            v3 = (rotl32((v3 + l3 * P32[1]) & M32, 13) * P32[0]) & M32
            v4 = (rotl32((v4 + l4 * P32[1]) & M32, 13) * P32[0]) & M32
        h = (rotl32(v1, 1) + rotl32(v2, 7) + rotl32(v3, 12) + rotl32(v4, 18)) & M32
    else:
        h = (seed + P32[4]) & M32

    h = (h + n) & M32
    while p + 4 <= n:
        lane = struct.unpack_from("<I", data, p)[0]
        p += 4
        h = (rotl32((h + lane * P32[2]) & M32, 17) * P32[3]) & M32
    while p < n:
        h = (rotl32((h + data[p] * P32[4]) & M32, 11) * P32[0]) & M32
        p += 1

    h ^= h >> 15
    h = (h * P32[1]) & M32
    h ^= h >> 13
    h = (h * P32[2]) & M32
    h ^= h >> 16
    return h


def _r64(acc: int, lane: int) -> int:
    acc = (acc + lane * P64[1]) & M64
    acc = rotl64(acc, 31)
    return (acc * P64[0]) & M64


def _m64(acc: int, val: int) -> int:
    val = (val * P64[1]) & M64
    val = rotl64(val, 31)
    val = (val * P64[0]) & M64
    acc ^= val
    return (acc * P64[0] + P64[3]) & M64


def xxh64(data: bytes, seed: int = 0) -> int:
    """Standard 64-bit xxHash."""
    n = len(data)
    p = 0
    if n >= 32:
        v1 = (seed + P64[0] + P64[1]) & M64
        v2 = (seed + P64[1]) & M64
        v3 = seed & M64
        v4 = (seed - P64[0]) & M64
        limit = n - 32
        while p <= limit:
            l1, l2, l3, l4 = struct.unpack_from("<4Q", data, p)
            p += 32
            v1 = _r64(v1, l1)
            v2 = _r64(v2, l2)
            v3 = _r64(v3, l3)
            v4 = _r64(v4, l4)
        h = (rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18)) & M64
        h = _m64(h, v1)
        h = _m64(h, v2)
        h = _m64(h, v3)
        h = _m64(h, v4)
    else:
        h = (seed + P64[4]) & M64

    h = (h + n) & M64
    while p + 8 <= n:
        lane = struct.unpack_from("<Q", data, p)[0]
        p += 8
        h ^= (rotl64((lane * P64[1]) & M64, 31) * P64[0]) & M64
        h = (rotl64(h, 27) * P64[0] + P64[3]) & M64
    if p + 4 <= n:
        lane = struct.unpack_from("<I", data, p)[0]
        p += 4
        h ^= (lane * P64[0]) & M64
        h = (rotl64(h, 23) * P64[1] + P64[2]) & M64
    while p < n:
        h ^= (data[p] * P64[4]) & M64
        h = (rotl64(h, 11) * P64[0]) & M64
        p += 1

    h ^= h >> 33
    h = (h * P64[1]) & M64
    h ^= h >> 29
    h = (h * P64[2]) & M64
    h ^= h >> 32
    return h


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """Standard MurmurHash3 x86_32."""
    n = len(data)
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & M32
    p = 0
    for _ in range(n // 4):
        k = struct.unpack_from("<I", data, p)[0]
        p += 4
        k = (k * c1) & M32
        k = rotl32(k, 15)
        k = (k * c2) & M32
        h ^= k
        h = rotl32(h, 13)
        h = (h * 5 + 0xE6546B64) & M32

    tail = data[p:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]
        k = (k * c1) & M32
        k = rotl32(k, 15)
        k = (k * c2) & M32
        h ^= k

    h ^= n
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & M32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & M32
    h ^= h >> 16
    return h


def normalize_path(path: str, lowercase: bool = True) -> str:
    """Strip one leading slash/backslash, optionally lowercase, normalize '\\' -> '/'."""
    if path[:1] in ("/", "\\"):
        path = path[1:]
    if lowercase:
        path = path.lower()
    return path.replace("\\", "/")


def resid32(path: str, seed: int = 0, normalize: bool = True) -> int:
    s = normalize_path(path) if normalize else path
    return xxh32(s.encode("utf-8"), seed)


def resid64(path: str, seed: int = 0, normalize: bool = True) -> int:
    s = normalize_path(path) if normalize else path
    return xxh64(s.encode("utf-8"), seed)
