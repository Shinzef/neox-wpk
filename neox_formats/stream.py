"""Prefix AES-128-ECB + tail-XOR stream decoder."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .wpk import parse_stream_header, verify_stream_checksum

# Standard FIPS-197 AES S-box & round constants
_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _key_expand(key: bytes) -> list[list[int]]:
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    w = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = w[i - 1][:]
        if i % 4 == 0:
            t = [_SBOX[t[(j + 1) % 4]] for j in range(4)]
            t[0] ^= _RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [sum(w[r * 4 : r * 4 + 4], []) for r in range(11)]


def aes128_encrypt_block(block: bytes, key: bytes) -> bytes:
    rks = _key_expand(key)
    s = [block[i] ^ rks[0][i] for i in range(16)]
    for r in range(1, 11):
        s = [_SBOX[x] for x in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 10:
            for c in range(4):
                a = s[c * 4 : c * 4 + 4]
                s[c * 4 + 0] = _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3]
                s[c * 4 + 1] = a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3]
                s[c * 4 + 2] = a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3)
                s[c * 4 + 3] = _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)
        for i in range(16):
            s[i] ^= rks[r][i]
    return bytes(s)


def _aes128_decrypt_block_rks(block: bytes, rks: list[list[int]]) -> bytes:
    s = [block[i] ^ rks[10][i] for i in range(16)]
    for r in range(9, -1, -1):
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ]
        s = [_INV_SBOX[x] for x in s]
        for i in range(16):
            s[i] ^= rks[r][i]
        if r > 0:
            for c in range(4):
                a = s[c * 4 : c * 4 + 4]
                s[c * 4 + 0] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
                s[c * 4 + 1] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
                s[c * 4 + 2] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
                s[c * 4 + 3] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)
    return bytes(s)


@dataclass(frozen=True)
class KeySpec:
    """Parameters for deriving per-stream 16-byte AES-128 keys."""

    modulus: int
    tail_a: bytes  # 4 bytes -> key[4:8]
    base_b: bytes  # 8 bytes -> key[8:16]
    b0_delta: int = 0
    b7_xor: int = 0

    @classmethod
    def from_dict(cls, d: dict) -> "KeySpec":
        tail_a = d["tail_a"].encode("latin1")
        base_b = d["base_b"].encode("latin1")
        if len(tail_a) != 4 or len(base_b) != 8:
            raise ValueError("tail_a must be 4 bytes and base_b must be 8 bytes")
        return cls(
            modulus=int(d["modulus"]),
            tail_a=tail_a,
            base_b=base_b,
            b0_delta=int(d.get("b0_delta", 0)),
            b7_xor=int(d.get("b7_xor", 0)),
        )


def derive_stream_key(body_len: int, salt: int, spec: KeySpec) -> bytes:
    """Derive a 16-byte AES-128 key from stream length, salt byte, and KeySpec."""
    s = (body_len + salt) & 0xFF
    k = bytearray(16)
    k[0] = (body_len % spec.modulus) & 0xFF
    k[1] = s
    k[2] = (body_len >> 8) & 0xFF
    k[3] = (body_len >> 16) & 0xFF
    k[4:8] = spec.tail_a
    k[8:16] = spec.base_b
    k[8] = (k[8] + spec.b0_delta) & 0xFF
    k[10] ^= s
    k[11] |= s
    k[15] ^= spec.b7_xor
    return bytes(k)


def decode_stream(
    payload: bytes,
    key_spec: Optional[KeySpec] = None,
    key_fn: Optional[Callable[[int, int], bytes]] = None,
    checksum_seed: Optional[int] = None,
) -> bytes:
    """Decode a PC/AC prefixed stream payload."""
    hdr = parse_stream_header(payload)
    if hdr is None:
        return payload

    if checksum_seed is not None and hdr.checksum is not None:
        if not verify_stream_checksum(payload, checksum_seed):
            raise ValueError("Stream header checksum mismatch")

    body = bytearray(payload[hdr.header_size :])
    if hdr.mode not in (b"PC", b"AC"):
        return bytes(body)

    if key_fn is None:
        if key_spec is None:
            raise ValueError("PC/AC stream requires key_spec or key_fn to decrypt")
        key_fn = lambda n, b3: derive_stream_key(n, b3, key_spec)

    body_len = len(body)
    enc_len = hdr.encrypted_prefix_len(body_len)
    if enc_len == 0:
        return bytes(body)

    key = key_fn(body_len, hdr.salt)
    rks = _key_expand(key)
    aes_len = enc_len & ~15
    for off in range(0, aes_len, 16):
        body[off : off + 16] = _aes128_decrypt_block_rks(bytes(body[off : off + 16]), rks)

    s = (body_len + hdr.salt) & 0xFF
    for i in range(enc_len - aes_len):
        if i < aes_len:
            body[aes_len + i] ^= (body[i] + i + s) & 0xFF
        else:
            body[aes_len + i] ^= (i + s) & 0xFF

    return bytes(body)


def load_config(path: Optional[str | Path]) -> dict:
    if path is None:
        return {}
    return json.loads(Path(path).read_text(encoding="utf-8"))
