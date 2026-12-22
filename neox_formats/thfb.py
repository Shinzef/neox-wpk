"""Parser for THFB FlatBuffer lookup tables (.thh / .thy)."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Optional, Set, Tuple

from .hashes import normalize_path, xxh32

THFB_MAGIC = b"THFB"
THY_RECORD_SIZE = 32


@dataclass(frozen=True)
class ThyRecord:
    stored_size: int
    metadata: int
    flags: int
    original_size: int
    resource_id: bytes


@dataclass
class ThfbTable:
    union_type: int
    seeds: Tuple[int, ...]
    collisions: Set[int]
    hash_to_index: Dict[int, int]
    raw_values: bytes
    record_count: int

    def hash_path(self, rel_path: str) -> int:
        if len(self.seeds) < 1:
            raise ValueError("THFB table contains no hash seeds")
        data = normalize_path(rel_path).encode("utf-8")
        h = xxh32(data, self.seeds[0])
        if h in self.collisions and len(self.seeds) >= 2:
            h = xxh32(data, self.seeds[1])
        return h

    def lookup_index(self, rel_path: str) -> Optional[int]:
        return self.hash_to_index.get(self.hash_path(rel_path))

    def get_thy_record(self, index: int) -> ThyRecord:
        if index < 0 or index >= self.record_count:
            raise IndexError(index)
        off = index * THY_RECORD_SIZE
        chunk = self.raw_values[off : off + THY_RECORD_SIZE]
        if len(chunk) != THY_RECORD_SIZE:
            raise ValueError("Table value buffer does not contain 32-byte .thy records")
        stored_size, metadata, flags, orig_size = struct.unpack_from("<4I", chunk, 0)
        return ThyRecord(
            stored_size=stored_size,
            metadata=metadata,
            flags=flags,
            original_size=orig_size,
            resource_id=chunk[16:32],
        )


def _read_table_fields(fb: bytes, table_off: int) -> Tuple[int, ...]:
    voff = struct.unpack_from("<i", fb, table_off)[0]
    vt = table_off - voff
    vsz, _ = struct.unpack_from("<HH", fb, vt)
    count = (vsz - 4) // 2
    return struct.unpack_from(f"<{count}H", fb, vt + 4)


def _read_u32_vector(fb: bytes, table_off: int, field_off: int) -> Tuple[int, ...]:
    p = table_off + field_off
    tgt = p + struct.unpack_from("<I", fb, p)[0]
    n = struct.unpack_from("<I", fb, tgt)[0]
    return struct.unpack_from(f"<{n}I", fb, tgt + 4)


def parse_thfb(data: bytes, checksum_seed: Optional[int] = None) -> ThfbTable:
    """Parse a THFB container (.thh or .thy).

    If `checksum_seed` is provided, verifies the 4-byte XXH32 header checksum.
    """
    if len(data) < 12 or data[:4] != THFB_MAGIC:
        raise ValueError("Invalid THFB magic or truncated header")
    expected_chk = struct.unpack_from("<I", data, 4)[0]
    fb = data[8:]
    if checksum_seed is not None:
        actual_chk = xxh32(fb, checksum_seed)
        if actual_chk != expected_chk:
            raise ValueError(
                f"THFB checksum mismatch: expected {expected_chk:#010x}, got {actual_chk:#010x}"
            )

    root = struct.unpack_from("<I", fb, 0)[0]
    rf = _read_table_fields(fb, root)
    union_type = fb[root + rf[0]]
    u_tbl = (root + rf[1]) + struct.unpack_from("<I", fb, root + rf[1])[0]
    uf = _read_table_fields(fb, u_tbl)

    meta_tbl = (u_tbl + uf[1]) + struct.unpack_from("<I", fb, u_tbl + uf[1])[0]
    mf = _read_table_fields(fb, meta_tbl)

    hashes = _read_u32_vector(fb, meta_tbl, mf[0])
    collisions = set(_read_u32_vector(fb, meta_tbl, mf[1]))
    seeds = _read_u32_vector(fb, meta_tbl, mf[2])

    val_p = u_tbl + uf[0]
    val_tgt = val_p + struct.unpack_from("<I", fb, val_p)[0]
    record_count = struct.unpack_from("<I", fb, val_tgt)[0]
    raw_values = fb[val_tgt + 4 :]

    return ThfbTable(
        union_type=union_type,
        seeds=seeds,
        collisions=collisions,
        hash_to_index={h: i for i, h in enumerate(hashes)},
        raw_values=raw_values,
        record_count=record_count,
    )
