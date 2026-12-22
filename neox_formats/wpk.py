"""Parsers for SKPW (.idx) archive indices, 1DPW (.wpk) blocks, and stream headers."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Optional

from .hashes import xxh32

SKPW_MAGIC = b"SKPW"
WPK_BLOCK_MAGIC = b"1DPW"
IDX_HEADER_SIZE = 32
IDX_RECORD_SIZE = 36
BLOCK_HEADER_SIZE = 48


@dataclass(frozen=True)
class IdxRecord:
    resource_id: bytes
    flags: int
    part_index: int
    offset: int
    size: int
    header_len: int
    entry_type: int


@dataclass(frozen=True)
class IdxArchive:
    tag: int
    version: int
    fid: bytes
    records: Dict[bytes, IdxRecord]


@dataclass(frozen=True)
class BlockHeader:
    version: int
    resource_id: bytes
    checksum: int
    size: int
    header_len: int
    entry_type: int


@dataclass(frozen=True)
class StreamHeader:
    mode: bytes
    shift: int
    salt: int
    checksum: Optional[int]
    header_size: int

    def encrypted_prefix_len(self, body_len: int) -> int:
        if self.shift < 1:
            return 0
        return min(0x80 << (self.shift - 1), body_len)


def parse_idx(data: bytes) -> IdxArchive:
    """Parse an SKPW .idx buffer."""
    if len(data) < IDX_HEADER_SIZE + 4 or data[:4] != SKPW_MAGIC:
        raise ValueError("Invalid SKPW magic or truncated .idx header")
    _, tag, version, count = struct.unpack_from("<4I", data, 0)
    fid = data[16:32]
    expected_len = IDX_HEADER_SIZE + count * IDX_RECORD_SIZE + 4
    if len(data) < expected_len:
        raise ValueError(f"Truncated .idx: expected at least {expected_len} bytes, got {len(data)}")

    records: Dict[bytes, IdxRecord] = {}
    pos = IDX_HEADER_SIZE
    for _ in range(count):
        rid = data[pos : pos + 16]
        flags, part_idx, offset, size, hlen, etype = struct.unpack_from("<4I2H", data, pos + 16)
        records[rid] = IdxRecord(
            resource_id=rid,
            flags=flags,
            part_index=part_idx,
            offset=offset,
            size=size,
            header_len=hlen,
            entry_type=etype,
        )
        pos += IDX_RECORD_SIZE

    return IdxArchive(tag=tag, version=version, fid=fid, records=records)


def parse_block_header(data: bytes) -> BlockHeader:
    """Parse a 48-byte 1DPW block header."""
    if len(data) < BLOCK_HEADER_SIZE or data[:4] != WPK_BLOCK_MAGIC:
        raise ValueError("Invalid 1DPW magic or truncated block header")
    version = struct.unpack_from("<I", data, 4)[0]
    rid = data[8:24]
    checksum, size, hlen, etype = struct.unpack_from("<2I2H", data, 28)
    return BlockHeader(
        version=version,
        resource_id=rid,
        checksum=checksum,
        size=size,
        header_len=hlen,
        entry_type=etype,
    )


def parse_stream_header(payload: bytes) -> Optional[StreamHeader]:
    """Parse an optional PC/AC/XC/BC stream wrapper header."""
    if len(payload) < 4:
        return None
    mode = payload[:2]
    if mode == b"BC":
        return StreamHeader(mode=mode, shift=payload[2], salt=payload[3], checksum=None, header_size=4)
    if mode in (b"PC", b"AC", b"XC") and len(payload) >= 8:
        chk = struct.unpack_from("<I", payload, 4)[0]
        return StreamHeader(mode=mode, shift=payload[2], salt=payload[3], checksum=chk, header_size=8)
    return None


def verify_stream_checksum(payload: bytes, checksum_seed: int) -> bool:
    """Verify the PC/AC/XC stream header checksum."""
    hdr = parse_stream_header(payload)
    if hdr is None or hdr.checksum is None:
        return False
    body = payload[hdr.header_size :]
    if hdr.mode == b"PC" and len(body) >= 0x400:
        sample = body[:0x200] + body[-0x200:]
    else:
        sample = body
    return xxh32(sample, checksum_seed) == hdr.checksum
