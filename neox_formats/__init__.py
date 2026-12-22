"""Reference parsers and standard hash routines for NeoX archive formats."""

from .hashes import murmur3_32, normalize_path, resid32, resid64, xxh32, xxh64
from .probe import EngineParams, find_engine_binary, probe_engine_binary
from .stream import KeySpec, decode_stream, derive_stream_key
from .thfb import ThfbTable, ThyRecord, parse_thfb
from .wpk import (
    BlockHeader,
    IdxArchive,
    IdxRecord,
    StreamHeader,
    parse_block_header,
    parse_idx,
    parse_stream_header,
    verify_stream_checksum,
)

__all__ = [
    "BlockHeader",
    "EngineParams",
    "IdxArchive",
    "IdxRecord",
    "KeySpec",
    "StreamHeader",
    "ThfbTable",
    "ThyRecord",
    "decode_stream",
    "derive_stream_key",
    "find_engine_binary",
    "murmur3_32",
    "normalize_path",
    "parse_block_header",
    "parse_idx",
    "parse_stream_header",
    "parse_thfb",
    "probe_engine_binary",
    "resid32",
    "resid64",
    "verify_stream_checksum",
    "xxh32",
    "xxh64",
]
