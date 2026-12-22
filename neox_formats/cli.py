"""Command-line interface for NeoX THFB / SKPW / 1DPW inspection and extraction."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional

from .hashes import murmur3_32, normalize_path, resid32, resid64, xxh32
from .probe import find_engine_binary, probe_engine_binary
from .stream import KeySpec, decode_stream, load_config
from .thfb import parse_thfb
from .wpk import parse_block_header, parse_idx, parse_stream_header


def _resolve_params(
    cfg_path: Optional[str],
    binary_path: Optional[str],
    game_root: Optional[Path] = None,
) -> tuple[Optional[int], int, Optional[KeySpec]]:
    cfg = load_config(cfg_path) if cfg_path else {}
    chk_seed = cfg.get("checksum_seed")
    if isinstance(chk_seed, str):
        chk_seed = int(chk_seed, 0)
    m_seed = cfg.get("murmur3_seed")
    if isinstance(m_seed, str):
        m_seed = int(m_seed, 0)
    ks = KeySpec.from_dict(cfg["key_spec"]) if cfg.get("key_spec") else None

    # Auto-probe local engine binary when any parameter is missing
    if chk_seed is None or m_seed is None or ks is None:
        bin_p = Path(binary_path) if binary_path else (find_engine_binary(game_root) if game_root else None)
        if bin_p is not None and bin_p.is_file():
            probed = probe_engine_binary(bin_p)
            if chk_seed is None:
                chk_seed = probed.checksum_seed
            if m_seed is None:
                m_seed = probed.murmur3_seed
            if ks is None:
                ks = probed.key_spec

    return chk_seed, int(m_seed or 0), ks


def _read_wpk_payload(
    game_root: Path, pkg: str, rid: bytes, checksum_seed: Optional[int]
) -> bytes:
    idx_path = game_root / "res" / f"{pkg}.idx"
    if idx_path.is_file():
        idx = parse_idx(idx_path.read_bytes())
        rec = idx.records.get(rid)
        if rec is not None:
            wpk_path = game_root / "res" / f"{pkg}{rec.part_index}.wpk"
            with wpk_path.open("rb") as f:
                f.seek(rec.offset)
                hdr = parse_block_header(f.read(rec.header_len))
                payload = f.read(rec.size)
            if hdr.resource_id != rid:
                raise ValueError("1DPW block resource ID mismatch")
            if checksum_seed is not None and xxh32(payload, checksum_seed) != hdr.checksum:
                raise ValueError("1DPW block payload checksum mismatch")
            return payload

    disc_path = game_root / "res" / pkg / rid.hex()
    if disc_path.is_file():
        raw = disc_path.read_bytes()
        hdr = parse_block_header(raw[:48])
        payload = raw[hdr.header_len : hdr.header_len + hdr.size]
        if checksum_seed is not None and xxh32(payload, checksum_seed) != hdr.checksum:
            raise ValueError("Discrete 1DPW payload checksum mismatch")
        return payload

    raise FileNotFoundError(f"Resource {rid.hex()} not found in {pkg}.idx or res/{pkg}/")


def cmd_lookup(args: argparse.Namespace) -> int:
    root = Path(args.game_root)
    chk_seed, _, _ = _resolve_params(args.config, args.binary, root)
    thy_path = root / "thd" / f"{args.pkg}.thy"
    tbl = parse_thfb(thy_path.read_bytes(), checksum_seed=chk_seed)
    idx = tbl.lookup_index(args.rel_path)
    if idx is None:
        print(f"Not found in {thy_path.name}: {normalize_path(args.rel_path)}")
        return 1
    rec = tbl.get_thy_record(idx)
    print(f"package:      {args.pkg}")
    print(f"rel_path:     {normalize_path(args.rel_path)}")
    print(f"thy_index:    {idx}")
    print(f"resource_id:  {rec.resource_id.hex()}")
    print(f"stored_size:  {rec.stored_size}")
    print(f"orig_size:    {rec.original_size}")

    idx_path = root / "res" / f"{args.pkg}.idx"
    if idx_path.is_file():
        idx_arc = parse_idx(idx_path.read_bytes())
        irec = idx_arc.records.get(rec.resource_id)
        if irec is not None:
            print(f"wpk_file:     {args.pkg}{irec.part_index}.wpk")
            print(f"wpk_offset:   {irec.offset}")
            print(f"wpk_size:     {irec.size}")
    return 0


def cmd_extract(args: argparse.Namespace) -> int:
    root = Path(args.game_root)
    chk_seed, _, key_spec = _resolve_params(args.config, args.binary, root)
    thy_path = root / "thd" / f"{args.pkg}.thy"
    tbl = parse_thfb(thy_path.read_bytes(), checksum_seed=chk_seed)
    idx = tbl.lookup_index(args.rel_path)
    if idx is None:
        print(f"Not found in {thy_path.name}: {normalize_path(args.rel_path)}", file=sys.stderr)
        return 1
    rec = tbl.get_thy_record(idx)
    payload = _read_wpk_payload(root, args.pkg, rec.resource_id, chk_seed)

    if args.raw:
        out_data = payload
    else:
        shdr = parse_stream_header(payload)
        if shdr is not None and shdr.mode in (b"PC", b"AC") and key_spec is None:
            print(
                "Stream is encrypted (PC/AC). Point --binary to neox_engine.dll, pass --config, or use --raw.",
                file=sys.stderr,
            )
            return 2
        out_data = decode_stream(payload, key_spec=key_spec, checksum_seed=chk_seed)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out_data)
    print(f"Wrote {len(out_data)} bytes to {out_path}")
    return 0


def cmd_hash(args: argparse.Namespace) -> int:
    root = Path(args.game_root) if args.game_root else None
    _, cfg_m_seed, _ = _resolve_params(args.config, args.binary, root)
    m_seed = int(args.murmur_seed, 0) if args.murmur_seed is not None else cfg_m_seed
    norm = normalize_path(args.path)
    print(f"normalized:  {norm}")
    print(f"resid32:     {resid32(args.path):#010x}")
    print(f"resid64:     {resid64(args.path):#018x}")
    print(f"murmur3_32:  {murmur3_32(args.path.encode('utf-8'), m_seed):#010x} (seed={m_seed:#x})")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="neox_formats", description="NeoX archive inspection & extraction CLI")
    p.add_argument("--config", help="Optional JSON config file (checksum_seed, murmur3_seed, key_spec)")
    p.add_argument("--binary", help="Optional path to local engine binary (auto-detected in game_root if omitted)")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_lk = sub.add_parser("lookup", help="Look up a package-relative path in thd/<pkg>.thy and res/<pkg>.idx")
    p_lk.add_argument("game_root", help="Directory containing thd/, res/, and engine binary")
    p_lk.add_argument("pkg", help="Package name")
    p_lk.add_argument("rel_path", help="Package-relative asset path")
    p_lk.set_defaults(func=cmd_lookup)

    p_ex = sub.add_parser("extract", help="Extract and decode an asset by package-relative path")
    p_ex.add_argument("game_root", help="Directory containing thd/, res/, and engine binary")
    p_ex.add_argument("pkg", help="Package name")
    p_ex.add_argument("rel_path", help="Package-relative asset path")
    p_ex.add_argument("-o", "--output", required=True, help="Output file path")
    p_ex.add_argument("--raw", action="store_true", help="Write raw 1DPW payload without stream decoding")
    p_ex.set_defaults(func=cmd_extract)

    p_h = sub.add_parser("hash", help="Compute resid32, resid64, and murmur3_32 for a path")
    p_h.add_argument("path", help="Virtual path")
    p_h.add_argument("--game-root", help="Optional game directory to auto-probe MurmurHash3 seed")
    p_h.add_argument("--murmur-seed", help="Override MurmurHash3 seed (decimal or 0x hex)")
    p_h.set_defaults(func=cmd_hash)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
