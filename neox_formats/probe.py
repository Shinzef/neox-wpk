"""Runtime parameter discovery from a PE x64 NeoX engine binary."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .stream import KeySpec


@dataclass(frozen=True)
class EngineParams:
    checksum_seed: Optional[int]
    murmur3_seed: Optional[int]
    key_spec: Optional[KeySpec]


@dataclass(frozen=True)
class _PeSection:
    name: str
    vaddr: int
    vsize: int
    raw_ptr: int
    raw_size: int


class _MiniPe:
    """Minimal PE32+ section reader using only Python's standard library."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise ValueError("Not a valid PE binary")
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError("Missing PE signature")
        n_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
        opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
        sec_off = pe_off + 24 + opt_sz

        self.data = data
        self.sections: list[_PeSection] = []
        for i in range(n_sec):
            o = sec_off + i * 40
            name = data[o : o + 8].rstrip(b"\x00").decode("latin1")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<4I", data, o + 8)
            self.sections.append(_PeSection(name, vaddr, vsize, raw_ptr, raw_size))

    def rva_to_off(self, rva: int) -> Optional[int]:
        for s in self.sections:
            if s.vaddr <= rva < s.vaddr + max(s.vsize, s.raw_size):
                off = s.raw_ptr + (rva - s.vaddr)
                if 0 <= off < len(self.data):
                    return off
        return None

    def text_section(self) -> _PeSection:
        for s in self.sections:
            if s.name == ".text":
                return s
        raise ValueError("No .text section found in PE binary")


def _probe_checksum_seed(text: bytes) -> Optional[int]:
    """Locate the XXH32 checksum seed used by the THFB header validator."""
    # cmp dword ptr [rsp+??], 'THFB' (0x42464854)
    pos = 0
    while True:
        idx = text.find(b"THFB", pos)
        if idx < 0:
            return None
        pos = idx + 1
        if idx < 4 or text[idx - 4 : idx - 2] != b"\x81\x7c":
            continue
        window = text[idx + 4 : idx + 0x50]
        # Look for: call [rax+0x40]; mov edx, <u32>; mov rcx, rdi; call <rel32>
        m = window.find(b"\xff\x50\x40\xba")
        if m >= 0 and m + 12 <= len(window) and window[m + 8 : m + 12] == b"\x48\x8b\xcf\xe8":
            return struct.unpack_from("<I", window, m + 4)[0]


def _probe_key_spec(pe: _MiniPe, sec: _PeSection, text: bytes) -> Optional[KeySpec]:
    """Locate the PC/AC stream key parameters from the stream decoder routine."""
    # mov ecx, 'AC'; cmp ax, cx; je +0xe; mov ecx, 'PC'; cmp ax, cx
    sig = b"\xb9AC\x00\x00\x66\x3b\xc1\x74\x0e\xb9PC\x00\x00\x66\x3b\xc1"
    idx = text.find(sig)
    if idx < 0:
        return None
    win_start = idx + len(sig)
    win = text[win_start : win_start + 0x90]

    # Two movsd xmm0, [rip + disp32] (f2 0f 10 05 <i32>) load base_b and base_a
    rip_loads: list[bytes] = []
    scan = 0
    while len(rip_loads) < 2:
        m = win.find(b"\xf2\x0f\x10\x05", scan)
        if m < 0 or m + 8 > len(win):
            break
        disp = struct.unpack_from("<i", win, m + 4)[0]
        next_rva = sec.vaddr + win_start + m + 8
        off = pe.rva_to_off(next_rva + disp)
        if off is not None and off + 8 <= len(pe.data):
            rip_loads.append(pe.data[off : off + 8])
        scan = m + 4

    if len(rip_loads) < 2:
        return None
    base_b = rip_loads[0]
    tail_a = rip_loads[1][4:8]

    # shr rax, 0x38; xor al, <b7_xor>
    b7_xor = 0
    m_xor = win.find(b"\x48\xc1\xe8\x38\x34")
    if m_xor >= 0 and m_xor + 6 <= len(win):
        b7_xor = win[m_xor + 5]

    # dec/inc byte ptr [rsp+0x30]
    b0_delta = 0
    if b"\xfe\x4c\x24\x30" in win:
        b0_delta = -1
    elif b"\xfe\x44\x24\x30" in win:
        b0_delta = 1

    # Compiler magic division: movabs rax, M (48 b8 <u64>) ... shr rcx, s (48 c1 e9 <u8>)
    m_mul = win.find(b"\x48\xb8")
    if m_mul < 0 or m_mul + 10 > len(win):
        return None
    magic = struct.unpack_from("<Q", win, m_mul + 2)[0]
    m_shr = win.find(b"\x48\xc1\xe9", m_mul + 10)
    if m_shr < 0 or m_shr + 4 > len(win):
        return None
    shift = win[m_shr + 3]
    # Add-shift-1 form: q = (((n - hi) >> 1) + hi) >> shift  =>  divisor = 2^(64 + shift + 1) / (2^64 + magic)
    modulus = round((1 << (64 + shift + 1)) / ((1 << 64) + magic))

    return KeySpec(
        modulus=modulus,
        tail_a=tail_a,
        base_b=base_b,
        b0_delta=b0_delta,
        b7_xor=b7_xor,
    )


def _probe_murmur3_seed(text: bytes) -> Optional[int]:
    """Locate the engine-wide MurmurHash3 x86_32 seed via standard constants."""
    c1 = struct.pack("<I", 0xCC9E2D51)
    c2 = struct.pack("<I", 0x1B873593)
    pos = 0
    while True:
        idx = text.find(c1, pos)
        if idx < 0:
            return None
        pos = idx + 1
        if c2 not in text[idx : idx + 0x40]:
            continue
        # Look backwards up to 0x1c0 bytes for `mov r8d, <seed>; jmp <core>` (41 b8 <u32> e9 <i32>)
        lo = max(0, idx - 0x1C0)
        back = text[lo:idx]
        scan = 0
        while True:
            m = back.find(b"\x41\xb8", scan)
            if m < 0 or m + 11 > len(back):
                break
            if back[m + 6] == 0xE9:
                rel = struct.unpack_from("<i", back, m + 7)[0]
                tgt = lo + m + 11 + rel
                if idx - 0x100 <= tgt <= idx:
                    return struct.unpack_from("<I", back, m + 2)[0]
            scan = m + 1


def find_engine_binary(game_root: Path) -> Optional[Path]:
    """Locate neox_engine.dll (or a main engine DLL) inside a game directory."""
    direct = game_root / "neox_engine.dll"
    if direct.is_file():
        return direct
    for cand in sorted(game_root.glob("*engine*.dll")):
        if cand.is_file():
            return cand
    return None


def probe_engine_binary(binary_path: str | Path) -> EngineParams:
    """Extract checksum seed, MurmurHash3 seed, and PC/AC KeySpec from a PE x64 binary."""
    data = Path(binary_path).read_bytes()
    pe = _MiniPe(data)
    sec = pe.text_section()
    text = data[sec.raw_ptr : sec.raw_ptr + sec.raw_size]
    return EngineParams(
        checksum_seed=_probe_checksum_seed(text),
        murmur3_seed=_probe_murmur3_seed(text),
        key_spec=_probe_key_spec(pe, sec, text),
    )
