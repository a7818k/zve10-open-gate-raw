#!/usr/bin/env python3
"""Pure-Python ELF32 scanner for Sony ``libmpr.so`` (CXD90045 / ILCE-6400).

Parses the ELF32 little-endian ARM shared object without external ELF libraries:
  - section headers (``.text``, ``.rodata``, ``.ARM.exidx``, ``.dynsym``,
    ``.dynstr``, ``.init_array``, ``.data``, ``.bss``)
  - exported ``FUNC`` symbols and undefined ``UND`` imports from ``.dynsym``
  - exact function starts decoded via PREL31 from ``.ARM.exidx``
  - NUL-terminated ASCII strings in ``.rodata`` and ``[TAG]`` tokens
  - MP4/XAVC FourCC literal-pool hits (``tkhd``, ``stsd``, ``avc1``, ``moov``,
    ``mdat``, ``ftyp``, ``uuid``, ``meta``) in ``.text``
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import re
import struct
from typing import Iterable

ELF_MAGIC = b"\x7fELF"
SHT_DYNSYM = 11
SHT_ARM_EXIDX = 0x70000001
PT_LOAD = 1
STT_FUNC = 2
SHN_UNDEF = 0

FOURCC_LE = {
    "tkhd": b"dhkt",
    "stsd": b"dsts",
    "avc1": b"1cva",
    "moov": b"voom",
    "mdat": b"tadm",
    "ftyp": b"pytf",
    "uuid": b"diuu",
    "meta": b"atem",
}

_TAG_RE = re.compile(r"\[([A-Za-z0-9_.-]{2,24})\]")
_CPP_CLASS_RE = re.compile(r"^_ZN\d*([A-Za-z0-9_]+)")
_CPP_LEN_CLASS_RE = re.compile(r"^_ZN(\d+)([A-Za-z0-9_]+)")


@dataclass(frozen=True)
class ElfSection:
    name: str
    sh_type: int
    addr: int
    offset: int
    size: int
    entsize: int
    link: int


@dataclass(frozen=True)
class ElfSymbol:
    name: str
    value: int
    size: int
    sym_type: int
    bind: int
    shndx: int

    @property
    def is_defined_func(self) -> bool:
        return self.sym_type == STT_FUNC and self.shndx != SHN_UNDEF and self.value != 0

    @property
    def is_import(self) -> bool:
        return self.shndx == SHN_UNDEF and bool(self.name)


@dataclass(frozen=True)
class RodataString:
    vaddr: int
    text: str


@dataclass(frozen=True)
class FourccHit:
    tag: str
    vaddr: int


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_cpp_class(mangled: str) -> str:
    """Extract the outer C++ class name from an Itanium-mangled symbol."""
    m = _CPP_LEN_CLASS_RE.match(mangled)
    if m:
        n = int(m.group(1))
        rest = m.group(2)
        if len(rest) >= n:
            return rest[:n]
    m2 = _CPP_CLASS_RE.match(mangled)
    if m2:
        return m2.group(1)
    return "<C/other>"


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end < 0:
        end = len(buf)
    return buf[offset:end].decode("ascii", "replace")


def parse_sections(data: bytes) -> dict[str, ElfSection]:
    """Parse ELF32 section headers from ``data``."""
    if len(data) < 52 or data[:4] != ELF_MAGIC or data[4] != 1 or data[5] != 1:
        raise ValueError("not an ELF32 little-endian image")
    e_shoff, = struct.unpack_from("<I", data, 32)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)
    if e_shoff == 0 or e_shnum == 0 or e_shoff + e_shentsize * e_shnum > len(data):
        raise ValueError("invalid ELF section header table")

    raw = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _flags, sh_addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = (
            struct.unpack_from("<10I", data, off)
        )
        raw.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_entsize, sh_link))

    if e_shstrndx >= len(raw):
        raise ValueError("invalid e_shstrndx")
    _, _, _, str_off, str_sz, _, _ = raw[e_shstrndx]
    shstr = data[str_off:str_off + str_sz]

    sections: dict[str, ElfSection] = {}
    for sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_entsize, sh_link in raw:
        name = _read_cstr(shstr, sh_name)
        if name:
            sections[name] = ElfSection(name, sh_type, sh_addr, sh_offset, sh_size, sh_entsize, sh_link)
    return sections


def parse_dynsym(data: bytes, sections: dict[str, ElfSection]) -> tuple[list[ElfSymbol], list[ElfSymbol]]:
    """Return ``(exported_funcs, undefined_imports)`` from ``.dynsym``."""
    dynsym = sections.get(".dynsym")
    dynstr = sections.get(".dynstr")
    if not dynsym or not dynstr:
        return [], []
    strtab = data[dynstr.offset:dynstr.offset + dynstr.size]
    step = dynsym.entsize or 16
    exports: list[ElfSymbol] = []
    imports: list[ElfSymbol] = []
    for off in range(dynsym.offset, dynsym.offset + dynsym.size, step):
        st_name, st_value, st_size, st_info, _other, st_shndx = struct.unpack_from("<IIIBBH", data, off)
        name = _read_cstr(strtab, st_name)
        sym = ElfSymbol(
            name=name,
            value=st_value,
            size=st_size,
            sym_type=st_info & 0xF,
            bind=st_info >> 4,
            shndx=st_shndx,
        )
        if sym.is_defined_func:
            exports.append(sym)
        elif sym.is_import:
            imports.append(sym)
    return exports, imports


def decode_exidx_functions(data: bytes, sections: dict[str, ElfSection]) -> list[int]:
    """Decode sorted unique function start addresses inside ``.text`` from ``.ARM.exidx``."""
    exidx = sections.get(".ARM.exidx")
    text = sections.get(".text")
    if not exidx or not text:
        return []
    lo, hi = text.addr, text.addr + text.size
    funcs: set[int] = set()
    for i in range(0, exidx.size, 8):
        off = exidx.offset + i
        w0, = struct.unpack_from("<I", data, off)
        s31 = (w0 & 0x7FFFFFFF) - (0x80000000 if (w0 & 0x40000000) else 0)
        vaddr = (exidx.addr + i + s31) & 0xFFFFFFFF
        if lo <= vaddr < hi:
            funcs.add(vaddr)
    return sorted(funcs)


def scan_rodata_strings(data: bytes, sections: dict[str, ElfSection], min_len: int = 4) -> list[RodataString]:
    """Return all NUL-terminated printable ASCII strings in ``.rodata``."""
    ro = sections.get(".rodata")
    if not ro:
        return []
    blob = data[ro.offset:ro.offset + ro.size]
    pat = re.compile(rb"[ -~]{" + str(min_len).encode("ascii") + rb",}\x00")
    out: list[RodataString] = []
    for m in pat.finditer(blob):
        out.append(RodataString(vaddr=ro.addr + m.start(), text=m.group(0)[:-1].decode("ascii", "ignore")))
    return out


def extract_tags(strings: Iterable[RodataString]) -> Counter[str]:
    """Count distinct ``[TAG]`` tokens across ``strings``."""
    counts: Counter[str] = Counter()
    for s in strings:
        for m in _TAG_RE.finditer(s.text):
            counts[m.group(1)] += 1
    return counts


def scan_fourcc_hits(data: bytes, sections: dict[str, ElfSection]) -> list[FourccHit]:
    """Locate 4-byte aligned little-endian MP4/XAVC FourCC constants inside ``.text``."""
    text = sections.get(".text")
    if not text:
        return []
    blob = data[text.offset:text.offset + text.size]
    hits: list[FourccHit] = []
    for tag, needle in FOURCC_LE.items():
        pos = 0
        while True:
            idx = blob.find(needle, pos)
            if idx < 0:
                break
            if idx % 4 == 0:
                hits.append(FourccHit(tag=tag, vaddr=text.addr + idx))
            pos = idx + 1
    hits.sort(key=lambda h: (h.vaddr, h.tag))
    return hits


def scan_init_array(data: bytes, sections: dict[str, ElfSection]) -> list[int]:
    """Return function pointers stored in ``.init_array``."""
    init_arr = sections.get(".init_array")
    if not init_arr:
        return []
    out: list[int] = []
    for off in range(init_arr.offset, init_arr.offset + init_arr.size, 4):
        val, = struct.unpack_from("<I", data, off)
        if val:
            out.append(val)
    return out
