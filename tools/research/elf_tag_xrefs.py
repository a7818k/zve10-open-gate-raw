#!/usr/bin/env python3
"""Cross-reference ``[TAG]`` strings to code in an ELF32 ARM shared library.

For one ELF32 little-endian ARM shared object (for example ``libmpr.so`` or
``libObj.so``) and its map directory (``denominators.json`` + ``shards/*.json``),
this tool:

1. finds every ``.rodata`` string that carries each ``[TAG]`` item, using the
   map indexer's own string scanner and tag regex (``libmpr_image``), and
   fails closed if the per-tag occurrence counts differ from the shards;
2. finds raw candidate references to those strings: any address inside a string
   whose suffix still carries the tag, or an address between the previous NUL and
   the string start (a C string that begins with non-printable bytes the
   indexer's printable-ASCII scan skips):

   - Thumb: ``LDR Rt,[PC,#imm]`` (16/32-bit) + ``ADD Rt,PC`` (PC = address + 4),
     ``MOVW``/``MOVT`` + ``ADD Rt,PC``, absolute ``MOVW``/``MOVT``, ``ADR``/
     ``ADDW``/``SUBW Rd,PC,#imm``, and ``LDR`` of a relocated literal word;
   - ARM: ``LDR Rt,[PC,#imm]`` + ``ADD Rd,PC,Rt`` / ``ADD Rd,Rt,PC``
     (PC = address + 8), ``MOVW``/``MOVT`` (+ ``ADD``), ``ADD/SUB Rd,PC,#imm``,
     and ``LDR`` of a relocated literal word;
   - data: ``R_ARM_RELATIVE`` / ``R_ARM_ABS32`` words from ``.rel.dyn`` and
     unrelocated aligned words in data sections;
3. verifies every code candidate by flow-following decoding (capstone, recursive
   descent with IT-block state, ``TBB``/``TBH`` tables bounded by a preceding
   ``CMP``) from the enclosing function start (``.ARM.exidx`` entries merged with
   exported symbols; when the site is not reached from there, the nearest
   relocated Thumb code pointers and ``BL``/``BLX`` targets before it), checks
   that capstone decodes the same operands and target, and rejects pairs whose
   register has any other reaching definition at the consuming instruction
   (function entry, calls, and conditional writes count as other definitions);
4. writes a deterministic JSONL ledger and, optionally, raises ``UNMAPPED`` tag
   items with a verified code reference to ``LOCATED`` with a given evidence id.

No firmware bytes or string text other than tag names are written.
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter, defaultdict
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Iterator

try:
    from tools.research import libmpr_image as img
except ImportError:  # pragma: no cover - direct script execution
    import libmpr_image as img  # type: ignore

SCHEMA = "elf-tag-xrefs-v1"
PT_LOAD = 1
R_ARM_ABS32 = 2
R_ARM_RELATIVE = 23
DATA_SECTIONS = (".rodata", ".data.rel.ro", ".got", ".data", ".init_array", ".fini_array")
MOVW_MOVT_WINDOW = 64
TABLE_MAX_ENTRIES = 1024
CHUNK = 512
EXTRA_STARTS_TRIED = 8
CODE_REF_COLUMNS = ("site", "kind", "load", "movt", "target", "function", "function_source",
                    "exidx_start", "symbol")
ENTRY_DEF = -1
CALL_CLOBBER = frozenset({0, 1, 2, 3, 12, 14})

LOCATED_RULE = (
    "A tag becomes LOCATED when at least one of its strings has a verified code "
    "reference inside a function; otherwise it stays UNMAPPED. Only UNMAPPED "
    "items are changed and nothing is raised above LOCATED."
)


class XrefError(RuntimeError):
    """Inputs are inconsistent (hash, tag rule, or shard set mismatch)."""


# ---------------------------------------------------------------------------
# ELF model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Segment:
    vaddr: int
    offset: int
    filesz: int
    memsz: int
    flags: int


class Image:
    """Minimal ELF32 LE ARM view: sections, PT_LOAD segments, symbols, relocations."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.sections = img.parse_sections(data)
        self.segments = self._parse_segments()
        exports, _imports = img.parse_dynsym(data, self.sections)
        self.exports = exports
        self.dynsym_values = self._parse_dynsym_values()
        self.relocs = self._parse_rel_dyn()

    def _parse_segments(self) -> list[Segment]:
        d = self.data
        e_phoff, = struct.unpack_from("<I", d, 28)
        e_phentsize, e_phnum = struct.unpack_from("<HH", d, 42)
        out = []
        for i in range(e_phnum):
            p_type, p_off, p_va, _pa, p_fs, p_ms, p_fl, _al = struct.unpack_from(
                "<8I", d, e_phoff + i * e_phentsize)
            if p_type == PT_LOAD:
                out.append(Segment(p_va, p_off, p_fs, p_ms, p_fl))
        return out

    def _parse_dynsym_values(self) -> list[tuple[int, int]]:
        """Return ``(st_value, st_shndx)`` for every ``.dynsym`` entry by index."""
        sec = self.sections.get(".dynsym")
        if not sec:
            return []
        step = sec.entsize or 16
        out = []
        for off in range(sec.offset, sec.offset + sec.size, step):
            _n, val, _sz, _info, _oth, shndx = struct.unpack_from("<IIIBBH", self.data, off)
            out.append((val, shndx))
        return out

    def _parse_rel_dyn(self) -> dict[int, tuple[int, int]]:
        sec = self.sections.get(".rel.dyn")
        out: dict[int, tuple[int, int]] = {}
        if not sec:
            return out
        for off in range(sec.offset, sec.offset + sec.size, 8):
            r_off, r_info = struct.unpack_from("<II", self.data, off)
            out[r_off] = (r_info & 0xFF, r_info >> 8)
        return out

    def file_offset(self, vaddr: int, size: int = 1) -> int | None:
        for s in self.segments:
            if s.vaddr <= vaddr and vaddr + size <= s.vaddr + s.filesz:
                return s.offset + (vaddr - s.vaddr)
        return None

    def read_word(self, vaddr: int) -> int | None:
        off = self.file_offset(vaddr, 4)
        if off is None:
            return None
        return struct.unpack_from("<I", self.data, off)[0]

    def read(self, vaddr: int, size: int) -> bytes:
        off = self.file_offset(vaddr, size)
        if off is None:
            return b""
        return self.data[off:off + size]

    def relocated_value(self, vaddr: int) -> tuple[str, int] | None:
        """Value a dynamic relocation stores at ``vaddr`` (load base 0), if any."""
        rel = self.relocs.get(vaddr)
        if rel is None:
            return None
        rtype, sym = rel
        word = self.read_word(vaddr)
        if word is None:
            return None
        if rtype == R_ARM_RELATIVE:
            return "rel_relative", word
        if rtype == R_ARM_ABS32:
            if sym == 0:
                return "rel_abs32", word
            if sym < len(self.dynsym_values):
                val, shndx = self.dynsym_values[sym]
                if shndx != 0:
                    return "rel_abs32", (val + word) & 0xFFFFFFFF
        return None


# ---------------------------------------------------------------------------
# Tag strings (the map indexer's rule)
# ---------------------------------------------------------------------------

@dataclass
class TagStrings:
    """Indexer strings that carry at least one tag, with their C-string extents.

    The indexer's strings are maximal runs of printable ASCII ending in NUL, so
    a C string that begins with non-printable bytes (for example a tab or a
    newline) is recorded from its first printable byte. ``cstarts[i]`` is the
    byte after the previous NUL: an address in ``[cstarts[i], starts[i])``
    begins a C string whose tail is the whole indexer string ``i``.
    """
    strings: list[img.RodataString]
    starts: list[int]
    cstarts: list[int]
    by_tag: dict[str, list[int]]
    occurrences: Counter

    def resolve(self, vaddr: int) -> tuple[int, set[str]]:
        """``(string index, tags)`` for the C string that starts at ``vaddr``; ``(-1, set())`` if none."""
        i = bisect.bisect_right(self.starts, vaddr) - 1
        if i >= 0:
            s = self.strings[i]
            rel = vaddr - s.vaddr
            if rel < len(s.text):
                return i, {m.group(1) for m in img._TAG_RE.finditer(s.text[rel:])}
        j = i + 1
        if j < len(self.starts) and self.cstarts[j] <= vaddr < self.starts[j]:
            return j, {m.group(1) for m in img._TAG_RE.finditer(self.strings[j].text)}
        return -1, set()

    def suffix_tags(self, vaddr: int) -> set[str]:
        return self.resolve(vaddr)[1]

    def string_start(self, vaddr: int) -> int:
        return self.strings[self.resolve(vaddr)[0]].vaddr


def collect_tag_strings(data: bytes, sections: dict) -> TagStrings:
    tagged = []
    by_tag: dict[str, list[int]] = defaultdict(list)
    occ: Counter = Counter()
    for s in img.scan_rodata_strings(data, sections):
        tags = [m.group(1) for m in img._TAG_RE.finditer(s.text)]
        if not tags:
            continue
        tagged.append(s)
        for t in tags:
            occ[t] += 1
        for t in sorted(set(tags)):
            by_tag[t].append(s.vaddr)
    tagged.sort(key=lambda s: s.vaddr)
    ro = sections[".rodata"]
    cstarts = []
    for s in tagged:
        off = ro.offset + (s.vaddr - ro.addr)
        nul = data.rfind(b"\x00", ro.offset, off)
        cstarts.append(ro.addr + ((nul + 1) if nul >= 0 else ro.offset) - ro.offset)
    return TagStrings(tagged, [s.vaddr for s in tagged], cstarts, dict(by_tag), occ)


# ---------------------------------------------------------------------------
# Raw candidate scanning
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Candidate:
    kind: str
    site: int            # instruction that yields the final address
    load: int            # first instruction of the pattern (LDR / MOVW / ADR)
    reg: int             # register carrying the address (-1 if n/a)
    target: int          # resolved address (inside a tag string)
    movt: int = -1       # MOVT address for MOVW/MOVT patterns


def _sx(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def _thumb_halfword_hits(text: bytes, pattern: bytes) -> Iterator[int]:
    for m in re.finditer(pattern, text, re.S):
        if m.start() % 2 == 0:
            yield m.start()


def _arm_expand_imm(imm12: int) -> int:
    rot = (imm12 >> 8) * 2
    v = imm12 & 0xFF
    return ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF if rot else v


def scan_candidates(image: Image, tags: TagStrings, boundaries: list[int]) -> list[Candidate]:
    """Raw scan of ``.text`` for every Thumb/ARM pattern that yields a tag-string address."""
    text_sec = image.sections.get(".text")
    if not text_sec:
        return []
    base = text_sec.addr
    text = image.data[text_sec.offset:text_sec.offset + text_sec.size]
    n = len(text)

    def hw(off: int) -> int:
        return text[off] | (text[off + 1] << 8)

    def region(addr: int) -> int:
        return bisect.bisect_right(boundaries, addr) - 1

    def hits(v: int) -> bool:
        return bool(tags.suffix_tags(v & 0xFFFFFFFF))

    out: list[Candidate] = []

    # ---- Thumb ----------------------------------------------------------
    add_pc: dict[int, list[int]] = defaultdict(list)   # reg -> sorted addresses
    for off in _thumb_halfword_hits(text, rb"(?=[\x78-\x7f\xf8-\xff]\x44)"):
        h = hw(off)
        rd = (h & 7) | ((h >> 4) & 8)
        if rd not in (13, 15):
            add_pc[rd].append(base + off)

    def pair_adds(reg: int, anchor: int, value: int, kind: str, load: int, movt: int = -1) -> None:
        lst = add_pc.get(reg)
        if not lst:
            return
        r = region(anchor)
        lo = boundaries[r] if r >= 0 else base
        hi = boundaries[r + 1] if 0 <= r + 1 < len(boundaries) else base + n
        i = bisect.bisect_left(lst, lo)
        while i < len(lst) and lst[i] < hi:
            b = lst[i]
            v = (value + b + 4) & 0xFFFFFFFF
            if b != anchor and hits(v):
                out.append(Candidate(kind, b, load, reg, v, movt))
            i += 1

    # LDR literal, 16-bit (T1) and 32-bit (T2)
    for off in _thumb_halfword_hits(text, rb"(?=[\x00-\xff][\x48-\x4f])"):
        h = hw(off)
        a = base + off
        rt = (h >> 8) & 7
        lit = ((a + 4) & ~3) + (h & 0xFF) * 4
        _thumb_literal(image, a, rt, lit, hits, pair_adds, out)
    for off in _thumb_halfword_hits(text, rb"(?=[\x5f\xdf]\xf8)"):
        if off + 4 > n:
            continue
        h1, h2 = hw(off), hw(off + 2)
        rt = h2 >> 12
        if rt in (13, 15):
            continue
        a = base + off
        imm = h2 & 0xFFF
        lit = ((a + 4) & ~3) + (imm if h1 & 0x80 else -imm)
        _thumb_literal(image, a, rt, lit, hits, pair_adds, out)

    # MOVW / MOVT (T3 / T1)
    movw: dict[int, list[tuple[int, int]]] = defaultdict(list)
    movt: list[tuple[int, int, int]] = []
    for off in _thumb_halfword_hits(text, rb"(?=[\x40-\x4f\xc0-\xcf][\xf2\xf6])"):
        if off + 4 > n:
            continue
        h1, h2 = hw(off), hw(off + 2)
        if h2 & 0x8000:
            continue
        rd = (h2 >> 8) & 0xF
        if rd in (13, 15):
            continue
        imm16 = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
        if (h1 & 0xFBF0) == 0xF240:
            movw[rd].append((base + off, imm16))
        elif (h1 & 0xFBF0) == 0xF2C0:
            movt.append((base + off, rd, imm16))
    _pair_movw_movt(movw, movt, region, hits, pair_adds, out, "thumb")

    # ADR T1 / ADDW / SUBW Rd, PC
    for off in _thumb_halfword_hits(text, rb"(?=[\x00-\xff][\xa0-\xa7])"):
        h = hw(off)
        a = base + off
        v = ((a + 4) & ~3) + (h & 0xFF) * 4
        if hits(v):
            out.append(Candidate("thumb_adr", a, a, (h >> 8) & 7, v))
    for off in _thumb_halfword_hits(text, rb"(?=[\x0f\xaf][\xf2\xf6])"):
        if off + 4 > n:
            continue
        h1, h2 = hw(off), hw(off + 2)
        if h2 & 0x8000 or (h1 & 0xFBFF) not in (0xF20F, 0xF2AF):
            continue
        a = base + off
        imm = (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
        v = ((a + 4) & ~3) + (-imm if (h1 & 0xFBFF) == 0xF2AF else imm)
        if hits(v):
            out.append(Candidate("thumb_adr", a, a, (h2 >> 8) & 0xF, v))

    # ---- ARM ------------------------------------------------------------
    words = [(base + off, struct.unpack_from("<I", text, off)[0])
             for off in range((-base) % 4, n - 3, 4)]
    arm_add: dict[int, list[tuple[int, int]]] = defaultdict(list)  # rt -> (addr, rd)
    for a, w in words:
        if w >> 28 == 0xF:
            continue
        if (w & 0x0FF00FF0) == 0x00800000:          # ADD Rd, Rn, Rm (no shift, S=0)
            rn, rd, rm = (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xF
            if rd in (13, 15):
                continue
            if rn == 15 and rm != 15:
                arm_add[rm].append((a, rd))
            elif rm == 15 and rn != 15:
                arm_add[rn].append((a, rd))
    for k in arm_add:
        arm_add[k].sort()

    def arm_pair_adds(reg: int, anchor: int, value: int, kind: str, load: int, mt: int = -1) -> None:
        lst = arm_add.get(reg)
        if not lst:
            return
        r = region(anchor)
        lo = boundaries[r] if r >= 0 else base
        hi = boundaries[r + 1] if 0 <= r + 1 < len(boundaries) else base + n
        i = bisect.bisect_left(lst, (lo, -1))
        while i < len(lst) and lst[i][0] < hi:
            b, _rd = lst[i]
            v = (value + b + 8) & 0xFFFFFFFF
            if b != anchor and hits(v):
                out.append(Candidate(kind, b, load, reg, v, mt))
            i += 1

    amovw: dict[int, list[tuple[int, int]]] = defaultdict(list)
    amovt: list[tuple[int, int, int]] = []
    for a, w in words:
        if w >> 28 == 0xF:
            continue
        if (w & 0x0F7F0000) == 0x051F0000:          # LDR Rt, [PC, #+/-imm12]
            rt = (w >> 12) & 0xF
            if rt in (13, 15):
                continue
            imm = w & 0xFFF
            lit = a + 8 + (imm if w & 0x00800000 else -imm)
            word = image.read_word(lit)
            if word is None:
                continue
            rv = image.relocated_value(lit)
            if rv is not None and hits(rv[1]):
                out.append(Candidate("arm_ldr_literal_reloc", a, a, rt, rv[1] & 0xFFFFFFFF))
            arm_pair_adds(rt, a, word, "arm_ldr_add_pc", a)
        elif (w & 0x0FFF0000) in (0x028F0000, 0x024F0000):  # ADD/SUB Rd, PC, #imm
            rd = (w >> 12) & 0xF
            if rd in (13, 15):
                continue
            imm = _arm_expand_imm(w & 0xFFF)
            v = (a + 8 + (imm if (w & 0x0FFF0000) == 0x028F0000 else -imm)) & 0xFFFFFFFF
            if hits(v):
                out.append(Candidate("arm_adr", a, a, rd, v))
        elif (w & 0x0FF00000) in (0x03000000, 0x03400000):  # MOVW / MOVT
            rd = (w >> 12) & 0xF
            if rd in (13, 15):
                continue
            imm16 = ((w >> 4) & 0xF000) | (w & 0xFFF)
            if (w & 0x0FF00000) == 0x03000000:
                amovw[rd].append((a, imm16))
            else:
                amovt.append((a, rd, imm16))
    _pair_movw_movt(amovw, amovt, region, hits, arm_pair_adds, out, "arm")

    uniq = sorted(set(out), key=lambda c: (c.site, c.kind, c.load, c.movt, c.reg, c.target))
    return uniq


def _thumb_literal(image, a, rt, lit, hits, pair_adds, out) -> None:
    word = image.read_word(lit)
    if word is None:
        return
    rv = image.relocated_value(lit)
    if rv is not None and hits(rv[1]):
        out.append(Candidate("thumb_ldr_literal_reloc", a, a, rt, rv[1] & 0xFFFFFFFF))
    pair_adds(rt, a, word, "thumb_ldr_add_pc", a)


def _pair_movw_movt(movw, movt, region, hits, pair_adds, out, isa: str) -> None:
    for k in movw:
        movw[k].sort()
    for mt_addr, rd, hi16 in sorted(movt):
        lst = movw.get(rd, [])
        i = bisect.bisect_left(lst, (mt_addr, -1)) - 1
        if i < 0:
            continue
        mw_addr, lo16 = lst[i]
        if mt_addr - mw_addr > MOVW_MOVT_WINDOW or region(mw_addr) != region(mt_addr):
            continue
        value = (hi16 << 16) | lo16
        if hits(value):
            out.append(Candidate(f"{isa}_movw_movt_abs", mt_addr, mw_addr, rd, value, mt_addr))
        pair_adds(rd, mt_addr, value, f"{isa}_movw_movt_add_pc", mw_addr, mt_addr)


def scan_data_refs(image: Image, tags: TagStrings) -> list[dict]:
    """Relocated pointer words (``.rel.dyn``) and unrelocated aligned words in data sections."""
    refs: dict[int, dict] = {}
    text = image.sections.get(".text")
    for r_off in sorted(image.relocs):
        rv = image.relocated_value(r_off)
        if rv is None:
            continue
        kind, value = rv
        if tags.suffix_tags(value):
            in_text = bool(text and text.addr <= r_off < text.addr + text.size)
            refs[r_off] = {"addr": f"0x{r_off:08x}", "kind": kind + ("_text" if in_text else ""),
                           "target": value}
    for name in DATA_SECTIONS:
        sec = image.sections.get(name)
        if not sec or sec.sh_type == 8:
            continue
        start = sec.addr + ((-sec.addr) % 4)
        for va in range(start, sec.addr + sec.size - 3, 4):
            if va in refs or va in image.relocs:
                continue
            w = image.read_word(va)
            if w is not None and tags.suffix_tags(w):
                refs[va] = {"addr": f"0x{va:08x}", "kind": "absolute_word", "target": w}
    return [refs[k] for k in sorted(refs)]


# ---------------------------------------------------------------------------
# Flow-following decoder and reaching definitions
# ---------------------------------------------------------------------------

@dataclass
class Insn:
    addr: int
    size: int
    insn_id: int
    mnemonic: str
    op_str: str
    cc: int
    writes: frozenset
    succs: tuple
    operands: tuple


@dataclass
class Flow:
    start: int
    end: int
    thumb: bool
    insns: dict = field(default_factory=dict)
    unresolved_tables: int = 0
    _reach: dict = field(default_factory=dict)


class FlowDecoder:
    """Recursive-descent decoder bounded to one function region."""

    def __init__(self, image: Image) -> None:
        import capstone as cs
        from capstone import arm as A
        self.A = A
        self.image = image
        self.md = {}
        for thumb in (True, False):
            md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB if thumb else cs.CS_MODE_ARM)
            md.detail = True
            self.md[thumb] = md
        self.regmap = {getattr(A, f"ARM_REG_R{i}"): i for i in range(13)}
        self.regmap.update({A.ARM_REG_SP: 13, A.ARM_REG_LR: 14, A.ARM_REG_PC: 15})
        self._cache: dict[tuple[int, int, bool], Flow] = {}

    # -- decoding -------------------------------------------------------
    def _stream(self, pos: int, end: int, thumb: bool) -> Iterator:
        md = self.md[thumb]
        A = self.A
        while pos < end:
            size = min(CHUNK, end - pos)
            chunk = self.image.read(pos, size)
            if not chunk:
                return
            insns = list(md.disasm(chunk, pos))
            if not insns:
                return
            last_end = insns[-1].address + insns[-1].size
            invalid = last_end + 4 <= pos + size
            safe = len(insns)
            if thumb:
                for idx, ins in enumerate(insns):
                    if ins.id == A.ARM_INS_IT and idx + (len(ins.mnemonic) - 1) >= len(insns):
                        if idx > 0 and not invalid:
                            safe = idx
                        break
            for ins in insns[:safe]:
                yield ins
            if safe == len(insns):
                if invalid or last_end >= end:
                    return
                pos = last_end
            else:
                pos = insns[safe].address

    def _writes(self, ins) -> frozenset:
        try:
            _r, w = ins.regs_access()
        except Exception:  # capstone could not describe it: assume everything
            return frozenset(range(16))
        return frozenset(self.regmap[x] for x in w if x in self.regmap)

    def decode(self, start: int, end: int, thumb: bool) -> Flow:
        key = (start, end, thumb)
        if key in self._cache:
            return self._cache[key]
        A = self.A
        flow = Flow(start, end, thumb)
        work = [start]
        while work:
            a = work.pop()
            if a in flow.insns or not (start <= a < end):
                continue
            last_cmp: dict[int, int] = {}
            for ins in self._stream(a, end, thumb):
                if ins.address in flow.insns:
                    break
                cc = ins.cc
                cond = cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)
                writes = self._writes(ins)
                fall = ins.address + ins.size
                succs: list[int] = []
                stop = False
                iid = ins.id
                ops = ins.operands
                if iid == A.ARM_INS_B and ops and ops[0].type == A.ARM_OP_IMM:
                    succs.append(ops[0].imm)
                    if cond:
                        succs.append(fall)
                    else:
                        stop = True
                elif iid in (A.ARM_INS_CBZ, A.ARM_INS_CBNZ):
                    succs.extend([ops[1].imm, fall])
                elif iid in (A.ARM_INS_BL, A.ARM_INS_BLX):
                    writes = writes | CALL_CLOBBER
                    succs.append(fall)
                elif iid in (A.ARM_INS_TBB, A.ARM_INS_TBH):
                    idx_reg = self.regmap.get(ops[0].mem.index) if ops else None
                    count = last_cmp.get(idx_reg) if idx_reg is not None else None
                    if count is None or ops[0].mem.base != A.ARM_REG_PC:
                        flow.unresolved_tables += 1
                    else:
                        tbase = ins.address + 4
                        step = 1 if iid == A.ARM_INS_TBB else 2
                        raw = self.image.read(tbase, count * step)
                        for k in range(len(raw) // step):
                            e = raw[k] if step == 1 else struct.unpack_from("<H", raw, 2 * k)[0]
                            succs.append(tbase + 2 * e)
                    if cond:
                        succs.append(fall)
                    else:
                        stop = True
                elif 15 in writes:
                    if cond:
                        succs.append(fall)
                    else:
                        stop = True
                else:
                    succs.append(fall)
                if iid == A.ARM_INS_CMP and not cond and len(ops) == 2 \
                        and ops[0].type == A.ARM_OP_REG and ops[1].type == A.ARM_OP_IMM:
                    r = self.regmap.get(ops[0].reg)
                    if r is not None and 0 <= ops[1].imm < TABLE_MAX_ENTRIES:
                        last_cmp[r] = ops[1].imm + 1
                else:
                    for r in writes:
                        last_cmp.pop(r, None)
                succs_in = tuple(s for s in succs if start <= s < end)
                flow.insns[ins.address] = Insn(
                    ins.address, ins.size, iid, ins.mnemonic, ins.op_str, cc,
                    frozenset(writes),
                    succs_in, tuple(self._op_tuple(o) for o in ops))
                for s in succs_in:
                    if s != fall and s not in flow.insns:
                        work.append(s)
                if stop or fall >= end:
                    break
        self._cache[key] = flow
        return flow

    def _op_tuple(self, o) -> tuple:
        A = self.A
        if o.type == A.ARM_OP_REG:
            return ("reg", self.regmap.get(o.reg, -1))
        if o.type == A.ARM_OP_IMM:
            return ("imm", o.imm)
        if o.type == A.ARM_OP_MEM:
            disp = -o.mem.disp if o.subtracted else o.mem.disp
            return ("mem", self.regmap.get(o.mem.base, -1), self.regmap.get(o.mem.index, -1), disp)
        return ("other",)

    # -- dataflow ---------------------------------------------------------
    def reaching(self, flow: Flow, reg: int) -> dict[int, frozenset]:
        """IN sets of definitions of ``reg`` (insn addresses, ``ENTRY_DEF``) per instruction."""
        if reg in flow._reach:
            return flow._reach[reg]
        A = self.A
        inn: dict[int, frozenset] = {}
        if flow.start not in flow.insns:
            flow._reach[reg] = inn
            return inn
        inn[flow.start] = frozenset({ENTRY_DEF})
        work = [flow.start]
        while work:
            a = work.pop()
            ins = flow.insns[a]
            cur = inn[a]
            if reg in ins.writes:
                cond = ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)
                out = (cur | {a}) if cond else frozenset({a})
            else:
                out = cur
            for s in ins.succs:
                if s not in flow.insns:
                    continue
                prev = inn.get(s)
                new = out if prev is None else (prev | out)
                if new != prev:
                    inn[s] = new
                    work.append(s)
        flow._reach[reg] = inn
        return inn


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

@dataclass
class Context:
    image: Image
    exidx: list[int]
    boundaries: list[int]
    export_starts: dict[int, list]   # start -> sorted [(name, size, thumb)]
    export_sorted: list[int]
    extra_starts: list[tuple[int, bool, str]] | None = None


def build_context(image: Image) -> Context:
    exidx = img.decode_exidx_functions(image.data, image.sections)
    starts: dict[int, list] = defaultdict(list)
    for sym in image.exports:
        starts[sym.value & ~1].append((sym.name, sym.size, bool(sym.value & 1)))
    for k in starts:
        starts[k].sort()
    text = image.sections[".text"]
    bset = set(exidx) | {a for a in starts if text.addr <= a < text.addr + text.size}
    return Context(image, exidx, sorted(bset), dict(starts), sorted(starts))


def _covering_export(ctx: Context, site: int) -> tuple[int, str, bool] | None:
    """Exported symbol whose ``[start, start + size)`` contains ``site`` (nearest start)."""
    i = bisect.bisect_right(ctx.export_sorted, site) - 1
    if i < 0:
        return None
    start = ctx.export_sorted[i]
    for name, size, thumb in ctx.export_starts[start]:
        if start <= site < start + size:
            return start, name, thumb
    return None


def _extra_starts(ctx: Context) -> list[tuple[int, bool, str]]:
    """Secondary function starts: direct-call targets and relocated Thumb code pointers.

    GNU ld merges adjacent ``.ARM.exidx`` entries with identical unwind data, so
    one exidx region can hold several functions; functions entered only through
    a call or a pointer are not reached by flow from the region start. Returns
    sorted ``(address, thumb, source)`` with source ``code_pointer`` (odd
    ``R_ARM_RELATIVE``/``ABS32`` value inside ``.text``) or ``bl_target`` (raw
    Thumb ``BL``/``BLX`` scan). A secondary start only counts when flow decoding from it
    reaches the site and the pattern verifies.
    """
    if ctx.extra_starts is not None:
        return ctx.extra_starts
    text_sec = ctx.image.sections[".text"]
    base = text_sec.addr
    text = ctx.image.data[text_sec.offset:text_sec.offset + text_sec.size]
    found: dict[tuple[int, bool], str] = {}
    for r_off in ctx.image.relocs:
        rv = ctx.image.relocated_value(r_off)
        if rv is not None and rv[1] & 1 and base <= rv[1] < base + len(text):
            found[(rv[1] & ~1, True)] = "code_pointer"
    for off in _thumb_halfword_hits(text, rb"(?=[\x00-\xff][\xf0-\xf7][\x00-\xff][\xc0-\xff])"):
        h1 = text[off] | (text[off + 1] << 8)
        h2 = text[off + 2] | (text[off + 3] << 8)
        is_bl = (h2 & 0xD000) == 0xD000
        is_blx = (h2 & 0xD001) == 0xC000
        if not (is_bl or is_blx):
            continue
        s = (h1 >> 10) & 1
        j1, j2 = (h2 >> 13) & 1, (h2 >> 11) & 1
        i1, i2 = (~(j1 ^ s)) & 1, (~(j2 ^ s)) & 1
        imm = _sx((s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1), 25)
        a = base + off
        tgt = ((a + 4) & ~3) + imm if is_blx else a + 4 + imm
        if base <= tgt < base + len(text):
            found.setdefault((tgt, not is_blx), "bl_target")
    ctx.extra_starts = sorted((a, th, src) for (a, th), src in found.items())
    return ctx.extra_starts


def _is_add_pc(A, st: Insn, reg: int, thumb: bool) -> bool:
    """``ADD reg, PC`` (Thumb T2) or ``ADD Rd, PC, reg`` / ``ADD Rd, reg, PC`` (ARM)."""
    if st.insn_id != A.ARM_INS_ADD:
        return False
    if thumb:
        return st.size == 2 and st.operands == (("reg", reg), ("reg", 15))
    return len(st.operands) == 3 and sorted(st.operands[1:]) == sorted([("reg", reg), ("reg", 15)])


def _check_pattern(dec: FlowDecoder, flow: Flow, c: Candidate) -> str | None:
    """Return None when the candidate is verified in ``flow``, else a rejection reason."""
    A = dec.A
    ins = flow.insns
    if c.load not in ins or c.site not in ins or (c.movt >= 0 and c.movt not in ins):
        return "not_reached"
    pc_off = 4 if flow.thumb else 8
    ld = ins[c.load]
    st = ins[c.site]
    if c.kind.endswith("_ldr_add_pc") or c.kind.endswith("_ldr_literal_reloc"):
        if ld.insn_id != A.ARM_INS_LDR or len(ld.operands) != 2 or ld.operands[0] != ("reg", c.reg):
            return "decode_mismatch"
        mem = ld.operands[1]
        if mem[0] != "mem" or mem[1] != 15 or mem[2] != -1:
            return "decode_mismatch"
        lit = (((c.load + pc_off) & ~3) if flow.thumb else (c.load + pc_off)) + mem[3]
        word = dec.image.read_word(lit)
        if word is None:
            return "decode_mismatch"
        if c.kind.endswith("_ldr_literal_reloc"):
            rv = dec.image.relocated_value(lit)
            return None if rv is not None and rv[1] == c.target else "decode_mismatch"
        if not _is_add_pc(A, st, c.reg, flow.thumb):
            return "decode_mismatch"
        if (word + c.site + pc_off) & 0xFFFFFFFF != c.target:
            return "decode_mismatch"
        if dec.reaching(flow, c.reg).get(c.site) != frozenset({c.load}):
            return "register_redefined"
        return None
    if "_movw_movt_" in c.kind:
        mw, mt = ins[c.load], ins[c.movt]
        # capstone reports Thumb MOVW with the MOV id, so match the mnemonic.
        if not mw.mnemonic.startswith("movw") or not mt.mnemonic.startswith("movt"):
            return "decode_mismatch"
        if mw.operands[0] != ("reg", c.reg) or mt.operands[0] != ("reg", c.reg):
            return "decode_mismatch"
        value = ((mt.operands[1][1] & 0xFFFF) << 16) | (mw.operands[1][1] & 0xFFFF)
        reach = dec.reaching(flow, c.reg)
        if reach.get(c.movt) != frozenset({c.load}):
            return "register_redefined"
        if c.kind.endswith("_abs"):
            return None if value == c.target else "decode_mismatch"
        if not _is_add_pc(A, st, c.reg, flow.thumb):
            return "decode_mismatch"
        if (value + c.site + pc_off) & 0xFFFFFFFF != c.target:
            return "decode_mismatch"
        if reach.get(c.site) != frozenset({c.movt}):
            return "register_redefined"
        return None
    if c.kind.endswith("_adr"):
        if st.insn_id == A.ARM_INS_ADR:
            v = ((c.site + pc_off) & ~3) + st.operands[1][1]
        elif st.insn_id in (A.ARM_INS_ADDW, A.ARM_INS_SUBW, A.ARM_INS_ADD, A.ARM_INS_SUB) \
                and len(st.operands) == 3 and st.operands[1] == ("reg", 15) and st.operands[2][0] == "imm":
            base = ((c.site + pc_off) & ~3) if flow.thumb else c.site + pc_off
            sign = -1 if st.insn_id in (A.ARM_INS_SUBW, A.ARM_INS_SUB) else 1
            v = base + sign * st.operands[2][1]
        else:
            return "decode_mismatch"
        return None if (v & 0xFFFFFFFF) == c.target else "decode_mismatch"
    return "unknown_kind"


def verify(dec: FlowDecoder, ctx: Context, c: Candidate) -> dict:
    """Verify one candidate by flow-following decoding; return a ledger site record."""
    thumb_kind = c.kind.startswith("thumb_")
    text = ctx.image.sections[".text"]
    text_end = text.addr + text.size
    rec = {
        "site": f"0x{c.site:08x}", "load": f"0x{c.load:08x}", "kind": c.kind,
        "target": f"0x{c.target:08x}",
    }
    if c.movt >= 0:
        rec["movt"] = f"0x{c.movt:08x}"
    bi = bisect.bisect_right(ctx.boundaries, c.load) - 1
    if bi < 0:
        rec.update(verified=False, reason="no_enclosing_function")
        return rec
    rstart = ctx.boundaries[bi]
    rend = ctx.boundaries[bi + 1] if bi + 1 < len(ctx.boundaries) else text_end
    if not (rstart <= c.site < rend):
        rec.update(verified=False, reason="crosses_function_boundary")
        return rec
    ei = bisect.bisect_right(ctx.exidx, c.site) - 1
    exidx_start = ctx.exidx[ei] if ei >= 0 else None
    cover = _covering_export(ctx, c.site)
    rec["exidx_start"] = f"0x{exidx_start:08x}" if exidx_start is not None else None
    rec["symbol"] = cover[1] if cover else None
    # Mode: an export starting exactly at the region start fixes it.
    region_modes = {t for _n, _s, t in ctx.export_starts.get(rstart, [])}
    starts: list[tuple[int, bool, str]] = []
    if region_modes:
        if thumb_kind in region_modes:
            starts.append((rstart, thumb_kind, "export"))
    elif thumb_kind or rstart % 4 == 0:
        starts.append((rstart, thumb_kind, "exidx"))
    reason = "mode_conflict" if not starts else "not_reached"
    tried = set()
    for attempt in range(2):
        for s, thumb, src in starts:
            if (s, thumb) in tried:
                continue
            tried.add((s, thumb))
            flow = dec.decode(s, rend, thumb)
            why = _check_pattern(dec, flow, c)
            if why is None:
                rec.update(verified=True, reason=None, function=f"0x{s:08x}",
                           function_source=src, mode="thumb" if thumb else "arm")
                return rec
            if why != "not_reached" or reason == "mode_conflict":
                reason = why
        if attempt == 0:
            # Fallback: secondary starts between the region start and the load,
            # nearest first.
            ex = _extra_starts(ctx)
            lo = bisect.bisect_right(ex, (rstart, True, "~"))
            hi = bisect.bisect_right(ex, (c.load, True, "~"))
            extra = [t for t in reversed(ex[lo:hi]) if t[1] == thumb_kind][:EXTRA_STARTS_TRIED]
            starts = [(t, th, src) for t, th, src in extra if th or t % 4 == 0]
            if region_modes and thumb_kind not in region_modes:
                starts = []
    rec.update(verified=False, reason=reason)
    return rec


# ---------------------------------------------------------------------------
# Map shards
# ---------------------------------------------------------------------------

def _compact_site(rec: dict) -> dict:
    """Ledger form of a site record: addresses, kind, function start, symbol if any."""
    out = {"site": rec["site"], "kind": rec["kind"], "target": rec["target"]}
    if rec["load"] != rec["site"]:
        out["load"] = rec["load"]
    if "movt" in rec:
        out["movt"] = rec["movt"]
    if rec.get("verified"):
        out["function"] = rec["function"]
        out["function_source"] = rec["function_source"]
        if rec.get("exidx_start") != rec["function"]:
            out["exidx_start"] = rec.get("exidx_start")
    else:
        out["reason"] = rec["reason"]
        if rec.get("exidx_start"):
            out["exidx_start"] = rec["exidx_start"]
    if rec.get("symbol"):
        out["symbol"] = rec["symbol"]
    return out


def _symbol_exidx_relation(ctx: Context, rec: dict, site: int) -> str:
    """Cross-check of the covering exported symbol against the exidx entry start."""
    cover = _covering_export(ctx, site)
    if cover is None:
        return "no_symbol"
    ex = rec.get("exidx_start")
    if ex is None:
        return "symbol_without_exidx"
    ex = int(ex, 16)
    if cover[0] == ex:
        return "symbol_start_equals_exidx"
    return "symbol_start_after_exidx" if cover[0] > ex else "symbol_start_before_exidx"


def load_map(map_dir: Path) -> tuple[dict, list[tuple[Path, dict]]]:
    denom = json.loads((map_dir / "denominators.json").read_text(encoding="utf-8"))
    shards = []
    for p in sorted((map_dir / "shards").glob("*.json")):
        shards.append((p, json.loads(p.read_text(encoding="utf-8"))))
    return denom, shards


def _baseline_state(item: dict, evidence: str | None) -> str:
    """State before this tool's own update: a LOCATED item carrying exactly
    ``[evidence]`` was raised by an earlier run with the same id, so it is
    treated as UNMAPPED again and re-runs reproduce the same ledger."""
    if evidence and item.get("state") == "LOCATED" and item.get("evidence") == [evidence]:
        return "UNMAPPED"
    return item["state"]


def run(image_path: Path, map_dir: Path, evidence: str | None = None) -> dict:
    data = image_path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    denom, shards = load_map(map_dir)
    if denom.get("image_sha256") != sha:
        raise XrefError(f"image sha256 {sha} != denominators {denom.get('image_sha256')}")
    image = Image(data)
    tags = collect_tag_strings(data, image.sections)

    items: dict[str, tuple[str, dict]] = {}
    for _p, sh in shards:
        for it in sh.get("tags", []):
            if it["tag"] in items:
                raise XrefError(f"duplicate tag item {it['tag']!r}")
            items[it["tag"]] = (sh["domain"], it)
    if set(items) != set(tags.occurrences):
        raise XrefError("tag set differs from the indexer rule applied to this image")
    for t, (_d, it) in items.items():
        if int(it["occurrences"]) != tags.occurrences[t]:
            raise XrefError(f"tag {t!r}: occurrences {it['occurrences']} != {tags.occurrences[t]}")

    ctx = build_context(image)
    dec = FlowDecoder(image)
    cands = scan_candidates(image, tags, ctx.boundaries)
    data_refs = scan_data_refs(image, tags)

    code_by_tag: dict[str, list[dict]] = defaultdict(list)
    unverified_by_tag: dict[str, list[dict]] = defaultdict(list)
    rej_counts_by_tag: dict[str, Counter] = defaultdict(Counter)
    kind_counts: Counter = Counter()
    reject_counts: Counter = Counter()
    fsrc_counts: Counter = Counter()
    cross: Counter = Counter()
    for c in cands:
        rec = verify(dec, ctx, c)
        tag_set = sorted(tags.suffix_tags(c.target))
        if rec["verified"]:
            kind_counts[c.kind] += 1
            fsrc_counts[rec["function_source"]] += 1
            cross[_symbol_exidx_relation(ctx, rec, c.site)] += 1
            out = _compact_site(rec)
            for t in tag_set:
                code_by_tag[t].append(out)
        else:
            reject_counts[rec["reason"]] += 1
            for t in tag_set:
                rej_counts_by_tag[t][rec["reason"]] += 1
                if rec["reason"] not in ("register_redefined", "decode_mismatch"):
                    unverified_by_tag[t].append(_compact_site(rec))
    data_by_tag: dict[str, list[dict]] = defaultdict(list)
    text_literals_by_tag: Counter = Counter()
    data_kind_counts: Counter = Counter()
    for d in data_refs:
        data_kind_counts[d["kind"]] += 1
        for t in sorted(tags.suffix_tags(d["target"])):
            if d["kind"].endswith("_text"):
                text_literals_by_tag[t] += 1
            else:
                data_by_tag[t].append({"addr": d["addr"], "kind": d["kind"],
                                       "target": f"0x{d['target']:08x}"})

    records = []
    counts = Counter()
    for t in sorted(items):
        dom, it = items[t]
        prior = _baseline_state(it, evidence)
        code = sorted(code_by_tag.get(t, []), key=lambda r: (r["site"], r["kind"], r.get("load", "")))
        datar = data_by_tag.get(t, [])
        unver = sorted(unverified_by_tag.get(t, []), key=lambda r: (r["site"], r["kind"], r.get("load", "")))
        if code:
            reason = None
        elif unver:
            reason = "code_reference_unverified"
        elif any(d["kind"] != "absolute_word" for d in datar) or text_literals_by_tag.get(t):
            reason = "data_reference_only"
        elif datar:
            reason = "absolute_word_only"
        elif tags.by_tag.get(t):
            reason = "string_without_reference"
        else:
            reason = "no_string"
        new_state = "LOCATED" if (prior == "UNMAPPED" and code) else prior
        counts["examined"] += 1
        counts[f"prior_{prior}"] += 1
        if prior == "UNMAPPED":
            counts["newly_located" if code else f"unmapped_{reason}"] += 1
        else:
            counts["prior_mapped_with_code_ref" if code else "prior_mapped_without_code_ref"] += 1
        rec = {
            "record": "tag", "tag": t, "domain": dom, "prior_state": prior, "state": new_state,
            "reason": reason, "occurrences": tags.occurrences[t],
            "strings": [f"0x{v:08x}" for v in tags.by_tag.get(t, [])],
            "code_ref_count": len(code),
            "data_refs": datar,
            "text_literal_words": text_literals_by_tag.get(t, 0),
            "rejected_counts": dict(sorted(rej_counts_by_tag.get(t, Counter()).items())),
        }
        if prior == "UNMAPPED":
            # Items this run may change carry every verified site; items already
            # above UNMAPPED are left untouched and carry only the count.
            rec["code_refs"] = [[r.get(k) if k != "load" else r.get("load", r["site"])
                                 for k in CODE_REF_COLUMNS] for r in code]
        if not code:
            rec["unverified_sites"] = unver
        records.append(rec)
    header = {
        "record": "header", "schema": SCHEMA, "image": image_path.name, "image_sha256": sha,
        "image_bytes": len(data), "rule": LOCATED_RULE,
        "tag_regex": img._TAG_RE.pattern,
        "code_ref_columns": list(CODE_REF_COLUMNS),
        "functions": {"exidx_starts": len(ctx.exidx), "export_starts": len(ctx.export_starts),
                      "region_boundaries": len(ctx.boundaries)},
        "candidates": len(cands),
        "candidates_by_kind": dict(sorted(Counter(c.kind for c in cands).items())),
        "verified_by_kind": dict(sorted(kind_counts.items())),
        "verified_by_function_source": dict(sorted(fsrc_counts.items())),
        "verified_symbol_vs_exidx": dict(sorted(cross.items())),
        "rejected_by_reason": dict(sorted(reject_counts.items())),
        "data_refs_by_kind": dict(sorted(data_kind_counts.items())),
        "counts": dict(sorted(counts.items())),
    }
    return {"header": header, "records": records, "shards": shards, "map_dir": map_dir}


def write_ledger(result: dict, path: Path) -> None:
    lines = [json.dumps(result["header"], sort_keys=True, separators=(",", ":"))]
    lines += [json.dumps(r, sort_keys=True, separators=(",", ":")) for r in result["records"]]
    path.write_text("\n".join(lines) + "\n", encoding="ascii")


def update_shards(result: dict, evidence: str) -> int:
    located = {r["tag"] for r in result["records"]
               if r["prior_state"] == "UNMAPPED" and r["state"] == "LOCATED"}
    changed = 0
    for p, sh in result["shards"]:
        dirty = False
        for it in sh.get("tags", []):
            if it["tag"] in located and it["state"] == "UNMAPPED":
                it["state"] = "LOCATED"
                it["evidence"] = [evidence]
                changed += 1
                dirty = True
        if dirty:
            p.write_text(json.dumps(sh, indent=2) + "\n", encoding="utf-8")
    return changed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cross-reference [TAG] strings to code in an ELF32 ARM library.")
    ap.add_argument("--image", required=True, help="ELF32 ARM shared library (read-only input)")
    ap.add_argument("--map-dir", required=True, help="map directory with denominators.json and shards/")
    ap.add_argument("--ledger", required=True, help="output JSONL ledger path")
    ap.add_argument("--update-shards", action="store_true",
                    help="raise UNMAPPED tags with a verified code reference to LOCATED")
    ap.add_argument("--evidence", default=None,
                    help="evidence id written on raised items; items already LOCATED with exactly "
                         "this id are treated as UNMAPPED so re-runs reproduce the ledger")
    args = ap.parse_args(argv)
    if args.update_shards and not args.evidence:
        ap.error("--update-shards needs --evidence")
    result = run(Path(args.image), Path(args.map_dir), args.evidence)
    write_ledger(result, Path(args.ledger))
    h = result["header"]
    print(json.dumps({"counts": h["counts"], "candidates": h["candidates"],
                      "verified_by_kind": h["verified_by_kind"],
                      "rejected_by_reason": h["rejected_by_reason"]}, sort_keys=True))
    if args.update_shards:
        n = update_shards(result, args.evidence)
        print(f"shard items raised to LOCATED: {n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
