#!/usr/bin/env python3
"""Static primitives for a flat AArch64 ``ORIL`` BIONZ XR image (``av-cam.bin``).

BIONZ XR ``av-cam.bin`` images (e.g. ``ILCE-6700``, ``ILCE-7M4``, ``ILME-FX30``)
are 64-bit AArch64 flat images mapped at ``0xffffffc001000000`` with ``ORIL``
magic at offset ``+0x08`` and code entry at offset ``+0xa8``.

This module extracts the same Phase 0 facts as :mod:`tools.research.avcam_image`:
measured regions, candidate functions, ``BL`` call edges, NUL-terminated
printable strings and ``[TAG]`` tokens, ``ADRP``+``ADD``/``LDR`` string
cross-references, 64-bit string pointers, and MMIO literal/page references.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import struct

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from capstone.arm64 import (
    ARM64_GRP_CALL,
    ARM64_INS_ADD,
    ARM64_INS_ADR,
    ARM64_INS_ADRP,
    ARM64_INS_LDR,
    ARM64_INS_MOVK,
    ARM64_INS_MOVZ,
    ARM64_INS_RET,
    ARM64_INS_STP,
    ARM64_INS_SUB,
    ARM64_OP_IMM,
    ARM64_OP_MEM,
    ARM64_OP_REG,
    ARM64_REG_SP,
    ARM64_REG_X29,
    ARM64_REG_X30,
)

ARM64_ORIL_BASE = 0xFFFFFFC001000000
ARM64_ORIL_MAGIC = b"ORIL"
ARM64_ORIL_MAGIC_OFFSET = 8
ARM64_ENTRY_OFFSET = 0xA8
BLOCK_SIZE = 0x10000
MIN_STRING = 6
ZERO_BLOCK_FRACTION = 0.995
ASCII_BLOCK_FRACTION = 0.85
TAG_RE = re.compile(r"\[([A-Za-z][A-Za-z0-9_.\-/]{0,40})\]")


def is_arm64_oril(data: bytes) -> bool:
    """Return True if ``data`` carries the BIONZ XR AArch64 ``ORIL`` header."""
    return len(data) >= 0xB0 and data[ARM64_ORIL_MAGIC_OFFSET : ARM64_ORIL_MAGIC_OFFSET + 4] == ARM64_ORIL_MAGIC


@dataclass(frozen=True)
class Arm64Header:
    base: int
    version: int
    entry_va: int
    vectors: tuple[int, ...]
    header_end: int
    stub_end: int


@dataclass(frozen=True)
class Arm64Region:
    kind: str
    start: int
    end: int
    base: int = ARM64_ORIL_BASE

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def start_va(self) -> int:
        return self.base + self.start

    @property
    def end_va(self) -> int:
        return self.base + self.end


@dataclass(frozen=True)
class Arm64Function:
    va: int
    size: int
    region_kind: str
    origins: tuple[str, ...]


@dataclass(frozen=True)
class Arm64CallEdge:
    site_va: int
    caller_va: int
    callee_va: int
    kind: str


@dataclass(frozen=True)
class Arm64StringRec:
    va: int
    text: str
    tags: tuple[str, ...]

    @property
    def end_va(self) -> int:
        return self.va + len(self.text) + 1


@dataclass(frozen=True)
class Arm64StringRef:
    function_va: int
    string_va: int
    via: str
    site_va: int


@dataclass(frozen=True)
class Arm64MmioRef:
    function_va: int
    address: int
    page: int


@dataclass
class Arm64ImageIndex:
    path: Path
    sha256: str
    size: int
    header: Arm64Header
    regions: tuple[Arm64Region, ...]
    functions: tuple[Arm64Function, ...]
    calls: tuple[Arm64CallEdge, ...]
    strings: tuple[Arm64StringRec, ...]
    xrefs: tuple[Arm64StringRef, ...]
    string_pointers: tuple[tuple[int, int], ...]
    mmio: tuple[Arm64MmioRef, ...]
    stats: dict[str, int] = field(default_factory=dict)


def parse_arm64_header(data: bytes, base: int = ARM64_ORIL_BASE) -> Arm64Header:
    if not is_arm64_oril(data):
        raise ValueError("not an AArch64 ORIL image")
    version = struct.unpack_from("<I", data, 12)[0]
    entry_va = base + ARM64_ENTRY_OFFSET
    return Arm64Header(
        base=base,
        version=version,
        entry_va=entry_va,
        vectors=(entry_va,),
        header_end=ARM64_ENTRY_OFFSET,
        stub_end=ARM64_ENTRY_OFFSET,
    )


def classify_arm64_regions(data: bytes, base: int = ARM64_ORIL_BASE) -> tuple[Arm64Region, ...]:
    block_size = BLOCK_SIZE if len(data) >= BLOCK_SIZE else len(data)
    kinds: list[str] = []
    for start in range(0, len(data), block_size):
        block = data[start : start + block_size]
        n = len(block)
        zeros = block.count(0) / n
        # Count AArch64 BL (0x94xxxxxx..0x97xxxxxx) and RET (0xd65f03c0) instructions
        bl_hits = 0
        ret_hits = 0
        for pos in range(0, n - 3, 4):
            word = struct.unpack_from("<I", block, pos)[0]
            if (word & 0xFC000000) == 0x94000000:
                bl_hits += 1
            elif word == 0xD65F03C0:
                ret_hits += 1
        if bl_hits >= 16 or (n < BLOCK_SIZE and (bl_hits >= 1 or ret_hits >= 1)):
            kinds.append("code")
        elif zeros >= ZERO_BLOCK_FRACTION:
            kinds.append("bss")
        else:
            ascii_ = sum(1 for b in block if 0x20 <= b < 0x7F or b in (0, 9, 10, 13)) / n
            kinds.append("rodata" if ascii_ >= ASCII_BLOCK_FRACTION else "data")

    regions: list[Arm64Region] = []
    for idx, kind in enumerate(kinds):
        start = idx * block_size
        end = min(start + block_size, len(data))
        if regions and regions[-1].kind == kind and regions[-1].end == start:
            regions[-1] = Arm64Region(kind, regions[-1].start, end, base)
        else:
            regions.append(Arm64Region(kind, start, end, base))
    return tuple(regions)


def _extract_strings(data: bytes, regions: tuple[Arm64Region, ...], base: int) -> tuple[Arm64StringRec, ...]:
    records: list[Arm64StringRec] = []
    for region in regions:
        if region.kind in ("code", "bss"):
            continue
        chunk = data[region.start : region.end]
        pos = 0
        while True:
            end = chunk.find(b"\x00", pos)
            if end < 0:
                break
            run = chunk[pos:end]
            if len(run) >= MIN_STRING and all(0x20 <= b < 0x7F for b in run):
                text = run.decode("ascii")
                tags = tuple(m.group(1) for m in TAG_RE.finditer(text))
                records.append(Arm64StringRec(base + region.start + pos, text, tags))
            pos = end + 1
    return tuple(records)


def _is_prologue(ins) -> bool:
    if ins.id == ARM64_INS_STP and len(ins.operands) >= 3:
        op0, op1, op2 = ins.operands[0], ins.operands[1], ins.operands[2]
        if (
            op0.type == ARM64_OP_REG
            and op1.type == ARM64_OP_REG
            and op0.reg == ARM64_REG_X29
            and op1.reg == ARM64_REG_X30
            and op2.type == ARM64_OP_MEM
            and op2.mem.base == ARM64_REG_SP
        ):
            return True
    return False


def scan_arm64_image(
    data: bytes,
    path: Path = Path("av-cam.bin"),
    base: int = ARM64_ORIL_BASE,
) -> Arm64ImageIndex:
    """Scan a flat AArch64 ``ORIL`` image."""
    header = parse_arm64_header(data, base=base)
    regions = classify_arm64_regions(data, base=base)
    strings = _extract_strings(data, regions, base=base)
    string_starts = [rec.va for rec in strings]
    code_regions = tuple(r for r in regions if r.kind == "code")

    def in_code(va_addr: int) -> bool:
        return any(r.start_va <= va_addr < r.end_va for r in code_regions)

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    md.skipdata = True

    starts: dict[int, set[str]] = {}
    if in_code(header.entry_va):
        starts.setdefault(header.entry_va, set()).add("header-vector")

    raw_calls: list[tuple[int, int, str]] = []
    # Also scan for leaf functions ending in RET if small block
    pending_leaf_start: int | None = None
    for region in code_regions:
        begin = max(region.start, header.entry_va - base)
        if begin >= region.end:
            continue
        ins_list = list(md.disasm(data[begin : region.end], base + begin))
        for idx, ins in enumerate(ins_list):
            if ins.id == 0:
                pending_leaf_start = None
                continue
            if pending_leaf_start is None:
                pending_leaf_start = ins.address
            if _is_prologue(ins):
                starts.setdefault(ins.address, set()).add("prologue")
            if ARM64_GRP_CALL in ins.groups:
                for op in ins.operands:
                    target = op.imm & 0xFFFFFFFFFFFFFFFF
                    if op.type == ARM64_OP_IMM and in_code(target):
                        raw_calls.append((ins.address, target, "bl"))
                        starts.setdefault(target, set()).add("call-target")
            if ins.id == ARM64_INS_RET:
                if pending_leaf_start is not None and pending_leaf_start not in starts:
                    # Only record small leaf candidates if no prologue already covers them
                    if ins.address - pending_leaf_start <= 0x100:
                        starts.setdefault(pending_leaf_start, set()).add("ret-leaf")
                pending_leaf_start = None

    ordered = sorted((va_addr, tuple(sorted(origins))) for va_addr, origins in starts.items() if in_code(va_addr))
    functions: list[Arm64Function] = []
    for i, (fva, origins) in enumerate(ordered):
        reg = next(r for r in code_regions if r.start_va <= fva < r.end_va)
        next_va = ordered[i + 1][0] if i + 1 < len(ordered) and ordered[i + 1][0] < reg.end_va else reg.end_va
        functions.append(Arm64Function(fva, next_va - fva, "code", origins))

    func_starts = [f.va for f in functions]

    def owner(site_va: int) -> int | None:
        idx = bisect.bisect_right(func_starts, site_va) - 1
        if idx < 0:
            return None
        f = functions[idx]
        return f.va if f.va <= site_va < f.va + f.size else None

    calls = [
        Arm64CallEdge(site, c_va, target, kind)
        for site, target, kind in raw_calls
        if (c_va := owner(site)) is not None
    ]

    # Track ADRP/ADR/MOVZ+MOVK per function for string xrefs and MMIO pages
    xrefs: dict[tuple[int, int], Arm64StringRef] = {}
    mmio: set[tuple[int, int, int]] = set()
    for f in functions:
        off = f.va - base
        if off < 0 or off + f.size > len(data):
            continue
        regs: dict[int, int] = {}
        for ins in md.disasm(data[off : off + min(f.size, 0x2000)], f.va):
            if ins.id == 0:
                regs.clear()
                continue
            ops = ins.operands
            if ins.id in (ARM64_INS_ADRP, ARM64_INS_ADR) and len(ops) >= 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
                val = ops[1].imm & 0xFFFFFFFFFFFFFFFF
                regs[ops[0].reg] = val
                if 0xF0000000 <= val <= 0xFCFFFFFF:
                    mmio.add((f.va, val, val & ~0xFFF))
            elif ins.id == ARM64_INS_ADD and len(ops) >= 3 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_REG and ops[2].type == ARM64_OP_IMM:
                if ops[1].reg in regs:
                    val = regs[ops[1].reg] + ops[2].imm
                    regs[ops[0].reg] = val
                    s_idx = bisect.bisect_right(string_starts, val) - 1
                    if s_idx >= 0 and strings[s_idx].va == val:
                        xrefs.setdefault((f.va, val), Arm64StringRef(f.va, val, "adrp-add", ins.address))
                    if 0xF0000000 <= val <= 0xFCFFFFFF:
                        mmio.add((f.va, val, val & ~0xFFF))
            elif ins.id == ARM64_INS_MOVZ and len(ops) >= 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
                regs[ops[0].reg] = ops[1].imm << (ops[1].shift.value if ops[1].shift.type else 0)
            elif ins.id == ARM64_INS_MOVK and len(ops) >= 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
                if ops[0].reg in regs:
                    sh = ops[1].shift.value if ops[1].shift.type else 0
                    val = (regs[ops[0].reg] & ~(0xFFFF << sh)) | (ops[1].imm << sh)
                    regs[ops[0].reg] = val
                    if 0xF0000000 <= val <= 0xFCFFFFFF:
                        mmio.add((f.va, val, val & ~0xFFF))

    # 64-bit string pointer scan in rodata/data
    string_set = set(string_starts)
    pointers: list[tuple[int, int]] = []
    for region in regions:
        if region.kind in ("code", "bss"):
            continue
        for pos in range(region.start, region.end - 7, 8):
            val = struct.unpack_from("<Q", data, pos)[0]
            if val in string_set:
                pointers.append((val, base + pos))

    mmio_recs = tuple(sorted(Arm64MmioRef(f, a, p) for f, a, p in mmio))
    idx = Arm64ImageIndex(
        path=path,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        header=header,
        regions=regions,
        functions=tuple(functions),
        calls=tuple(calls),
        strings=strings,
        xrefs=tuple(sorted(xrefs.values(), key=lambda r: (r.function_va, r.string_va))),
        string_pointers=tuple(pointers),
        mmio=mmio_recs,
    )
    idx.stats = {
        "functions": len(functions),
        "calls": len(calls),
        "strings": len(strings),
        "tags": len({t for s in strings for t in s.tags}),
        "string_refs": len(xrefs),
        "mmio_pages": len({m.page for m in mmio_recs}),
    }
    return idx
