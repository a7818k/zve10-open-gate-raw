#!/usr/bin/env python3
"""Static primitives for a flat ``ORIL`` v4 BIONZ X image (``av-cam.bin``).

``av-cam.bin`` is not an ELF: it is a flat image that the loader maps at
``0x635c6000`` (every body observed so far uses that base), with a small header
(entry branch, ``ORIL`` magic, format version, vector words), Thumb-2 code,
string/tables rodata, a zero-filled ``.bss`` extent and initialised RW data.
This module turns those bytes into the facts an index can be built from:

* the header and its vector words, including the ARM-mode boot stub that
  follows the vectors (the ninth entry the first plan counted is code, not a
  pointer -- see :func:`parse_header`);
* measured regions (code / rodata / data / bss), block-classified rather than
  copied from a table that may be wrong for the next body;
* candidate function starts, from Thumb prologues, ``BL``/``BLX`` targets,
  header vectors and command-table handlers, with their origins recorded so a
  reader can tell a prologue-derived start from a call-target-only one;
* call edges, literal-pool loads, string references and MMIO literals.

Everything here is static. A start is a *candidate*: a value in a literal pool
that points into the image can produce a false start, and Thumb data tables
inside a code block decode as instructions. The caller must keep that
distinction; nothing in this module claims a function behaves a certain way.

Usage (see :mod:`tools.research.avcam_indexer` for the SQLite writer)::

    python -m tools.research.avcam_image <av-cam.bin> --report
"""
from __future__ import annotations

import bisect
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
import re
import struct

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from capstone.arm import (
    ARM_CC_AL,
    ARM_CC_INVALID,
    ARM_GRP_CALL,
    ARM_GRP_JUMP,
    ARM_INS_LDR,
    ARM_OP_IMM,
    ARM_OP_MEM,
    ARM_OP_REG,
    ARM_REG_PC,
    ARM_REG_R0,
    ARM_REG_R1,
    ARM_REG_R2,
    ARM_REG_R3,
    ARM_REG_SP,
)

#: Mapping base used by every CXD90045 body observed so far (E0521, E0644, av_command_table).
ORIL_BASE = 0x635C6000
CXD90014_BASE = 0x43541000
ORIL_MAGIC = b"ORIL"
#: Supported 32-bit ORIL container versions (v3/v4).
ORIL_VERSION = 4
SUPPORTED_ORIL_VERSIONS = (3, 4)


def detect_oril_base(data: bytes) -> int:
    """Infer the load base VA of a 32-bit ORIL image from its header vectors."""
    if len(data) >= 0x10 and data[4:8] == ORIL_MAGIC:
        vec0 = struct.unpack_from("<I", data, 0x0C)[0]
        if ORIL_BASE <= vec0 < ORIL_BASE + len(data):
            return ORIL_BASE
        if CXD90014_BASE <= vec0 < CXD90014_BASE + len(data):
            return CXD90014_BASE
        if (vec0 & 0xFFF) < 0x400 and vec0 >= 0x10000000:
            return vec0 & ~0xFFF
    return ORIL_BASE
#: Header words are read from ``0x0c`` up to this bound; a valid image has far fewer.
MAX_VECTOR_WORDS = 64

#: A 64 KiB block is a code block when it contains at least this many in-image
#: ``BL``/``BLX`` targets *and* this fraction of them lands on a prologue-shaped
#: halfword. Both numbers were measured on ILCE-6400 ``av-cam.bin``
#: (90d515cf...) and separate its code from its pointer/table data with a wide
#: margin: code blocks scored 0.07-0.66, data blocks at most 0.02.
BLOCK_SIZE = 0x10000
CODE_MIN_CALLS = 64
CODE_MIN_CALL_RATIO = 0.05
ZERO_BLOCK_FRACTION = 0.995
ASCII_BLOCK_FRACTION = 0.85

#: A run of printable bytes shorter than this is not indexed as a string.
MIN_STRING = 6
#: A ``[TAG]`` token inside a string. Both subsystems (upper case, ``[ADF]``)
#: and class names (``[AdfCmdInputCtrl]``) match; the first token is the
#: string's tag, all tokens are indexed.
TAG_RE = re.compile(r"\[([A-Za-z][A-Za-z0-9_.\-/]{0,40})\]")
_PRINTABLE = bytes(range(0x20, 0x7F))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def va(offset: int, base: int = ORIL_BASE) -> int:
    return base + offset


def offset(address: int, base: int = ORIL_BASE) -> int:
    return address - base


@dataclass(frozen=True)
class OrilHeader:
    """The container header, measured rather than assumed."""

    base: int
    version: int
    entry_va: int
    vectors: tuple[int, ...]
    header_end: int
    """File offset of the first byte after the vector words."""
    stub_end: int
    """File offset after the ARM-mode boot stub that follows the vectors."""
    stub_insns: tuple[tuple[int, str], ...]
    """``(va, 'mnemonic op_str')`` for the ARM stub words, for the record."""

    @property
    def vector_table_va(self) -> int:
        return self.base + 0x0C


def parse_header(data: bytes, base: int | None = None) -> OrilHeader:
    """Read the ``ORIL`` header, refusing anything that does not fit the shape.

    The vector table is the run of words from ``+0x0c`` that point inside the
    image. Scanning stops at the first word that does not, which is where the
    ARM boot stub starts; the stub's extent is then measured up to and
    including its first register ``BX`` (the interworking return that enters
    Thumb code). On ILCE-6400 ``av-cam.bin`` (90d515cf...) that gives nine
    vectors at ``+0x0c..+0x2c``, ``header_end = 0x30``, and a 20-byte ARM stub
    ``ldr r0,[pc,#0x8a0]; mov r1,#0xff; strb r1,[r0,#0x21]; ldr r0,[pc,#0x898];
    bx r0`` from ``+0x30`` to ``+0x44``. The measured header is shorter than the
    180-byte extent the first plan quoted; the difference is Thumb prologue code,
    not header data.
    """
    if len(data) < 0x40:
        raise ValueError("image is shorter than an ORIL header")
    if data[4:8] != ORIL_MAGIC:
        raise ValueError(f"not an ORIL image: magic at +4 is {data[4:8]!r}")
    version = struct.unpack_from("<I", data, 8)[0]
    if version not in SUPPORTED_ORIL_VERSIONS:
        raise ValueError(f"unsupported ORIL version {version}")
    if base is None:
        base = detect_oril_base(data)
    branch = struct.unpack_from("<I", data, 0)[0]
    displacement = branch & 0x00FFFFFF
    if displacement & 0x00800000:
        displacement -= 1 << 24
    entry_va = (base + 8 + (displacement << 2)) & 0xFFFFFFFF
    end = base + len(data)
    vectors: list[int] = []
    pos = 0x0C
    while pos + 4 <= 0x0C + MAX_VECTOR_WORDS * 4:
        word = struct.unpack_from("<I", data, pos)[0]
        if not (base <= word < end):
            break
        vectors.append(word)
        pos += 4
    header_end = pos
    stub_end, stub_insns = _scan_arm_stub(data, header_end, base)
    return OrilHeader(base, version, entry_va, tuple(vectors), header_end, stub_end,
                      stub_insns)


def _scan_arm_stub(data: bytes, start: int, base: int) -> tuple[int, tuple[tuple[int, str], ...]]:
    """Measure the ARM stub: words up to the first register ``BX`` (or 0x100 bytes)."""
    from capstone import CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    insns: list[tuple[int, str]] = []
    pos = start
    limit = min(len(data), start + 0x100)
    while pos + 4 <= limit:
        word = struct.unpack_from("<I", data, pos)[0]
        if (word & 0x0FFFFFF0) == 0x012FFF10:  # bx <reg>
            insns.append((base + pos, "bx"))
            return pos + 4, tuple(insns)
        if (word & 0x0FFF0000) in (0xE92D0000, 0xE8BD0000):
            break
        decoded = next(iter(md.disasm(data[pos:pos + 4], base + pos)), None)
        if decoded is None:
            break
        insns.append((base + pos, f"{decoded.mnemonic} {decoded.op_str}".strip()))
        pos += 4
    return start, tuple(insns)


@dataclass(frozen=True)
class Region:
    kind: str
    start: int
    end: int
    base: int = ORIL_BASE

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def start_va(self) -> int:
        return va(self.start, self.base)

    @property
    def end_va(self) -> int:
        return va(self.end, self.base)


def _block_stats(data: bytes, start_off: int, size: int) -> tuple[int, float, float, float]:
    """Return ``(in_image_calls, prologue_hits/calls, zero_fraction, ascii_fraction)``.

    Only 32-bit Thumb ``BL`` pairs at even offsets are counted. A random 32-bit
    word in a pointer table almost never satisfies both the ``BL`` prefix and an
    in-image target, which is why this counter separates code from data even
    though both contain many ``0xF0`` bytes. A call counts as a *hit* when the
    image byte at its target is a ``PUSH``/``PUSH.W`` with ``lr`` saved.
    """
    block = data[start_off:start_off + size]
    calls = 0
    hits = 0
    n = len(block)
    limit = len(data)
    for pos in range(0, n - 4, 2):
        if block[pos + 1] & 0xF8 != 0xF0:
            continue
        second = block[pos + 2] | (block[pos + 3] << 8)
        if (second & 0xD000) != 0xD000:
            continue
        first = block[pos] | (block[pos + 1] << 8)
        sign = (first >> 10) & 1
        imm10 = first & 0x03FF
        j1 = (second >> 13) & 1
        j2 = (second >> 11) & 1
        i1 = 1 - (j1 ^ sign)
        i2 = 1 - (j2 ^ sign)
        displacement = ((sign << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12)
                        | ((second & 0x07FF) << 1))
        if sign:
            displacement -= 1 << 25
        t = start_off + pos + 4 + displacement
        if t < 0 or t + 4 > limit:
            continue
        calls += 1
        hw = data[t] | (data[t + 1] << 8)
        if (hw & 0xFF00) == 0xB500 or hw == 0xE92D:
            hits += 1
    zeros = block.count(0) / n if n else 0.0
    ascii_ = sum(block.count(b) for b in _PRINTABLE) / n if n else 0.0
    return calls, (hits / calls if calls else 0.0), zeros, ascii_


def classify_regions(data: bytes, block_size: int = BLOCK_SIZE, base: int = ORIL_BASE) -> tuple[Region, ...]:
    """Classify 64 KiB blocks and merge them into regions.

    Thresholds are module constants with the measurement that set them in their
    docstring. The four kinds answer "what can a scanner read here", not "what
    does the vendor call this section": the section names in the first plan
    (``.text``, ``.rodata``, ``.bss``, ``LIRO`` ``.data``) are kept only as
    labels for the regions whose content matches.
    """
    kinds: list[str] = []
    for start in range(0, len(data), block_size):
        calls, ratio, zeros, ascii_ = _block_stats(data, start, min(block_size, len(data) - start))
        if zeros >= ZERO_BLOCK_FRACTION:
            kinds.append("bss")
        elif ascii_ >= ASCII_BLOCK_FRACTION:
            kinds.append("rodata")
        elif calls >= CODE_MIN_CALLS and ratio >= CODE_MIN_CALL_RATIO:
            kinds.append("code")
        else:
            kinds.append("data")
    regions: list[Region] = []
    for index, kind in enumerate(kinds):
        start = index * block_size
        end = min(start + block_size, len(data))
        if regions and regions[-1].kind == kind and regions[-1].end == start:
            regions[-1] = Region(kind, regions[-1].start, end, base)
        else:
            regions.append(Region(kind, start, end, base))
    return tuple(regions)


@dataclass(frozen=True)
class CallEdge:
    site_va: int
    caller_va: int
    callee_va: int
    kind: str  # "bl" | "blx"


@dataclass(frozen=True)
class Literal:
    function_va: int
    value: int


@dataclass(frozen=True)
class StringRec:
    va: int
    text: str
    tags: tuple[str, ...]

    @property
    def tag(self) -> str | None:
        return self.tags[0] if self.tags else None

    @property
    def end_va(self) -> int:
        return self.va + len(self.text) + 1


@dataclass(frozen=True)
class FunctionRec:
    va: int
    size: int
    region_kind: str
    origins: tuple[str, ...]


@dataclass
class ImageIndex:
    path: Path
    sha256: str
    size: int
    header: OrilHeader
    regions: tuple[Region, ...]
    functions: tuple[FunctionRec, ...]
    calls: tuple[CallEdge, ...]
    literals: tuple[Literal, ...]
    strings: tuple[StringRec, ...]
    string_refs: tuple[tuple[int, int], ...]  # (function_va, string_va), all resolutions
    mmio: tuple[tuple[int, int], ...]  # (function_va, address)
    commands: tuple[tuple[int, int, int, int], ...]  # id, handler, flag, checker
    command_offset: int
    stats: dict[str, int] = field(default_factory=dict)
    xrefs: tuple = ()  # avcam_xrefs.XRef records, with site and resolution kind
    string_pointers: tuple = ()  # avcam_xrefs.PointerRec: every stored string address

    def tag_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for rec in self.strings:
            for tag in rec.tags:
                counts[tag] = counts.get(tag, 0) + 1
        return counts


def _scan_instructions(data: bytes, regions: tuple[Region, ...], start_offset: int, base: int = ORIL_BASE):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    md.skipdata = True
    for region in regions:
        if region.kind != "code":
            continue
        begin = max(region.start, start_offset)
        if begin >= region.end:
            continue
        for ins in md.disasm(data[begin:region.end], va(begin, base)):
            yield ins


def _literal_value(data: bytes, ins, base: int, size: int) -> int | None:
    """Read the word an ``LDR Rd,[pc,#imm]`` points at, or ``None``."""
    disp = None
    for op in ins.operands:
        if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
            disp = op.mem.disp
            break
    if disp is None:
        return None
    target = ((ins.address + 4) & ~3) + disp
    off = offset(target, base)
    if 0 <= off <= size - 4:
        return struct.unpack_from("<I", data, off)[0]
    return None


def extract_strings(data: bytes, regions: tuple[Region, ...], base: int = ORIL_BASE) -> tuple[StringRec, ...]:
    """Index NUL-terminated printable runs in every non-code region.

    Code is excluded because a 6-byte printable run inside instructions is not
    a string. Data blocks are included because initialised RW data carries
    configuration strings too; that is why the count here is larger than the
    string-only regions alone would give.
    """
    records: list[StringRec] = []
    for region in regions:
        if region.kind in ("code", "bss"):
            continue
        chunk = data[region.start:region.end]
        pos = 0
        while True:
            end = chunk.find(b"\x00", pos)
            if end < 0:
                break
            run = chunk[pos:end]
            if len(run) >= MIN_STRING and all(0x20 <= b < 0x7F for b in run):
                text = run.decode("ascii")
                tags = tuple(m.group(1) for m in TAG_RE.finditer(text))
                records.append(StringRec(va(region.start + pos, base), text, tags))
            pos = end + 1
    return tuple(records)


def scan_image(data: bytes, path: Path = Path("av-cam.bin"), base: int | None = None) -> ImageIndex:
    """Scan a flat image. Pure function of the bytes; no network, no device."""
    header = parse_header(data, base=base)
    regions = classify_regions(data, base=header.base)
    strings = extract_strings(data, regions, base=header.base)
    string_starts = [rec.va for rec in strings]

    command_offset = 0
    commands: tuple[tuple[int, int, int, int], ...] = ()
    try:
        from tools.research.av_command_table import find_table
    except ImportError:  # imported with tools/research on sys.path
        from av_command_table import find_table
    try:
        table = find_table(data)
        command_offset = table.offset
        commands = tuple((c.command_id, c.handler, c.flag, c.checker) for c in table.records)
    except Exception:
        command_offset = 0
        commands = ()

    sweep_start = header.stub_end if header.stub_end > 0 else header.header_end
    code_regions = tuple(r for r in regions if r.kind == "code")

    starts: dict[int, set[str]] = {}
    for vector in header.vectors:
        starts.setdefault(vector & ~1, set()).add("header-vector")
    for _cid, handler, _flag, checker in commands:
        starts.setdefault(handler & ~1, set()).add("command-handler")
        starts.setdefault(checker & ~1, set()).add("command-checker")

    raw_calls: list[tuple[int, int, str]] = []
    raw_literals: list[tuple[int, int]] = []
    for ins in _scan_instructions(data, regions, sweep_start, base=header.base):
        if ins.id == 0:  # skipdata placeholder
            continue
        if ARM_GRP_CALL in ins.groups:
            target = None
            for op in ins.operands:
                if op.type == ARM_OP_IMM:
                    target = op.imm
            if target is not None and not (target & 1) and _in_regions(target, code_regions):
                kind = "blx" if ins.mnemonic.startswith("blx") else "bl"
                raw_calls.append((ins.address, target, kind))
        if ins.id == ARM_INS_LDR:
            value = _literal_value(data, ins, header.base, len(data))
            if value is not None:
                raw_literals.append((ins.address, value))
        mnemonic = ins.mnemonic
        if mnemonic.startswith("push") and "lr" in ins.op_str:
            starts.setdefault(ins.address, set()).add("prologue")

    # A ``BL`` target inside a function's prologue-derived range is an internal
    # entry point (error path, loop head), not a second function. Keeping the
    # distinction in the stats matters: the candidate function count is a
    # prologue count plus the handful of starts known from header vectors and the
    # command table, not a count of every address a call reaches.
    ordered = sorted((addr, tuple(sorted(origins))) for addr, origins in starts.items()
                     if _in_regions(addr, code_regions))
    functions = _ranges(ordered, code_regions)
    entry_points = {target for _s, target, _k in raw_calls} - {f.va for f in functions}

    # Attribute every site to the function whose start precedes it in the same region.
    func_starts = [f.va for f in functions]
    calls: list[CallEdge] = []
    literals: list[Literal] = []
    for site, target, kind in raw_calls:
        caller = _owner(site, func_starts, functions)
        if caller is not None:
            calls.append(CallEdge(site, caller, target, kind))
    for site, value in raw_literals:
        caller = _owner(site, func_starts, functions)
        if caller is not None:
            literals.append(Literal(caller, value))

    refs: set[tuple[int, int]] = set()
    mmio_candidates: set[int] = set()
    for literal in literals:
        value = literal.value
        if 0xF0000000 <= value <= 0xFEFFFFFF:
            mmio_candidates.add(literal.function_va)
        index = bisect.bisect_right(string_starts, value) - 1
        if index >= 0:
            rec = strings[index]
            if rec.va <= value < rec.end_va:
                refs.add((literal.function_va, rec.va))
    mmio = _collect_mmio_refs(data, functions, mmio_candidates, header.base)

    try:  # imported as tools.research.avcam_image
        from tools.research import avcam_xrefs
    except ImportError:
        import avcam_xrefs  # type: ignore
    xrefs = avcam_xrefs.collect(data, functions, strings, header.base, tuple(sorted(refs)))
    pointers = avcam_xrefs.locate_pointers(data, strings, header.base)
    referenced_strings = {ref.string_va for ref in xrefs}
    tagged_strings = {rec.va for rec in strings if rec.tags}

    index = ImageIndex(
        path=path,
        sha256=sha256(data),
        size=len(data),
        header=header,
        regions=regions,
        functions=tuple(functions),
        calls=tuple(calls),
        literals=tuple(literals),
        strings=strings,
        string_refs=tuple(sorted({(ref.function_va, ref.string_va) for ref in xrefs})),
        xrefs=xrefs,
        string_pointers=pointers,
        mmio=tuple(sorted(mmio)),
        commands=commands,
        command_offset=command_offset,
    )
    index.stats = {
        "functions": len(functions),
        "functions_prologue": sum(1 for f in functions if "prologue" in f.origins),
        "functions_without_prologue": sum(1 for f in functions if "prologue" not in f.origins),
        "functions_command": sum(1 for f in functions
                                 if {"command-handler", "command-checker"} & set(f.origins)),
        "calls": len(calls),
        "call_targets": len({target for _s, target, _k in raw_calls}),
        "internal_entry_points": len(entry_points),
        "literals": len(literals),
        "strings": len(strings),
        "tags": len(index.tag_counts()),
        "tag_occurrences": sum(index.tag_counts().values()),
        "strings_referenced": len({s for _f, s in index.string_refs}),
        "string_refs": len(index.string_refs),
        "string_refs_direct": sum(1 for ref in xrefs if ref.via == "direct"),
        "string_refs_base": sum(1 for ref in xrefs if ref.via == "base"),
        "string_refs_table": sum(1 for ref in xrefs if ref.via == "table"),
        "string_refs_adr": sum(1 for ref in xrefs if ref.via == "adr"),
        "functions_with_string_refs": len({f for f, _s in index.string_refs}),
        "tagged_strings": len(tagged_strings),
        "tagged_strings_with_refs": len(tagged_strings & referenced_strings),
        "tags_with_function_refs": len({tag for rec in strings
                                        if rec.va in referenced_strings for tag in rec.tags}),
        "strings_with_stored_pointer": len({p.string_va for p in pointers}),
        "stored_string_pointers": len(pointers),
        "mmio_literals": len(mmio),
        "mmio_pages": len({a & ~0xFFF for _f, a in mmio if a <= 0xFCFFFFFF}),
        "commands": len(commands),
    }
    return index


def _ranges(ordered, code_regions: tuple[Region, ...]) -> list[FunctionRec]:
    """Turn sorted starts into records; each size runs to the next start or region end."""
    functions: list[FunctionRec] = []
    for index, (addr, origins) in enumerate(ordered):
        region = _region_of(addr, code_regions)
        if index + 1 < len(ordered):
            end = min(ordered[index + 1][0], region.end_va)
        else:
            end = region.end_va
        functions.append(FunctionRec(addr, end - addr, region.kind, origins))
    return functions


_ARG_REGS = (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3)
_COPROC_PREFIXES = ("ldc", "stc", "cdp", "mcr", "mrc", "vtbl")


def _written_regs(ins) -> set[int]:
    try:
        _reads, writes = ins.regs_access()
        return set(writes)
    except Exception:
        return set(ins.regs_write)


def _mem_ptr_regs(op) -> tuple[int, ...]:
    """Registers acting as an unscaled pointer in ``[base]`` or ``[base, index]``."""
    out: list[int] = []
    if op.mem.base != 0 and op.mem.base != ARM_REG_PC:
        out.append(op.mem.base)
    if op.mem.index != 0 and op.mem.index != ARM_REG_PC and op.shift.value == 0:
        out.append(op.mem.index)
    return tuple(out)


def _collect_mmio_refs(
    data: bytes,
    functions: list[FunctionRec],
    candidate_vas: set[int],
    base: int,
) -> set[tuple[int, int]]:
    """Return verified ``(function_va, address)`` MMIO references (E4000).

    Excludes Phase-0 linear-sweep false positives and scalar constants via two
    gates:

    1. **In-extent code/pool separation:** per-function Thumb disassembly skips
       bytes inside 4-byte literal-pool words and ``tbb``/``tbh`` jump tables,
       and requires each ``LDR Rd,[pc,#imm]`` literal target to lie within the
       owning function's extent (allowing up to 8 bytes of pre-``push`` setup
       before the immediately following function) and outside decoded code
       bytes. This eliminates ``bl.w`` (``0xF7FFxxxx`` / ``0xF8xxxxxx``),
       ``mov.w`` (``0xF44Fxxxx``), and adjacent-function pool/code overlaps.
    2. **Memory-dereference / peripheral-base use:** a loaded ``0xF0000000..``
       word counts as an MMIO reference only when the register (tracked across
       moves, ``add``/``sub`` offsets, stack spill/reload slots, intra-function
       branches, and loop back-edges) is:
       - dereferenced as an unscaled memory pointer,
       - passed in ``r0..r3`` to a direct callee or tail target (including
         Thumb-to-ARM ``bx pc`` veneers) that dereferences that argument or
         stores a word-aligned address into ``[this, #off]``,
       - stored as a 256-byte-aligned peripheral base into a non-stack,
         non-MMIO RAM object/global slot, or
       - compared as a 256-byte-aligned loop end-pointer against an active
         memory-base pointer register.
    """
    if not candidate_vas:
        return set()

    func_size_map = {f.va: f.size for f in functions}
    func_idx_by_va = {f.va: idx for idx, f in enumerate(functions)}
    expanded: set[int] = set()
    for fva in candidate_vas:
        idx = func_idx_by_va.get(fva)
        if idx is None:
            continue
        for k in (idx - 1, idx, idx + 1):
            if 0 <= k < len(functions):
                expanded.add(k)

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    md.skipdata = True
    md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md_arm.detail = True

    pool_bytes: set[int] = set()
    jt_bytes: set[int] = set()
    fn_insns: dict[int, list] = {}

    for idx in sorted(expanded):
        func = functions[idx]
        fva = func.va
        fend = fva + func.size
        next_end = (
            functions[idx + 1].va + functions[idx + 1].size
            if idx + 1 < len(functions)
            else fend
        )
        ins_list = list(md.disasm(data[fva - base:fend - base], fva))
        fn_insns[idx] = ins_list
        last_cmp: int | None = None
        for ins in ins_list:
            if ins.id == 0:
                continue
            if ins.address in pool_bytes or (ins.address + 1) in pool_bytes or ins.address in jt_bytes:
                last_cmp = None
                continue
            if ins.mnemonic in ("cmp", "cmp.w") and len(ins.operands) == 2 and ins.operands[1].type == ARM_OP_IMM:
                last_cmp = ins.operands[1].imm
            elif ins.mnemonic in ("tbb", "tbh"):
                entries = (last_cmp + 1) if (last_cmp is not None and 0 <= last_cmp <= 256) else 2
                stride = 1 if ins.mnemonic == "tbb" else 2
                t_start = ins.address + 4
                t_end = t_start + ((entries * stride + 1) & ~1)
                for b in range(t_start, t_end):
                    jt_bytes.add(b)
                last_cmp = None
            elif ins.mnemonic.startswith(("ldr", "vldr")):
                for op in ins.operands:
                    if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                        target = ((ins.address + 4) & ~3) + op.mem.disp
                        max_end = next_end if ins.address >= fend - 8 else fend
                        if fva <= target <= max_end - 4:
                            for b in range(target, target + 4):
                                pool_bytes.add(b)
                        break

    code_bytes: set[int] = set()
    fn_writes: dict[int, set[int]] = {}
    for idx, ins_list in fn_insns.items():
        for ins in ins_list:
            if ins.id == 0:
                continue
            if ins.address in pool_bytes or (ins.address + 1) in pool_bytes or ins.address in jt_bytes:
                continue
            fn_writes[ins.address] = _written_regs(ins)
            for b in range(ins.address, ins.address + ins.size):
                code_bytes.add(b)

    callee_cache: dict[tuple[int, int, bool], tuple[set[int], set[int], bool]] = {}

    def analyze_callee(cva: int, depth: int = 0, arm_mode: bool = False) -> tuple[set[int], set[int], bool]:
        key = (cva, depth, arm_mode)
        if key in callee_cache:
            return callee_cache[key]
        off = cva - base
        if depth > 2 or not (0 <= off <= len(data) - 4):
            return set(), set(), False
        callee_cache[key] = (set(), set(), False)
        fsz = func_size_map.get(cva, 0xC0)
        c_end = cva + min(max(fsz, 0xC0), 0x180)
        limit = min(len(data), c_end - base)

        dis = md_arm if arm_mode else md
        insns = list(dis.disasm(data[off:limit], cva))
        if not arm_mode and insns and insns[0].mnemonic == "bx" and insns[0].op_str == "pc":
            res = analyze_callee((cva + 4) & ~3, depth, arm_mode=True)
            callee_cache[key] = res
            return res

        local_pool: set[int] = set()
        local_writes: dict[int, set[int]] = {}
        for ins in insns:
            if ins.id == 0 or ins.address in local_pool or (ins.address + 1) in local_pool:
                continue
            local_writes[ins.address] = _written_regs(ins)
            for op in ins.operands:
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                    pc_base = (ins.address + 8) if arm_mode else ((ins.address + 4) & ~3)
                    target = pc_base + op.mem.disp
                    for b in range(target, target + 4):
                        local_pool.add(b)

        derefed: set[int] = set()
        stored_to_this: set[int] = set()
        returns_r0 = False
        branch_in: dict[int, dict[int, set[int]]] = {}

        for _pass in range(3):
            taint: dict[int, set[int]] = {r: {r} for r in _ARG_REGS}
            this_regs: set[int] = {ARM_REG_R0}
            for ins in insns:
                if ins.id == 0 or ins.address in local_pool or (ins.address + 1) in local_pool:
                    continue
                if ins.address in branch_in:
                    for r, s in branch_in[ins.address].items():
                        taint.setdefault(r, set()).update(s)
                uncond = ins.cc in (ARM_CC_INVALID, ARM_CC_AL)

                if not ins.mnemonic.startswith(_COPROC_PREFIXES):
                    for op in ins.operands:
                        if op.type == ARM_OP_MEM:
                            for pr in _mem_ptr_regs(op):
                                if pr in taint:
                                    derefed.update(taint[pr])
                    if ins.mnemonic.startswith("str") and len(ins.operands) >= 2:
                        rt = ins.operands[0]
                        mem_op = ins.operands[1]
                        if (rt.type == ARM_OP_REG and rt.reg in taint
                                and mem_op.type == ARM_OP_MEM and mem_op.mem.base in this_regs):
                            for orig_r in taint[rt.reg]:
                                if orig_r != ARM_REG_R0:
                                    stored_to_this.add(orig_r)

                if ARM_GRP_CALL in ins.groups or (
                    ins.mnemonic.startswith(("b", "cbz", "cbnz"))
                    and not ins.mnemonic.startswith(("bx", "bic", "bfc", "bfi"))
                ):
                    target_imm = None
                    for op in ins.operands:
                        if op.type == ARM_OP_IMM:
                            target_imm = op.imm
                    if ARM_GRP_CALL in ins.groups:
                        saved_r0 = set(taint.get(ARM_REG_R0, ()))
                        sub_ret_r0 = False
                        callee_arm = (not arm_mode) if ins.mnemonic.startswith("blx") else arm_mode
                        if (target_imm is not None and (callee_arm or not (target_imm & 1))
                                and any(r in taint for r in _ARG_REGS)):
                            sub_d, sub_s, sub_ret_r0 = analyze_callee(target_imm, depth + 1, arm_mode=callee_arm)
                            for r in sub_d:
                                if r in taint:
                                    derefed.update(taint[r])
                            for r in sub_s:
                                if r in taint:
                                    stored_to_this.update(taint[r])
                        for r in (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, 12):
                            taint.pop(r, None)
                            this_regs.discard(r)
                        if sub_ret_r0 and saved_r0:
                            taint[ARM_REG_R0] = saved_r0
                        continue
                    if target_imm is not None:
                        if cva <= target_imm < c_end:
                            snap = branch_in.setdefault(target_imm, {})
                            for r, s in taint.items():
                                snap.setdefault(r, set()).update(s)
                            if uncond and ins.mnemonic in ("b", "b.w"):
                                taint.clear()
                            continue
                        if uncond and ins.mnemonic in ("b", "b.w") and (arm_mode or not (target_imm & 1)):
                            if any(r in taint for r in _ARG_REGS):
                                sub_d, sub_s, sub_ret_r0 = analyze_callee(target_imm, depth + 1, arm_mode=arm_mode)
                                for r in sub_d:
                                    if r in taint:
                                        derefed.update(taint[r])
                                for r in sub_s:
                                    if r in taint:
                                        stored_to_this.update(taint[r])
                                if sub_ret_r0 and ARM_REG_R0 in taint.get(ARM_REG_R0, ()):
                                    returns_r0 = True
                            taint.clear()
                            continue

                if (ins.mnemonic.startswith("pop") and "pc" in ins.op_str) or ins.mnemonic == "bx":
                    if ARM_REG_R0 in taint.get(ARM_REG_R0, ()):
                        returns_r0 = True
                    if uncond:
                        taint.clear()
                    continue

                writes = local_writes[ins.address]
                prop = False
                if ins.mnemonic.startswith(("mov", "add", "sub")) and len(ins.operands) >= 2:
                    dst = ins.operands[0]
                    src = ins.operands[1]
                    if dst.type == ARM_OP_REG and src.type == ARM_OP_REG:
                        ok_op3 = ins.mnemonic.startswith("mov") or (
                            len(ins.operands) == 3 and ins.operands[2].type in (ARM_OP_IMM, ARM_OP_REG)
                        )
                        if ok_op3:
                            new_t = set(taint.get(src.reg, ()))
                            is_this = src.reg in this_regs
                            if uncond:
                                for w in writes:
                                    taint.pop(w, None)
                                    this_regs.discard(w)
                            if new_t:
                                taint.setdefault(dst.reg, set()).update(new_t)
                            if is_this:
                                this_regs.add(dst.reg)
                            prop = True
                if not prop and uncond:
                    for w in writes:
                        taint.pop(w, None)
                        this_regs.discard(w)

        res = (derefed, stored_to_this, returns_r0)
        callee_cache[key] = res
        return res

    verified_mmio: set[tuple[int, int]] = set()

    for idx in sorted(expanded):
        func = functions[idx]
        if func.va not in candidate_vas and (idx == 0 or functions[idx - 1].va not in candidate_vas):
            continue
        fva = func.va
        fsz = func.size
        fend = fva + fsz
        next_end = (
            functions[idx + 1].va + functions[idx + 1].size
            if idx + 1 < len(functions)
            else fend
        )
        stream = list(fn_insns[idx])
        has_tail_ldr = any(
            ins.id == ARM_INS_LDR and ins.address >= fend - 8 and ins.address in code_bytes
            for ins in stream
        )
        if has_tail_ldr and (idx + 1) in fn_insns:
            stream = stream + list(fn_insns[idx + 1])
        stream_end = next_end if (has_tail_ldr and (idx + 1) in fn_insns) else fend

        mem_base_regs_in_fn: set[int] = set()
        for ins in stream:
            if ins.id != 0 and ins.address in code_bytes and not ins.mnemonic.startswith(_COPROC_PREFIXES):
                for op in ins.operands:
                    if op.type == ARM_OP_MEM and op.mem.base not in (0, ARM_REG_PC, ARM_REG_SP):
                        mem_base_regs_in_fn.add(op.mem.base)

        branch_in: dict[int, dict[int, set[tuple[int, int]]]] = {}
        sp_branch_in: dict[int, dict[int, set[tuple[int, int]]]] = {}
        for _pass in range(2):
            reg_vals: dict[int, set[tuple[int, int]]] = {}
            sp_vals: dict[int, set[tuple[int, int]]] = {}
            for ins in stream:
                if ins.id == 0 or ins.address not in code_bytes:
                    continue
                if ins.address in branch_in:
                    for r, s in branch_in[ins.address].items():
                        reg_vals.setdefault(r, set()).update(s)
                if ins.address in sp_branch_in:
                    for off_sp, s in sp_branch_in[ins.address].items():
                        sp_vals.setdefault(off_sp, set()).update(s)
                uncond = ins.cc in (ARM_CC_INVALID, ARM_CC_AL)

                loaded_pair: tuple[int, int] | None = None
                sp_reloaded_pairs: set[tuple[int, int]] | None = None
                if ins.id == ARM_INS_LDR:
                    for op in ins.operands:
                        if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                            target = ((ins.address + 4) & ~3) + op.mem.disp
                            if ins.address < fend:
                                c_fva, c_fend, c_next_end = fva, fend, next_end
                            else:
                                nf = functions[idx + 1]
                                c_fva, c_fend, c_next_end = nf.va, nf.va + nf.size, nf.va + nf.size
                            max_end = c_next_end if ins.address >= c_fend - 8 else c_fend
                            if (c_fva <= target <= max_end - 4
                                    and target not in code_bytes
                                    and (target + 2) not in code_bytes):
                                val = struct.unpack_from("<I", data, target - base)[0]
                                if 0xF0000000 <= val <= 0xFEFFFFFF:
                                    loaded_pair = (fva if ins.address < fend else c_fva, val)
                            break
                        if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_SP and op.mem.index == 0:
                            if op.mem.disp in sp_vals:
                                sp_reloaded_pairs = set(sp_vals[op.mem.disp])
                            break

                if not ins.mnemonic.startswith(_COPROC_PREFIXES):
                    for op in ins.operands:
                        if op.type == ARM_OP_MEM:
                            for pr in _mem_ptr_regs(op):
                                if pr in reg_vals:
                                    verified_mmio.update(reg_vals[pr])

                    if ins.mnemonic in ("str", "str.w") and len(ins.operands) >= 2:
                        rt = ins.operands[0]
                        mem_op = ins.operands[1]
                        if rt.type == ARM_OP_REG and mem_op.type == ARM_OP_MEM:
                            if mem_op.mem.base == ARM_REG_SP and mem_op.mem.index == 0:
                                if rt.reg in reg_vals:
                                    if uncond:
                                        sp_vals[mem_op.mem.disp] = set(reg_vals[rt.reg])
                                    else:
                                        sp_vals.setdefault(mem_op.mem.disp, set()).update(reg_vals[rt.reg])
                                elif uncond:
                                    sp_vals.pop(mem_op.mem.disp, None)
                            elif (rt.reg in reg_vals
                                  and mem_op.mem.base not in (ARM_REG_SP, ARM_REG_PC)
                                  and mem_op.mem.base not in reg_vals):
                                for pair in reg_vals[rt.reg]:
                                    if (pair[1] & 0xFF) == 0:
                                        verified_mmio.add(pair)

                    if ins.mnemonic in ("cmp", "cmp.w") and len(ins.operands) == 2:
                        op0, op1 = ins.operands[0], ins.operands[1]
                        if op0.type == ARM_OP_REG and op1.type == ARM_OP_REG:
                            r0_ptr = (op0.reg in mem_base_regs_in_fn) or any(
                                p in verified_mmio for p in reg_vals.get(op0.reg, ())
                            )
                            r1_ptr = (op1.reg in mem_base_regs_in_fn) or any(
                                p in verified_mmio for p in reg_vals.get(op1.reg, ())
                            )
                            if r0_ptr and op1.reg in reg_vals:
                                for pair in reg_vals[op1.reg]:
                                    if (pair[1] & 0xFF) == 0:
                                        verified_mmio.add(pair)
                            if r1_ptr and op0.reg in reg_vals:
                                for pair in reg_vals[op0.reg]:
                                    if (pair[1] & 0xFF) == 0:
                                        verified_mmio.add(pair)

                if ARM_GRP_CALL in ins.groups or (
                    ins.mnemonic.startswith(("b", "cbz", "cbnz"))
                    and not ins.mnemonic.startswith(("bx", "bic", "bfc", "bfi"))
                ):
                    target_imm = None
                    for op in ins.operands:
                        if op.type == ARM_OP_IMM:
                            target_imm = op.imm
                    if ARM_GRP_CALL in ins.groups:
                        saved_r0 = set(reg_vals.get(ARM_REG_R0, ()))
                        sub_ret_r0 = False
                        callee_arm = ins.mnemonic.startswith("blx")
                        if (target_imm is not None and (callee_arm or not (target_imm & 1))
                                and any(r in reg_vals for r in _ARG_REGS)):
                            c_deref, c_store, sub_ret_r0 = analyze_callee(target_imm, 0, arm_mode=callee_arm)
                            for r in c_deref:
                                if r in reg_vals:
                                    verified_mmio.update(reg_vals[r])
                            for r in c_store:
                                if r in reg_vals:
                                    for pair in reg_vals[r]:
                                        if (pair[1] & 0x3) == 0:
                                            verified_mmio.add(pair)
                        for r in (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, 12):
                            reg_vals.pop(r, None)
                        if sub_ret_r0 and saved_r0:
                            reg_vals[ARM_REG_R0] = saved_r0
                        continue
                    if target_imm is not None:
                        if fva <= target_imm < stream_end:
                            snap = branch_in.setdefault(target_imm, {})
                            for r, s in reg_vals.items():
                                snap.setdefault(r, set()).update(s)
                            sp_snap = sp_branch_in.setdefault(target_imm, {})
                            for off_sp, s in sp_vals.items():
                                sp_snap.setdefault(off_sp, set()).update(s)
                            if uncond and ins.mnemonic in ("b", "b.w"):
                                reg_vals.clear()
                                sp_vals.clear()
                            continue
                        if uncond and ins.mnemonic in ("b", "b.w") and not (target_imm & 1):
                            if any(r in reg_vals for r in _ARG_REGS):
                                c_deref, c_store, _ = analyze_callee(target_imm, 0, arm_mode=False)
                                for r in c_deref:
                                    if r in reg_vals:
                                        verified_mmio.update(reg_vals[r])
                                for r in c_store:
                                    if r in reg_vals:
                                        for pair in reg_vals[r]:
                                            if (pair[1] & 0x3) == 0:
                                                verified_mmio.add(pair)
                            reg_vals.clear()
                            sp_vals.clear()
                            continue

                if uncond and ((ins.mnemonic.startswith("pop") and "pc" in ins.op_str) or ins.mnemonic == "bx"):
                    reg_vals.clear()
                    sp_vals.clear()
                    continue

                writes = fn_writes[ins.address]
                if ARM_REG_SP in writes:
                    sp_vals.clear()
                prop = False
                if loaded_pair is not None and ins.operands and ins.operands[0].type == ARM_OP_REG:
                    dst_r = ins.operands[0].reg
                    if uncond:
                        for w in writes:
                            reg_vals.pop(w, None)
                    reg_vals.setdefault(dst_r, set()).add(loaded_pair)
                    prop = True
                elif sp_reloaded_pairs is not None and ins.operands and ins.operands[0].type == ARM_OP_REG:
                    dst_r = ins.operands[0].reg
                    if uncond:
                        for w in writes:
                            reg_vals.pop(w, None)
                    reg_vals.setdefault(dst_r, set()).update(sp_reloaded_pairs)
                    prop = True
                elif ins.mnemonic.startswith(("mov", "add", "sub")) and len(ins.operands) >= 2:
                    dst = ins.operands[0]
                    src = ins.operands[1]
                    if dst.type == ARM_OP_REG and src.type == ARM_OP_REG and src.reg in reg_vals:
                        ok_op3 = ins.mnemonic.startswith("mov") or (
                            len(ins.operands) == 3 and ins.operands[2].type in (ARM_OP_IMM, ARM_OP_REG)
                        )
                        if ok_op3:
                            copied = set(reg_vals[src.reg])
                            if uncond:
                                for w in writes:
                                    reg_vals.pop(w, None)
                            reg_vals.setdefault(dst.reg, set()).update(copied)
                            prop = True
                if not prop and uncond:
                    for w in writes:
                        reg_vals.pop(w, None)

    return verified_mmio


def _in_regions(address: int, regions: tuple[Region, ...]) -> bool:
    for region in regions:
        if region.start_va <= address < region.end_va:
            return True
    return False


def _region_of(address: int, regions: tuple[Region, ...]) -> Region:
    for region in regions:
        if region.start_va <= address < region.end_va:
            return region
    raise ValueError(f"address {address:#x} is not in a code region")


def _owner(site: int, starts: list[int], functions: list[FunctionRec]) -> int | None:
    """The function containing ``site``, or ``None`` when it lies in a data gap."""
    index = bisect.bisect_right(starts, site) - 1
    if index < 0:
        return None
    rec = functions[index]
    return rec.va if site < rec.va + rec.size else None


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("image", type=Path)
    parser.add_argument("--report", action="store_true", help="print the measured layout")
    args = parser.parse_args(argv)
    data = args.image.read_bytes()
    index = scan_image(data, args.image)
    print(f"# {args.image} sha256={index.sha256} size={index.size}")
    print(f"base={index.header.base:#x} version={index.header.version} "
          f"entry={index.header.entry_va:#010x} vectors={len(index.header.vectors)} "
          f"header_end={index.header.header_end:#x} stub_end={index.header.stub_end:#x}")
    if args.report:
        print("regions:")
        for region in index.regions:
            print(f"  {region.kind:6s} {region.start_va:#010x}..{region.end_va:#010x} "
                  f"{region.size:8d} B")
    for key, value in index.stats.items():
        print(f"{key}={value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
