#!/usr/bin/env python3
"""Indirect call-graph edges for a flat ``av-cam.bin`` image.

More than half of the Phase 0 candidate functions have no direct caller: they are reached
through C++ vtables, callback tables, init arrays and registration calls. To the shard workers they
look isolated, so no attribution reaches them. This module recovers the edges that the bytes
prove:

* ``table``: the image holds a function-pointer table. That is a run of at least
  ``MIN_TABLE`` aligned words (or a fixed-stride record array) whose values are Thumb pointers
  to indexed function starts. A function that forms an address inside the table, through a
  literal, the PIC idiom, a GOT slot or base+offset, gets an edge to every entry.
* ``address-taken``: a function forms the exact Thumb address of an indexed function in a register
  without a direct call. Typically this is a callback being registered or a pointer being called
  through a register.

Edges never come from position or similarity. Each one names the site that formed the address
and how it was formed, so a reader can disassemble the site and check it. The register tracker
follows the same bounded rules as :mod:`tools.research.avcam_xrefs`: one function, no stack slots,
and an unknown register stays unknown. A sum of two known registers (the ``ldr rD,[rGOT,rK]``
pattern) also counts.

The edges go to a separate ``indirect_edge`` table. ``call_edge`` and every earlier count stay
as they are. Consumers opt in by reading the new table.

Usage::

    python -m tools.research.avcam_indirect scan  --db artifacts/analysis/avcam-map/avcam_map.sqlite \\
        --image artifacts/qemu-a6400/capture-20261117/run/av-cam.bin
    python -m tools.research.avcam_indirect apply --db ... --image ...   # writes indirect_edge
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone.arm import (
    ARM_GRP_CALL,
    ARM_INS_ADD,
    ARM_INS_ADR,
    ARM_INS_LDR,
    ARM_INS_MOV,
    ARM_INS_MOVT,
    ARM_INS_MOVW,
    ARM_INS_SUB,
    ARM_OP_IMM,
    ARM_OP_MEM,
    ARM_OP_REG,
    ARM_REG_PC,
    ARM_REG_SP,
)

ORIL_BASE = 0x635C6000
MIN_TABLE = 3
STRIDES = (4, 8, 12, 16, 20, 24, 28, 32)
#: A record array may hold non-pointer words between its pointer columns; a column needs this many rows.
MIN_RECORD_ROWS = 4


@dataclass(frozen=True)
class Table:
    start: int
    end: int            # exclusive
    stride: int
    entries: tuple[int, ...]   # function starts (Thumb bit cleared), in table order
    unindexed: tuple[int, ...] = ()   # code pointers in the run that are not indexed starts

    def contains(self, address: int) -> bool:
        return self.start <= address < self.end


@dataclass(frozen=True)
class Edge:
    caller: int
    callee: int
    kind: str           # "table" | "address-taken"
    site: int
    via: str            # how the address was formed: literal, pic, got, base, adr, sum
    table: int = 0


def find_tables(image: bytes, functions: set[int], base: int = ORIL_BASE,
                code: tuple[tuple[int, int], ...] = ()) -> list[Table]:
    """Every aligned function-pointer table: consecutive runs and fixed-stride record columns.

    A consecutive run may also hold Thumb pointers into a measured code region that are not
    indexed function starts (the Phase 0 catalogue misses some). They keep the run going, get
    no edge, and are reported as ``unindexed`` targets. Record columns stay strict: every row must
    point at an indexed start.
    """
    words = struct.unpack_from(f"<{len(image) // 4}I", image)
    is_ptr = [bool(w & 1) and (w & ~1) in functions for w in words]

    def in_code(w: int) -> bool:
        return bool(w & 1) and any(lo <= w < hi for lo, hi in code)

    is_code = [p or in_code(w) for p, w in zip(is_ptr, words)]
    tables: dict[int, Table] = {}
    i, n = 0, len(words)
    while i < n:
        if not is_code[i]:
            i += 1
            continue
        j = i
        while j < n and is_code[j]:
            j += 1
        indexed = [words[k] & ~1 for k in range(i, j) if is_ptr[k]]
        if j - i >= MIN_TABLE and len(indexed) >= 2:
            tables[base + 4 * i] = Table(base + 4 * i, base + 4 * j, 4, tuple(indexed),
                                         tuple(words[k] & ~1 for k in range(i, j) if not is_ptr[k]))
        i = j
    covered = set()
    for t in tables.values():
        covered.update(range((t.start - base) // 4, (t.end - base) // 4))
    for stride in STRIDES[1:]:
        step = stride // 4
        for i in range(n):
            if not is_ptr[i] or i in covered or (i >= step and is_ptr[i - step]):
                continue
            j = i
            while j < n and is_ptr[j]:
                j += step
            rows = (j - i) // step
            if rows >= MIN_RECORD_ROWS:
                idx = range(i, j, step)
                tables[base + 4 * i] = Table(base + 4 * i, base + 4 * (j - step) + 4, stride,
                                             tuple(words[k] & ~1 for k in idx))
                covered.update(idx)
    return sorted(tables.values(), key=lambda t: t.start)


class _Tables:
    def __init__(self, tables: list[Table]) -> None:
        self.tables = tables
        self.starts = [t.start for t in tables]

    def at(self, address: int) -> Table | None:
        k = bisect.bisect_right(self.starts, address) - 1
        if k >= 0 and self.tables[k].contains(address):
            return self.tables[k]
        return None


def _word(image: bytes, address: int, base: int) -> int | None:
    off = address - base
    if 0 <= off <= len(image) - 4 and not off & 3:
        return struct.unpack_from("<I", image, off)[0]
    return None


def _imm(ins) -> int | None:
    for op in ins.operands:
        if op.type == ARM_OP_IMM:
            return op.imm
    return None


def _dest(ins) -> int | None:
    for op in ins.operands:
        if op.type == ARM_OP_REG and op.access and (op.access & 2):
            return op.reg
    for op in ins.operands:
        if op.type == ARM_OP_REG:
            return op.reg
    return None


def _mem(ins):
    for op in ins.operands:
        if op.type == ARM_OP_MEM:
            return op.mem
    return None


def scan_function(image: bytes, va: int, size: int, functions: set[int], tables: _Tables,
                  md: Cs, base: int = ORIL_BASE, on_load=None, on_call=None) -> list[Edge]:
    """Edges formed inside one Thumb function.

    ``on_load(site_va, address)`` is called for every load whose address the tracker knows, so a
    caller can find reads of a fixed table (for example the ORIL service table) with the same rules.
    ``on_call(site_va, target_or_None, {capstone_reg: value})`` sees the known registers at each call.
    """
    edges: dict[tuple[int, str, int], Edge] = {}
    image_end = base + len(image)
    consts: dict[int, tuple[int, str]] = {}
    start = va & ~1

    def note(value: int, site: int, via: str, called_directly: set[int]) -> None:
        if not base <= value < image_end:
            return
        target = value & ~1
        if value & 1 and target in functions and target != start and target not in called_directly:
            edges.setdefault((target, "address-taken", 0), Edge(start, target, "address-taken", site, via))
        table = tables.at(value)
        how = via
        if table is None:
            # One exact step through data: the formed address is an object whose first word
            # points into a table (a C++ object's vptr, a descriptor's handler array).
            first = _word(image, value, base)
            if first is not None and base <= first < image_end:
                table = tables.at(first)
                how = "object"
        if table is not None:
            for entry in table.entries:
                edges.setdefault((entry, "table", table.start),
                                 Edge(start, entry, "table", site, how, table.start))

    instructions = [ins for ins in md.disasm(image[start - base:start - base + size], start) if ins.id != 0]
    direct = set()
    for ins in instructions:
        if ARM_GRP_CALL in ins.groups:
            t = _imm(ins)
            if t is not None:
                direct.add(t & ~1)

    for ins in instructions:
        if ARM_GRP_CALL in ins.groups:
            if on_call is not None:
                on_call(ins.address, _imm(ins), {reg: value for reg, (value, _via) in consts.items()})
            # r0-r3 and r12 do not survive a call (AAPCS)
            for reg in [r for r in consts if r in _CALLER_SAVED]:
                consts.pop(reg)
            continue
        dest = _dest(ins)
        mem = _mem(ins)
        assigned: dict[int, tuple[int, str]] = {}
        if ins.id in (ARM_INS_MOVW, ARM_INS_MOVT) and dest is not None:
            v = _imm(ins)
            if v is not None:
                old = consts.get(dest, (0, "literal"))[0]
                value = (old & 0xFFFF0000) | (v & 0xFFFF) if ins.id == ARM_INS_MOVW \
                    else ((v & 0xFFFF) << 16) | (old & 0xFFFF)
                assigned[dest] = (value, "movw")
        elif ins.id == ARM_INS_ADR and dest is not None:
            v = _imm(ins)
            if v is not None:
                value = v if base <= v < image_end else ((ins.address + 4) & ~3) + v
                assigned[dest] = (value, "adr")
        elif ins.id in (ARM_INS_ADD, ARM_INS_SUB) and dest is not None:
            ops = ins.operands
            if len(ops) == 2 and ins.id == ARM_INS_ADD and ops[1].type == ARM_OP_REG \
                    and ops[1].reg == ARM_REG_PC and dest in consts:
                assigned[dest] = ((consts[dest][0] + ins.address + 4) & 0xFFFFFFFF, "pic")
            elif len(ops) >= 3 and ops[1].type == ARM_OP_REG:
                src = ops[1].reg
                if ops[2].type == ARM_OP_IMM:
                    if src == ARM_REG_PC:
                        assigned[dest] = (((ins.address + 4) & ~3) + ops[2].imm, "adr")
                    elif src in consts:
                        v = consts[src][0] + (ops[2].imm if ins.id == ARM_INS_ADD else -ops[2].imm)
                        assigned[dest] = (v & 0xFFFFFFFF, "base")
                elif ops[2].type == ARM_OP_REG and ins.id == ARM_INS_ADD \
                        and src in consts and ops[2].reg in consts:
                    assigned[dest] = ((consts[src][0] + consts[ops[2].reg][0]) & 0xFFFFFFFF, "sum")
        elif ins.id == ARM_INS_MOV and dest is not None:
            ops = ins.operands
            if len(ops) >= 2 and ops[1].type == ARM_OP_REG and ops[1].reg in consts:
                assigned[dest] = consts[ops[1].reg]
        elif ins.id == ARM_INS_LDR and mem is not None and dest is not None:
            address = None
            via = "got"
            if mem.base == ARM_REG_PC:
                address, via = ((ins.address + 4) & ~3) + mem.disp, "literal"
            elif mem.base in consts and mem.index == 0:
                address = consts[mem.base][0] + mem.disp
            elif mem.base in consts and mem.index in consts and not mem.lshift:
                address, via = consts[mem.base][0] + consts[mem.index][0] + mem.disp, "got"
            elif mem.base in consts and mem.index != 0:
                note(consts[mem.base][0], ins.address, "base", direct)   # indexed load from a table base
            if address is not None:
                if on_load is not None and via != "literal":
                    on_load(ins.address, address & 0xFFFFFFFF)
                value = _word(image, address & 0xFFFFFFFF, base)
                if value is not None:
                    assigned[dest] = (value, via)
                    if via != "literal":
                        note(address, ins.address, via, direct)
        for reg, (value, via) in assigned.items():
            consts[reg] = (value, via)
            note(value, ins.address, via, direct)
        for reg in ins.regs_write:
            if reg not in assigned:
                consts.pop(reg, None)
        consts.pop(ARM_REG_SP, None)
        consts.pop(ARM_REG_PC, None)
    return list(edges.values())


from capstone.arm import ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, ARM_REG_R12  # noqa: E402

_CALLER_SAVED = {ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, ARM_REG_R12}


def scan(image: bytes, functions: dict[int, int], base: int = ORIL_BASE,
         code: tuple[tuple[int, int], ...] = ()) -> tuple[list[Table], list[Edge]]:
    fset = set(functions)
    tables = find_tables(image, fset, base, code)
    lookup = _Tables(tables)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    md.skipdata = True
    edges: list[Edge] = []
    for va in sorted(functions):
        edges.extend(scan_function(image, va, functions[va], fset, lookup, md, base))
    return tables, edges


def load(db: Path) -> tuple[dict[int, int], tuple[tuple[int, int], ...]]:
    connection = sqlite3.connect(str(Path(db).resolve()))
    functions = {va: size for va, size in connection.execute("SELECT va, size FROM function")}
    code = tuple(connection.execute("SELECT start_va, end_va FROM region WHERE kind = 'code'"))
    connection.close()
    return functions, code


def _inside_any(address: int, functions: dict[int, int]) -> bool:
    starts = sorted(functions) if not hasattr(_inside_any, "_s") or _inside_any._n != len(functions) else _inside_any._s
    _inside_any._s, _inside_any._n = starts, len(functions)
    k = bisect.bisect_right(starts, address) - 1
    return k >= 0 and address < starts[k] + functions[starts[k]]


def summary(functions: dict[int, int], db: Path, tables: list[Table], edges: list[Edge]) -> dict:
    connection = sqlite3.connect(str(Path(db).resolve()))
    called = {c & ~1 for (c,) in connection.execute("SELECT callee_va FROM call_edge")}
    connection.close()
    orphans = set(functions) - called
    reached = {e.callee for e in edges}
    in_tables = {x for t in tables for x in t.entries}
    referenced_tables = {e.table for e in edges if e.kind == "table"}
    return {
        "functions": len(functions),
        "direct_orphans": len(orphans),
        "orphans_reached_indirectly": len(orphans & reached),
        "orphans_left": len(orphans - reached),
        "tables": len(tables),
        "tables_by_stride": dict(Counter(t.stride for t in tables)),
        "table_entries": len(in_tables),
        "tables_referenced_by_code": len(referenced_tables),
        "table_entries_unreferenced": len(in_tables - {e.callee for e in edges if e.kind == "table"}),
        "unindexed_code_pointers_in_tables": len({x for t in tables for x in t.unindexed}),
        "unindexed_inside_an_indexed_function": len({x for t in tables for x in t.unindexed
                                                     if _inside_any(x, functions)}),
        "edges": len(edges),
        "edges_by_kind": dict(Counter(e.kind for e in edges)),
        "edges_by_via": dict(Counter(e.via for e in edges)),
        "callers": len({e.caller for e in edges}),
    }


def apply(db: Path, edges: list[Edge], tables: list[Table]) -> None:
    connection = sqlite3.connect(str(Path(db).resolve()))
    with connection:
        connection.execute("DROP TABLE IF EXISTS indirect_edge")
        connection.execute("DROP TABLE IF EXISTS pointer_table")
        connection.execute("""CREATE TABLE indirect_edge(caller_va INTEGER NOT NULL, callee_va INTEGER NOT NULL,
                              kind TEXT NOT NULL, site_va INTEGER NOT NULL, via TEXT NOT NULL,
                              table_va INTEGER NOT NULL)""")
        connection.execute("""CREATE TABLE pointer_table(start_va INTEGER PRIMARY KEY, end_va INTEGER NOT NULL,
                              stride INTEGER NOT NULL, entries INTEGER NOT NULL)""")
        connection.executemany("INSERT INTO indirect_edge VALUES (?,?,?,?,?,?)",
                               [(e.caller, e.callee, e.kind, e.site, e.via, e.table) for e in edges])
        connection.executemany("INSERT INTO pointer_table VALUES (?,?,?,?)",
                               [(t.start, t.end, t.stride, len(t.entries)) for t in tables])
    connection.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("cmd", choices=("scan", "apply"))
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--out", type=Path, help="write edges.tsv / tables.tsv / summary.json here")
    args = parser.parse_args(argv)
    image = args.image.read_bytes()
    functions, code = load(args.db)
    tables, edges = scan(image, functions, code=code)
    result = summary(functions, args.db, tables, edges)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        with open(args.out / "edges.tsv", "w", encoding="utf-8") as f:
            f.write("caller_va\tcallee_va\tkind\tsite_va\tvia\ttable_va\n")
            for e in sorted(edges, key=lambda e: (e.caller, e.callee, e.kind)):
                f.write(f"0x{e.caller:08x}\t0x{e.callee:08x}\t{e.kind}\t0x{e.site:08x}\t{e.via}\t0x{e.table:08x}\n")
        with open(args.out / "tables.tsv", "w", encoding="utf-8") as f:
            f.write("start_va\tend_va\tstride\tentries\tunindexed\n")
            for t in tables:
                f.write(f"0x{t.start:08x}\t0x{t.end:08x}\t{t.stride}\t{len(t.entries)}\t{len(t.unindexed)}\n")
        with open(args.out / "unindexed_targets.tsv", "w", encoding="utf-8") as f:
            f.write("target_va\ttable_va\n")
            for t in tables:
                for x in t.unindexed:
                    f.write(f"0x{x:08x}\t0x{t.start:08x}\n")
        (args.out / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.cmd == "apply":
        apply(args.db, edges, tables)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
