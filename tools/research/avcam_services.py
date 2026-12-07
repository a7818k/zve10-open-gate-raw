#!/usr/bin/env python3
"""Name av-cam's service thunks and recover the roots it registers through them.

``liro.ko`` copies a 209-word service table into the ORIL header at ``0x635c60d8`` (E0766,
verified live in E1880). av-cam reaches every service through a one-word thunk that loads a single
table slot. This module:

1. names the slots from ``liro.ko`` ``.rel.init.data``, the names E1880 matched to ``/proc/kallsyms``;
2. finds the thunks, which are functions that load exactly one slot, with the
   :mod:`tools.research.avcam_indirect` register tracker;
3. at every direct call to a root-creating thunk, reads the known argument registers. The
   root-creating thunks create tasks, cyclic and alarm handlers, interrupt handlers and threads,
   or register callbacks. A Thumb code pointer in an argument, or in the first ``STRUCT_WORDS`` of a
   structure that an argument points at, is the registered root. For ``cre_tsk``/``acre_tsk`` the
   task id is ``r0`` and for ``def_inh`` the interrupt number is ``r0``.

The result tables ``service_thunk`` and ``service_root`` are opt-in additions to the Phase 0
database. Existing tables stay as they are.

Usage::

    python -m tools.research.avcam_services apply --db <avcam_map.sqlite> --image <av-cam.bin> \\
        --liro <liro.ko> --out <dir>
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3
from elftools.elf.elffile import ELFFile

from tools.research import avcam_indirect as ind

SERVICE_TABLE = 0x635C60D8
SERVICE_BYTES = 0x344
STRUCT_WORDS = 8
#: services whose arguments register code that the scheduler, an interrupt or a queue later calls
ROOT_SERVICES = {
    "CRE_TSK", "cre_tsk", "acre_tsk", "CRE_CYC", "cre_cyc", "acre_cyc", "CRE_ALM", "cre_alm",
    "acre_alm", "def_inh", "osal_create_thread", "osal_create_waitable_thread",
    "osal_reg_msg_queue_cb", "osal_reg_sync_msg_queue_cb", "Backup_reg_cb",
}
ID_IN_R0 = {"CRE_TSK", "cre_tsk", "CRE_CYC", "cre_cyc", "CRE_ALM", "cre_alm", "def_inh"}
#: static-configuration services called in a loop over a kernel_cfg-style record table
CONFIG_SERVICES = {"CRE_TSK", "CRE_CYC", "CRE_ALM", "def_inh"}
MAX_RECORD = 0x200
MIN_RECORDS = 3
ARGS = (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3)


@dataclass(frozen=True)
class ConfigTable:
    caller: int
    service: str
    base: int
    stride: int
    entry_offset: int
    records: tuple[tuple[int, int], ...]     # (record id word at +0, entry with Thumb bit cleared)


def _cmp_immediates(image: bytes, va: int, size: int, md: Cs, base: int) -> set[int]:
    out = set()
    for ins in md.disasm(image[(va & ~1) - base:(va & ~1) - base + size], va & ~1):
        if ins.id and ins.mnemonic.startswith("cmp"):
            for op in ins.operands:
                if op.type == 2:         # ARM_OP_IMM
                    out.add(op.imm)
    return out


def parse_config_table(image: bytes, table: int, in_code, allowed_counts: set[int],
                       base: int = ind.ORIL_BASE) -> tuple[int, int, list[tuple[int, int]]] | None:
    """(stride, entry offset, records) when the table at `table` repeats one code pointer at a
    fixed stride and its record count (or count * stride) is a loop bound of the caller."""
    def word(a):
        off = a - base
        return struct.unpack_from("<I", image, off)[0] if 0 <= off <= len(image) - 4 and not off & 3 else None
    first = next((k for k in range(0, MAX_RECORD, 4) if word(table + k) is not None and in_code(word(table + k))), None)
    if first is None:
        return None
    for stride in range(4, MAX_RECORD + 4, 4):
        count = 0
        while True:
            w = word(table + first + stride * count)
            if w is None or not in_code(w):
                break
            count += 1
        if count >= 2 and (count in allowed_counts or count * stride in allowed_counts):
            return stride, first, [(word(table + stride * r), word(table + first + stride * r) & ~1)
                                   for r in range(count)]
    if 1 in allowed_counts or not allowed_counts:
        return 0, first, [(word(table), word(table + first) & ~1)]
    return None


@dataclass(frozen=True)
class Root:
    site: int
    caller: int
    service: str
    ident: int | None
    argument: int            # 0..3
    struct_va: int           # 0 when the pointer was passed directly
    entry: int               # Thumb bit cleared
    indexed: bool


def service_names(liro_path: Path) -> dict[int, str]:
    """slot offset -> symbol name, from the relocations of liro.ko's .init.data."""
    elf = ELFFile(open(liro_path, "rb"))
    symtab = elf.get_section_by_name(".symtab")
    names: dict[int, str] = {}
    for rel in elf.get_section_by_name(".rel.init.data").iter_relocations():
        if rel["r_offset"] < SERVICE_BYTES:
            names[rel["r_offset"]] = symtab.get_symbol(rel["r_info_sym"]).name
    return names


def scan(image: bytes, functions: dict[int, int], code: tuple[tuple[int, int], ...],
         names: dict[int, str], base: int = ind.ORIL_BASE):
    fset = set(functions)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    md.skipdata = True
    empty = ind._Tables([])
    reads: dict[int, set[int]] = defaultdict(set)
    for va in sorted(functions):
        def on_load(site, address, va=va):
            if SERVICE_TABLE <= address < SERVICE_TABLE + SERVICE_BYTES and not (address - SERVICE_TABLE) & 3:
                reads[va].add(address - SERVICE_TABLE)
        ind.scan_function(image, va, functions[va], fset, empty, md, base, on_load=on_load)
    thunks = {va: next(iter(offs)) for va, offs in reads.items() if len(offs) == 1}
    root_thunks = {va: names[o] for va, o in thunks.items() if names.get(o) in ROOT_SERVICES}

    def in_code(value: int) -> bool:
        return bool(value & 1) and any(lo <= value < hi for lo, hi in code)

    def word(address: int) -> int | None:
        off = address - base
        if 0 <= off <= len(image) - 4 and not off & 3:
            return struct.unpack_from("<I", image, off)[0]
        return None

    roots: list[Root] = []
    tables: list[ConfigTable] = []
    seen_tables: set[tuple[str, int]] = set()
    calls_seen: Counter = Counter()
    for va in sorted(functions):
        cmp_cache: dict[int, set[int]] = {}

        def on_call(site, target, regs, va=va, cmp_cache=cmp_cache):
            if target is None or (target & ~1) not in root_thunks:
                return
            service = root_thunks[target & ~1]
            calls_seen[service] += 1
            if service in CONFIG_SERVICES:
                if va not in cmp_cache:
                    cmp_cache[va] = _cmp_immediates(image, va, functions[va], md, base)
                bounds = cmp_cache[va] if service != "CRE_CYC" else cmp_cache[va] | {1}
                for reg in ARGS:                      # argument registers only, r0 first
                    value = regs.get(reg)
                    if value is None or in_code(value) or not base <= value < base + len(image):
                        continue
                    if (service, value) in seen_tables:
                        return
                    parsed = parse_config_table(image, value, in_code, bounds, base)
                    if parsed and (len(parsed[2]) >= MIN_RECORDS or service == "CRE_CYC"):
                        seen_tables.add((service, value))
                        stride, first, records = parsed
                        tables.append(ConfigTable(va, service, value, stride, first, tuple(records)))
                        for ident, entry in records:
                            roots.append(Root(site, va, service, ident, -1, value, entry, entry in fset))
                        return
            ident = regs.get(ARM_REG_R0) if service in ID_IN_R0 else None
            for index, reg in enumerate(ARGS):
                value = regs.get(reg)
                if value is None:
                    continue
                if in_code(value):
                    roots.append(Root(site, va, service, ident, index, 0, value & ~1, (value & ~1) in fset))
                    continue
                for k in range(STRUCT_WORDS):
                    w = word(value + 4 * k)
                    if w is not None and in_code(w):
                        roots.append(Root(site, va, service, ident, index, value, w & ~1, (w & ~1) in fset))
        ind.scan_function(image, va, functions[va], fset, empty, md, base, on_call=on_call)
    return thunks, root_thunks, roots, calls_seen, tables


def apply(db: Path, names: dict[int, str], thunks: dict[int, int], roots: list[Root]) -> None:
    connection = sqlite3.connect(str(Path(db).resolve()))
    with connection:
        connection.execute("DROP TABLE IF EXISTS service_thunk")
        connection.execute("DROP TABLE IF EXISTS service_root")
        connection.execute("CREATE TABLE service_thunk(va INTEGER PRIMARY KEY, slot INTEGER NOT NULL, name TEXT NOT NULL)")
        connection.execute("""CREATE TABLE service_root(site_va INTEGER NOT NULL, caller_va INTEGER NOT NULL,
                              service TEXT NOT NULL, ident INTEGER, argument INTEGER NOT NULL,
                              struct_va INTEGER NOT NULL, entry_va INTEGER NOT NULL, indexed INTEGER NOT NULL)""")
        connection.executemany("INSERT INTO service_thunk VALUES (?,?,?)",
                               [(va, o, names.get(o, "-")) for va, o in thunks.items()])
        connection.executemany("INSERT INTO service_root VALUES (?,?,?,?,?,?,?,?)",
                               [(r.site, r.caller, r.service, r.ident, r.argument, r.struct_va, r.entry,
                                 int(r.indexed)) for r in roots])
    connection.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("cmd", choices=("scan", "apply"))
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--liro", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    names = service_names(args.liro)
    functions, code = ind.load(args.db)
    thunks, root_thunks, roots, calls, tables = scan(args.image.read_bytes(), functions, code, names)
    summary = {
        "named_slots": sum(1 for n in names.values() if n),
        "thunks": len(thunks),
        "root_thunks": dict(Counter(root_thunks.values())),
        "root_calls": dict(calls),
        "roots": len(roots),
        "distinct_entries": len({r.entry for r in roots}),
        "entries_not_indexed": len({r.entry for r in roots if not r.indexed}),
        "roots_by_service": dict(Counter(r.service for r in roots)),
        "config_tables": [{"service": t.service, "caller": f"0x{t.caller:08x}", "base": f"0x{t.base:08x}",
                           "stride": t.stride, "entry_offset": t.entry_offset, "records": len(t.records)}
                          for t in tables],
    }
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        with open(args.out / "thunks.tsv", "w", encoding="utf-8") as f:
            f.write("thunk_va\tslot\tservice\n")
            for va in sorted(thunks):
                f.write(f"0x{va:08x}\t0x{thunks[va]:03x}\t{names.get(thunks[va], '-')}\n")
        with open(args.out / "roots.tsv", "w", encoding="utf-8") as f:
            f.write("site_va\tcaller_va\tservice\tident\targ\tstruct_va\tentry_va\tindexed\n")
            for r in roots:
                ident = "" if r.ident is None else str(r.ident)
                arg = "table" if r.argument < 0 else f"r{r.argument}"
                f.write(f"0x{r.site:08x}\t0x{r.caller:08x}\t{r.service}\t{ident}\t{arg}\t"
                        f"0x{r.struct_va:08x}\t0x{r.entry:08x}\t{int(r.indexed)}\n")
        (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.cmd == "apply":
        apply(args.db, names, thunks, roots)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
