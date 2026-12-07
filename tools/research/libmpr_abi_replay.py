#!/usr/bin/env python3
"""Census and bounded replay of three libmpr.so ABI items (E2747).

The ILCE-6400 2.00 ``libmpr.so`` is a Thumb-2 ELF32 LE shared object linked at
load base 0.  This tool loads its ``PT_LOAD`` segments at their link addresses
in Unicorn and runs original instructions from exported or internal entries.
Every call that leaves the library goes through ``.plt`` (an ARM stub, or the
4-byte Thumb ``bx pc`` veneer in front of it) and is an *import stop*: the call
is recorded with its arguments and, unless the scenario's policy names the
import, the replay stops there.  A policy entry is a *labelled constructed
result* (it only selects a path or supplies a buffer); every policy that a
replay used is listed in its record, so no constructed value is hidden.
After a served import or constructed slot, r1-r3 and r12 hold ``CLOBBERED``
(AAPCS caller-saved registers), and an import whose provider code was decoded
is recorded with only the arguments it reads (``IMPORT_ARITY``).

Commands::

    python -m tools.research.libmpr_abi_replay census <libmpr.so> [--db <libmpr_map.sqlite>]
    python -m tools.research.libmpr_abi_replay replay <libmpr.so> --out <report.json>

``census`` lists every ``BL``/``BLX``/``B.W`` whose target is an ``osal_*`` PLT
entry (exhaustive halfword scan of ``.text``), checks that each site is an
instruction reached by recursive descent from the start of its function row,
and groups the sites by row.  It also audits the other ways to reach those
imports (other branch encodings, relocations, data words) and lists every
``LDR rX,[pc,#imm]`` in the reached code whose literal word is one of the E2747
queue ids (``QUEUE_IDS``), with any dynamic relocation of that literal word.
``replay`` runs the scenarios of E2747 and writes a JSON report whose
``receipt_sha256`` covers every recorded event.
"""
from __future__ import annotations

import argparse
import bisect
from collections import defaultdict
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import struct
import sys
from typing import Callable

EXPECTED_SHA256 = "40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12"

R_ARM_ABS32 = 2
R_ARM_GLOB_DAT = 21
R_ARM_JUMP_SLOT = 22
R_ARM_RELATIVE = 23
THUMB_VENEER = bytes.fromhex("7847c046")  # bx pc ; mov r8, r8

# Unicorn address plan (all outside the image: PT_LOAD ends below 0x00d00000).
IMPORT_BASE = 0x0F000000   # one word per undefined dynsym entry (data imports)
SENTINEL = 0x0FF00000      # return address of every replay
STOP_BASE = 0x0FE00000     # constructed stop slots (vtable entries, callbacks)
HEAP_BASE = 0x20000000
HEAP_SIZE = 0x00400000
STACK_TOP = 0x7F000000
STACK_SIZE = 0x00100000

# AAPCS: r1-r3 and r12 are not preserved across a call.  After a served import
# or constructed slot (a host model or a constructed result), they hold this
# marker, so no value the callee would have clobbered can look like an argument
# of the next recorded call.  A model that returns a second result in r1 writes
# it after the marker.  Served internal stops (logger elisions) are not marked:
# the caller and callee are in one image and the compiler may rely on the
# callee's real register use.
CLOBBERED = 0xCCCCCCCC

# Arguments an import reads, where its provider code was decoded; any other
# import is recorded with r0-r3 as raw registers.
#   osal_snd_sync_direct(queue, block): libosal_uipc.so 0x4134 returns
#   0xfffffc00 for a null block or a size word block[0] <= 0x10 and overwrites
#   r2 at 0x41a2 before reading it; for a queue without bit 15 it calls
#   u_osal_snd_sync_direct 0x26a8, which passes only {r0, r1} to ioctl
#   0x80000006 and overwrites r2 at 0x26ae.
IMPORT_ARITY = {"osal_snd_sync_direct": 2}

# Destination queue ids named in E2747.  The census lists every
# LDR rX,[pc,#imm] in the reached code of the OSAL rows whose literal word is
# one of them, and whether that literal word carries a dynamic relocation.
QUEUE_IDS = (0x0061003C, 0x00930101, 0x00910040, 0x00910041, 0x00910042, 0x0090013D, 0x00920277,
             0x008F013A, 0x008F0313, 0x008F0139, 0x00A00214, 0x00A08216, 0x019C0506, 0x00AF816F,
             0x0055001F, 0x00C70047)


# --------------------------------------------------------------------------- ELF view

@dataclass
class Lib:
    path: Path
    data: bytes
    segments: list            # (vaddr, offset, filesz, memsz, flags)
    sections: dict            # name -> (addr, offset, size)
    dynsym: list              # (name, value, size, type, shndx)
    exports: dict             # va & ~1 -> [names]
    relocs: dict              # offset -> (type, symbol name or None)
    plt: dict                 # address -> import name (ARM stub and Thumb veneer)
    veneers: set              # Thumb veneer addresses

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def off(self, va: int) -> int | None:
        for v, o, fs, _ms, _f in self.segments:
            if v <= va < v + fs:
                return o + va - v
        return None

    def u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.data, self.off(va))[0]

    def u16(self, va: int) -> int:
        return struct.unpack_from("<H", self.data, self.off(va))[0]

    def cstr(self, va: int, limit: int = 256) -> str | None:
        o = self.off(va)
        if o is None:
            return None
        end = self.data.find(b"\0", o, o + limit)
        if end < 0:
            return None
        return self.data[o:end].decode("latin-1")

    def text_range(self) -> tuple[int, int]:
        a, _o, s = self.sections[".text"]
        return a, a + s


def _arm_imm(word: int) -> int:
    rot = (word >> 8) & 0xF
    v = word & 0xFF
    return ((v >> (2 * rot)) | (v << (32 - 2 * rot))) & 0xFFFFFFFF if rot else v


def decode_plt(data: bytes, plt_addr: int, plt_off: int, plt_size: int,
               got_to_symbol: dict) -> tuple[dict, set]:
    """Map each ARM PLT stub (add ip,pc ; add ip,ip ; ldr pc,[ip,#]!) to its GOT symbol.

    A Thumb ``bx pc ; nop`` word directly in front of a stub is a veneer of the
    same import.  The 20-byte PLT header is skipped.
    """
    plt: dict = {}
    veneers: set = set()
    a = plt_addr + 20
    while a + 12 <= plt_addr + plt_size:
        o = plt_off + (a - plt_addr)
        w0, w1, w2 = struct.unpack_from("<III", data, o)
        if (w0 & 0xFFFFF000) == 0xE28FC000 and (w1 & 0xFFFFF000) == 0xE28CC000 \
                and (w2 & 0xFFFFF000) == 0xE5BCF000:
            got = (a + 8 + _arm_imm(w0) + _arm_imm(w1) + (w2 & 0xFFF)) & 0xFFFFFFFF
            name = got_to_symbol.get(got, f"?got_{got:#x}")
            plt[a] = name
            if data[o - 4:o] == THUMB_VENEER:
                plt[a - 4] = name
                veneers.add(a - 4)
            a += 12
        else:
            a += 4
    return plt, veneers


def load_lib(path: Path) -> Lib:
    data = Path(path).read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1 or struct.unpack_from("<H", data, 18)[0] != 40:
        raise ValueError(f"{path}: not an ELF32 LE ARM image")
    e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 42)
    segments = []
    for i in range(e_phnum):
        p_type, p_off, p_va, _pa, p_fs, p_ms, p_fl, _al = struct.unpack_from("<IIIIIIII", data, e_phoff + i * e_phentsize)
        if p_type == 1:
            segments.append((p_va, p_off, p_fs, p_ms, p_fl))
    raw = [struct.unpack_from("<IIIIIIIIII", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = raw[e_shstrndx]

    def secname(off: int) -> str:
        o = shstr[4] + off
        return data[o:data.index(b"\0", o)].decode()

    sections = {secname(s[0]): (s[3], s[4], s[5]) for s in raw}
    by_name = {secname(s[0]): s for s in raw}
    ds = by_name[".dynsym"]
    dstr_off = by_name[".dynstr"][4]
    dynsym = []
    for k in range(ds[4], ds[4] + ds[5], 16):
        st_name, st_value, st_size, st_info, _o, st_shndx = struct.unpack_from("<IIIBBH", data, k)
        o = dstr_off + st_name
        name = data[o:data.index(b"\0", o)].decode("latin-1")
        dynsym.append((name, st_value, st_size, st_info & 0xF, st_shndx))
    exports: dict = defaultdict(list)
    for name, value, _size, typ, shndx in dynsym:
        if shndx != 0 and typ in (1, 2) and name:
            exports[value & ~1].append(name)
    relocs: dict = {}
    got_to_symbol: dict = {}
    for nm in (".rel.dyn", ".rel.plt"):
        if nm not in sections:
            continue
        _a, ro, rs = sections[nm]
        for k in range(ro, ro + rs, 8):
            r_off, info = struct.unpack_from("<II", data, k)
            typ, si = info & 0xFF, info >> 8
            sym = dynsym[si][0] if si else None
            relocs[r_off] = (typ, sym)
            if typ == R_ARM_JUMP_SLOT:
                got_to_symbol[r_off] = sym
    pa, po, ps = sections[".plt"]
    plt, veneers = decode_plt(data, pa, po, ps, got_to_symbol)
    return Lib(Path(path), data, segments, sections, dynsym, dict(exports), relocs, plt, veneers)


# --------------------------------------------------------------------------- branch scan

def decode_t32_branch(h1: int, h2: int, address: int) -> tuple[int, str] | None:
    """Decode a 32-bit Thumb BL / BLX(imm) / B.W (T4) at ``address``; None otherwise."""
    if (h1 & 0xF800) != 0xF000:
        return None
    s = (h1 >> 10) & 1
    j1 = (h2 >> 13) & 1
    j2 = (h2 >> 11) & 1
    i1 = 1 ^ (j1 ^ s)
    i2 = 1 ^ (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
    if s:
        imm -= 1 << 25
    pc = address + 4
    if (h2 & 0xD000) == 0xD000:
        return (pc + imm) & 0xFFFFFFFF, "bl"
    if (h2 & 0xD000) == 0xC000:
        if h2 & 1:
            return None  # BLX with H bit set is UNDEFINED
        return ((pc & ~3) + imm) & 0xFFFFFFFF, "blx"
    if (h2 & 0xD000) == 0x9000:
        return (pc + imm) & 0xFFFFFFFF, "b.w"
    return None


def import_call_sites(lib: Lib, prefix: str) -> list[dict]:
    """Every halfword-aligned BL/BLX/B.W in .text reaching an import named ``prefix*``.

    A ``BLX #imm`` must reach the ARM stub (state change), a ``BL`` or ``B.W``
    must reach the Thumb veneer (no state change); other combinations would
    execute the wrong instruction set and are not counted.
    """
    ta, to, ts = lib.sections[".text"]
    out = []
    for p in range(0, ts - 2, 2):
        h1, h2 = struct.unpack_from("<HH", lib.data, to + p)
        dec = decode_t32_branch(h1, h2, ta + p)
        if dec is None:
            continue
        target, kind = dec
        name = lib.plt.get(target)
        if not name or not name.startswith(prefix):
            continue
        if (kind == "blx") != (target not in lib.veneers):
            continue
        out.append({"site": ta + p, "target": target, "kind": kind, "import": name})
    return out


def _sext(v: int, bits: int) -> int:
    return v - (1 << bits) if (v >> (bits - 1)) & 1 else v


def import_reference_audit(lib: Lib, prefix: str) -> dict:
    """References to ``prefix*`` imports that ``import_call_sites`` does not count.

    Counts (all expected 0): halfword-aligned B<c>.W (T3), B<c> (T1) and B (T2)
    in ``.text`` whose target is one of the imports' PLT stubs or veneers;
    dynamic relocations naming such an import other than R_ARM_JUMP_SLOT (a
    GOT-loaded function pointer); aligned words in any PT_LOAD file image equal
    to such a PLT address (with or without bit 0).
    """
    targets = {a for a, n in lib.plt.items() if n.startswith(prefix)}
    ta, to, ts = lib.sections[".text"]
    other = []
    for p in range(0, ts - 2, 2):
        h1, h2 = struct.unpack_from("<HH", lib.data, to + p)
        a = ta + p
        t = None
        if (h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0x8000 and ((h1 >> 6) & 0xF) < 0xE:
            imm = (((h1 >> 10) & 1) << 20 | ((h2 >> 11) & 1) << 19 | ((h2 >> 13) & 1) << 18
                   | (h1 & 0x3F) << 12 | (h2 & 0x7FF) << 1)  # S:J2:J1:imm6:imm11:0
            t = a + 4 + _sext(imm, 21)
        elif (h1 & 0xF000) == 0xD000 and ((h1 >> 8) & 0xF) < 0xE:
            t = a + 4 + _sext((h1 & 0xFF) << 1, 9)
        elif (h1 & 0xF800) == 0xE000:
            t = a + 4 + _sext((h1 & 0x7FF) << 1, 12)
        if t in targets:
            other.append(f"{a:#x}")
    relocs = [f"{o:#x}" for o, (typ, sym) in lib.relocs.items()
              if sym and sym.startswith(prefix) and typ != R_ARM_JUMP_SLOT]
    words = []
    for v, o, fs, _ms, _f in lib.segments:
        for k in range(0, fs - 3, 4):
            w = struct.unpack_from("<I", lib.data, o + k)[0]
            if (w & ~1) in targets:
                words.append(f"{v + k:#x}")
    return {"other_branch_encodings": other, "non_jump_slot_relocations": relocs, "words_equal_to_plt": words}


def reach(lib: Lib, entry: int, end: int, md=None) -> tuple[set, list]:
    """Instruction starts reached by recursive descent from ``entry`` inside [entry, end).

    Follows fall-through, conditional and unconditional branches and CBZ/CBNZ
    inside the row; stops a path at ``pop {..pc}``, ``bx``, ``ldr pc``, a branch
    leaving the row, ``tbb``/``tbh`` (reported as an open table).
    """
    import capstone as cs  # local import: census only
    if md is None:
        md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    seen: set = set()
    open_tables: list = []
    work = [entry]
    base_off = lib.off(entry)
    blob = lib.data[base_off:base_off + (end - entry)]
    while work:
        a = work.pop()
        while entry <= a < end and a not in seen:
            insns = list(md.disasm(blob[a - entry:a - entry + 4], a, count=1))
            if not insns:
                break
            i = insns[0]
            seen.add(a)
            mn, ops = i.mnemonic, i.op_str
            nxt = a + i.size
            if mn in ("tbb", "tbh"):
                open_tables.append(a)
                break
            if mn.startswith("pop") and "pc" in ops:
                break
            if mn in ("bx",) or (mn.startswith("ldr") and ops.startswith("pc")) or (mn.startswith("mov") and ops.startswith("pc")):
                break
            if mn in ("b", "b.w") and ops.startswith("#"):
                t = int(ops[1:], 16)
                if entry <= t < end:
                    work.append(t)
                break
            if (mn.startswith("b") and len(mn) in (3, 5) and mn not in ("bl", "bic", "bfc", "bfi", "blx", "bkpt")
                    and ops.startswith("#")) or mn in ("cbz", "cbnz"):
                t = int(ops.split("#")[-1], 16)
                if entry <= t < end:
                    work.append(t)
            a = nxt
    return seen, open_tables


def pc_literal(address: int, op_str: str) -> int | None:
    """Literal address of a Thumb ``LDR rX,[pc,#imm]`` (Align(PC, 4) + imm), else None."""
    mt = re.fullmatch(r"\w+, \[pc, #(-?0x[0-9a-f]+|-?\d+)\]", op_str)
    if not mt:
        return None
    return ((address + 4) & ~3) + int(mt.group(1), 0)


def queue_literal_sites(lib: Lib, addrs: set, md=None) -> tuple[int, list]:
    """Count the PC-relative literal loads at ``addrs``; return those loading a ``QUEUE_IDS`` word."""
    import capstone as cs
    if md is None:
        md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    loads = 0
    hits = []
    for a in sorted(addrs):
        o = lib.off(a)
        insns = list(md.disasm(lib.data[o:o + 4], a, count=1))
        if not insns or not insns[0].mnemonic.startswith("ldr"):
            continue
        lit = pc_literal(a, insns[0].op_str)
        if lit is None:
            continue
        loads += 1
        word = lib.u32(lit)
        if word in QUEUE_IDS:
            rel = lib.relocs.get(lit)
            hits.append({"site": f"{a:#x}", "literal": f"{lit:#x}", "value": f"{word:#010x}",
                         "relocation": rel[0] if rel else None})
    return loads, hits


def function_rows(db: Path) -> tuple[list, dict]:
    con = sqlite3.connect(db)
    rows = sorted(r[0] for r in con.execute("SELECT vaddr FROM functions"))
    names = dict(con.execute("SELECT vaddr, name FROM functions"))
    return rows, names


def census(lib: Lib, db: Path) -> dict:
    rows, names = function_rows(db)
    sites = import_call_sites(lib, "osal_")
    # Direct BL targets (Thumb to Thumb) are extra entries: a row of the index
    # can hold a second function that has no .ARM.exidx start of its own.
    ta, to, ts = lib.sections[".text"]
    bl_entries: dict = defaultdict(set)
    for p in range(0, ts - 2, 2):
        h1, h2 = struct.unpack_from("<HH", lib.data, to + p)
        dec = decode_t32_branch(h1, h2, ta + p)
        if dec and dec[1] == "bl" and ta <= dec[0] < ta + ts:
            bl_entries[dec[0]].add(ta + p)
    by_row: dict = defaultdict(list)
    for s in sites:
        r = rows[bisect.bisect_right(rows, s["site"]) - 1]
        by_row[r].append(s)
    out_rows = []
    unreached = 0
    open_rows = 0
    literal_loads = 0
    queue_sites: list = []
    for r in sorted(by_row):
        i = bisect.bisect_left(rows, r)
        end = rows[i + 1] if i + 1 < len(rows) else lib.text_range()[1]
        seen, tables = reach(lib, r, end)
        extra = {}
        for t in sorted(x for x in bl_entries if r < x < end and x not in seen):
            more, tb = reach(lib, t, end)
            tables += tb
            for a in more:
                extra.setdefault(a, t)
        n, hits = queue_literal_sites(lib, seen | set(extra))
        literal_loads += n
        queue_sites += [dict(h, row=f"{r:#010x}") for h in hits]
        rec = []
        for s in by_row[r]:
            if s["site"] in seen:
                how = "row-entry"
            elif s["site"] in extra:
                e = extra[s["site"]]
                how = f"bl-entry {e:#x} (BL from {min(bl_entries[e]):#x})"
            else:
                how = None
            unreached += 0 if how else 1
            rec.append({"site": f"{s['site']:#010x}", "import": s["import"], "kind": s["kind"], "reached": how})
        open_rows += 1 if tables else 0
        out_rows.append({"row": f"{r:#010x}", "size": end - r, "name": names.get(r), "open_tables": [f"{t:#x}" for t in tables],
                         "sites": rec})
    per_import: dict = defaultdict(int)
    for s in sites:
        per_import[s["import"]] += 1
    stubs = sorted({(a, n) for a, n in lib.plt.items() if n.startswith("osal_") and a not in lib.veneers})
    ro_a, _ro_o, ro_s = lib.sections[".rodata"]
    found = {int(s["value"], 16) for s in queue_sites}
    audit = import_reference_audit(lib, "osal_")
    return {
        "image_sha256": lib.sha256,
        "osal_imports": [{"import": n, "plt": f"{a:#x}", "veneer": f"{a - 4:#x}" if (a - 4) in lib.veneers else None,
                          "call_sites": per_import.get(n, 0)} for a, n in stubs],
        "sites": len(sites), "rows": len(out_rows), "sites_not_reached": unreached, "rows_with_open_tables": open_rows,
        "osal_other_branch_encodings": len(audit["other_branch_encodings"]),
        "osal_non_jump_slot_relocations": len(audit["non_jump_slot_relocations"]),
        "words_equal_to_osal_plt": len(audit["words_equal_to_plt"]),
        "osal_reference_audit": audit,
        "pc_literal_loads_in_rows": literal_loads,
        "queue_literal_sites": len(queue_sites),
        "queue_literal_sites_with_relocation": sum(1 for s in queue_sites if s["relocation"] is not None),
        "queue_ids_without_literal_site": [f"{q:#010x}" for q in QUEUE_IDS if q not in found],
        "queue_ids_inside_rodata": [f"{q:#010x}" for q in QUEUE_IDS if ro_a <= q < ro_a + ro_s],
        "queue_literal_detail": queue_sites,
        "by_row": out_rows,
    }


# --------------------------------------------------------------------------- Unicorn machine

class ReplayStop(Exception):
    pass


@dataclass
class Event:
    kind: str                 # import | stop-slot | return
    name: str
    pc: int
    lr: int
    args: list
    stack: list
    served: str               # "stop" or the label of the constructed result
    deref: dict = field(default_factory=dict)  # arg index -> first 32 bytes when it points to stack/heap

    def as_dict(self) -> dict:
        return {"kind": self.kind, "name": self.name, "pc": f"{self.pc:#x}", "return_to": f"{self.lr & ~1:#x}",
                "args": [f"{a:#x}" for a in self.args], "stack": [f"{a:#x}" for a in self.stack], "served": self.served,
                "deref": self.deref}


Policy = Callable[["Machine", list], tuple[str, int | None]]


class Machine:
    """libmpr.so at link base 0 in a Unicorn ARM (Thumb) CPU with import stops."""

    def __init__(self, lib: Lib):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED
        from unicorn import arm_const as A
        self.A = A
        self.lib = lib
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        lo = min(v for v, *_ in lib.segments) & ~0xFFF
        hi = (max(v + ms for v, _o, _fs, ms, _f in lib.segments) + 0xFFF) & ~0xFFF
        self.uc.mem_map(lo, hi - lo)
        for v, o, fs, _ms, _f in lib.segments:
            self.uc.mem_write(v, lib.data[o:o + fs])
        # Dynamic relocations at load base 0: RELATIVE leaves the in-place word
        # unchanged; a symbol relocation to an undefined import gets a stop
        # address so that a call through it is recorded like a PLT call.
        undef = {n: i for i, (n, _v, _s, _t, sh) in enumerate(lib.dynsym) if sh == 0 and n}
        self.import_slots = {}
        for off, (typ, sym) in lib.relocs.items():
            if typ in (R_ARM_ABS32, R_ARM_GLOB_DAT) and sym in undef:
                slot = IMPORT_BASE + 4 * undef[sym]
                self.import_slots[slot] = sym
                self.uc.mem_write(off, struct.pack("<I", slot))
        self.uc.mem_map(IMPORT_BASE, 0x10000)
        self.uc.mem_map(STOP_BASE, 0x10000)
        self.uc.mem_map(SENTINEL, 0x1000)
        self.uc.mem_map(HEAP_BASE, HEAP_SIZE)
        self.uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)
        self.heap_next = HEAP_BASE
        self.stop_slots: dict = {}
        self.events: list[Event] = []
        self.policy: dict = {}
        self.used: set = set()
        self.steps = 0
        self.uc.hook_add(UC_HOOK_CODE, self._on_code, begin=lib.sections[".plt"][0],
                         end=lib.sections[".plt"][0] + lib.sections[".plt"][2])
        self.uc.hook_add(UC_HOOK_CODE, self._on_code, begin=IMPORT_BASE, end=IMPORT_BASE + 0x10000)
        self.uc.hook_add(UC_HOOK_CODE, self._on_code, begin=STOP_BASE, end=STOP_BASE + 0x10000)
        self.uc.hook_add(UC_HOOK_CODE, self._on_code, begin=SENTINEL, end=SENTINEL + 0x1000)
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_fault)
        self.stop_reason = None
        self.fault = None
        self.internal_stops: dict = {}

    def add_internal_stop(self, address: int, label: str) -> None:
        """Stop (and record) when original code reaches ``address`` (e.g. a logger entry)."""
        from unicorn import UC_HOOK_CODE
        if address not in self.internal_stops:
            self.internal_stops[address] = label
            self.uc.hook_add(UC_HOOK_CODE, self._on_code, begin=address, end=address)

    # memory helpers
    def alloc(self, size: int, fill: int = 0) -> int:
        a = (self.heap_next + 15) & ~15
        self.heap_next = a + size
        self.uc.mem_write(a, bytes([fill]) * size)
        return a

    def put(self, data: bytes) -> int:
        a = self.alloc(len(data) + 1)
        self.uc.mem_write(a, data)
        return a

    def w32(self, a: int, v: int) -> None:
        self.uc.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def r32(self, a: int) -> int:
        return struct.unpack("<I", bytes(self.uc.mem_read(a, 4)))[0]

    def read(self, a: int, n: int) -> bytes:
        return bytes(self.uc.mem_read(a, n))

    def rstr(self, a: int, n: int = 256) -> str:
        b = self.read(a, n)
        return b.split(b"\0")[0].decode("latin-1")

    def stop_slot(self, label: str) -> int:
        """A constructed code address: reaching it records ``label`` and applies policy[label]."""
        a = STOP_BASE + 0x10 * len(self.stop_slots)
        self.stop_slots[a] = label
        return a | 1

    def reg(self, n: int) -> int:
        return self.uc.reg_read(getattr(self.A, f"UC_ARM_REG_R{n}"))

    def set_reg(self, n: int, v: int) -> None:
        self.uc.reg_write(getattr(self.A, f"UC_ARM_REG_R{n}"), v & 0xFFFFFFFF)

    # hooks
    def _on_fault(self, uc, access, address, size, value, data):
        self.fault = {"access": access, "address": f"{address:#x}",
                      "pc": f"{uc.reg_read(self.A.UC_ARM_REG_PC):#x}"}
        return False

    def _on_code(self, uc, address, size, data):
        A = self.A
        if SENTINEL <= address < SENTINEL + 0x1000:
            self.stop_reason = "returned"
            uc.emu_stop()
            return
        if address in self.lib.plt:
            kind, name = "import", self.lib.plt[address]
        elif address in self.import_slots:
            kind, name = "import", self.import_slots[address]
        elif address & ~1 in self.stop_slots:
            kind, name = "stop-slot", self.stop_slots[address & ~1]
        elif address in self.internal_stops:
            kind, name = "internal-stop", self.internal_stops[address]
        else:
            return  # inside a stub body after its first instruction cannot happen (we redirect)
        sp = uc.reg_read(A.UC_ARM_REG_SP)
        lr = uc.reg_read(A.UC_ARM_REG_LR)
        nargs = IMPORT_ARITY.get(name, 4) if kind == "import" else 4
        args = [self.reg(i) for i in range(nargs)]
        stack = [self.r32(sp + 4 * i) for i in range(4)]
        deref = {}
        for i, v in enumerate(args):
            if HEAP_BASE <= v < HEAP_BASE + HEAP_SIZE - 32 or STACK_TOP - STACK_SIZE <= v < STACK_TOP - 32:
                deref[f"r{i}"] = self.read(v, 32).hex()
        handler = self.policy.get(name)
        if handler is None:
            self.events.append(Event(kind, name, address, lr, args, stack, "stop", deref))
            self.stop_reason = f"{kind}-stop:{name}"
            uc.emu_stop()
            return
        if kind != "internal-stop":
            for n in (1, 2, 3, 12):
                self.set_reg(n, CLOBBERED)
        label, value = handler(self, args)
        self.used.add(f"{name}: {label}")
        self.events.append(Event(kind, name, address, lr, args, stack, label, deref))
        if value is not None:
            self.set_reg(0, value)
        uc.reg_write(A.UC_ARM_REG_PC, lr)

    def call(self, entry: int, args=(), stack_args=(), policy=None, limit: int = 2_000_000) -> dict:
        A = self.A
        self.policy = dict(policy or {})
        self.events = []
        self.used = set()
        self.stop_reason = None
        self.fault = None
        sp = STACK_TOP - 0x1000
        for i, v in enumerate(stack_args):
            self.w32(sp + 4 * i, v)
        for i in range(13):
            self.uc.reg_write(getattr(A, f"UC_ARM_REG_R{i}"), 0)
        for i, v in enumerate(args):
            self.set_reg(i, v)
        self.uc.reg_write(A.UC_ARM_REG_SP, sp)
        self.uc.reg_write(A.UC_ARM_REG_LR, SENTINEL | 1)
        try:
            self.uc.emu_start(entry | 1, SENTINEL + 0x800, count=limit)
        except Exception as exc:  # unicorn.UcError
            if self.fault is None:
                self.fault = {"error": str(exc), "pc": f"{self.uc.reg_read(A.UC_ARM_REG_PC):#x}"}
        if self.stop_reason is None:
            self.stop_reason = "fault" if self.fault else "instruction-limit"
        return {
            "entry": f"{entry:#x}",
            "stop": self.stop_reason,
            "r0": f"{self.reg(0):#x}",
            "fault": self.fault,
            "events": [e.as_dict() for e in self.events],
            "constructed": sorted(self.used),
        }


# --------------------------------------------------------------------------- labelled policies

def ret(value: int, label: str | None = None) -> Policy:
    return lambda m, a: (label or f"constructed return {value:#x}", value)


def host_memcpy(m: Machine, a: list):
    if a[2]:
        m.uc.mem_write(a[0], m.read(a[1], a[2]))
    return "host model of libc memcpy (dst, src, n) -> dst", a[0]


def host_memset(m: Machine, a: list):
    if a[2]:
        m.uc.mem_write(a[0], bytes([a[1] & 0xFF]) * a[2])
    return "host model of libc memset (dst, c, n) -> dst", a[0]


def host_strlen(m: Machine, a: list):
    return "host model of libc strlen", len(m.rstr(a[0], 4096).encode("latin-1"))


def _cmp(x: bytes, y: bytes) -> int:
    return 0 if x == y else (-1 if x < y else 1)


def host_strcmp(m: Machine, a: list):
    return "host model of libc strcmp (sign only)", _cmp(m.rstr(a[0]).encode("latin-1"), m.rstr(a[1]).encode("latin-1")) & 0xFFFFFFFF


def host_strncmp(m: Machine, a: list):
    n = a[2]
    x = m.rstr(a[0]).encode("latin-1")[:n]
    y = m.rstr(a[1]).encode("latin-1")[:n]
    return "host model of libc strncmp (sign only)", _cmp(x, y) & 0xFFFFFFFF


def host_uidivmod(m: Machine, a: list):
    if a[1] == 0:
        raise ReplayStop("division by zero")
    m.set_reg(1, a[0] % a[1])
    return "host model of libgcc __aeabi_uidivmod (r0 = n / d, r1 = n % d)", a[0] // a[1]


LIBC = {"__aeabi_uidivmod": host_uidivmod, "memcpy": host_memcpy, "memset": host_memset, "strlen": host_strlen,
        "strcmp": host_strcmp, "strncmp": host_strncmp}
def osal_service(record: dict | None = None) -> dict:
    """Labelled constructed UIPC results: every call succeeds and is recorded.

    ``osal_valloc_msg_wait`` hands out a fresh zeroed heap block of the asked
    size (with 16 header bytes in front, as the UIPC pool does in E0017);
    ``osal_snd_sync_direct`` leaves the caller's block unchanged (reply words
    stay as the caller wrote them) and returns 0.  ``record`` collects a copy of
    each sent message for the report.
    """
    rec = record if record is not None else {}

    def valloc(m, a):
        blk = m.alloc(a[2] + 0x10) + 0x10
        m.w32(a[1], blk)
        rec.setdefault("valloc", []).append({"queue": f"{a[0]:#x}", "size": a[2], "flag": a[3], "block": f"{blk:#x}"})
        return f"constructed osal_valloc_msg_wait = 0, *out = fresh block of {a[2]:#x} bytes", 0

    def sent(tag):
        def f(m, a):
            n = rec.setdefault("size_of", {}).get(a[1], 0x40)
            rec.setdefault(tag, []).append({"queue": f"{a[0]:#x}", "msg": f"{a[1]:#x}", "header_m4": f"{m.r32(a[1] - 4):#x}",
                                            "bytes": m.read(a[1], min(n, 0x40)).hex()})
            return f"constructed {tag} = 0", 0
        return f

    def direct(m, a):
        size = m.r32(a[1])  # the block's own size word (+0)
        rec.setdefault("osal_snd_sync_direct", []).append({"queue": f"{a[0]:#x}", "size_word": size,
                                                           "msg": m.read(a[1], min(size, 0x40)).hex()})
        return "constructed osal_snd_sync_direct = 0 (block unchanged)", 0

    return {"osal_valloc_msg_wait": valloc, "osal_snd_msg": sent("osal_snd_msg"),
            "osal_snd_sync_msg": sent("osal_snd_sync_msg"), "osal_snd_sync_direct": direct,
            "osal_free_msg": ret(0, "constructed osal_free_msg = 0"),
            "vsnprintf": ret(0, "constructed vsnprintf = 0 (empty text)")}


LOCKS = {"pthread_mutex_lock": ret(0, "constructed pthread_mutex_lock = 0 (uncontended)"),
         "pthread_mutex_unlock": ret(0, "constructed pthread_mutex_unlock = 0")}


# --------------------------------------------------------------------------- scenarios

def scenarios_osal(lib: Lib) -> dict:
    """M1A osal-uipc-bridge: request/reply, direct-sync and send-only wrappers."""
    out = {}
    m = Machine(lib)

    # 1. Mem_DmmAccess SendAndReceiveDmmMsg (0x718db0): strict, then the
    #    reply-queue round trip with constructed OSAL results.
    req = m.alloc(0x18)
    m.uc.mem_write(req, bytes(range(0x11, 0x11 + 0x18)))
    out["dmm_send_receive_strict"] = m.call(0x718DB0, [req, 0, 0])
    msg = m.alloc(0x40) + 0x10
    reply = m.alloc(0x40)
    m.uc.mem_write(reply, struct.pack("<HhHHH", 0x0105, 0, 0x0018, 0x0004, 0))
    reply_box = {}

    def dyn_id(mm, a):
        if a[0] & 0x40:
            return "constructed osal_dynamic_id release = 0", 0
        mm.w32(a[2], 0x80001001)
        reply_box["qid"] = 0x80001001
        return "constructed osal_dynamic_id = 0, *out = 0x80001001 (E0022 allocation form)", 0

    def valloc(mm, a):
        mm.w32(a[1], msg)
        return f"constructed osal_valloc_msg_wait = 0, *out = {msg:#x}", 0

    def rcv(mm, a):
        mm.w32(a[1], reply)
        return f"constructed osal_rcv_msg_tmo = 0, *out = {reply:#x} (reply error 0)", 0

    pol = dict(LIBC)
    pol.update({"osal_dynamic_id": dyn_id, "osal_valloc_msg_wait": valloc, "osal_snd_msg": ret(0),
                "osal_rcv_msg_tmo": rcv, "osal_free_msg": ret(0)})
    res = m.call(0x718DB0, [req, 0, 0], policy=pol)
    res["sent_message"] = m.read(msg - 4, 0x1C).hex()
    out["dmm_send_receive_roundtrip"] = res
    # reply carries a nonzero error halfword at +2: the error path through 0x718d8c
    m.uc.mem_write(reply, struct.pack("<HhHHH", 0x0105, -3, 0x0018, 0x0004, 0))
    out["dmm_send_receive_reply_error"] = m.call(0x718DB0, [req, 0, 0], policy=pol)

    # 2. SacLib::CallSaLoad family (0x7195e0) strict to the first import.
    out["saclib_callsaload_strict"] = m.call(0x7195E0, [m.alloc(0x40), m.alloc(0x40), 0, 0])

    # 3. UpmCtrl::SetFullPower (0x7272bc): globals at 0xce9e44..0xce9e4c are
    #    zero in the image (.bss); a constructed handle at 0xce9e4c selects the send path.
    mutex = m.alloc(0x40)
    m.w32(0xCE9E48, mutex)
    m2 = Machine(lib)
    m2.w32(0xCE9E48, m2.alloc(0x40))
    m2.add_internal_stop(0x7CCE48, "logger 0x7cce48 (print helper, tail-calls 0x7cbf38)")
    out["upm_setfullpower_no_handle"] = m2.call(0x7272BC, [], policy=dict(LIBC, **LOCKS))
    m.w32(0xCE9E44, 0)
    m.w32(0xCE9E4C, 0x00ABCD01)
    out["upm_setfullpower_strict"] = m.call(0x7272BC, [], policy=dict(LIBC, **LOCKS))
    box = {}

    def direct(mm, a):
        box["msg"] = mm.read(a[1], 0x20).hex()
        mm.w32(a[1] + 0x1C, 0)
        return "constructed osal_snd_sync_direct = 0, reply word +0x1c = 0", 0
    m.w32(0xCE9E44, 0)
    res = m.call(0x7272BC, [], policy=dict(LIBC, **LOCKS, osal_snd_sync_direct=direct))
    res["direct_message"] = box.get("msg")
    out["upm_setfullpower_already_full"] = res

    # 4. Log/time wrappers: strict to the first import, then with the labelled
    #    constructed UIPC service to read the message layout written by original code.
    t = m.alloc(8)
    out["utimer_gettime_0x33ab0c_null"] = m.call(0x33AB0C, [0], policy=dict(LIBC))
    out["utimer_gettime_0x33ab0c_strict"] = m.call(0x33AB0C, [t], policy=dict(LIBC))
    text = m.put(b"0123456789abcdef")
    out["log_submit_0x33ab64_null"] = m.call(0x33AB64, [0, 16], policy=dict(LIBC))
    out["log_submit_0x33ab64_strict"] = m.call(0x33AB64, [text, 16], policy=dict(LIBC))
    rec: dict = {}
    out["log_submit_0x33ab64_service"] = m.call(0x33AB64, [text, 16], policy=dict(LIBC, **osal_service(rec)))
    out["log_submit_0x33ab64_service"]["uipc"] = rec
    fmt = m.put(b"fmt %d")
    out["log_printf_0x504af8_strict"] = m.call(0x504AF8, [0x1234, 0x56789ABC, 0x77, fmt], policy=dict(LIBC))
    rec = {}
    out["log_printf_0x504af8_service"] = m.call(0x504AF8, [0x1234, 0x56789ABC, 0x77, fmt],
                                                policy=dict(LIBC, **osal_service(rec)))
    out["log_printf_0x504af8_service"]["uipc"] = rec
    for name, va, args in (("report_8f0139_0x721dec", 0x721DEC, [0x1234, 0x56789ABC, 0x77, fmt]),
                           ("gps_get_0x4ff1c4", 0x4FF1C4, [m.alloc(0x100), 0, 0, 0]),
                           ("meta_supplier_0x505fe8", 0x505FE8, [m.alloc(0x400), m.alloc(0x400), 0, 0]),
                           ("codec_msgsnd_0x361058", 0x361058, [m.alloc(0x40), 0, 0, 0]),
                           ("codec_msgrcv_0x361128", 0x361128, [m.alloc(0x40), 0, 0, 0]),
                           ("utimer_direct_0x7111ec", 0x7111EC, [0, 0, 0, 0]),
                           ("thread_create_0x721a10", 0x721A10, [m.alloc(0x80), m.alloc(0x80), 0, 0])):
        out[name] = m.call(va, args, policy=dict(LIBC))
    new = {"_Znwj": lambda mm, a: ("constructed operator new(n) = fresh zeroed heap block", mm.alloc(a[0]))}
    out["upm_cb_register_0x727250_strict"] = m.call(0x727250, [m.alloc(0x40), 0, 0, 0], policy=dict(LIBC, **new))

    def dyn_alloc(mm, a):
        mm.w32(a[2], 0x80001002)
        return "constructed osal_dynamic_id = 0, *out = 0x80001002 (E0022 allocation form)", 0
    m.w32(0xCE9E4C, 0)
    pol = dict(LIBC, **new, pthread_mutex_init=ret(0, "constructed pthread_mutex_init = 0"),
               pthread_cond_init=ret(0, "constructed pthread_cond_init = 0"), osal_dynamic_id=dyn_alloc)
    r = m.call(0x727250, [m.alloc(0x40), 0, 0, 0], policy=pol)
    r["upm_handle_0xce9e4c"] = f"{m.r32(0xCE9E4C):#x}"
    out["upm_cb_register_0x727250"] = r
    return out


def _new_policy() -> dict:
    def new(m, a):
        return "constructed operator new(n) = fresh zeroed heap block", m.alloc(max(a[0], 4))
    return {"_Znwj": new, "_Znaj": new}


def scenarios_fea(lib: Lib) -> dict:
    """M1B fea-core-lifecycle: MprIf -> FeaIf -> FeaCore queue -> core thread dispatch."""
    out = {}
    m = Machine(lib)
    # The codec-driver request 0x35f64c waits for its reply on an event object
    # (0x721da6); a blocking wait is a stop, never serviced.
    m.add_internal_stop(0x721DA6, "blocking event wait 0x721da6 (reply wait)")
    FEACORE_VPTR = 0xA35E18
    uipc: dict = {}
    base = dict(LIBC, **LOCKS, **osal_service(uipc), **_new_policy())
    init = dict(base, pthread_mutex_init=ret(0, "constructed pthread_mutex_init = 0"),
                pthread_cond_init=ret(0, "constructed pthread_cond_init = 0"),
                pthread_cond_signal=ret(0, "constructed pthread_cond_signal = 0"),
                pthread_cond_broadcast=ret(0, "constructed pthread_cond_broadcast = 0"),
                osal_create_waitable_thread=ret(0, "constructed osal_create_waitable_thread = 0 (thread not run)"))

    # 1. FeaCore object: real vtable (constructed placement), item size from 0x51b640,
    #    then FeaCoreBase start 0x51aea8 builds event, thread and queue (original code).
    core = m.alloc(0x4000)
    m.w32(core, FEACORE_VPTR)
    r = m.call(0x51B640, [], policy=base)
    item = int(r["r0"], 16)
    out["item_size_0x51b640"] = r
    r = m.call(0x51AEA8, [core, item], policy=init)
    queue = m.r32(core + 0x34)
    r["core_28_38"] = m.read(core + 0x28, 0x14).hex()
    r["queue_words"] = m.read(queue, 0x18).hex()
    out["feacore_start_0x51aea8"] = r
    # 2. state 2 (as FeaCore init 0x51ba9e writes) and vtable +0x0c callback registration 0x51b0e4.
    m.w32(core + 0x2BC, 2)
    done_cb = m.stop_slot("registered async-done callback (constructed slot)")
    out["register_callbacks_0x51b0e4"] = m.call(0x51B0E4, [core, done_cb, 0xC0DE0001, 0xC0DE0002], policy=base)
    out["register_callbacks_state3"] = None
    m.w32(core + 0x2BC, 3)
    out["register_callbacks_state3"] = m.call(0x51B0E4, [core, done_cb, 1, 2], policy=base)
    m.w32(core + 0x2BC, 2)
    out["register_callbacks_null"] = m.call(0x51B0E4, [core, 0, 1, 2], policy=base)
    m.w32(0xCA3D0C, done_cb)  # restore the registered triple's first word
    # staging buffers as FeaCore init 0x51bace..0x51bb16 allocates them (sizes 0x1918 / 0x39c).
    for off, size in ((0xB4, 0x1918), (0xBC, 0x1918), (0xC0, 0x1918), (0x234, 0x39C)):
        m.w32(core + off, m.alloc(size))
    stage_b = m.r32(core + 0xC0)

    # 3. Accept matrix 0x51b158 (vtable +0x18) replayed over ready flag, current api and api.
    m.w32(0xCA3D0C, 0)
    out["accept_unregistered"] = m.call(0x51B158, [core, 0x4000000C], policy=base)
    m.w32(0xCA3D0C, done_cb)
    matrix = {}
    apis = (0x4000000C, 0x4000000D, 0x40000098, 0x40000099, 0x40000011, 0x40000012, 0x40000023,
            0x40000077, 0x4000007C, 0x40000084)
    for ready in (1, 0):
        for cur in (0x40000000,) + apis:
            for api in apis:
                m.uc.mem_write(core + 0x1C, bytes([ready]))
                m.w32(core + 0x20, cur)
                rr = m.call(0x51B158, [core, api], policy=base)
                if rr["stop"] != "returned":
                    raise RuntimeError(f"accept matrix did not return: {rr['stop']}")
                matrix[f"{ready}:{cur:#x}:{api:#x}"] = {"r0": int(rr["r0"], 16), "constructed": rr["constructed"]}
    out["accept_matrix"] = matrix

    # 4. Facade calls through FeaIf with the real FeaCore vtable; the post (vtable +0x20 ->
    #    0x51b108 -> queue 0x721514, event 0x721478) is original code.
    feaif = m.alloc(0x200)
    m.w32(feaif + 4, core)
    mprif = m.alloc(0x40)
    m.w32(mprif, feaif)
    m.w32(0xCE9E48, m.alloc(0x40))      # UpmCtrl mutex wrapper (constructed)
    m.w32(0xCE9E4C, 0x00ABCD01)         # UpmCtrl handle (constructed, nonzero)
    param = m.alloc(0x40)
    m.uc.mem_write(param, struct.pack("<IIIIBBH", 0x2000, 3, 4, 1, 0, 0, 0))

    def facade(name, va, args):
        m.uc.mem_write(core + 0x1C, b"\x01")
        m.w32(core + 0x20, 0x40000000)
        uipc.clear()
        rr = m.call(va, args, policy=init)
        rr["core_1c_20"] = m.read(core + 0x1C, 8).hex()
        rr["core_b8_b9"] = m.read(core + 0xB8, 2).hex()
        rr["stage_b_head"] = m.read(stage_b, 0x30).hex()
        rr["queue_head_count"] = [m.r32(queue + 0xC), m.r32(queue + 0x10)]
        slot = m.r32(queue + 0x14) + ((m.r32(queue + 0xC) + m.r32(queue + 0x10) - 1) % 0x20) * (item + 0xC)
        rr["last_queue_item"] = m.read(slot, 0x10).hex()
        rr["event_48_4c"] = m.read(m.r32(core + 0x2C) + 0x48, 8).hex()
        rr["uipc"] = json.loads(json.dumps(uipc))
        out[name] = rr

    facade("mprif_prerecstart", 0x89BCE8, [mprif, param])
    # core thread step: vtable +0x24 (0x51bf6c) dequeues and dispatches the posted message.
    m.w32(m.r32(core + 0x2C) + 0x4C, 0)
    uipc.clear()
    rr = m.call(0x51BF6C, [core], policy=init)
    rr["core_1c_20"] = m.read(core + 0x1C, 8).hex()
    rr["queue_head_count"] = [m.r32(queue + 0xC), m.r32(queue + 0x10)]
    rr["uipc"] = json.loads(json.dumps(uipc))
    out["core_thread_step_prerecstart"] = rr
    # drain the queue (constructed reset of head/count) before the next facade call
    m.w32(queue + 0xC, 0)
    m.w32(queue + 0x10, 0)
    erp = m.alloc(0xE4 * 2)
    m.w32(erp, 1)
    m.w32(erp + 4, 0x2000)
    facade("mprif_enterrec", 0x8A1304, [mprif, erp, 1, 7])
    m.w32(queue + 0xC, 0)
    m.w32(queue + 0x10, 0)
    xrp = m.alloc(0x10)
    m.uc.mem_write(xrp, struct.pack("<IIII", 0xA, 0xB, 0xC, 0xD))
    facade("mprif_exitrec", 0x89BC68, [mprif, xrp, 2])
    m.w32(queue + 0xC, 0)
    m.w32(queue + 0x10, 0)
    facade("mprif_exitrec_void", 0x89BC4C, [mprif])
    m.w32(queue + 0xC, 0)
    m.w32(queue + 0x10, 0)
    facade("mprif_postrecstop", 0x89BD44, [mprif])
    m.w32(queue + 0xC, 0)
    m.w32(queue + 0x10, 0)
    # refused: ready flag 0 with current api 0x40000000
    m.uc.mem_write(core + 0x1C, b"\x00")
    uipc.clear()
    rr = m.call(0x89BCE8, [mprif, param], policy=init)
    rr["queue_head_count"] = [m.r32(queue + 0xC), m.r32(queue + 0x10)]
    out["mprif_prerecstart_refused"] = rr
    # queue full: count 0x20 -> 0x721514 returns 2 (timeout 0) and the post reports 0.
    m.uc.mem_write(core + 0x1C, b"\x01")
    m.w32(queue + 0x10, 0x20)
    out["mprif_prerecstart_queue_full"] = m.call(0x89BCE8, [mprif, param], policy=init)
    m.w32(queue + 0x10, 0)

    # 5. FeaCore::PreRecStart handler (0x532a30) directly: null, state 0xe, PreProc, bad resolution.
    reply = m.stop_slot("FeaCore vtable+0x1c reply (constructed slot)")
    fake_vt = m.alloc(0x40)
    for k in range(0, 0x40, 4):
        m.w32(fake_vt + k, reply)
    h = m.alloc(0x2000)
    m.w32(h, fake_vt)
    out["feacore_prerecstart_null"] = m.call(0x532A30, [h, 0], policy=base)
    m.w32(h + 0x2BC, 0xE)
    out["feacore_prerecstart_state_e"] = m.call(0x532A30, [h, param], policy=base)
    m.w32(h + 0x2BC, 0)
    rr = m.call(0x532A30, [h, param], policy=base)
    rr["flags_1a8a_1a8b"] = m.read(h + 0x1A8A, 2).hex()
    out["feacore_prerecstart_preproc"] = rr
    bad = m.alloc(0x40)
    m.uc.mem_write(bad, struct.pack("<IIIIBBH", 0x2000, 13, 4, 1, 0, 0, 0))
    out["feacore_prerecstart_bad_resolution"] = m.call(0x532A30, [h, bad], policy=base)
    return out


def scenarios_wfs(lib: Lib) -> dict:
    """M1C wfs-fsys-io-contract: factory, check tables, separator, MprFileIf routing."""
    out = {}
    m = Machine(lib)
    # MMgr_Log prints (0x7871f2 / 0x7870dc -> 0x7871cc / 0x7870bc) are enabled by the
    # initialised level bytes 0xc2b9f6 / 0xc2b9fa and end in the print helper 0x7cce48,
    # whose ring buffer is not initialised here: that helper is elided (labelled).
    m.add_internal_stop(0x7CCE48, "logger 0x7cce48")
    base = dict(LIBC, **LOCKS)
    base["logger 0x7cce48"] = ret(0, "logger elided: print helper 0x7cce48 not executed, r0 = 0")
    for va, what in ((0x7871F2, "MMgr_Log print (log, text, level)"), (0x7870DC, "MMgr_Log printf (log, level, fmt, ...)")):
        m.add_internal_stop(va, f"logger {va:#x}")
        base[f"logger {va:#x}"] = ret(0, f"logger elided: {what} at {va:#x} not executed, r0 = 0")
    # MMgrMbpAcsr (the WFS media-buffer accessor) is outside this item: its entries are stops.
    m.add_internal_stop(0x7C7CD4, "MMgrMbpAcsr::mbpMifFSwfsSync 0x7c7cd4")
    m.add_internal_stop(0x7C7D54, "MMgrMbpAcsr::mbpMifFSwfsFileDelete 0x7c7d54")
    mcmd = m.alloc(0x40)
    log = m.alloc(0x40)
    fac = {}
    for dev in ("/dev/sxs_blk0", "/dev/sxs_blk1", "/dev/mssdadp0", "/dev/mssdadp1", "/dev/mmcblk0", "/dev/sxs_blk2"):
        r = m.call(0x7C68F4, [m.put(dev.encode()), mcmd, log], policy=dict(base, _Znwj=lambda mm, a: (
            "constructed operator new(n) = fresh zeroed heap block", mm.alloc(a[0]))))
        obj = int(r["r0"], 16)
        fac[dev] = {"stop": r["stop"], "object": r["r0"], "fault": r["fault"], "events": [e["name"] for e in r["events"]],
                    "constructed": r["constructed"], "vptr": f"{m.r32(obj):#x}" if obj else None,
                    "words": m.read(obj, 0x18).hex() if obj else None}
    out["create_file_access_ctrl"] = fac
    out["create_null_name"] = m.call(0x7C68F4, [0, mcmd, log], policy=base)

    # Check tables (exhaustive structural enumeration) for Wfs (0xb14e1c) and Dfs (0xb123b4).
    tables = {}
    for name, t in (("wfs", 0xB14E1C), ("dfs", 0xB123B4)):
        rows = []
        a = t
        while True:
            kind = lib.u32(a)
            if kind == 1:
                break
            rows.append({"kind": kind, "prefix": lib.cstr(a + 4, 0x100)})
            a += 0x104
            if len(rows) > 256:
                raise RuntimeError("unterminated check table")
        tables[name] = {"address": f"{t:#x}", "rows": rows, "terminator": f"{a:#x}"}
    out["check_tables"] = tables

    # CanAccess replays: every table prefix with every kind seen, plus misses.
    wfs = m.alloc(0x18)
    m.w32(wfs, 0xB14C88)
    m.w32(wfs + 4, log)
    can = {}
    kinds = sorted({r["kind"] for r in tables["wfs"]["rows"]} | {0, 2, 3})
    probes = [r["prefix"] + "X/file" for r in tables["wfs"]["rows"]] + ["/not/listed", ""]
    for p in probes:
        for k in kinds:
            r = m.call(0x7CA118, [wfs, m.put(p.encode()), k], policy=base)
            can[f"{k}:{p}"] = {"r0": r["r0"], "stop": r["stop"], "constructed": r["constructed"]}
    out["wfs_can_access"] = can
    out["wfs_can_access_null"] = m.call(0x7CA118, [wfs, 0, 0], policy=base)

    # ChangeSeparator through the Wfs override (characters from 0xb1309a / 0xb12f3e).
    s = m.put(b"A:\\DCIM\\100MSDCF\\DSC0001.JPG")
    r = m.call(0x7CA12C, [wfs, s], policy=base)
    r["after"] = m.rstr(s)
    out["wfs_change_separator"] = r
    # SyncIfNeeded / DeleteUtilityFile argument and instance guards.
    out["wfs_sync_null_path"] = m.call(0x7CA00C, [wfs, 0], policy=base)
    out["wfs_sync_no_mbp"] = m.call(0x7CA00C, [wfs, m.put(b"/x")], policy=base)
    mbp = m.alloc(0x100)
    m.w32(wfs + 0x14, mbp)
    m.uc.mem_write(wfs + 0x10, b"\x00")
    out["wfs_sync_not_pending"] = m.call(0x7CA00C, [wfs, m.put(b"/x")], policy=base)
    m.uc.mem_write(wfs + 0x10, b"\x01")
    r = m.call(0x7CA00C, [wfs, m.put(b"/x")], policy=base)
    r["pending_after"] = m.read(wfs + 0x10, 1).hex()
    out["wfs_sync_pending"] = r
    out["wfs_delete_null_args"] = m.call(0x7CA05C, [wfs, 0, 0, 0], stack_args=[0], policy=base)
    a1, a2, a3 = m.put(b"/a"), m.put(b"/not/listed"), m.put(b"/c")
    out["wfs_delete_not_permitted"] = m.call(0x7CA05C, [wfs, a1, a2, a3], stack_args=[1], policy=base)
    for trig in (0, 1, 2, 3):
        m.uc.mem_write(wfs + 0x10, b"\x07")
        r = m.call(0x7CA05C, [wfs, a1, m.put(b"/General/Sony/UTIL.DAT"), a3], stack_args=[trig], policy=base)
        r["pending_flag_after"] = m.read(wfs + 0x10, 1).hex()
        out[f"wfs_delete_permitted_trigger{trig}"] = r

    # MprFileIfCore registry: Init with a constructed MMgr list, then Open routing.
    out["fileif_init_too_many"] = m.call(0x8824E6, [m.alloc(0x40), 6], policy=base)
    out["fileif_init_null_entry"] = m.call(0x8824E6, [m.alloc(0x40), 1], policy=base)
    out["fileif_open_null"] = m.call(0x882516, [0, 0, 0], policy=base)
    out["fileif_open_no_mmgr"] = m.call(0x882516, [m.put(b"/x"), 0, m.alloc(4)], policy=base)

    # Routing with one constructed MMgr (labelled): MMgrIf -> [+0x24] -> vtable +0x18 returns the
    # MMgr; the MMgr's mount prefix (read by 0x799454 at MMgr+0x10) is the constructed "/mnt/sd";
    # every MMgr virtual is a recording stop slot, and only the ones a path reaches are served.
    mm_vt = m.alloc(0x400)
    for off in range(0, 0x400, 4):
        m.w32(mm_vt + off, m.stop_slot(f"MMgr vtable +{off:#x}"))
    mmgr = m.alloc(0x100)
    m.w32(mmgr, mm_vt)
    m.uc.mem_write(mmgr + 0x10, b"/mnt/sd\0")
    getter_vt = m.alloc(0x40)
    m.w32(getter_vt + 0x18, m.stop_slot("MMgrIf accessor vtable +0x18"))
    getter = m.alloc(0x40)
    m.w32(getter, getter_vt)
    mmgrif = m.alloc(0x40)
    m.w32(mmgrif + 0x24, getter)
    lst = m.alloc(8)
    m.w32(lst, mmgrif)

    def mm_open(mm, a):
        mm.w32(a[3], 0x00C0FFEE)
        return "constructed MMgr Open (vtable +0x2b8) = 0, *handle = 0xc0ffee", 0
    route = dict(base)
    route["MMgrIf accessor vtable +0x18"] = ret(mmgr, f"constructed MMgr instance {mmgr:#x}")
    route["MMgr vtable +0x2b8"] = mm_open
    route.update({f"MMgr vtable +{o:#x}": ret(0, f"constructed MMgr vtable +{o:#x} = 0") for o in range(0x2BC, 0x400, 4)})
    route.update(_new_policy())
    route.update({"pthread_mutex_trylock": ret(0, "constructed pthread_mutex_trylock = 0"),
                  "pthread_mutex_timedlock": ret(0, "constructed pthread_mutex_timedlock = 0"),
                  "pthread_cond_timedwait": ret(0, "constructed pthread_cond_timedwait = 0"),
                  "pthread_cond_signal": ret(0, "constructed pthread_cond_signal = 0"),
                  "pthread_cond_broadcast": ret(0, "constructed pthread_cond_broadcast = 0"),
                  "clock_gettime": ret(0, "constructed clock_gettime = 0"),
                  "gettimeofday": ret(0, "constructed gettimeofday = 0")})
    r = m.call(0x8824E6, [lst, 1], policy=route)
    r["registry"] = m.read(0xCEF060, 0x10).hex()
    r["count"] = m.r32(0xCEF0AC)
    out["fileif_init_one"] = r
    h = m.alloc(4)
    for name, path in (("fileif_open_routed", b"/mnt/sd/DCIM/100MSDCF/DSC00001.JPG"),
                       ("fileif_open_routed_case", b"/MNT/SD\\DCIM"),
                       ("fileif_open_not_full_path", b"/mnt/sdX/DCIM"),
                       ("fileif_open_unrouted", b"/mnt/ms/DCIM")):
        r = m.call(0x882516, [m.put(path), 1, h], policy=route)
        r["handle"] = f"{m.r32(h):#x}"
        r["handle_list"] = m.read(0xCEF060 + 4, 8).hex()
        out[name] = r
    buf = m.alloc(0x40)
    nread = m.alloc(4)
    out["fileif_read_routed"] = m.call(0x882522, [0x00C0FFEE, buf, 0x20, nread], policy=route)
    out["fileif_read_unknown_handle"] = m.call(0x882522, [0x0BADF00D, buf, 0x20, nread], policy=route)
    route["_ZdaPv"] = ret(0, "constructed operator delete[] (no-op)")
    route["_ZdlPv"] = ret(0, "constructed operator delete (no-op)")
    p1, p2 = m.put(b"/mnt/sd/DCIM/A"), m.put(b"/mnt/sd/DCIM/B")
    find = m.alloc(0x400)
    ops = (
        ("Write", 0x88256A, [0x00C0FFEE, buf, 0x20, nread], []),
        ("WriteAndFlush", 0x882576, [0x00C0FFEE, buf, 0x20, nread], []),
        ("Seek", 0x882552, [0x00C0FFEE, 0, 0x1000, 0], [1, m.alloc(8)]),
        ("GetFileSize", 0x8824CE, [0x00C0FFEE, m.alloc(8)], []),
        ("Fstat", 0x8824C2, [0x00C0FFEE, m.alloc(0x80)], []),
        ("Stat", 0x88255E, [p1, m.alloc(0x80)], []),
        ("Remove", 0x882546, [p1], []),
        ("Rename", 0x88250A, [p1, p2], []),
        ("Mkdir", 0x8824F2, [p1], []),
        ("Mkpath", 0x8824FE, [p1], []),
        ("Chmod", 0x882484, [p1, 1], []),
        ("Access", 0x882478, [p1, 0], []),
        ("GetMediaRemainInfo", 0x8824DA, [p1, m.alloc(0x40)], []),
        ("FindFirst", 0x8824AA, [p1, find], []),
        ("FindNext", 0x8824B6, [find], []),
        ("Close", 0x882490, [0x00C0FFEE], []),
    )
    slots = {}
    for name, va, args, stack in ops:
        r = m.call(va, args, stack_args=stack, policy=route)
        out[f"fileif_{name.lower()}_routed"] = r
        slots[name] = {"wrapper": f"{va:#x}", "r0": r["r0"], "stop": r["stop"],
                       "mmgr_slots": [e["name"] for e in r["events"] if e["name"].startswith("MMgr vtable")]}
    out["fileif_routing_slots"] = slots

    # Registry maintenance, run last so the routing replays above see one MMgr:
    # RegisterMMgrIf 0x88252e -> 0x880714 and ClearRegisteredMMgrIf 0x88253a -> 0x880804.
    for name, va, args in (("fileif_register_one", 0x88252E, [lst, 1]),
                           ("fileif_clear_one", 0x88253A, [lst, 1]),
                           ("fileif_register_over_max", 0x88252E, [lst, 5]),
                           ("fileif_clear_over_count", 0x88253A, [lst, 3])):
        r = m.call(va, args, policy=route)
        r["registry"] = m.read(0xCEF060, 0x18).hex()
        r["count"] = m.r32(0xCEF0AC)
        out[name] = r
    return out


def run_replays(lib: Lib) -> dict:
    report = {"image_sha256": lib.sha256, "tool": "tools/research/libmpr_abi_replay.py",
              "osal": scenarios_osal(lib), "fea": scenarios_fea(lib), "wfs": scenarios_wfs(lib)}
    body = json.dumps(report, sort_keys=True).encode()
    report["receipt_sha256"] = hashlib.sha256(body).hexdigest()
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("census")
    c.add_argument("image", type=Path)
    c.add_argument("--db", type=Path, required=True)
    c.add_argument("--out", type=Path)
    r = sub.add_parser("replay")
    r.add_argument("image", type=Path)
    r.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    lib = load_lib(a.image)
    if lib.sha256 != EXPECTED_SHA256:
        print(f"image hash {lib.sha256} != pinned {EXPECTED_SHA256}", file=sys.stderr)
        return 2
    if a.cmd == "census":
        res = census(lib, a.db)
        text = json.dumps(res, indent=1)
        if a.out:
            a.out.write_text(text + "\n")
        print(json.dumps({k: v for k, v in res.items() if k not in ("by_row", "queue_literal_detail")}, indent=1))
        return 0
    rep = run_replays(lib)
    a.out.write_text(json.dumps(rep, indent=1, sort_keys=True) + "\n")
    print(rep["receipt_sha256"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
