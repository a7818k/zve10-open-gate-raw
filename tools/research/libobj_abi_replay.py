#!/usr/bin/env python3
"""Bounded original-code replays and RTTI enumeration for two libObj.so ABI items (E2748).

Items: O1A ``def-root-view-boot`` (DefRootView framework base classes, M_ROOT boot
information, the ViewManager -> model -> M_ROOT query chain) and O1C
``gen-menu-data-abi`` (CmnViewMenuData menu binding, GEN_* class hierarchy).

Replay policy (load base 0, original bytes only):

* every PT_LOAD is mapped from the file and p_memsz is zero-filled. ``R_ARM_RELATIVE``
  words already hold their final value at base 0 (DT_REL keeps the addend in place);
* a symbol relocation to a defined symbol receives its ``st_value``; an undefined one
  receives a sentinel ``0xEE000000 + 8*k`` in an unmapped page. Fetching a sentinel
  stops the run and names the import (``import-fetch-stop``), so a pure virtual slot
  (``__cxa_pure_virtual``) is a stop, never a synthesized return;
* any instruction fetch inside ``.plt`` stops the run and records the import name,
  r0..r11, LR and four stack words (``plt-stop``). Nothing is returned for it;
* three in-library blog helpers whose call closure reaches only ``memset``,
  ``strncpy`` and ``setBlogData`` PLT stubs are declared logger stops
  (``logger-stop``); ``closure`` reproduces that closure;
* objects are labelled constructed state in a heap at ``0x20000000`` (real vtable
  pointers, libstdc++ ``_Rb_tree`` / ``std::list`` layouts). They only select a path.

No firmware byte is written to the output: receipts hold addresses, register values,
labelled heap writes and trace digests.
"""
from __future__ import annotations

import argparse
import bisect
import collections
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, \
    UC_HOOK_MEM_WRITE, UC_HOOK_MEM_UNMAPPED, UC_PROT_ALL
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
                               UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
                               UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
                               UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12, UC_ARM_REG_SP)

from tools.research.arm_plt import resolve_arm_plt

LIBOBJ_SHA256 = "60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1"
HEAP, HEAP_SIZE = 0x20000000, 0x100000
STACK, STACK_SIZE = 0x30000000, 0x40000
RET_TRAP = 0x40000000
UND_BASE = 0xEE000000
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
        UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
        UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12]

# Declared logger stops (closure: memset/strncpy/setBlogData PLT stubs only).
LOGGERS = {0x6b4c52: "M_ROOT blog helper", 0x3fe464: "blog helper", 0x3fe3d4: "blog helper"}

# vtable address points (vtable + 8) recovered by ``rtti_tables``.
VT_ACLB, VT_AEMB, VT_AB, VT_CB = 0x133b820, 0x133c8e8, 0x133f640, 0x13409e0
VT_MROOT, VT_CVMD = 0x134ec38, 0x133fdb0
MENU_SINGLETON = 0x4087ec   # _Znwj(0x50) + CmnViewMenuData::CmnViewMenuData(), kept in a global


class ReplayError(RuntimeError):
    pass


def h(value: int) -> str:
    return "%#x" % (value & 0xFFFFFFFF)


# --------------------------------------------------------------------------- image
class Image:
    """libObj.so at load base 0: sections, symbols, relocations and the relocated bytes."""

    def __init__(self, path: Path, check_hash: bool = True):
        self.raw = Path(path).read_bytes()
        digest = hashlib.sha256(self.raw).hexdigest()
        if check_hash and digest != LIBOBJ_SHA256:
            raise ReplayError(f"libObj.so SHA-256 {digest} != {LIBOBJ_SHA256}")
        self.sha256 = digest
        with open(path, "rb") as handle:
            elf = ELFFile(handle)
            self.loads = [dict(vaddr=s["p_vaddr"], offset=s["p_offset"], filesz=s["p_filesz"],
                               memsz=s["p_memsz"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
            self.secs = {s.name: (s["sh_addr"], s["sh_size"]) for s in elf.iter_sections()}
            self.plt = resolve_arm_plt(elf)
            self.byname = {}
            dynsym = elf.get_section_by_name(".dynsym")
            for sym in dynsym.iter_symbols():
                if sym["st_shndx"] != "SHN_UNDEF" and sym["st_value"]:
                    self.byname[sym.name] = (sym["st_value"], sym["st_size"], sym["st_info"]["type"])
            self.relative, self.symrel = {}, {}
            for name in (".rel.dyn", ".rel.plt"):
                for rel in elf.get_section_by_name(name).iter_relocations():
                    kind = rel["r_info_type"]
                    if kind == 23:
                        self.relative[rel["r_offset"]] = self.word(rel["r_offset"])
                    else:
                        sym = dynsym.get_symbol(rel["r_info_sym"])
                        self.symrel[rel["r_offset"]] = (kind, sym.name, sym["st_shndx"], sym["st_value"])
        self.md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
        self._mapped = None

    def read(self, va: int, size: int) -> bytes:
        for s in self.loads:
            if s["vaddr"] <= va < s["vaddr"] + s["filesz"]:
                off = va - s["vaddr"] + s["offset"]
                return self.raw[off:off + size]
        return b"\0" * size

    def word(self, va: int) -> int:
        return struct.unpack("<I", self.read(va, 4))[0]

    def cstr(self, va: int, limit: int = 300) -> str:
        return self.read(va, limit).split(b"\0")[0].decode("latin1")

    def mapped(self) -> tuple[int, bytes, dict]:
        """(size, bytes, undefined-symbol sentinels) of the relocated image at base 0."""
        if self._mapped is None:
            hi = max((s["vaddr"] + s["memsz"] + 0xFFF) & ~0xFFF for s in self.loads)
            buf = bytearray(hi)
            for s in self.loads:
                buf[s["vaddr"]:s["vaddr"] + s["filesz"]] = self.raw[s["offset"]:s["offset"] + s["filesz"]]
            und = {}
            for off, (kind, name, shndx, value) in sorted(self.symrel.items()):
                if kind == 22:      # JUMP_SLOT: the .plt fetch is the stop
                    continue
                if shndx != "SHN_UNDEF" and value:
                    target = value
                else:
                    target = und.setdefault(name, UND_BASE + 8 * len(und))
                if kind == 2:       # R_ARM_ABS32 adds the in-place addend
                    target = (target + struct.unpack_from("<I", buf, off)[0]) & 0xFFFFFFFF
                struct.pack_into("<I", buf, off, target)
            self._mapped = (hi, bytes(buf), und)
        return self._mapped


# --------------------------------------------------------------------------- emulator
class Emu:
    def __init__(self, image: Image):
        self.image = image
        size, data, und = image.mapped()
        self.und_rev = {v: n for n, v in und.items()}
        self.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(0, size, UC_PROT_ALL)
        uc.mem_write(0, data)
        uc.mem_map(HEAP, HEAP_SIZE)
        uc.mem_map(STACK, STACK_SIZE)
        uc.mem_map(RET_TRAP, 0x1000)
        lo, length = image.secs[".plt"]
        self.plt_lo, self.plt_hi = lo, lo + length
        self.heap_top = HEAP
        self.labels: dict[int, str] = {}
        self.stops = dict(LOGGERS)
        self.writes, self.trace, self.stop, self.count = [], [], None, 0
        self.max_insns = 20000
        uc.hook_add(UC_HOOK_CODE, self._code)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._write)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)

    def alloc(self, size: int, label: str, fill: int = 0) -> int:
        addr = self.heap_top
        self.labels[addr] = label
        self.heap_top = (self.heap_top + size + 15) & ~15
        self.uc.mem_write(addr, bytes([fill]) * size)
        return addr

    def w32(self, addr: int, value: int) -> None:
        self.uc.mem_write(addr, struct.pack("<I", value & 0xFFFFFFFF))

    def w8(self, addr: int, values) -> None:
        self.uc.mem_write(addr, bytes(values))

    def r32(self, addr: int) -> int:
        return struct.unpack("<I", self.uc.mem_read(addr, 4))[0]

    def _regs(self):
        return [self.uc.reg_read(r) for r in REGS]

    def _code(self, uc, addr, size, _):
        self.count += 1
        self.trace.append(addr)
        if addr == RET_TRAP:
            self.stop = ("return",)
            uc.emu_stop()
        elif addr in self.stops and self.count > 1:
            self.stop = ("logger", addr, self.stops[addr], self._regs(), uc.reg_read(UC_ARM_REG_LR))
            uc.emu_stop()
        elif self.plt_lo <= addr < self.plt_hi:
            entry = self.image.plt.get(addr) or {}
            self.stop = ("plt", addr, entry.get("name"), self._regs(), uc.reg_read(UC_ARM_REG_LR))
            uc.emu_stop()
        elif self.count > self.max_insns:
            self.stop = ("budget", addr)
            uc.emu_stop()

    def _write(self, uc, access, addr, size, value, _):
        self.writes.append((uc.reg_read(UC_ARM_REG_PC), addr, size, value & ((1 << (8 * size)) - 1)))

    def _unmapped(self, uc, access, addr, size, value, _):
        self.stop = ("unmapped", access, addr, uc.reg_read(UC_ARM_REG_PC), self.und_rev.get(addr & ~7))
        return False

    def call(self, va: int, args=(), stack_args=()):
        uc = self.uc
        self.writes, self.trace, self.stop, self.count = [], [], None, 0
        sp = STACK + STACK_SIZE - 0x1000
        for i, value in enumerate(stack_args):
            self.w32(sp + 4 * i, value)
        for reg in REGS:
            uc.reg_write(reg, 0)
        for i, value in enumerate(args):
            uc.reg_write(REGS[i], value & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_SP, sp)
        uc.reg_write(UC_ARM_REG_LR, RET_TRAP | 1)
        try:
            uc.emu_start(va | 1, RET_TRAP, count=self.max_insns + 10)
        except UcError as exc:
            if self.stop is None:
                self.stop = ("fault", str(exc), uc.reg_read(UC_ARM_REG_PC))
        if self.stop is None:
            pc = uc.reg_read(UC_ARM_REG_PC)
            self.stop = ("return",) if (pc & ~1) == RET_TRAP else ("ended", pc)
        self.r0 = uc.reg_read(UC_ARM_REG_R0)
        self.sp_out = uc.reg_read(UC_ARM_REG_SP)
        return self.stop


# --------------------------------------------------------------------------- constructed libstdc++ state
def build_map(emu, obj: int, items, label: str):
    """libstdc++ _Rb_tree at ``obj`` (header at obj+4, count at obj+0x14), 0..3 nodes.

    Node: +0 color (0 red, 1 black), +4 parent, +8 left, +0xc right, +0x10 key, +0x14 mapped.
    """
    header = obj + 4
    items = list(items)
    if not items:
        for off, value in ((0, 0), (4, 0), (8, header), (0xC, header)):
            emu.w32(header + off, value)
        emu.w32(obj + 0x14, 0)
        return []
    if len(items) > 3:
        raise ReplayError("build_map supports at most three nodes")
    nodes = [emu.alloc(0x18, "%s.node%d" % (label, i)) for i in range(len(items))]
    for node, (key, mapped) in zip(nodes, items):
        emu.w32(node + 0x10, key)
        if mapped is not None:
            emu.w32(node + 0x14, mapped)
    if len(items) == 1:
        root, children = nodes[0], []
    elif len(items) == 2:
        root, children = nodes[0], [(nodes[1], 0xC)]
    else:
        root, children = nodes[1], [(nodes[0], 8), (nodes[2], 0xC)]
    for off, value in ((0, 1), (4, header), (8, 0), (0xC, 0)):
        emu.w32(root + off, value)
    for child, side in children:
        for off, value in ((0, 0), (4, root), (8, 0), (0xC, 0)):
            emu.w32(child + off, value)
        emu.w32(root + side, child)
    emu.w32(header, 0)
    emu.w32(header + 4, root)
    emu.w32(header + 8, nodes[0])
    emu.w32(header + 0xC, nodes[-1])
    emu.w32(obj + 0x14, len(items))
    return nodes


def build_list(emu, base: int, values, label: str):
    """std::list node base at ``base`` (+0 next, +4 prev); value at node+8."""
    nodes = [emu.alloc(0xC, "%s.lnode%d" % (label, i)) for i in range(len(values))]
    chain = [base] + nodes + [base]
    for i, node in enumerate(chain[:-1]):
        emu.w32(node, chain[i + 1])
    for i, node in enumerate(chain[1:]):
        emu.w32(node + 4, chain[i])
    for node, value in zip(nodes, values):
        emu.w32(node + 8, value)
    return nodes


# --------------------------------------------------------------------------- receipts
class Runner:
    def __init__(self, image: Image):
        self.image = image
        self.cases: list[dict] = []

    def fresh(self) -> Emu:
        return Emu(self.image)

    @staticmethod
    def describe(emu: Emu) -> dict:
        stop = emu.stop
        if stop[0] == "return":
            return {"kind": "return", "r0": h(emu.r0)}
        if stop[0] in ("plt", "logger"):
            regs = stop[3]
            out = {"kind": "plt-stop" if stop[0] == "plt" else "logger-stop",
                   "at": h(stop[1]), "r0_r3": [h(x) for x in regs[:4]], "lr": h(stop[4]),
                   "r4_r11": [h(x) for x in regs[4:12]]}
            out["import" if stop[0] == "plt" else "what"] = stop[2]
            return out
        if stop[0] == "unmapped":
            return {"kind": "import-fetch-stop" if stop[4] else "fault", "access": stop[1],
                    "addr": h(stop[2]), "pc": h(stop[3]), "import": stop[4]}
        return {"kind": stop[0], "detail": [str(x) for x in stop[1:]]}

    @staticmethod
    def heap_writes(emu: Emu) -> list[str]:
        keys = sorted(emu.labels)
        out = []
        for pc, addr, size, value in emu.writes:
            if HEAP <= addr < HEAP + HEAP_SIZE:
                base = keys[bisect.bisect_right(keys, addr) - 1]
                out.append("%s+%#x=%s/%d@%s" % (emu.labels[base], addr - base, h(value), size, h(pc)))
        return out

    def run(self, emu: Emu, name: str, va: int, args, expect, stack=()):
        emu.call(va, args, stack_args=stack)
        case = {"case": name, "entry": h(va), "args": [h(a) for a in args],
                "stack_args": [h(a) for a in stack], "insns": emu.count,
                "result": self.describe(emu), "heap_writes": self.heap_writes(emu)}
        if emu.stop[0] in ("plt", "logger"):
            case["stack_at_stop"] = [h(emu.r32(emu.sp_out + 4 * i)) for i in range(4)]
        case["trace_sha256"] = hashlib.sha256(",".join("%x" % a for a in emu.trace).encode()).hexdigest()
        case["check"] = "PASS" if expect(case) else "FAIL"
        self.cases.append(case)
        return case


def _ret(value: str):
    return lambda c: c["result"] == {"kind": "return", "r0": value}


def _plt(name: str, lr: int | None = None, r0: str | None = None):
    def check(c):
        r = c["result"]
        return (r["kind"] == "plt-stop" and r["import"] == name
                and (lr is None or int(r["lr"], 16) & ~1 == lr)
                and (r0 is None or r["r0_r3"][0] == r0))
    return check


def _pure(c):
    r = c["result"]
    return r["kind"] == "import-fetch-stop" and r["import"] == "__cxa_pure_virtual"


def _logger(at: int):
    return lambda c: c["result"]["kind"] == "logger-stop" and c["result"]["at"] == h(at)


BLOG = "_Z17blogEventSequence15BlogViewOrModeli21BlogEventSequenceTypeiii"


# --------------------------------------------------------------------------- O1A
def o1a_cases(rn: Runner) -> None:
    def aclb(e, checkers=(), events=(), actions=(), blog=(2, 0, 0x2000, 0x3000, 0x4000)):
        obj = e.alloc(0x60, "ACLB", fill=0xCC)
        e.w32(obj, VT_ACLB)
        build_map(e, obj + 4, list(checkers), "ACLB.checkers")
        build_map(e, obj + 0x1C, [(k, None) for k in events], "ACLB.events")
        build_map(e, obj + 0x34, list(actions), "ACLB.actions")
        for i, value in enumerate(blog):
            e.w32(obj + 0x4C + 4 * i, value)
        return obj

    def checker(e, vf, events=()):
        obj = e.alloc(0x10, "CB")
        e.w32(obj, VT_CB)
        e.w32(obj + 4, vf)
        build_list(e, obj + 8, list(events), "CB.events")
        return obj

    def action(e, vf):
        obj = e.alloc(8, "AB")
        e.w32(obj, VT_AB)
        e.w32(obj + 4, vf)
        return obj

    def aemb(e, actions):
        obj = e.alloc(0x2C, "AEMB")
        e.w32(obj, VT_AEMB)
        build_map(e, obj + 4, actions, "AEMB.actions")
        for off, value in ((0x1C, 0x1000), (0x20, 0x1000), (0x24, 2), (0x28, 0)):
            e.w32(obj + off, value)
        return obj

    def blog_stop(r0_r3, stack2):
        return lambda c: (c["result"]["kind"] == "plt-stop" and c["result"]["import"] == BLOG
                          and c["result"]["r0_r3"] == r0_r3 and c["stack_at_stop"][:2] == stack2)

    def wrote(prefix):
        return lambda c: c["result"]["kind"] == "return" and any(w.startswith(prefix) for w in c["heap_writes"])

    run = rn.run
    e = rn.fresh(); o = e.alloc(0x10, "CB"); vf = e.alloc(4, "VFI")
    run(e, "CheckerBase::CheckerBase(vf)", 0x418EE4, [o, vf], _ret(h(o)))
    e = rn.fresh(); o = e.alloc(8, "AB"); vf = e.alloc(4, "VFI")
    run(e, "ActionBase::ActionBase(vf)", 0x404B84, [o, vf], _ret(h(o)))
    e = rn.fresh(); o = e.alloc(0x60, "ACLB", fill=0xCC)
    run(e, "ActionCheckerListBase::ActionCheckerListBase()", 0x3DD818, [o], _plt("memset"))
    e = rn.fresh(); o = e.alloc(0x2C, "AEMB", fill=0xCC)
    run(e, "ActionEventMapBase::ActionEventMapBase()", 0x3E82E0, [o], _plt("memset"))
    e = rn.fresh(); o = e.alloc(0x60, "ACLB", fill=0xCC)
    run(e, "ActionCheckerListBase::SetBlogParam(2,0,0x2000,0x3000,0x4000)", 0x3DCD48, [o, 2, 0, 0x2000],
        _ret(h(o)), stack=(0x3000, 0x4000))
    e = rn.fresh(); o = e.alloc(0x2C, "AEMB", fill=0xCC)
    run(e, "ActionEventMapBase::SetBlogParam(2,0,0x1000,0x1000)", 0x3E8212, [o, 2, 0, 0x1000],
        _ret(h(o)), stack=(0x1000,))
    e = rn.fresh(); c = checker(e, 0)
    run(e, "CheckerBase::addUpdateEvent(0x77)", 0x418FA2, [c, 0x77], _plt("_Znwj", r0="0xc"))
    for ev, want in ((5, "0x1"), (9, "0x1"), (0x20, "0x1"), (6, "0x0"), (0, "0x0"), (0xFFFFFFFF, "0x0")):
        e = rn.fresh(); o = aclb(e, events=(5, 9, 0x20))
        run(e, "ActionCheckerListBase::IsUpdateEvent(%#x), events {5,9,0x20}" % ev, 0x3DD3C6, [o, ev], _ret(want))
    e = rn.fresh(); o = aclb(e)
    run(e, "ActionCheckerListBase::execCheck(7), empty map", 0x3DE184, [o, 7], _ret("0xffffffff"))
    e = rn.fresh(); c1 = checker(e, 0); o = aclb(e, checkers=[(3, c1)])
    run(e, "ActionCheckerListBase::execCheck(7), key absent", 0x3DE184, [o, 7], _ret("0xffffffff"))
    e = rn.fresh(); c1 = checker(e, 0); o = aclb(e, checkers=[(3, c1)])
    run(e, "ActionCheckerListBase::execCheck(3), checker without ViewFunctionImplIf", 0x3DE184, [o, 3],
        blog_stop(["0x1", "0x2", "0x0", "0x2fff"], ["0xfffffff6", "0x3003"]))
    e = rn.fresh(); vf = e.alloc(4, "VFI"); c1 = checker(e, vf); o = aclb(e, checkers=[(3, c1)])
    run(e, "ActionCheckerListBase::execCheck(3), checker with ViewFunctionImplIf", 0x3DE184, [o, 3], _pure)
    e = rn.fresh(); a1 = action(e, 0); o = aclb(e, actions=[(4, a1)])
    run(e, "ActionCheckerListBase::execAction(9), key absent", 0x3DE624, [o, 9], lambda c: c["result"]["kind"] == "return")
    e = rn.fresh(); a1 = action(e, 0); o = aclb(e, actions=[(4, a1)])
    run(e, "ActionCheckerListBase::execAction(4), key present", 0x3DE624, [o, 4],
        blog_stop(["0x1", "0x2", "0x0", "0x4000"], ["0xfffffff6", "0x4004"]))
    e = rn.fresh(); a1 = action(e, 0); a2 = action(e, 0); o = aclb(e, actions=[(4, a1)])
    run(e, "ActionCheckerListBase::addAction(4, a2), key present", 0x3DE67A, [o, 4, a2],
        wrote("ACLB.actions.node0+0x14=%s" % h(a2)))
    e = rn.fresh(); a1 = action(e, 0); a2 = action(e, 0); o = aclb(e, actions=[(4, a1)])
    run(e, "ActionCheckerListBase::addAction(5, a2), key absent", 0x3DE67A, [o, 5, a2], _plt("_Znwj", r0="0x18"))
    e = rn.fresh(); c1 = checker(e, 0); c2 = checker(e, 0, events=[9]); o = aclb(e, checkers=[(3, c1)], events=[9])
    run(e, "ActionCheckerListBase::addChecker(3, c2), key present, event 9 already in the set", 0x3DE1E2,
        [o, 3, c2], wrote("ACLB.checkers.node0+0x14=%s" % h(c2)))
    e = rn.fresh(); c1 = checker(e, 0); c2 = checker(e, 0, events=[0x11]); o = aclb(e, checkers=[(3, c1)], events=[9])
    run(e, "ActionCheckerListBase::addChecker(3, c2), new event 0x11", 0x3DE1E2, [o, 3, c2], _plt("_Znwj", r0="0x14"))
    e = rn.fresh(); o = aclb(e)
    run(e, "ActionCheckerListBase::IsReadyExec(), empty checker map", 0x3DCFCA, [o], _ret("0x0"))
    e = rn.fresh(); c1 = checker(e, 0); o = aclb(e, checkers=[(3, c1)])
    run(e, "ActionCheckerListBase::IsReadyExec(), first checker without ViewFunctionImplIf", 0x3DCFCA, [o],
        lambda c: blog_stop(["0x1", "0x2", "0x0", "0x2000"], ["0xfffffff6", "0x2000"])(c)
        and c["result"]["r4_r11"][1] == "0x0")
    e = rn.fresh(); vf = e.alloc(4, "VFI"); c1 = checker(e, vf); o = aclb(e, checkers=[(3, c1)])
    run(e, "ActionCheckerListBase::IsReadyExec(), first checker with ViewFunctionImplIf", 0x3DCFCA, [o], _pure)
    e = rn.fresh(); o = aclb(e)
    run(e, "ActionCheckerListBase::Exec()", 0x3DCD14, [o], _pure)
    e = rn.fresh(); o = aclb(e)
    run(e, "ActionCheckerListBase::Initialize(NULL)", 0x3DCCF8, [o, 0], _ret(h(o)))
    e = rn.fresh(); o = aclb(e); vf = e.alloc(4, "VFI")
    run(e, "ActionCheckerListBase::Initialize(vf)", 0x3DCCF8, [o, vf], _pure)
    e = rn.fresh(); o = aemb(e, [])
    run(e, "ActionEventMapBase::DispatchEvent(0x10)", 0x3E81D8, [o, 0x10], _pure)
    e = rn.fresh(); o = aemb(e, [])
    run(e, "ActionEventMapBase::Initialize(NULL)", 0x3E81E4, [o, 0], _ret(h(o)))
    e = rn.fresh(); o = aemb(e, []); vf = e.alloc(4, "VFI")
    run(e, "ActionEventMapBase::Initialize(vf)", 0x3E81E4, [o, vf], _pure)
    e = rn.fresh(); a1 = action(e, 0); o = aemb(e, [(4, a1)])
    run(e, "ActionEventMapBase::execAction(9), key absent", 0x3E832C, [o, 9], lambda c: c["result"]["kind"] == "return")
    e = rn.fresh(); a1 = action(e, 0); o = aemb(e, [(4, a1)])
    run(e, "ActionEventMapBase::execAction(4), key present", 0x3E832C, [o, 4],
        blog_stop(["0x1", "0x2", "0x0", "0x1000"], ["0xfffffff6", "0x1004"]))
    e = rn.fresh(); a1 = action(e, 0); a2 = action(e, 0); o = aemb(e, [(4, a1)])
    run(e, "ActionEventMapBase::addAction(4, a2), key present", 0x3E838C, [o, 4, a2],
        wrote("AEMB.actions.node0+0x14=%s" % h(a2)))
    e = rn.fresh(); a1 = action(e, 0)
    run(e, "ActionBase run helper 0x404ba0, no ViewFunctionImplIf", 0x404BA0, [a1], lambda c: c["result"]["kind"] == "return")
    e = rn.fresh(); vf = e.alloc(4, "VFI"); a1 = action(e, vf)
    run(e, "ActionBase run helper 0x404ba0, with ViewFunctionImplIf", 0x404BA0, [a1], _pure)
    e = rn.fresh(); c1 = checker(e, 0)
    run(e, "CheckerBase::~CheckerBase(), empty event list", 0x418E98, [c1], _ret(h(c1)))
    e = rn.fresh(); o = aclb(e)
    run(e, "ActionCheckerListBase::~ActionCheckerListBase(), empty maps", 0x3DD7AC, [o], _ret(h(o)))
    e = rn.fresh(); o = aemb(e, [])
    run(e, "ActionEventMapBase::~ActionEventMapBase(), empty map", 0x3E8294, [o], _ret(h(o)))

    # M_ROOT boot information (internal functions, entered at their own start)
    def mroot(e, enable=1):
        obj = e.alloc(0xE8, "M_ROOT", fill=0)
        e.w32(obj + 0xE4, enable)
        return obj

    e = rn.fresh(); m = mroot(e, 0); p = e.alloc(0x10, "ParamList")
    run(e, "M_ROOT onGetInfo(6, params), m_getEnable==false", 0x6B2C18, [m, 6, p],
        lambda c: _plt("testmode_debugPrint")(c) and c["result"]["r0_r3"][3] == "0xfc32ca")
    e = rn.fresh(); m = mroot(e)
    run(e, "M_ROOT onGetInfo(6, NULL)", 0x6B2C18, [m, 6, 0], _logger(0x6B4C52))
    e = rn.fresh(); m = mroot(e); p = e.alloc(0x10, "ParamList")
    run(e, "M_ROOT onGetInfo(11, params), unknown id", 0x6B2C18, [m, 11, p], _logger(0x6B4C52))
    case_lr = {0: 0x6B2CC8, 1: 0x6B2E44, 2: 0x6B2E88, 3: 0x6B2ECA, 4: 0x6B2F0C, 5: 0x6B2F4E,
               6: 0x6B2F90, 7: 0x6B2C86, 8: 0x6B2FD2, 9: 0x6B3032, 10: 0x6B3074}
    for info, lr in case_lr.items():
        e = rn.fresh(); m = mroot(e); p = e.alloc(0x10, "ParamList")
        run(e, "M_ROOT onGetInfo(%d, params), dispatch" % info, 0x6B2C18, [m, info, p],
            _plt("_Znwj", lr=lr, r0="0x1c" if info == 8 else "0x14"))
    tables = (("getAppBootType", 0x6B4F84, (0x6B503E,), {1: 1, 2: 2, 4: 3, 8: 4, 0xFFFFFFFF: 0, 0: 0, 3: 0, 0x1C: 0}),
              ("getAppEeCap", 0x6B510C, (), {1: 1, 2: 2, 3: 3, 4: 4, 0: 0, 5: 0, 0x1C: 0}),
              ("getModelBaseBootType", 0x6B51A4, (0x6B5246,), {1: 1, 2: 0, 4: 2, 8: 3, 0xFFFFFFFF: 0, 0: 0, 0x1C: 0}))
    for name, va, unknown_lr, table in tables:
        for value, want in table.items():
            e = rn.fresh(); m = mroot(e)
            case = run(e, "M_ROOT %s(%#x)" % (name, value), va, [m, value], _logger(0x6B4C52))
            # After the logger: known paths 'mov r0, r4'; unknown-value paths first 'mov r4, r5'
            # (0x6b504e, 0x6b5256). r4/r5 are callee-saved under the AAPCS.
            unknown = int(case["result"]["lr"], 16) & ~1 in unknown_lr
            case["result_register"] = "r5" if unknown else "r4"
            case["result_value"] = case["result"]["r4_r11"][1 if unknown else 0]
            if case["result_value"] != h(want):
                case["check"] = "FAIL"
    e = rn.fresh(); m = mroot(e)
    run(e, "M_ROOT action 0x6b6c9c (ObjMsg 0x3900/0x3003, then +0x8c/+0x90)", 0x6B6C9C, [m], _logger(0x3FE464))

    # View-side query: ViewManager::getModelInfo -> 0x849590 -> 0x8411ba -> vtable+0x2c -> vtable+0x48
    def chain(e, kind=0x10001, model=True, enable=1):
        m = mroot(e, enable)
        e.w32(m, VT_MROOT)
        e.w8(m + 0x64, [0x5A])
        ent = e.alloc(0x20, "MM.entry", fill=0)
        e.w32(ent + 8, kind)
        e.w32(ent + 0x1C, m if model else 0)
        mm = e.alloc(0xA0, "MM", fill=0)
        build_map(e, mm + 0x88, [(0x21, ent)], "MM.models")
        vm = e.alloc(0x20, "VM", fill=0)
        e.w32(vm + 0x18, mm)
        return vm

    for info, lr in ((6, 0x6B2F90), (0, 0x6B2CC8), (7, 0x6B2C86)):
        e = rn.fresh(); vm = chain(e); p = e.alloc(0x10, "ParamList")
        run(e, "ViewManager::getModelInfo(vm, 0x21, %d, params, 0) -> M_ROOT onGetInfo case %d" % (info, info),
            0x8448F4, [vm, 0x21, info, p], _plt("_Znwj", lr=lr), stack=(0,))
    e = rn.fresh(); vm = chain(e); p = e.alloc(0x10, "ParamList")
    run(e, "ViewManager::getModelInfo(vm, 0x21, 0x7fffffff, params, 0) -> ModelBase status byte +0x64",
        0x8448F4, [vm, 0x21, 0x7FFFFFFF, p], _plt("_Znwj", lr=0x3FDD10), stack=(0,))
    e = rn.fresh(); vm = chain(e)
    run(e, "ViewManager::getModelInfo(vm, 0x21, 0x7fffffff, NULL, 0)", 0x8448F4, [vm, 0x21, 0x7FFFFFFF, 0], _ret("0x1"), stack=(0,))
    e = rn.fresh(); vm = chain(e); p = e.alloc(0x10, "ParamList")
    run(e, "ViewManager::getModelInfo(vm, 0x22, 6, params, 0), unknown model id", 0x8448F4, [vm, 0x22, 6, p], _ret("0x0"), stack=(0,))
    for kind in (0x10000, 0x70000):
        e = rn.fresh(); vm = chain(e, kind=kind); p = e.alloc(0x10, "ParamList")
        run(e, "ViewManager::getModelInfo(vm, 0x21, 6, params, 0), entry kind %#x" % kind, 0x8448F4,
            [vm, 0x21, 6, p], _ret("0x0"), stack=(0,))
    e = rn.fresh(); vm = chain(e, kind=0x6FFFF, model=False); p = e.alloc(0x10, "ParamList")
    run(e, "ViewManager::getModelInfo(vm, 0x21, 6, params, 0), kind 0x6ffff, no model object", 0x8448F4,
        [vm, 0x21, 6, p], _ret("0x0"), stack=(0,))
    e = rn.fresh(); vm = chain(e, enable=0); p = e.alloc(0x10, "ParamList")
    run(e, "ViewManager::getModelInfo(vm, 0x21, 6, params, 0), M_ROOT m_getEnable==false", 0x8448F4,
        [vm, 0x21, 6, p], _plt("testmode_debugPrint"), stack=(0,))


# --------------------------------------------------------------------------- O1C
def o1c_cases(rn: Runner) -> None:
    item_size = 0x28

    def menu(e, with_array=True):
        root = e.alloc(item_size, "root", fill=0)
        sub = e.alloc(item_size * 3, "sub", fill=0)
        e.w32(root + 8, 1)
        if with_array:
            e.w32(root, sub)
        e.w8(root + 4, [3])
        for i, iid in enumerate((10, 11, 12)):
            s = sub + item_size * i
            e.w32(s + 8, iid)
            e.w32(s + 0xC, 0x7E000000 + i)
            e.w32(s + 0x10, 0x7E100000 + i)
            e.w32(s + 0x18, 0x7E200000 + i)
            e.w32(s + 0x20, 0x30 + i)
            e.w32(s + 0x24, 0x7E300000 + i)
            e.w8(s + 0x1D, [0x40 + i])
        return root, sub

    def cvmd(e, states=None, provider=0):
        obj = e.alloc(0x50, "CVMD", fill=0)
        e.w32(obj, VT_CVMD)
        build_map(e, obj + 0x14, [], "CVMD.state")
        build_map(e, obj + 0x2C, [], "CVMD.super")
        e.w32(obj + 0x4C, provider)
        if states is not None:
            part = e.alloc(48, "inconst", fill=0)
            for iid, record in states.items():
                e.w8(part + 3 * iid, record)
            e.w32(obj + 0xC, part)
        return obj

    def inconst_writes(c):
        return [w for w in c["heap_writes"] if w.startswith("inconst")]

    run = rn.run
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e)
    run(e, "getCountAll(root, 3 children)", 0x40B902, [o, root], _ret("0x3"))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e, with_array=False)
    run(e, "getCountAll(root without child array)", 0x40B902, [o, root], _ret("0x0"))
    e = rn.fresh(); o = cvmd(e)
    run(e, "getCountAll(NULL)", 0x40B902, [o, 0], _ret("0xffffffff"))
    for i in (0, 2):
        e = rn.fresh(); o = cvmd(e); root, sub = menu(e); out = e.alloc(4, "out")
        run(e, "getSubItem(root, %d, &out)" % i, 0x40B91A, [o, root, i, out],
            lambda c, want=sub + item_size * i: c["result"] == {"kind": "return", "r0": "0x1"}
            and c["heap_writes"][0].startswith("out+0x0=%s/4" % h(want)))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e, with_array=False); out = e.alloc(4, "out")
    run(e, "getSubItem(root without array, 0, &out)", 0x40B91A, [o, root, 0, out],
        lambda c: _ret("0x0")(c) and not c["heap_writes"])
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e)
    run(e, "getOptionNum(root, 1)", 0x40B6A0, [o, root, 1], _ret("0x31"))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e, with_array=False)
    run(e, "getOptionNum(root without array, 1)", 0x40B6A0, [o, root, 1], _ret("0xffffffff"))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e); out = e.alloc(4, "out")
    run(e, "getOptionString(root, 2, &out)", 0x40B680, [o, root, 2, out],
        lambda c: _ret("0x1")(c) and c["heap_writes"][0].startswith("out+0x0=0x7e300002"))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e)
    run(e, "getText(root, 1) -> vtable+0x38 0x40b554, no provider", 0x40B84A, [o, root, 1], _ret("0x7e000001"))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e)
    run(e, "getTextLine2(root, 2) -> vtable+0x40 0x40b50e, no provider", 0x40B7EE, [o, root, 2], _ret("0x7e100002"))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e)
    run(e, "getIconResID(root, 0) -> vtable+0x30 0x40ca72, no provider", 0x40B8D0, [o, root, 0], _ret("0x7e200000"))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e)
    run(e, "getIconResID(root, -1)", 0x40B8D0, [o, root, 0xFFFFFFFF], _ret("0xffffffff"))
    e = rn.fresh(); prov = e.alloc(8, "provider"); o = cvmd(e, provider=prov); root, sub = menu(e)
    run(e, "getText(root, 1) with a provider at +0x4c", 0x40B84A, [o, root, 1],
        _plt("_ZN15CmnViewMenuData5getIdEPK21CmnViewMenuItemStruct"))
    for attr in range(6):
        e = rn.fresh(); o = cvmd(e, states={11: (0, attr, 0)}); root, sub = menu(e)
        run(e, "isItemGreyout(item id 11, attribute %d)" % attr, 0x40C50E, [o, sub + item_size],
            _ret("0x1" if attr in (4, 5) else "0x0"))
    e = rn.fresh(); o = cvmd(e)
    run(e, "isItemGreyout(NULL)", 0x40C50E, [o, 0], _ret("0x0"))
    for flag, table in ((1, {2: 4, 3: 5}), (0, {4: 2, 5: 3})):
        for attr in range(6):
            want = table.get(attr)
            expect = (lambda c, want=want: c["result"]["kind"] == "return" and inconst_writes(c) ==
                      (["inconst+0x22=%s/1@0x40c716" % h(want)] if want is not None else []))
            e = rn.fresh(); o = cvmd(e, states={11: (0, attr, 0)}); root, sub = menu(e)
            run(e, "setGreyOut(item id 11, %d), attribute %d" % (flag, attr), 0x40C802, [o, sub + item_size, flag], expect)
            e = rn.fresh(); o = cvmd(e, states={11: (0, attr, 0)}); root, sub = menu(e)
            run(e, "setGreyOut(root, 1, %d), attribute %d (indexed form)" % (flag, attr), 0x40C83A, [o, root, 1, flag], expect)
    e = rn.fresh(); o = cvmd(e, states={1: (2, 2, 0)}); root, sub = menu(e)
    run(e, "getIndexCursor(root id 1, cursor byte 2)", 0x40CA66, [o, root], _ret("0x2"))
    e = rn.fresh(); o = cvmd(e)
    run(e, "getIndexCursor(NULL)", 0x40CA66, [o, 0], _ret("0xffffffff"))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e)
    run(e, "getIndexCursor(root), no inconst part, id absent from +0x14 map", 0x40CA66, [o, root], _ret("0xffffffff"))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e); st = e.alloc(4, "state3"); e.w8(st, [1, 2, 0])
    build_map(e, o + 0x14, [(1, st)], "CVMD.state")
    run(e, "getIndexCursor(root), no inconst part, id 1 in +0x14 map", 0x40CA66, [o, root], _ret("0x1"))
    base = {1: (0, 2, 0), 10: (0, 3, 1), 11: (0, 2, 1), 12: (0, 4, 1)}
    moves = {1: ["inconst+0x1f=0x2/1@0x40c716", "inconst+0x3=0x1/1@0x40c944", "inconst+0x22=0x3/1@0x40c716"],
             2: ["inconst+0x1f=0x2/1@0x40c716", "inconst+0x3=0x2/1@0x40c944", "inconst+0x25=0x5/1@0x40c716"],
             0: [], 3: []}
    for idx, writes in moves.items():
        e = rn.fresh(); o = cvmd(e, states=dict(base)); root, sub = menu(e)
        run(e, "cursorMoveTo(root, %d) from cursor 0" % idx, 0x40CA42, [o, root, idx],
            lambda c, writes=writes: _ret("0x1" if writes else "0x0")(c) and inconst_writes(c) == writes)
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e); rec = e.alloc(8, "superrec"); e.w32(rec + 4, root); out = e.alloc(4, "out")
    build_map(e, o + 0x2C, [(11, rec)], "CVMD.super")
    run(e, "getSuperItemById(11, &out), present", 0x40CE06, [o, 11, out],
        lambda c: _ret("0x1")(c) and c["heap_writes"][-1].startswith("out+0x0=%s" % h(root)))
    e = rn.fresh(); o = cvmd(e); out = e.alloc(4, "out")
    run(e, "getSuperItemById(11, &out), empty map", 0x40CE06, [o, 11, out],
        lambda c: _ret("0x0")(c) and not [w for w in c["heap_writes"] if w.startswith("out")])
    e = rn.fresh(); o = cvmd(e); out = e.alloc(4, "out")
    run(e, "getSuperItemById(-1, &out)", 0x40CE06, [o, 0xFFFFFFFF, out], _ret("0x0"))
    e = rn.fresh(); o = cvmd(e)
    run(e, "initMenuData(NULL, excl)", 0x40D90E, [o, 0, 0], _ret("0x0"))
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e)
    run(e, "initMenuData(root, NULL), empty maps", 0x40D90E, [o, root, 0],
        lambda c: _plt("_ZN15CmnViewMenuData5getIdEPK21CmnViewMenuItemStruct", lr=0x40D74E)(c)
        and ("CVMD+0x4=%s/4@0x40d91a" % h(root)) in c["heap_writes"])
    e = rn.fresh(); o = cvmd(e); root, sub = menu(e); part = e.alloc(48, "inconst")
    run(e, "initMenuData(root, inconst, NULL)", 0x40D95E, [o, root, part, 0],
        lambda c: _plt("_ZN15CmnViewMenuData12initMenuDataEP21CmnViewMenuItemStructP22CmnViewMenuExclusiveIF")(c)
        and ("CVMD+0xc=%s/4@0x40d964" % h(part)) in c["heap_writes"])
    e = rn.fresh(); o = e.alloc(0x50, "CVMD", fill=0xCC)
    run(e, "CmnViewMenuData::CmnViewMenuData()", 0x40BD1C, [o], _plt("memset"))


# --------------------------------------------------------------------------- RTTI
CXXABI = {"_ZTVN10__cxxabiv117__class_type_infoE": "class",
          "_ZTVN10__cxxabiv120__si_class_type_infoE": "si",
          "_ZTVN10__cxxabiv121__vmi_class_type_infoE": "vmi"}


def rtti_tables(im: Image):
    """All typeinfo objects (found through their R_ARM_ABS32 to a __cxxabiv1 vtable) and vtables."""
    tlo, tlen = im.secs[".text"]

    def ref(addr):
        if addr in im.relative:
            return im.relative[addr]
        if addr in im.symrel:
            kind, name, shndx, value = im.symrel[addr]
            return value if shndx != "SHN_UNDEF" else "UND:" + name
        return None

    ti = {}
    for off, (kind, name, shndx, value) in im.symrel.items():
        if kind == 2 and name in CXXABI and im.word(off) == 8:
            ti[off] = {"kind": CXXABI[name]}
    for addr, d in ti.items():
        d["name"] = im.cstr(ref(addr + 4))
        if d["kind"] == "si":
            d["bases"] = [ref(addr + 8)]
        elif d["kind"] == "vmi":
            d["bases"] = [ref(addr + 16 + 8 * i) for i in range(im.word(addr + 12))]
        else:
            d["bases"] = []
    vt = {}
    pointers = list(im.relative) + [k for k, v in im.symrel.items() if v[2] != "SHN_UNDEF"]
    for addr in pointers:
        target = ref(addr)
        if not (isinstance(target, int) and target in ti):
            continue
        top = im.word(addr - 4)
        if top != 0 and top < 0x80000000:
            continue
        slots, p = [], addr + 4
        while True:
            r = ref(p)
            if isinstance(r, int) and tlo <= (r & ~1) < tlo + tlen and (r & 1):
                slots.append(r & ~1)
            elif isinstance(r, str) and not r.startswith("UND:_ZTVN10__cxxabiv1"):
                slots.append(r)
            else:
                break
            p += 4
        vt[addr - 4] = {"typeinfo": target, "offset_to_top": top - (1 << 32) if top >= 0x80000000 else top,
                        "slots": slots}
    return ti, vt


def gen_hierarchy(im: Image, map_dir: Path) -> dict:
    ti, vt = rtti_tables(im)
    gen = {a: d for a, d in ti.items() if re.match(r"^N?\d+GEN_", d["name"])}

    def plain(name):
        m = re.match(r"^(\d+)(.*)$", name)
        return m.group(2)[:int(m.group(1))] if m else name

    lo, size = im.secs[".rodata"]
    data = im.read(lo, size)
    strings = set(m.group(1).decode() for m in re.finditer(rb"(?<=\x00)(N?\d+GEN_[A-Za-z0-9_]+)\x00", data))
    names = {d["name"] for d in gen.values()}
    not_nul_led = sorted(d["name"] for a, d in gen.items() if im.read(im.relative[a + 4] - 1, 1) != b"\0")
    shard = json.loads((Path(map_dir) / "shards" / "O1C_gen_widgets_menus.json").read_text())
    by_class = collections.defaultdict(list)
    for e in shard["exports"]:
        by_class[e.get("cpp_class")].append(e)
    export_classes = sorted(c for c in by_class if c and c.startswith("GEN_"))
    vt_by_ti = collections.defaultdict(list)
    for v, x in vt.items():
        vt_by_ti[x["typeinfo"]].append((v, x))
    rows = []
    for a in sorted(gen, key=lambda a: plain(gen[a]["name"])):
        d = gen[a]
        chain, cur = [], a
        while cur in ti:
            chain.append(cur)
            if len(ti[cur]["bases"]) != 1:
                break
            cur = ti[cur]["bases"][0]
        primary = [(v, x) for v, x in vt_by_ti[a] if x["offset_to_top"] == 0]
        base = d["bases"][0] if d["bases"] else None
        cls = plain(d["name"]) if not d["name"].startswith("N") else d["name"]
        rows.append({"class": cls, "typeinfo": h(a), "kind": d["kind"],
                     "base": (plain(ti[base]["name"]) if base in ti else base),
                     "depth": len(chain) - 1, "root": ti[chain[-1]]["name"],
                     "primary_vtables": [h(v) for v, _ in primary],
                     "slots": [len(x["slots"]) for _, x in primary],
                     "pure_slots": [sum(1 for s in x["slots"] if s == "UND:__cxa_pure_virtual") for _, x in primary],
                     "exports": len(by_class.get(cls, []))})
    summary = {
        "typeinfo_objects": len(ti), "vtables": len(vt), "gen_typeinfo": len(gen),
        "gen_names_nul_led_in_rodata": len(strings), "gen_names_not_nul_led": not_nul_led,
        "gen_name_strings_without_typeinfo": sorted(s for s in strings if s not in names
                                                     and not any(s != t and s in t for t in names)),
        "gen_export_classes": len(export_classes),
        "gen_export_classes_without_typeinfo": [c for c in export_classes if c not in {r["class"] for r in rows}],
        "classes_without_one_primary_vtable": [r["class"] for r in rows if len(r["primary_vtables"]) != 1],
        "classes_with_secondary_vtable": sorted(gen[t]["name"] for t in gen
                                                if any(x["offset_to_top"] != 0 for _, x in vt_by_ti[t])),
        "roots": dict(collections.Counter(r["root"] for r in rows)),
        "exports_covered": sum(r["exports"] for r in rows),
    }
    summary["rows_sha256"] = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
    return {"summary": summary, "rows": rows}


# --------------------------------------------------------------------------- closure (needs the map index)
def plt_closure(im: Image, database: Path, entries, depth: int = 12) -> dict:
    """Static recursive descent; returns the PLT names reached from each entry.

    ``unfollowed`` lists the sites the descent cannot follow: ``tbb``/``tbh`` tables and
    register branches other than ``bx lr`` (``blx rX``, ``bx rX``, ``mov pc, rX``, a load into pc
    other than a ``pop``/``ldm`` return). An empty list means the PLT set is the whole closure.
    """
    rows = sorted(r[0] for r in sqlite3.connect(str(database)).execute("select vaddr from functions"))
    tlo, tlen = im.secs[".text"]
    plo, plen = im.secs[".plt"]
    conds = ("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le")

    def row_end(va):
        i = bisect.bisect_right(rows, va)
        return rows[i] if i < len(rows) else tlo + tlen

    def one(entry):
        end, seen, work = row_end(entry), set(), [entry]
        calls, plt, unfollowed = set(), set(), set()
        while work:
            pc = work.pop()
            while entry <= pc < end and pc not in seen:
                ins = next(im.md.disasm(im.read(pc, 4), pc), None)
                if ins is None:
                    break
                seen.add(pc)
                m, ops, nxt = ins.mnemonic, ins.op_str, pc + ins.size
                if m in ("bl", "blx") and ops.startswith("#"):
                    t = int(ops[1:], 16)
                    (plt.add(im.plt.get(t, {}).get("name", h(t))) if plo <= t < plo + plen else calls.add(t))
                elif m in ("b", "b.w") or (m[:1] == "b" and m[1:3] in conds and ops.startswith("#")):
                    t = int(ops[1:], 16)
                    if entry <= t < end:
                        work.append(t)
                    elif plo <= t < plo + plen:
                        plt.add(im.plt.get(t, {}).get("name", h(t)))
                    else:
                        calls.add(t)
                    if m in ("b", "b.w"):
                        break
                elif m in ("cbz", "cbnz"):
                    work.append(int(ops.split("#")[1], 16))
                elif m == "blx" or (m == "bx" and ops != "lr") or m in ("tbb", "tbh") \
                        or (m.startswith(("mov", "ldr", "add")) and ops.startswith("pc")):
                    unfollowed.add(pc)
                    if m != "blx":
                        break
                elif m == "bx" or ("pc" in ops and (m.startswith("pop") or m.startswith("ldm"))):
                    break
                pc = nxt
        return calls, plt, unfollowed

    out = {}
    for entry in entries:
        seen, stack, plts, skipped = set(), [(entry, 0)], set(), set()
        while stack:
            f, d = stack.pop()
            if f in seen or d > depth:
                continue
            seen.add(f)
            calls, plt, unfollowed = one(f)
            plts |= plt
            skipped |= unfollowed
            stack.extend((c, d + 1) for c in calls)
        out[h(entry)] = {"functions": len(seen), "plt": sorted(plts), "unfollowed": [h(x) for x in sorted(skipped)]}
    return out


# --------------------------------------------------------------------------- reference search
CONDS16 = 0xE  # 16-bit conditional branch: cond 0xE/0xF are other encodings
RELOC_NAMES = {2: "R_ARM_ABS32", 21: "R_ARM_GLOB_DAT", 22: "R_ARM_JUMP_SLOT"}


def thumb_branch(h1: int, h2: int, pc: int):
    """(kind, target) of a Thumb branch whose first halfword is ``h1`` at ``pc``, else None.

    32-bit: BL, BLX (target word-aligned), B.W (T4) and B<c>.W (T3). 16-bit: B (T2) and
    B<c> (T1); for those ``h2`` is ignored.
    """
    if (h1 & 0xF800) == 0xF000 and (h2 & 0xD000) in (0xD000, 0xC000, 0x9000):
        s, j1, j2 = (h1 >> 10) & 1, (h2 >> 13) & 1, (h2 >> 11) & 1
        off = (s << 24) | ((1 ^ j1 ^ s) << 23) | ((1 ^ j2 ^ s) << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
        off -= (s << 25)
        kind = {0xD000: "bl", 0xC000: "blx", 0x9000: "b.w"}[h2 & 0xD000]
        target = pc + 4 + off
        return kind, (target & ~3 if kind == "blx" else target) & 0xFFFFFFFF
    if (h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0x8000 and ((h1 >> 6) & 0xF) < CONDS16:
        s = (h1 >> 10) & 1
        off = (s << 20) | (((h2 >> 11) & 1) << 19) | (((h2 >> 13) & 1) << 18) | ((h1 & 0x3F) << 12) | ((h2 & 0x7FF) << 1)
        return "b<c>.w", (pc + 4 + off - (s << 21)) & 0xFFFFFFFF
    if (h1 & 0xF800) == 0xE000:
        off = (h1 & 0x7FF) << 1
        return "b.n", (pc + 4 + off - ((off & 0x800) << 1)) & 0xFFFFFFFF
    if (h1 & 0xF000) == 0xD000 and ((h1 >> 8) & 0xF) < CONDS16:
        off = (h1 & 0xFF) << 1
        return "b<c>.n", (pc + 4 + off - ((off & 0x100) << 1)) & 0xFFFFFFFF
    return None


def reference_sites(im: Image, targets) -> list[dict]:
    """Every site in the image that reaches one of ``targets`` (addresses; bit 0 ignored).

    Three searches over the whole image:
    * ``branch``: a Thumb branch (BL, BLX, B.W, B<c>.W, B, B<c>) decoded at every halfword
      offset of ``.text`` whose target is a target; each hit is re-decoded with Capstone
      at its site and kept only when Capstone agrees;
    * ``word``: a relocated word (``R_ARM_RELATIVE`` value or symbol relocation value)
      equal to a target;
    * ``pic``: ``ADD rX, pc`` at A preceded within 64 bytes by ``LDR rX,[pc,#imm]`` whose
      literal L gives L + A + 4 == target.
    """
    want = set(targets)

    def match(value):
        """The target ``value`` names, the Thumb bit (bit 0) ignored; None if none."""
        return value if value in want else (value ^ 1 if (value ^ 1) in want else None)

    lo, size = im.secs[".text"]
    data = im.read(lo, size)
    out = []
    for i in range(0, size - 2, 2):
        h1 = data[i] | (data[i + 1] << 8)
        h2 = (data[i + 2] | (data[i + 3] << 8)) if i + 3 < size else 0
        hit = thumb_branch(h1, h2, lo + i)
        if hit is None or match(hit[1]) is None:
            continue
        ins = next(im.md.disasm(data[i:i + 4], lo + i), None)
        if ins is None or not ins.op_str.startswith("#") or int(ins.op_str[1:], 16) != hit[1]:
            continue
        out.append({"how": "branch", "site": lo + i, "kind": ins.mnemonic, "target": match(hit[1])})
    for off, value in im.relative.items():
        if match(value) is not None:
            out.append({"how": "word", "site": off, "kind": "R_ARM_RELATIVE", "target": match(value)})
    for off, (kind, name, shndx, value) in im.symrel.items():
        if shndx != "SHN_UNDEF" and value and match(value) is not None:
            out.append({"how": "word", "site": off, "kind": "%s %s" % (RELOC_NAMES.get(kind, kind), name),
                        "target": match(value)})
    words = {}
    for i in range(0, size - 3, 4):
        words.setdefault(struct.unpack_from("<I", data, i)[0], []).append(lo + i)
    for i in range(0, size - 1, 2):
        h1 = data[i] | (data[i + 1] << 8)
        if (h1 & 0xFF78) != 0x4478:          # ADD Rdn, PC (T2, Rm = pc)
            continue
        rd, a = (h1 & 7) | ((h1 >> 4) & 8), lo + i
        for t in want:
            for tv in (t, t ^ 1):
                lit = (tv - a - 4) & 0xFFFFFFFF
                for p in words.get(lit, ()):
                    if not a - 4096 < p < a + 4096:
                        continue
                    for b in range(a - 64, a, 2):
                        ins = next(im.md.disasm(im.read(b, 4), b), None)
                        if (ins is not None and ins.mnemonic.startswith("ldr") and "[pc, #" in ins.op_str
                                and ins.op_str.split(",")[0] == "r%d" % rd
                                and ((b + 4) & ~3) + int(ins.op_str.split("#")[1].rstrip("]"), 16) == p):
                            out.append({"how": "pic", "site": a, "kind": "ldr %#x + add pc" % b, "target": t})
    return sorted(out, key=lambda r: (r["target"], r["how"], r["site"]))


def _outside(sites, ranges):
    """Drop relocated-word sites that lie inside the item's own vtables or typeinfo."""
    return [s for s in sites if s["how"] != "word" or not any(a <= s["site"] < b for a, b in ranges)]


def _rows(database: Path):
    return sorted(r[0] for r in sqlite3.connect(str(database)).execute("select vaddr from functions"))


def describe_sites(im: Image, rows, sites, names) -> list[dict]:
    """Attach the containing index row and exported name to each reference site."""
    tlo, tlen = im.secs[".text"]
    exported = {}
    for name, (value, _size, kind) in im.byname.items():
        if kind == "STT_FUNC":
            exported.setdefault(value & ~1, name)
    out = []
    for s in sites:
        row = None
        if tlo <= s["site"] < tlo + tlen:
            row = rows[bisect.bisect_right(rows, s["site"]) - 1]
        out.append({"target": h(s["target"]), "target_name": names.get(s["target"], ""), "how": s["how"],
                    "kind": s["kind"], "site": h(s["site"]), "row": h(row) if row is not None else None,
                    "row_name": exported.get(row, "") if row is not None else ""})
    return out


def _plt_of(im: Image, symbol: str) -> list[int]:
    return [a for a, e in im.plt.items() if e.get("name") == symbol]


def framework_refs(im: Image, database: Path) -> dict:
    """References to the 22 DefRootView exports, their PLT stubs and the four vtables."""
    names = {}
    for name, (value, _size, kind) in im.byname.items():
        if name.startswith("_ZN11DefRootView") and kind == "STT_FUNC":
            names[value & ~1] = name
            for stub in _plt_of(im, name):
                names[stub] = "PLT " + name
    for vt in (VT_ACLB, VT_AEMB, VT_AB, VT_CB):
        names[vt - 8] = "vtable %#x" % (vt - 8)
    _ti, vt = rtti_tables(im)
    own = [(v - 8, v + 4 * len(vt[v - 8]["slots"])) for v in (VT_ACLB, VT_AEMB, VT_AB, VT_CB)]
    rows = _rows(database)
    sites = describe_sites(im, rows, _outside(reference_sites(im, names), own), names)
    exports = sorted(n for n in names.values() if not n.startswith(("PLT", "vtable")))
    reached = collections.defaultdict(list)
    for s in sites:
        reached[s["target_name"].replace("PLT ", "")].append(s)
    return {"exports": len(exports), "counts": dict(collections.Counter(x["how"] for x in sites)), "sites": sites,
            "exports_without_reference": [n for n in exports if n not in reached]}


def menu_refs(im: Image, database: Path) -> dict:
    """References to CmnViewMenuData: exports, PLT stubs, vtable slots, vtables and typeinfo."""
    ti, vt = rtti_tables(im)
    names = {}
    for name, (value, _size, kind) in im.byname.items():
        if name.startswith("_ZN15CmnViewMenuData") and kind == "STT_FUNC":
            names[value & ~1] = name
            for stub in _plt_of(im, name):
                names[stub] = "PLT " + name
    menu_ti = {a for a, d in ti.items() if d["name"] in ("15CmnViewMenuData", "17CmnViewMenuDataIF")}
    for v, x in vt.items():
        if x["typeinfo"] in menu_ti:
            names[v] = "vtable %#x" % v
            for i, slot in enumerate(x["slots"]):
                if isinstance(slot, int):
                    names.setdefault(slot, "slot %d of vtable %#x" % (i, v))
    for a in menu_ti:
        names[a] = "typeinfo %s" % ti[a]["name"]
    names[MENU_SINGLETON] = "singleton getter %#x" % MENU_SINGLETON
    gen_ti = {a for a, d in ti.items() if re.match(r"^N?\d+GEN_", d["name"])}
    gen_funcs = {value & ~1 for name, (value, _s, kind) in im.byname.items()
                 if kind == "STT_FUNC" and re.match(r"^_ZN(K)?\d+GEN_", name)}
    for v, x in vt.items():
        if x["typeinfo"] in gen_ti:
            gen_funcs |= {s for s in x["slots"] if isinstance(s, int)}
    own = [(v, v + 8 + 4 * len(x["slots"])) for v, x in vt.items() if x["typeinfo"] in menu_ti]
    own += [(a, a + 12) for a in menu_ti]
    rows = _rows(database)
    sites = describe_sites(im, rows, _outside(reference_sites(im, names), own), names)
    menu_rows = {int(s["target"], 16) for s in sites} | set(names)
    callers = sorted({s["row"] for s in sites if s["row"] is not None})
    return {"targets": len(names), "counts": dict(collections.Counter(x["how"] for x in sites)),
            "sites": sites, "caller_rows": callers,
            "caller_rows_outside_targets": [r for r in callers if int(r, 16) not in menu_rows],
            "gen_functions": len(gen_funcs),
            "caller_rows_in_gen_functions": [r for r in callers if int(r, 16) in gen_funcs]}


# --------------------------------------------------------------------------- DefRootView outside libObj.so
VIEW_SHA256 = "1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2"
DEFROOT_TI = ("N11DefRootView21ActionCheckerListBaseE", "N11DefRootView18ActionEventMapBaseE",
              "N11DefRootView10ActionBaseE", "N11DefRootView11CheckerBaseE")


def find_strings(trees, needles) -> dict:
    """Regular files under ``trees`` (symlinks not followed) whose bytes contain each needle."""
    count, hits = 0, {n: [] for n in needles}
    for tree in map(Path, trees):
        for p in sorted(tree.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            count += 1
            blob = p.read_bytes()
            for n in needles:
                if n.encode() in blob:
                    hits[n].append(p.relative_to(tree.parent).as_posix())
    return {"files": count, "hits": hits}


def defroot_scan(libobj: Image, view: Image, trees) -> dict:
    """libObj.so typeinfo with a DefRootView base; viewUnified2.so classes deriving from them."""
    ti, _ = rtti_tables(libobj)
    base_ti = {a: d["name"] for a, d in ti.items() if d["name"] in DEFROOT_TI}
    libobj_children = sorted(d["name"] for d in ti.values() if any(b in base_ti for b in d["bases"]))
    vti, _ = rtti_tables(view)
    und = {"UND:_ZTI" + n: n for n in DEFROOT_TI}
    view_children = {n: sorted(d["name"] for d in vti.values() if k in d["bases"]) for k, n in und.items()}
    local = {a: d for a, d in vti.items() if d["name"] in DEFROOT_TI}
    view_local = {d["name"]: {"kind": d["kind"],
                              "children": len([x for x in vti.values() if a in x["bases"]])}
                  for a, d in local.items()}
    cbs = [a for a, d in vti.items() if d["name"] == "N11DefRootView16CheckerBootStateE"]
    out = {"libobj_defroot_typeinfo": sorted(base_ti.values()), "libobj_typeinfo": len(ti),
           "libobj_children": libobj_children, "view_sha256": view.sha256, "view_typeinfo": len(vti),
           "view_children_of_libobj_typeinfo": view_children, "view_local_defroot_typeinfo": view_local,
           "view_children_of_CheckerBootState": sorted(d["name"] for d in vti.values()
                                                       if any(b in cbs for b in d["bases"]))}
    if trees:
        out["strings"] = find_strings(trees, ("CheckerBootState", "ObjPower"))
    return out


# --------------------------------------------------------------------------- CLI
def run_replays(image: Image, which: str) -> dict:
    rn = Runner(image)
    (o1a_cases if which == "o1a" else o1c_cases)(rn)
    fails = [c["case"] for c in rn.cases if c["check"] != "PASS"]
    kinds = collections.Counter(c["result"]["kind"] for c in rn.cases)
    digest = hashlib.sha256(json.dumps(rn.cases, sort_keys=True).encode()).hexdigest()
    return {"item": which, "image_sha256": image.sha256, "cases": len(rn.cases), "fail": fails,
            "result_kinds": dict(kinds), "cases_sha256": digest, "receipts": rn.cases}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("replay")
    r.add_argument("item", choices=("o1a", "o1c"))
    r.add_argument("libobj", type=Path)
    r.add_argument("--out", type=Path)
    g = sub.add_parser("hierarchy")
    g.add_argument("libobj", type=Path)
    g.add_argument("--map", type=Path, default=Path("docs/libobj-map"))
    g.add_argument("--out", type=Path)
    c = sub.add_parser("closure")
    c.add_argument("libobj", type=Path)
    c.add_argument("--db", type=Path, required=True)
    c.add_argument("entries", nargs="+")
    f = sub.add_parser("refs", help="branch, relocated-word and PIC references to an item's code")
    f.add_argument("item", choices=("o1a", "o1c"))
    f.add_argument("libobj", type=Path)
    f.add_argument("--db", type=Path, required=True)
    f.add_argument("--out", type=Path)
    d = sub.add_parser("defroot", help="DefRootView subclasses in libObj.so and viewUnified2.so; string search")
    d.add_argument("libobj", type=Path)
    d.add_argument("--view", type=Path, required=True, help="viewUnified2.so (pinned SHA-256)")
    d.add_argument("--trees", type=Path, nargs="*", default=[], help="directories searched for the strings")
    d.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    image = Image(args.libobj)
    if args.cmd in ("refs", "defroot"):
        if args.cmd == "refs":
            result = (framework_refs if args.item == "o1a" else menu_refs)(image, args.db)
        else:
            view = Image(args.view, check_hash=False)
            if view.sha256 != VIEW_SHA256:
                raise ReplayError(f"viewUnified2.so SHA-256 {view.sha256} != {VIEW_SHA256}")
            result = defroot_scan(image, view, args.trees)
        text = json.dumps(result, indent=1)
        if args.out:
            args.out.write_text(text + "\n")
        print(text)
        return 0
    if args.cmd == "replay":
        result = run_replays(image, args.item)
        if args.out:
            args.out.write_text(json.dumps(result, indent=1) + "\n")
        print("%s: %d cases, %d FAIL, kinds %s, cases_sha256 %s" % (
            args.item, result["cases"], len(result["fail"]), result["result_kinds"], result["cases_sha256"]))
        return 1 if result["fail"] else 0
    if args.cmd == "hierarchy":
        result = gen_hierarchy(image, args.map)
        if args.out:
            args.out.write_text(json.dumps(result, indent=1) + "\n")
        print(json.dumps(result["summary"], indent=1))
        return 0
    print(json.dumps(plt_closure(image, args.db, [int(x, 16) for x in args.entries]), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
