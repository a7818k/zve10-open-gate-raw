#!/usr/bin/env python3
"""Register-level static access census for the DFE output path in ``av-cam.bin``.

For every candidate function of the ``avcam_indexer`` map, the scanner
disassembles the function extent as Thumb-2 and runs a bounded, intra-function
constant propagation:

* constants come from ``LDR Rd,[pc,#imm]`` literal pools, ``MOVW``/``MOVT``,
  ``MOV``/``MVN`` immediates and ``ADD``/``SUB``/``ORR``/``BIC``/``AND``/
  ``EOR``/``LSL``/``LSR`` with an immediate on a known register;
* ``BL``/``BLX`` clobber ``r0..r3``, ``r12`` and ``lr``; a conditional (IT
  block) definition makes its destination unknown;
* at every intra-function branch target, and after an unconditional branch,
  only registers (and ``sp``-relative spill slots) that are defined exactly
  once in the whole extent keep their value (single-assignment join rule).

A memory access (``LDR*``/``STR*``/``LDRD``/``STRD``/``LDM``/``STM``,
including pre/post-index writeback) whose base register holds a known value
inside one of the target pages of :mod:`dfeout_domains` is recorded with its
site, width, direction and, for stores, the stored constant when known. A
target-page constant that reaches a callee argument, a non-stack store, or is
never dereferenced in the extent is recorded as a ``base`` reference.

Everything here is a *static candidate*: the join rule can drop a real value
(missed site) or, for a mis-bounded extent, keep a stale one (false site).
Nothing in this module claims a register is written at runtime; sites are
LOCATED leads for decompilation and original-code replay.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import struct

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone import arm as A

try:
    from tools.research import dfeout_domains as domains
except ImportError:  # pragma: no cover
    import dfeout_domains as domains  # type: ignore

ORIL_BASE = 0x635C6000
MAX_FUNCTION_BYTES = 0x4000  # bound per extent; larger extents are truncated and counted

_LOADS = {
    A.ARM_INS_LDR: 4, A.ARM_INS_LDRB: 1, A.ARM_INS_LDRH: 2,
    A.ARM_INS_LDRSB: 1, A.ARM_INS_LDRSH: 2, A.ARM_INS_LDREX: 4,
}
_STORES = {A.ARM_INS_STR: 4, A.ARM_INS_STRB: 1, A.ARM_INS_STRH: 2}
_PAIR_LOAD = {A.ARM_INS_LDRD}
_PAIR_STORE = {A.ARM_INS_STRD}
_MULTI_LOAD = {A.ARM_INS_LDM}
_MULTI_STORE = {A.ARM_INS_STM}
_BRANCH = {A.ARM_INS_B, A.ARM_INS_CBZ, A.ARM_INS_CBNZ}
_CALL = {A.ARM_INS_BL, A.ARM_INS_BLX}
_CLOBBER_ON_CALL = (A.ARM_REG_R0, A.ARM_REG_R1, A.ARM_REG_R2, A.ARM_REG_R3,
                    A.ARM_REG_R12, A.ARM_REG_LR)
_ARG_REGS = (A.ARM_REG_R0, A.ARM_REG_R1, A.ARM_REG_R2, A.ARM_REG_R3)
_MASK = 0xFFFFFFFF


@dataclass(frozen=True)
class AccessSite:
    function_va: int
    site_va: int
    address: int
    kind: str  # "read" | "write" | "base"
    width: int
    value: int | None
    conditional: bool


@dataclass
class ScanStats:
    functions_scanned: int = 0
    functions_truncated: int = 0
    instructions: int = 0
    pool_words_skipped: int = 0


def _in_target(address: int) -> bool:
    return domains.is_target(address)


def _cc_conditional(ins) -> bool:
    return ins.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)


def _reg_ops(ins):
    return [op.reg for op in ins.operands if op.type == A.ARM_OP_REG]


def _imm_ops(ins):
    return [op.imm for op in ins.operands if op.type == A.ARM_OP_IMM]


def _mem_op(ins):
    for op in ins.operands:
        if op.type == A.ARM_OP_MEM:
            return op
    return None


def _written_regs(ins) -> set[int]:
    try:
        _, written = ins.regs_access()
    except Exception:  # pragma: no cover - capstone detail failure
        return set()
    return set(written)


class _FunctionScan:
    def __init__(self, data: bytes, fva: int, size: int, base: int, md: Cs, stats: ScanStats):
        self.data = data
        self.fva = fva
        self.base = base
        self.stats = stats
        if size > MAX_FUNCTION_BYTES:
            size = MAX_FUNCTION_BYTES
            stats.functions_truncated += 1
        self.end = fva + size
        off = fva - base
        self.insns = [i for i in md.disasm(data[off:off + size], fva) if i.id != 0]
        stats.functions_scanned += 1
        self.sites: list[AccessSite] = []

    # --- pre-pass -----------------------------------------------------------
    def _literal(self, ins) -> tuple[int, int] | None:
        mem = _mem_op(ins)
        if mem is None or mem.mem.base != A.ARM_REG_PC or mem.mem.index != 0:
            return None
        target = ((ins.address + 4) & ~3) + mem.mem.disp
        off = target - self.base
        if 0 <= off <= len(self.data) - 4:
            return target, struct.unpack_from("<I", self.data, off)[0]
        return None

    def _prepass(self) -> tuple[set[int], set[int], Counter, Counter]:
        pool: set[int] = set()
        targets: set[int] = set()
        for ins in self.insns:
            if ins.id in _LOADS or ins.id in _PAIR_LOAD:
                lit = self._literal(ins)
                if lit:
                    pool.update((lit[0], lit[0] + 2))
                    if ins.id in _PAIR_LOAD:
                        pool.update((lit[0] + 4, lit[0] + 6))
            if ins.id in _BRANCH:
                imms = _imm_ops(ins)
                if imms and self.fva <= imms[-1] < self.end:
                    targets.add(imms[-1])
        kept = []
        for ins in self.insns:
            if ins.address in pool or (ins.size == 4 and ins.address + 2 in pool):
                self.stats.pool_words_skipped += 1
                continue
            kept.append(ins)
        self.insns = kept
        defs: Counter = Counter()
        slot_defs: Counter = Counter()
        sp_delta = 0
        for ins in self.insns:
            for r in _written_regs(ins):
                defs[r] += 1
            if ins.id in _STORES:
                mem = _mem_op(ins)
                if mem is not None and mem.mem.base == A.ARM_REG_SP and mem.mem.index == 0:
                    slot_defs[sp_delta + mem.mem.disp] += 1
            sp_delta += self._sp_change(ins)
        return pool, targets, defs, slot_defs

    @staticmethod
    def _sp_change(ins) -> int:
        if ins.id == A.ARM_INS_PUSH:
            return -4 * len(ins.operands)
        if ins.id == A.ARM_INS_POP:
            return 4 * len(ins.operands)
        regs = _reg_ops(ins)
        imms = _imm_ops(ins)
        if regs and regs[0] == A.ARM_REG_SP and imms:
            if ins.id in (A.ARM_INS_SUB, A.ARM_INS_SUBW):
                return -imms[-1]
            if ins.id in (A.ARM_INS_ADD, A.ARM_INS_ADDW):
                return imms[-1]
        return 0

    # --- main pass ----------------------------------------------------------
    def run(self) -> list[AccessSite]:
        _, targets, defs, slot_defs = self._prepass()
        regs: dict[int, int] = {}
        slots: dict[int, int] = {}
        sp_delta = 0
        after_terminator = False
        derefs: set[int] = set()  # constant values seen as a dereference base
        base_candidates: dict[int, tuple[int, bool]] = {}  # value -> (site, conditional)

        def join() -> None:
            for r in list(regs):
                if defs[r] != 1:
                    del regs[r]
            for s in list(slots):
                if slot_defs[s] != 1:
                    del slots[s]

        def record(site: int, addr: int, kind: str, width: int, value: int | None, cond: bool) -> None:
            if _in_target(addr):
                self.sites.append(AccessSite(self.fva, site, addr & _MASK, kind, width, value, cond))

        for ins in self.insns:
            self.stats.instructions += 1
            if ins.address in targets or after_terminator:
                join()
                after_terminator = False
            cond = _cc_conditional(ins)
            iid = ins.id
            regs_ops = _reg_ops(ins)
            imms = _imm_ops(ins)
            mem = _mem_op(ins)
            handled_dest: int | None = None
            new_value: int | None = None

            if iid in _LOADS or iid in _STORES:
                rt = regs_ops[0] if regs_ops else None
                lit = self._literal(ins) if iid in _LOADS else None
                if lit is not None:
                    handled_dest, new_value = rt, lit[1]
                    if _in_target(lit[1]):
                        base_candidates.setdefault(lit[1], (ins.address, cond))
                elif mem is not None and mem.mem.index == 0:
                    rn = mem.mem.base
                    post = bool(getattr(ins, "post_index", False))
                    disp = mem.mem.disp
                    if rn == A.ARM_REG_SP:
                        slot = sp_delta + disp
                        if iid in _STORES:
                            if rt in regs and not cond:
                                slots[slot] = regs[rt]
                            else:
                                slots.pop(slot, None)
                        else:
                            handled_dest = rt
                            new_value = slots.get(slot) if not cond else None
                    elif rn in regs:
                        base_val = regs[rn]
                        addr = (base_val + (0 if post else disp)) & _MASK
                        derefs.add(base_val)
                        width = _LOADS.get(iid) or _STORES.get(iid) or 4
                        if iid in _STORES:
                            record(ins.address, addr, "write", width, regs.get(rt), cond)
                            if rt in regs and _in_target(regs[rt]):
                                base_candidates.setdefault(regs[rt], (ins.address, cond))
                        else:
                            record(ins.address, addr, "read", width, None, cond)
                            handled_dest = rt
                        if getattr(ins, "writeback", False):
                            step = imms[-1] if (post and imms) else disp
                            regs[rn] = (base_val + step) & _MASK
                    elif iid in _STORES and rt in regs and _in_target(regs[rt]):
                        base_candidates.setdefault(regs[rt], (ins.address, cond))
            elif iid in _PAIR_LOAD or iid in _PAIR_STORE:
                if mem is not None and mem.mem.index == 0 and mem.mem.base in regs:
                    base_val = regs[mem.mem.base]
                    addr = (base_val + mem.mem.disp) & _MASK
                    derefs.add(base_val)
                    kind = "write" if iid in _PAIR_STORE else "read"
                    for k, rt in enumerate(regs_ops[:2]):
                        val = regs.get(rt) if kind == "write" else None
                        record(ins.address, addr + 4 * k, kind, 4, val, cond)
            elif iid in _MULTI_LOAD or iid in _MULTI_STORE:
                if regs_ops and regs_ops[0] in regs:
                    base_val = regs[regs_ops[0]]
                    derefs.add(base_val)
                    kind = "write" if iid in _MULTI_STORE else "read"
                    for k, rt in enumerate(regs_ops[1:]):
                        val = regs.get(rt) if kind == "write" else None
                        record(ins.address, base_val + 4 * k, kind, 4, val, cond)
            elif iid in (A.ARM_INS_MOV, A.ARM_INS_MOVS, A.ARM_INS_MOVW) and regs_ops:
                if imms:
                    handled_dest, new_value = regs_ops[0], imms[-1] & _MASK
                elif len(regs_ops) == 2:
                    handled_dest, new_value = regs_ops[0], regs.get(regs_ops[1])
            elif iid == A.ARM_INS_MOVT and regs_ops and imms:
                rd = regs_ops[0]
                handled_dest = rd
                if rd in regs:
                    new_value = (regs[rd] & 0xFFFF) | ((imms[-1] & 0xFFFF) << 16)
            elif iid in (A.ARM_INS_MVN,) and regs_ops and imms:
                handled_dest, new_value = regs_ops[0], (~imms[-1]) & _MASK
            elif iid in (A.ARM_INS_ADD, A.ARM_INS_ADDW, A.ARM_INS_SUB, A.ARM_INS_SUBW,
                         A.ARM_INS_ORR, A.ARM_INS_BIC, A.ARM_INS_AND, A.ARM_INS_EOR,
                         A.ARM_INS_LSL, A.ARM_INS_LSR) and regs_ops and imms:
                rd = regs_ops[0]
                rn = regs_ops[1] if len(regs_ops) > 1 else rd
                handled_dest = rd
                if rn in regs and rn != A.ARM_REG_PC:
                    v, imm = regs[rn], imms[-1] & _MASK
                    new_value = {
                        A.ARM_INS_ADD: v + imm, A.ARM_INS_ADDW: v + imm,
                        A.ARM_INS_SUB: v - imm, A.ARM_INS_SUBW: v - imm,
                        A.ARM_INS_ORR: v | imm, A.ARM_INS_BIC: v & ~imm,
                        A.ARM_INS_AND: v & imm, A.ARM_INS_EOR: v ^ imm,
                        A.ARM_INS_LSL: v << (imm & 31), A.ARM_INS_LSR: v >> (imm & 31),
                    }[iid] & _MASK
            elif iid in _CALL:
                for r in _ARG_REGS:
                    if r in regs and _in_target(regs[r]):
                        base_candidates.setdefault(regs[r], (ins.address, cond))
                for r in _CLOBBER_ON_CALL:
                    regs.pop(r, None)
            if iid in (A.ARM_INS_B, A.ARM_INS_BX) and not cond:
                # tail call out of the extent: a target-page constant in r0..r3 is a passed base
                if iid == A.ARM_INS_B and imms and not (self.fva <= imms[-1] < self.end):
                    for r in _ARG_REGS:
                        if r in regs and _in_target(regs[r]):
                            base_candidates.setdefault(regs[r], (ins.address, cond))
                after_terminator = True
            if iid == A.ARM_INS_POP and A.ARM_REG_PC in regs_ops:
                after_terminator = True

            # apply definitions
            written = _written_regs(ins)
            for r in written:
                if r == A.ARM_REG_SP or r == A.ARM_REG_PC:
                    continue
                if r == handled_dest and not cond and new_value is not None:
                    regs[r] = new_value
                elif mem is not None and getattr(ins, "writeback", False) and r == mem.mem.base and r in regs:
                    continue  # updated above
                elif (iid in _MULTI_LOAD or iid in _MULTI_STORE) and regs_ops and r == regs_ops[0] and r in regs:
                    regs[r] = (regs[r] + 4 * (len(regs_ops) - 1)) & _MASK
                else:
                    regs.pop(r, None)
            sp_delta += self._sp_change(ins)

        for value, (site, cond) in base_candidates.items():
            if value not in derefs:
                self.sites.append(AccessSite(self.fva, site, value, "base", 0, None, cond))
        return self.sites


def scan_functions(
    data: bytes,
    functions: list[tuple[int, int]],
    base: int = ORIL_BASE,
) -> tuple[list[AccessSite], ScanStats]:
    """Scan ``(va, size)`` extents and return target-page access sites."""
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    md.skipdata = True
    stats = ScanStats()
    sites: list[AccessSite] = []
    for fva, size in functions:
        if size <= 0:
            continue
        off = fva - base
        if off < 0 or off >= len(data):
            continue
        sites.extend(_FunctionScan(data, fva, min(size, len(data) - off), base, md, stats).run())
    return sites, stats
