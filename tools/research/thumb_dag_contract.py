#!/usr/bin/env python3
"""Derive and replay complete local contracts of Thumb-2 call-DAG functions.

``thumb_leaf_contract`` stops at any ``BL`` call or branch outside one Phase 0
function span. This module extends that exact symbolic trace-tree derivation to
bounded, acyclic Thumb-2 call graphs inside ``[code_low, code_high)``:

* direct ``BL #imm`` calls push the return address onto an explicit symbolic
  call stack (bounded by ``max_call_depth`` and ``max_callees``) and continue
  into the callee's original instructions;
* ``BX lr``, ``MOV pc, lr`` and ``POP {..., pc}`` return to the caller when the
  target matches the top of the symbolic call stack, and finish the contract
  only when returning to the top-level entry ``LR``;
* unconditional and conditional ``B`` / ``B.W`` branches (including tail calls
  and functions split across adjacent Phase 0 rows) are followed inside
  ``[code_low, code_high)``;
* ``thumb_leaf_replay.prove`` then replays the entry and every reachable callee
  instruction in Unicorn as original image bytes with **no synthesized callee
  return**, comparing all general registers, ``SP``, ``LR``, ``NZCV``, the
  top-level return site/mode, every memory access in order, and final mapped
  pages.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
import sys
from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from capstone import arm as cs_arm

if sys.getrecursionlimit() < 5000:
    sys.setrecursionlimit(5000)

try:
    from tools.research import thumb_leaf_contract as leaf
    from tools.research import thumb_leaf_replay as replay
except ImportError:
    import thumb_leaf_contract as leaf  # type: ignore
    import thumb_leaf_replay as replay  # type: ignore


@dataclass(frozen=True)
class DagLimits(leaf.Limits):
    max_instructions: int = 640
    max_steps: int = 1920
    max_paths: int = 32
    max_events: int = 400
    max_expression_nodes: int = 240
    max_call_depth: int = 14
    max_callees: int = 32


@dataclass
class DagContract:
    contract: leaf.Contract
    callees: tuple[int, ...]
    max_call_depth_used: int
    crosses_row: bool


class _DagState(leaf._State):
    __slots__ = ("call_stack", "arm_mode")

    def __init__(self) -> None:
        super().__init__()
        self.call_stack: tuple[tuple[int, bool], ...] = ()
        self.arm_mode: bool = False

    def fork(self) -> "_DagState":
        other = _DagState.__new__(_DagState)
        other.regs = dict(self.regs)
        other.flags = dict(self.flags)
        other.hint = self.hint
        other.frame = dict(self.frame)
        other.low = self.low
        other.known = dict(self.known)
        other.facts = list(self.facts)
        other.steps = self.steps
        other.call_stack = self.call_stack
        other.arm_mode = self.arm_mode
        return other


def _normalise_arm(ins) -> leaf.Insn:
    name = ins.insn_name()
    if name in leaf.SVC_NAMES:
        raise leaf.Reject("svc", f"{ins.address:#x} {ins.mnemonic} {ins.op_str}")
    if name in leaf.SYSTEM_NAMES or name[:1] in ("v", "f"):
        raise leaf.Reject("system-or-coprocessor", f"{ins.address:#x} {ins.mnemonic} {ins.op_str}")
    ops = []
    for op in ins.operands:
        if op.type == cs_arm.ARM_OP_REG:
            ops.append(("reg", leaf._reg_name(ins, op.reg), op.shift.type, op.shift.value))
        elif op.type == cs_arm.ARM_OP_IMM:
            ops.append(("imm", (-op.imm if op.subtracted else op.imm) & leaf.MASK))
        elif op.type == cs_arm.ARM_OP_MEM:
            if op.mem.scale != 1:
                raise leaf.Reject("unsupported-instruction", f"{ins.mnemonic} {ins.op_str}")
            disp = -op.mem.disp if op.subtracted else op.mem.disp
            if op.subtracted and op.mem.index:
                raise leaf.Reject("unsupported-instruction", f"{ins.mnemonic} {ins.op_str}")
            ops.append(("mem",
                        leaf._reg_name(ins, op.mem.base) if op.mem.base else None,
                        leaf._reg_name(ins, op.mem.index) if op.mem.index else None,
                        disp, op.shift.type, op.shift.value))
        else:
            raise leaf.Reject("unsupported-instruction", f"{ins.mnemonic} {ins.op_str}")
    if name == "movs":
        name = "mov"
    if name == "hint" and ins.mnemonic.startswith("nop"):
        name = "nop"
    if name in ("lsl", "lsr", "asr", "ror") and len(ops) == 2 and ops[1][0] == "reg" and ops[1][2] != 0:
        if ops[1][2] not in (cs_arm.ARM_SFT_LSL, cs_arm.ARM_SFT_LSR,
                             cs_arm.ARM_SFT_ASR, cs_arm.ARM_SFT_ROR):
            raise leaf.Reject("unsupported-instruction", f"{ins.mnemonic} {ins.op_str}")
        ops = [ops[0], ("reg", ops[1][1], 0, 0), ("imm", ops[1][3])]
    for op in ops:
        if op[0] == "reg" and op[2] not in (0, cs_arm.ARM_SFT_LSL, cs_arm.ARM_SFT_LSR,
                                            cs_arm.ARM_SFT_ASR, cs_arm.ARM_SFT_ROR):
            raise leaf.Reject("unsupported-instruction", f"{ins.mnemonic} {ins.op_str}")
    cc = ins.cc or leaf.AL
    mn = ins.mnemonic
    if cc != leaf.AL and mn.endswith(leaf.CC_NAMES.get(cc, "?")):
        mn = mn[:-2]
    if name in ("cmp", "cmn", "tst", "teq"):
        sets = True
    elif name in leaf.FLAG_FORMS:
        sets = mn == name + "s"
        word = struct.unpack("<I", bytes(ins.bytes))[0]
        if bool((word >> 20) & 1) != sets:
            raise leaf.Reject("decoder-disagreement", f"ARM S bit of {ins.mnemonic} at {ins.address:#x}")
    else:
        sets = False
    return leaf.Insn(ins.address, ins.size, bytes(ins.bytes), name,
                     f"{ins.mnemonic} {ins.op_str}".strip(), cc,
                     sets, bool(ins.writeback), tuple(ops), False)


def _fold_non_null_frame_eq(pred: tuple) -> tuple:
    """Fold ``(sp - k) == 0`` (canonicalised by ``eq`` to ``sp == k``) to ``0``."""
    kind = pred[0]
    if kind == "lnot":
        return leaf.lnot(_fold_non_null_frame_eq(pred[1]))
    if kind == "land":
        return leaf.land(_fold_non_null_frame_eq(pred[1]), _fold_non_null_frame_eq(pred[2]))
    if kind == "lor":
        return leaf.lor(_fold_non_null_frame_eq(pred[1]), _fold_non_null_frame_eq(pred[2]))
    if kind == "eq":
        a, b = pred[1], pred[2]
        for ptr, other in ((a, b), (b, a)):
            if ptr == ("in", "sp") and other[0] == "c" and 0 <= other[1] <= 0x10000:
                return leaf.const(0)
            if other == leaf.const(0):
                constant, terms = leaf.linear(ptr)
                offset = leaf.to_signed(constant)
                if terms == {("in", "sp"): 1} and -0x10000 <= offset < 0:
                    return leaf.const(0)
    return pred


class _DagDeriver(leaf._Deriver):
    def __init__(self, image: leaf.CodeImage, code_low: int, code_high: int,
                 limits: DagLimits) -> None:
        super().__init__(image, leaf.Body(0, 0, {}, (), 0), limits)
        self.dag_limits = limits
        self.code_low = code_low
        self.code_high = code_high
        self.md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        self.md.detail = True
        self.md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self.md_arm.detail = True
        self.decoded_insns: dict[int, leaf.Insn] = {}
        self.decoded_mode: dict[int, bool] = {}
        self.visited_insns: set[int] = set()
        self.return_sites: set[int] = set()
        self.callees: set[int] = set()
        self.max_depth_used = 0

    def _operand2(self, st: _DagState, insn: leaf.Insn, op: tuple, want_carry: bool):
        if st.arm_mode and op[0] == "imm":
            w = struct.unpack("<I", insn.raw)[0]
            rot = (w >> 8) & 0xF
            carry = None if (not want_carry or rot == 0) else leaf.const((op[1] >> 31) & 1)
            return leaf.const(op[1]), carry
        return super()._operand2(st, insn, op, want_carry)

    def _ensure_decoded(self, pc: int, jumped: bool, arm_mode: bool = False) -> leaf.Insn:
        if arm_mode:
            if (pc & 3) or not (self.code_low <= pc <= self.code_high - 4):
                raise leaf.Reject("target-outside-code", f"{pc:#x}")
            insn = self.decoded_insns.get(pc)
            if insn is None:
                decoded = list(self.md_arm.disasm(self.image.read(pc, 4), pc, count=1))
                if len(decoded) != 1:
                    raise leaf.Reject("undecodable", f"{pc:#x}")
                item = _normalise_arm(decoded[0])
                for half in range(item.address, item.end, 2):
                    if half != item.address and half in self.decoded_insns:
                        raise leaf.Reject("overlapping-decode", f"{half:#x}")
                self.decoded_insns[pc] = item
                self.decoded_mode[pc] = True
                if len(self.decoded_insns) > self.dag_limits.max_instructions:
                    raise leaf.Reject("body-too-large",
                                      f"more than {self.dag_limits.max_instructions} instructions")
                insn = item
            elif not self.decoded_mode.get(pc, False):
                raise leaf.Reject("overlapping-decode", f"{pc:#x}")
            return insn
        if pc & 1 or not (self.code_low <= pc < self.code_high):
            raise leaf.Reject("target-outside-code", f"{pc:#x}")
        insn = self.decoded_insns.get(pc)
        if insn is None:
            decoded = leaf._decode_block(self.md, self.image, pc, self.code_high)
            block = [leaf._normalise(ins, len(decoded) > 1 and idx > 0)
                     for idx, ins in enumerate(decoded)]
            for item in block:
                existing = self.decoded_insns.get(item.address)
                if existing is not None and existing.raw != item.raw:
                    raise leaf.Reject("overlapping-decode", f"{item.address:#x}")
                for half in range(item.address, item.end, 2):
                    if half != item.address and half in self.decoded_insns:
                        raise leaf.Reject("overlapping-decode", f"{half:#x}")
                self.decoded_insns[item.address] = item
                self.decoded_mode[item.address] = False
            if len(self.decoded_insns) > self.dag_limits.max_instructions:
                raise leaf.Reject("body-too-large",
                                  f"more than {self.dag_limits.max_instructions} instructions")
            insn = self.decoded_insns[pc]
        elif self.decoded_mode.get(pc, False):
            raise leaf.Reject("overlapping-decode", f"{pc:#x}")
        if jumped and insn.it_member:
            raise leaf.Reject("target-inside-it-block", f"{pc:#x}")
        return insn

    def _top_return(self, st: _DagState, insn: leaf.Insn, kind: str, target: tuple) -> leaf.Ret:
        site = insn.address
        if target != ("in", "lr"):
            raise leaf.Reject("return-target-not-lr", f"{site:#x}")
        if st.regs["sp"] != ("in", "sp"):
            raise leaf.Reject("stack-imbalance", f"{site:#x}")
        for name in leaf.CALLEE_SAVED:
            if st.regs[name] != ("in", name):
                raise leaf.Reject("callee-saved-clobbered", f"{name} at {site:#x}")
        for name in ("r0", "r1", "lr"):
            if st.regs[name] != ("in", name):
                self._visible(st.regs[name], site, stack_args=False)
        for name in ("r2", "r3", "r12"):
            if st.regs[name] != ("in", name):
                self._visible(st.regs[name], site, stack_args=True)
        self.return_sites.add(site)
        ret = leaf.Ret(kind, site, {name: st.regs[name] for name in (*leaf.GENERAL, "sp", "lr")},
                       dict(st.flags), len(self.paths))
        self.paths.append(ret)
        if len(self.paths) > self.limits.max_paths:
            raise leaf.Reject("path-budget", f"more than {self.limits.max_paths} paths")
        return ret

    def _return_or_continue(self, st: _DagState, insn: leaf.Insn, kind: str, target: tuple):
        if st.call_stack:
            expected_pc, caller_arm = st.call_stack[-1]
            expected_lr = expected_pc if caller_arm else (expected_pc | 1)
            if target != leaf.const(expected_lr):
                raise leaf.Reject("return-target-not-lr", f"{insn.address:#x}")
            st.call_stack = st.call_stack[:-1]
            st.arm_mode = caller_arm
            return expected_pc, True
        return self._top_return(st, insn, kind, target), False

    def _exec_dag(self, st: _DagState, insn: leaf.Insn, events: list):
        name, ops = insn.name, insn.ops
        if name in ("bl", "blx"):
            if not ops or ops[0][0] != "imm":
                raise leaf.Reject("indirect-call", f"{insn.address:#x}")
            target = ops[0][1]
            callee_arm = st.arm_mode if name == "bl" else (not st.arm_mode)
            if callee_arm:
                target &= ~3
            depth = len(st.call_stack) + 1
            if depth > self.dag_limits.max_call_depth:
                raise leaf.Reject("call-depth", f"more than {self.dag_limits.max_call_depth}")
            if target not in self.callees and len(self.callees) >= self.dag_limits.max_callees:
                raise leaf.Reject("call-budget", f"more than {self.dag_limits.max_callees}")
            self.callees.add(target)
            self.max_depth_used = max(self.max_depth_used, depth)
            ret_lr = insn.end if st.arm_mode else (insn.end | 1)
            st.call_stack = (*st.call_stack, (insn.end, st.arm_mode))
            self._set(st, insn, "lr", leaf.const(ret_lr))
            st.arm_mode = callee_arm
            return target, True
        if name in ("tbb", "tbh"):
            raise leaf.Reject("indirect-branch", f"{insn.address:#x}")
        if name == "b":
            return ops[0][1], True
        if name == "bx":
            if ops[0][1] != "lr":
                raise leaf.Reject("indirect-branch", f"{insn.address:#x}")
            return self._return_or_continue(st, insn, "bx lr", st.regs["lr"])
        if name == "mov" and ops[0][1] == "pc":
            if ops[1][0] != "reg" or ops[1][1] != "lr":
                raise leaf.Reject("indirect-branch", f"{insn.address:#x}")
            return self._return_or_continue(st, insn, "mov pc, lr", st.regs["lr"])
        if name == "pop" and any(op[1] == "pc" for op in ops):
            names = [op[1] for op in ops]
            base = st.regs["sp"]
            values = [self._load(st, events, insn, leaf.add(base, leaf.const(4 * idx)), 4)
                      for idx in range(len(names))]
            self._set(st, insn, "sp", leaf.add(base, leaf.const(4 * len(names))))
            target = None
            for reg_name, value in zip(names, values):
                if reg_name == "pc":
                    target = value
                else:
                    self._set(st, insn, reg_name, value)
            return self._return_or_continue(st, insn, "pop pc", target)
        if st.arm_mode and name in ("and", "tst") and ops[-1][0] == "imm" and ops[-1][1] in (1, 3):
            mask = ops[-1][1]
            src_reg = ops[-2][1]
            src_val = self._reg(st, insn, src_reg)
            k, terms = leaf.linear(src_val)
            if terms and all((coeff & mask) == 0 or term == ("in", "sp")
                             for term, coeff in terms.items()):
                res = leaf.const(k & mask)
                if name == "and":
                    self._set(st, insn, ops[0][1], res)
                if name == "tst" or insn.setflags:
                    self._set_nz(st, res)
                return insn.end, False
        nxt = super()._exec(st, insn, events)
        if isinstance(nxt, leaf.Ret):
            raise leaf.Reject("unexpected-return", f"{insn.address:#x}")
        return nxt, False

    def _explore_table_branch(self, st: _DagState, insn: leaf.Insn,
                              events: list[leaf.Event]) -> leaf.Seg:
        mem = insn.ops[0]
        if mem[0] != "mem" or mem[2] is None or mem[3] != 0:
            raise leaf.Reject("indirect-branch", f"{insn.address:#x}")
        base_reg, index_reg, _disp, _shift_type, shift_val = mem[1], mem[2], mem[3], mem[4], mem[5]
        is_half = insn.name == "tbh"
        if (not is_half and shift_val != 0) or (is_half and shift_val != 1):
            raise leaf.Reject("indirect-branch", f"{insn.address:#x}")
        width = 2 if is_half else 1
        if base_reg == "pc":
            table_va = (insn.address + 4) & leaf.MASK
        else:
            base_expr = self._reg(st, insn, base_reg)
            if base_expr[0] != "c":
                raise leaf.Reject("indirect-branch", f"{insn.address:#x}")
            table_va = base_expr[1]
        if not (self.code_low <= table_va < self.code_high):
            raise leaf.Reject("indirect-branch", f"{insn.address:#x}")

        idx_expr = self._reg(st, insn, index_reg)
        self._visible(idx_expr, insn.address)

        def target_for(case_idx: int) -> int:
            entry_addr = table_va + case_idx * width
            if not (self.code_low <= entry_addr <= self.code_high - width):
                raise leaf.Reject("target-outside-code", f"{entry_addr:#x}")
            raw_entry = self.image.read(entry_addr, width)
            off = int.from_bytes(raw_entry, "little")
            self.literals.add((entry_addr, width))
            return (insn.address + 4 + 2 * off) & leaf.MASK

        if idx_expr[0] == "c":
            k = idx_expr[1]
            if k >= 256:
                raise leaf.Reject("indirect-branch", f"{insn.address:#x}")
            nxt_pc = target_for(k)
            sub = self.explore_dag(st, nxt_pc, jumped=True)
            return leaf.Seg(events + sub.events, sub.end)

        bound = None
        max_cases = min(self.limits.max_paths, 32)
        for cap in range(1, max_cases + 1):
            if not leaf.feasible(st.facts + [(leaf.ult(idx_expr, leaf.const(cap)), False)]):
                bound = cap
                break
        if bound is None:
            raise leaf.Reject("indirect-branch", f"{insn.address:#x}")

        feasible_ks = [
            k for k in range(bound)
            if leaf.feasible(st.facts + [(leaf.eq(idx_expr, leaf.const(k)), True)])
        ]
        if not feasible_ks:
            raise leaf.Reject("contradictory-path", f"{insn.address:#x}")

        def build_chain(pos: int, cur_st: _DagState) -> leaf.Seg:
            k = feasible_ks[pos]
            pred = leaf.eq(idx_expr, leaf.const(k))
            tgt_pc = target_for(k)
            if pos == len(feasible_ks) - 1:
                last_st = cur_st.fork()
                last_st.known[pred] = True
                last_st.facts.append((pred, True))
                return self.explore_dag(last_st, tgt_pc, jumped=True)
            yes_st = cur_st.fork()
            yes_st.known[pred] = True
            yes_st.facts.append((pred, True))
            yes_seg = self.explore_dag(yes_st, tgt_pc, jumped=True)

            no_st = cur_st.fork()
            no_st.known[pred] = False
            no_st.facts.append((pred, False))
            no_seg = build_chain(pos + 1, no_st)
            return leaf.Seg([], leaf.Branch(pred, insn.address, yes_seg, no_seg))

        root_seg = build_chain(0, st)
        return leaf.Seg(events + root_seg.events, root_seg.end)

    def explore_dag(self, st: _DagState, pc: int, jumped: bool = True) -> leaf.Seg:
        events: list[leaf.Event] = []
        while True:
            st.steps += 1
            if st.steps > self.limits.max_steps:
                raise leaf.Reject("step-budget", f"more than {self.limits.max_steps} steps")
            if len(events) > self.limits.max_events:
                raise leaf.Reject("event-budget", f"more than {self.limits.max_events} accesses")
            insn = self._ensure_decoded(pc, jumped, st.arm_mode)
            self.visited_insns.add(pc)
            predicate = None
            if insn.name in ("cbz", "cbnz"):
                zero = leaf.eq(self._reg(st, insn, insn.ops[0][1]), leaf.const(0))
                predicate = zero if insn.name == "cbz" else leaf.lnot(zero)
            elif insn.cc != leaf.AL and insn.name != "it":
                predicate = self._condition(st, insn)
            if predicate is not None:
                predicate = _fold_non_null_frame_eq(predicate)
                self._visible(predicate, insn.address)
                base, polarity = leaf.strip_not(predicate)
                if base[0] == "c":
                    execute = bool(base[1]) == polarity
                elif base in st.known:
                    execute = st.known[base] == polarity
                else:
                    sides = []
                    for taken in (True, False):
                        truth = taken == polarity
                        if leaf.feasible(st.facts + [(base, truth)]):
                            other = st.fork()
                            other.known[base] = truth
                            other.facts.append((base, truth))
                            other.steps -= 1
                            sides.append(self.explore_dag(other, pc, jumped=False))
                        else:
                            self.pruned += 1
                            sides.append(leaf.PRUNED)
                    if sides[0] is leaf.PRUNED and sides[1] is leaf.PRUNED:
                        raise leaf.Reject("contradictory-path", f"{insn.address:#x}")
                    return leaf.Seg(events, leaf.Branch(predicate, insn.address, sides[0], sides[1]))
                if not execute:
                    pc, jumped = insn.end, False
                    continue
                if insn.name in ("cbz", "cbnz"):
                    pc, jumped = insn.ops[1][1], True
                    continue
            if insn.name in ("tbb", "tbh"):
                return self._explore_table_branch(st, insn, events)
            outcome, jumped = self._exec_dag(st, insn, events)
            if isinstance(outcome, leaf.Ret):
                return leaf.Seg(events, outcome)
            pc = outcome


def derive_dag(image: leaf.CodeImage, start: int, row_end: int,
               code_low: int, code_high: int,
               limits: DagLimits = DagLimits()) -> DagContract:
    """Derive a call-DAG trace tree from ``start`` within ``[code_low, code_high)``."""
    if start & 1:
        raise leaf.Reject("odd-entry", f"{start:#x}")
    deriver = _DagDeriver(image, code_low, code_high, limits)
    tree = deriver.explore_dag(_DagState(), start, jumped=True)
    if not deriver.return_sites:
        raise leaf.Reject("no-return")
    insns = {pc: deriver.decoded_insns[pc] for pc in sorted(deriver.visited_insns)}
    if len(insns) > limits.max_instructions:
        raise leaf.Reject("body-too-large", f"more than {limits.max_instructions} instructions")
    occupied: set[int] = set()
    for item in insns.values():
        for half in range(item.address, item.end, 2):
            if half in occupied:
                raise leaf.Reject("overlapping-decode", f"{half:#x}")
            occupied.add(half)
    body = leaf.Body(start, max(item.end for item in insns.values()), insns,
                     tuple(sorted(deriver.return_sites)), 0)
    contract = leaf.Contract(start, body, tree, deriver.paths, deriver.loads,
                             tuple(sorted(deriver.literals)), -deriver.low, deriver.pruned,
                             tuple(sorted(deriver.inputs)), limits)
    crosses_row = bool(deriver.callees) or any(not (start <= pc < row_end) for pc in insns)
    return DagContract(contract, tuple(sorted(deriver.callees)),
                       deriver.max_depth_used, crosses_row)


def prove_dag(image: leaf.CodeImage, start: int, row_end: int,
              code_low: int, code_high: int, seed: int = 0,
              random_cases: int = 64,
              limits: DagLimits = DagLimits()) -> tuple[DagContract, replay.Proof]:
    """Derive and Unicorn-replay a call-DAG contract with zero synthesized returns."""
    dag = derive_dag(image, start, row_end, code_low, code_high, limits)
    proof = replay.prove(image, start, row_end, seed=seed, random_cases=random_cases,
                         limits=limits, contract=dag.contract)
    return dag, proof
