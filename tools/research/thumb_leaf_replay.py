#!/usr/bin/env python3
"""Replay a derived Thumb-2 leaf contract against the original bytes under Unicorn.

``thumb_leaf_contract.derive`` gives a trace tree. This module

* evaluates the tree on concrete entry registers (``walk``), which yields the
  path taken, every memory access in order and the returned registers;
* designs inputs: one witness per path found by solving the path's
  comparisons, variants that put each comparison on and beside its boundary,
  cases with overlapping pointer arguments, and random cases;
* runs the function's own bytes on the same inputs in Unicorn and compares
  every general register, SP, LR, the flags, the return target and state,
  every access (address, width, value, order) and the final content of every
  mapped page (``Replayer``);
* returns a ``Proof`` only when every path and every decoded instruction was
  replayed without a difference (``prove``).

Only the function's instruction bytes and literal words are mapped as code;
every other byte the run can read is generated from the case seed, so a
contract cannot pass by depending on unrelated image content.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import struct

try:  # imported as tools.research.thumb_leaf_replay
    from tools.research.thumb_leaf_contract import (
        ARG_REGS, GENERAL, MASK, Branch, CodeImage, Contract, Limits, PRUNED, Reject, Ret,
        apply_op, derive, evaluate, linear, render, shape, strip_not, symbols, term_key, umax)
except ImportError:  # imported with tools/research on sys.path
    from thumb_leaf_contract import (  # type: ignore
        ARG_REGS, GENERAL, MASK, Branch, CodeImage, Contract, Limits, PRUNED, Reject, Ret,
        apply_op, derive, evaluate, linear, render, shape, strip_not, symbols, term_key, umax)


# --------------------------------------------------------------------------
# Concrete evaluation of a contract.
# --------------------------------------------------------------------------


class Skip(Exception):
    """An input outside the stated assumptions (for example a pointer into the frame)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class Outcome:
    path: int
    ret: Ret
    decisions: list
    events: list          # ("R"|"W", address, size, value) in program order
    regs: dict
    flags: dict
    initial: dict         # byte address -> byte the run needs in memory at entry
    memory: dict          # byte address -> byte after the run, for every touched byte
    loads: dict
    source: dict          # load id -> id of the load whose value it repeats, or -1


def walk(contract: Contract, inputs: dict, want: dict, filler,
         reserved: frozenset = frozenset()) -> Outcome:
    """Evaluate the trace tree on concrete entry registers.

    ``want`` gives the value a load should find when its bytes are not already
    determined; every other undetermined byte comes from ``filler(address)``.
    """
    memory: dict[int, int] = {}
    initial: dict[int, int] = {}
    loads: dict[int, int] = {}
    memo: dict = {}
    last_load: dict[tuple[int, int], int] = {}
    source: dict[int, int] = {}
    events: list = []
    decisions: list = []
    stack_top = inputs["sp"]
    frame_low = stack_top - contract.stack_bytes
    seg = contract.tree
    while True:
        for event in seg.events:
            address = evaluate(event.address, inputs, loads, memo)
            size = event.size
            if address + size > 1 << 32:
                raise Skip("address-wrap")
            if {address >> 12, (address + size - 1) >> 12} & reserved:
                raise Skip("reserved-page")
            if not event.frame and address < stack_top and address + size > frame_low:
                raise Skip("frame-alias")
            if event.kind == "R":
                desired = want.get(event.load_id) if event.load_id is not None else None
                value = fresh = 0
                for index in range(size):
                    byte = memory.get(address + index)
                    if byte is None:
                        byte = ((desired >> (8 * index)) & 0xFF if desired is not None
                                else filler(address + index))
                        memory[address + index] = initial[address + index] = byte
                        fresh += 1
                    value |= byte << (8 * index)
                if event.frame:
                    if value != evaluate(event.value, inputs, loads, memo):
                        raise Skip("frame-alias")
                else:
                    loads[event.load_id] = value
                    key = (address, size)
                    if fresh == size:
                        last_load[key] = event.load_id
                    else:
                        source[event.load_id] = last_load.get(key, -1) if not fresh else -1
            else:
                value = evaluate(event.value, inputs, loads, memo) & ((1 << (8 * size)) - 1)
                for index in range(size):
                    memory[address + index] = (value >> (8 * index)) & 0xFF
                for key in [key for key in last_load
                            if key[0] < address + size and address < key[0] + key[1]]:
                    del last_load[key]
            events.append((event.kind, address, size, value))
        end = seg.end
        if isinstance(end, Ret):
            regs = {name: evaluate(expr, inputs, loads, memo) for name, expr in end.regs.items()}
            flags = {flag: None if expr is None else evaluate(expr, inputs, loads, memo)
                     for flag, expr in end.flags.items()}
            return Outcome(end.index, end, decisions, events, regs, flags, initial, memory,
                           loads, source)
        taken = bool(evaluate(end.predicate, inputs, loads, memo))
        decisions.append((end, taken))
        seg = end.if_true if taken else end.if_false
        if seg is PRUNED:
            raise Reject("pruned-branch-reached", f"{end.site:#x}")


# --------------------------------------------------------------------------
# Input design.
# --------------------------------------------------------------------------

PAGE = 0x1000
LANDING = 0xE0000000
RETURN_ADDRESS = LANDING + 0x10
ARENA = 0x20000000
ARENA_STEP = 0x00100000
STACK_TOP = 0x7FFF8000
ITSTATE_MASK = 0x0600FC00
POOL = (0, 1, 2, 3, 4, 5, 7, 8, 0xF, 0x10, 0x1F, 0x20, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF,
        0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)


class _Xorshift:
    """A tiny deterministic generator; independent of the Python version."""

    def __init__(self, seed: int) -> None:
        digest = hashlib.sha256(f"thumb-leaf-contract:{seed}".encode()).digest()
        self.state = int.from_bytes(digest[:8], "little") or 1

    def bits32(self) -> int:
        x = self.state
        x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
        x ^= x >> 7
        x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
        self.state = x
        return (x >> 16) & MASK

    def below(self, bound: int) -> int:
        return self.bits32() % bound


def fill_page(seed: int, page: int) -> bytes:
    return hashlib.shake_256(f"{seed}:{page}".encode()).digest(PAGE)


def make_filler(seed: int):
    cache: dict[int, bytes] = {}

    def filler(address: int) -> int:
        page = address >> 12
        data = cache.get(page)
        if data is None:
            data = cache[page] = fill_page(seed, page)
        return data[address & 0xFFF]

    return filler


@dataclass
class Case:
    label: str
    regs: dict
    flags: dict
    sp: int
    lr_thumb: int
    want: dict
    seed: int

    def inputs(self) -> dict:
        values = dict(self.regs)
        values["sp"] = self.sp
        values["lr"] = RETURN_ADDRESS | self.lr_thumb
        for flag, bit in self.flags.items():
            values[f"flag_{flag}"] = bit
        return values

    def copy(self, label: str) -> "Case":
        return Case(label, dict(self.regs), dict(self.flags), self.sp, self.lr_thumb,
                    dict(self.want), self.seed)


def _constants(expr: tuple, into: set) -> None:
    stack = [expr]
    while stack:
        node = stack.pop()
        if node[0] == "c":
            into.add(node[1])
        elif node[0] == "sum":
            into.add(node[1])
            stack.extend(term for term, _coeff in node[2])
        elif node[0] not in ("in", "ld"):
            stack.extend(arg for arg in node[1:] if isinstance(arg, tuple))


class _Designer:
    def __init__(self, contract: Contract, seed: int, reserved: frozenset) -> None:
        self.contract = contract
        self.rng = _Xorshift(seed)
        self.reserved = reserved
        self.serial = 0
        self.skips: dict[str, int] = {}
        self.slots: dict[tuple, int] = {}
        self.bases: set[tuple] = set()
        self.indexes: set[tuple] = set()
        constants: set[int] = set()
        self._scan(contract.tree, constants)
        pool = set(POOL)
        for value in constants:
            pool.update(((value - 1) & MASK, value, (value + 1) & MASK))
            if 0 < bin(value).count("1") <= 8:
                pool.update(1 << bit for bit in range(32) if value >> bit & 1)
        self.pool = tuple(sorted(pool))

    def _scan(self, seg, constants: set) -> None:
        for event in seg.events:
            if event.frame:
                continue
            _constant, terms = linear(event.address)
            for term, coeff in terms.items():
                if term[0] in ("in", "ld"):
                    (self.bases if coeff == 1 else self.indexes).add(term)
        if isinstance(seg.end, Branch):
            _constants(seg.end.predicate, constants)
            for side in (seg.end.if_true, seg.end.if_false):
                if side is not PRUNED:
                    self._scan(side, constants)

    def _pointer(self, symbol: tuple) -> int:
        slot = self.slots.setdefault(symbol, len(self.slots))
        return ARENA + slot * ARENA_STEP + 0x8000 + 4 * self.rng.below(0x400)

    def _value(self, symbol: tuple) -> int:
        roll = self.rng.below(100)
        if symbol in self.bases and roll < 70:
            value = self._pointer(symbol)
        elif symbol in self.indexes and roll < 60:
            value = self.rng.below(64)
        elif roll < 55:
            value = self.pool[self.rng.below(len(self.pool))]
        elif roll < 80:
            value = self.rng.below(256)
        else:
            value = self.rng.bits32()
        return value & umax(symbol) if symbol[0] == "ld" else value

    def _random(self, label: str) -> Case:
        self.serial += 1
        regs = {}
        for name in GENERAL:
            regs[name] = (self._value(("in", name)) if name in self.contract.inputs
                          else self.rng.bits32())
        want = {load_id: self._value(("ld", load_id, size))
                for load_id, (_address, size) in enumerate(self.contract.loads)}
        flags = {flag: self.rng.below(2) for flag in "nzcv"}
        return Case(label, regs, flags, STACK_TOP - 4 * self.rng.below(64),
                    0 if self.rng.below(8) == 0 else 1, want,
                    self.contract.entry * 4096 + self.serial)

    def _walk(self, case: Case) -> Outcome:
        try:
            return walk(self.contract, case.inputs(), case.want, make_filler(case.seed),
                        self.reserved)
        except Skip as skip:
            self.skips[skip.reason] = self.skips.get(skip.reason, 0) + 1
            raise

    def _preimage(self, expr: tuple, target: int, value_of) -> list:
        """Assignments ``(symbol, value)`` that make ``expr`` evaluate to ``target``."""
        target &= MASK
        kind = expr[0]
        if kind == "in":
            return [(expr, target)] if expr[1] in ARG_REGS else []
        if kind == "ld":
            return [(expr, target)] if target <= umax(expr) else []
        if kind == "sum":
            out = []
            for term, coeff in expr[2]:
                if coeff not in (1, MASK):
                    continue
                rest = expr[1] + sum(value_of(other) * factor
                                     for other, factor in expr[2] if other is not term)
                need = target - rest if coeff == 1 else rest - target
                out += self._preimage(term, need, value_of)
            return out
        if kind == "and" and expr[2][0] == "c":
            mask = expr[2][1]
            if target & ~mask:
                return []
            return self._preimage(expr[1], (value_of(expr[1]) & ~mask) | target, value_of)
        if kind == "xor" and expr[2][0] == "c":
            return self._preimage(expr[1], target ^ expr[2][1], value_of)
        if kind == "lsr":
            amount = expr[2]
            if target >> (32 - amount):
                return []
            low = value_of(expr[1]) & ((1 << amount) - 1)
            return self._preimage(expr[1], (target << amount) | low, value_of)
        if kind == "sx":
            bits = expr[1]
            low = target & ((1 << bits) - 1)
            if apply_op("sx", bits, low) != target:
                return []
            high = value_of(expr[2]) & ~((1 << bits) - 1)
            return self._preimage(expr[2], high | low, value_of)
        return []

    def _suggest(self, predicate: tuple, taken: bool, value_of) -> list:
        base, polarity = strip_not(predicate)
        truth = taken == polarity
        pre = lambda expr, target: self._preimage(expr, target, value_of)  # noqa: E731
        if base[0] in ("land", "lor"):
            both = (base[0] == "land") == truth
            parts = base[1:] if both else base[1:2]
            out = []
            for part in parts:
                out += self._suggest(part, truth, value_of)
            return out
        if base[0] not in ("eq", "ult", "slt"):
            return []
        a, b = base[1], base[2]
        va, vb = value_of(a), value_of(b)
        if base[0] == "eq":
            if truth:
                return pre(a, vb) + pre(b, va)
            return pre(a, vb + 1) + pre(a, vb ^ 0x80) + pre(b, va + 1)
        if base[0] == "ult":
            if truth:
                return ((pre(a, vb - 1) + pre(a, 0) if vb else [])
                        + (pre(b, va + 1) + pre(b, MASK) if va != MASK else []))
            return pre(a, vb) + pre(b, va) + pre(a, MASK) + pre(b, 0)
        if truth:
            return ((pre(a, vb - 1) + pre(a, 0x80000000) if vb != 0x80000000 else [])
                    + (pre(b, va + 1) + pre(b, 0x7FFFFFFF) if va != 0x7FFFFFFF else []))
        return pre(a, vb) + pre(b, va) + pre(a, 0x7FFFFFFF) + pre(b, 0x80000000)

    def _assign(self, case: Case, outcome: Outcome, symbol: tuple, value: int) -> None:
        if symbol[0] == "in":
            case.regs[symbol[1]] = value & MASK
            return
        load_id = outcome.source.get(symbol[1], symbol[1])
        if load_id >= 0:
            case.want[load_id] = value & umax(symbol)

    def _value_of(self, case: Case, outcome: Outcome):
        inputs, memo = case.inputs(), {}
        return lambda expr: evaluate(expr, inputs, outcome.loads, memo)

    @staticmethod
    def _divergence(decisions: list, target: list) -> int | None:
        """Index of the first decision that leaves ``target``; ``None`` when none does."""
        for index, (branch, taken) in enumerate(decisions):
            if index >= len(target) or target[index][0] is not branch or target[index][1] != taken:
                return index
        return None

    def witness(self, target: list) -> Case | None:
        """Search an input that takes exactly the decisions in ``target``."""
        for _attempt in range(48):
            case = self._random("path")
            for _round in range(40):
                try:
                    outcome = self._walk(case)
                except Skip:
                    break
                index = self._divergence(outcome.decisions, target)
                if index is None:
                    return case
                if index >= len(target) or target[index][0] is not outcome.decisions[index][0]:
                    break
                branch, taken = target[index]
                options = self._suggest(branch.predicate, taken, self._value_of(case, outcome))
                if not options:
                    options = [(symbol, self._value(symbol))
                               for symbol in sorted(symbols(branch.predicate, set()), key=term_key)
                               if symbol[0] == "ld" or symbol[1] in ARG_REGS]
                if not options:
                    break
                symbol, value = options[self.rng.below(len(options))]
                self._assign(case, outcome, symbol, value)
        return None

    def boundaries(self, case: Case) -> list[Case]:
        """Variants of ``case`` that put each comparison on and beside its boundary."""
        try:
            outcome = self._walk(case)
        except Skip:
            return []
        value_of = self._value_of(case, outcome)
        variants = []
        for branch, _taken in outcome.decisions:
            base, _polarity = strip_not(branch.predicate)
            if base[0] not in ("eq", "ult", "slt"):
                continue
            a, b = base[1], base[2]
            for delta in (-1, 0, 1):
                options = (self._preimage(a, value_of(b) + delta, value_of)
                           or self._preimage(b, value_of(a) - delta, value_of))
                if options:
                    variant = case.copy("boundary")
                    self.serial += 1
                    variant.seed = self.contract.entry * 4096 + self.serial
                    self._assign(variant, outcome, *options[0])
                    variants.append(variant)
        return variants

    def aliases(self, count: int) -> list[Case]:
        """Random cases in which two pointer arguments coincide or overlap."""
        names = sorted(symbol[1] for symbol in self.bases if symbol[1] in ARG_REGS)
        cases = []
        for index in range(count if len(names) >= 2 else 0):
            case = self._random("alias")
            first = names[self.rng.below(len(names))]
            second = names[self.rng.below(len(names))]
            if first != second:
                case.regs[second] = (case.regs[first] + (0, 4, 1, 0xFFFFFFFC)[index % 4]) & MASK
                cases.append(case)
        return cases

    def cases(self, random_cases: int) -> list[Case]:
        cases: list[Case] = []
        for decisions, ret in self.contract.leaf_paths():
            found = self.witness(decisions)
            if found is None:
                # Every candidate touching the function's own code page is skipped,
                # so a body that reads data placed in its code page ends here.
                reason = ("reads-own-code-page" if self.skips.get("reserved-page", 0) >= 48
                          else "path-not-witnessed")
                raise Reject(reason, f"no input found for the path returning at {ret.site:#x}")
            cases.append(found)
            cases.extend(self.boundaries(found)[:24])
        cases.extend(self.aliases(8))
        cases.extend(self._random("random") for _ in range(random_cases))
        return cases


# --------------------------------------------------------------------------
# Replay of the original bytes under Unicorn.
# --------------------------------------------------------------------------


class Replayer:
    """Runs the body's own bytes; nothing else from the image is mapped."""

    def __init__(self, image: CodeImage, contract: Contract) -> None:
        self.contract = contract
        self.code: dict[int, bytearray] = {}
        for insn in contract.body.insns.values():
            self._place(insn.address, insn.raw)
        for address, size in contract.literals:
            self._place(address, image.read(address, size))
        self.reserved = frozenset(self.code) | {LANDING >> 12}
        self.body_addresses = frozenset(contract.body.insns)
        self.literals = frozenset(contract.literals)
        self.executed: set[int] = set()
        self.itstate_repairs = 0

    def _place(self, address: int, data: bytes) -> None:
        for index, byte in enumerate(data):
            page = (address + index) >> 12
            self.code.setdefault(page, bytearray(PAGE))[(address + index) & 0xFFF] = byte

    def run(self, case: Case, outcome: Outcome) -> int:
        """Replay one case; return the number of memory accesses compared."""
        import unicorn
        from unicorn import arm_const

        uc = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB)
        for page, data in self.code.items():
            uc.mem_map(page << 12, PAGE, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
            uc.mem_write(page << 12, bytes(data))
        uc.mem_map(LANDING, PAGE, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)

        pages = {(case.sp - 1) >> 12}
        for _kind, address, size, _value in outcome.events:
            pages.update((address >> 12, (address + size - 1) >> 12))
        expected: dict[int, bytearray] = {}
        for page in sorted(pages):
            start = bytearray(fill_page(case.seed, page))
            expected[page] = bytearray(start)
            uc.mem_map(page << 12, PAGE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
            for address, byte in outcome.initial.items():
                if address >> 12 == page:
                    start[address & 0xFFF] = byte
            uc.mem_write(page << 12, bytes(start))
        for address, byte in outcome.memory.items():
            expected[address >> 12][address & 0xFFF] = byte

        for index, name in enumerate(GENERAL):
            uc.reg_write(getattr(arm_const, f"UC_ARM_REG_R{index}"), case.regs[name])
        uc.reg_write(arm_const.UC_ARM_REG_SP, case.sp)
        uc.reg_write(arm_const.UC_ARM_REG_LR, RETURN_ADDRESS | case.lr_thumb)
        nzcv = (case.flags["n"] << 3 | case.flags["z"] << 2
                | case.flags["c"] << 1 | case.flags["v"])
        cpsr = uc.reg_read(arm_const.UC_ARM_REG_CPSR)
        uc.reg_write(arm_const.UC_ARM_REG_CPSR, (cpsr & 0x0FFFFFFF) | nzcv << 28)

        observed: list = []
        problems: list[str] = []
        executed: list[int] = []

        def clear_stale_itstate() -> None:
            # Unicorn 2.1.4 materialises CPSR.IT before a memory-hook callback
            # and never clears it when the IT block then ends inside the same
            # translation block; the next block would start as if it were still
            # conditional (E0657). The conditions of the running block are
            # already compiled in, so clearing the bits here only removes the
            # stale copy. A block that ends inside an IT block stores the
            # correct bits itself afterwards.
            cpsr = uc.reg_read(arm_const.UC_ARM_REG_CPSR)
            if cpsr & ITSTATE_MASK:
                uc.reg_write(arm_const.UC_ARM_REG_CPSR, cpsr & ~ITSTATE_MASK)
                self.itstate_repairs += 1

        def on_code(_uc, address, _size, _user):
            if address == RETURN_ADDRESS:
                uc.emu_stop()
            elif address in self.body_addresses:
                executed.append(address)
            else:
                problems.append(f"executed {address:#x} outside the decoded body")
                uc.emu_stop()

        def on_memory(_uc, access, address, size, value, _user):
            clear_stale_itstate()
            if access == unicorn.UC_MEM_WRITE:
                observed.append(("W", address, size, value & ((1 << (8 * size)) - 1)))
            elif (address, size) not in self.literals:
                # The read hook fires before the access; the bytes it will read
                # are the bytes in memory now.
                data = bytes(uc.mem_read(address, size))
                observed.append(("R", address, size, int.from_bytes(data, "little")))

        def on_invalid(_uc, access, address, size, _value, _user):
            problems.append(f"invalid access type {access} at {address:#x} size {size}")
            return False

        uc.hook_add(unicorn.UC_HOOK_CODE, on_code)
        uc.hook_add(unicorn.UC_HOOK_MEM_WRITE | unicorn.UC_HOOK_MEM_READ, on_memory)
        uc.hook_add(unicorn.UC_HOOK_MEM_INVALID, on_invalid)
        try:
            uc.emu_start(self.contract.entry | 1, RETURN_ADDRESS,
                         count=4 * self.contract.limits.max_steps)
        except unicorn.UcError as error:
            problems.append(f"emulation error {error}")

        ret = outcome.ret
        if not problems:
            if uc.reg_read(arm_const.UC_ARM_REG_PC) != RETURN_ADDRESS:
                problems.append("did not return to the caller")
            thumb = uc.reg_read(arm_const.UC_ARM_REG_CPSR) >> 5 & 1
            if thumb != (1 if ret.kind == "mov pc, lr" else case.lr_thumb):
                problems.append("return state differs")
            if not executed or executed[-1] != ret.site:
                problems.append("returned from another site")
        if not problems:
            for index, name in enumerate(GENERAL):
                actual = uc.reg_read(getattr(arm_const, f"UC_ARM_REG_R{index}"))
                if actual != outcome.regs[name]:
                    problems.append(f"{name} {actual:#x} != contract {outcome.regs[name]:#x}")
            for name, reg in (("sp", arm_const.UC_ARM_REG_SP), ("lr", arm_const.UC_ARM_REG_LR)):
                if uc.reg_read(reg) != outcome.regs[name]:
                    problems.append(f"{name} differs")
            cpsr = uc.reg_read(arm_const.UC_ARM_REG_CPSR)
            for flag, bit in (("n", 31), ("z", 30), ("c", 29), ("v", 28)):
                if outcome.flags[flag] is not None and cpsr >> bit & 1 != outcome.flags[flag]:
                    problems.append(f"flag {flag} differs")
            if observed != outcome.events:
                problems.append(_first_difference(observed, outcome.events))
            for page, data in expected.items():
                if bytes(uc.mem_read(page << 12, PAGE)) != bytes(data):
                    problems.append(f"memory page {page << 12:#x} differs after the run")
        if problems:
            raise Reject("replay-mismatch", f"{case.label}: {problems[0]}")
        self.executed.update(executed)
        return len(outcome.events)


def _first_difference(observed: list, predicted: list) -> str:
    for index, (seen, wanted) in enumerate(zip(observed, predicted)):
        if seen != wanted:
            return (f"access {index}: observed {seen[0]} {seen[1]:#x}/{seen[2]}={seen[3]:#x}, "
                    f"contract {wanted[0]} {wanted[1]:#x}/{wanted[2]}={wanted[3]:#x}")
    return f"{len(observed)} accesses observed, contract has {len(predicted)}"


# --------------------------------------------------------------------------
# Proof: derive, design, replay, receipt.
# --------------------------------------------------------------------------


@dataclass
class Proof:
    contract: Contract
    text: str
    shape: str
    receipt: dict
    receipt_sha256: str


def _digest(payload) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
                          ).hexdigest()


def literal_digest(image: CodeImage, contract: Contract) -> str:
    blob = b"".join(struct.pack("<I", address) + image.read(address, size)
                    for address, size in contract.literals)
    return hashlib.sha256(blob).hexdigest()


def prove(image: CodeImage, start: int, end: int, seed: int = 0, random_cases: int = 64,
          limits: Limits = Limits(), contract: Contract | None = None) -> Proof:
    """Derive the contract at ``start`` and replay it; raise ``Reject`` otherwise.

    ``contract`` lets a caller replay a contract it derived (or altered) itself;
    the tests use that to show that a wrong contract is caught.
    """
    if contract is None:
        contract = derive(image, start, end, limits)
    replayer = Replayer(image, contract)
    designer = _Designer(contract, seed, replayer.reserved)
    labels: dict[str, int] = {}
    skipped: dict[str, int] = {}
    per_path = [0] * len(contract.paths)
    boundary: dict[int, set[str]] = {}
    vectors = hashlib.sha256()
    accesses = 0
    for case in designer.cases(random_cases):
        try:
            outcome = walk(contract, case.inputs(), case.want, make_filler(case.seed),
                           replayer.reserved)
        except Skip as skip:
            skipped[skip.reason] = skipped.get(skip.reason, 0) + 1
            continue
        accesses += replayer.run(case, outcome)
        labels[case.label] = labels.get(case.label, 0) + 1
        per_path[outcome.path] += 1
        inputs, memo = case.inputs(), {}
        for branch, _taken in outcome.decisions:
            base, _polarity = strip_not(branch.predicate)
            if base[0] in ("eq", "ult", "slt"):
                difference = (evaluate(base[1], inputs, outcome.loads, memo)
                              - evaluate(base[2], inputs, outcome.loads, memo)) & MASK
                relation = {MASK: "below", 0: "equal", 1: "above"}.get(difference)
                seen = boundary.setdefault(id(branch), set())
                if relation:
                    seen.add(relation)
        vectors.update(json.dumps(
            [case.label, [case.regs[name] for name in GENERAL], case.sp, case.lr_thumb,
             [case.flags[flag] for flag in "nzcv"], sorted(outcome.initial.items()),
             outcome.path, outcome.events, [outcome.regs[name] for name in (*GENERAL, "sp", "lr")],
             [outcome.flags[flag] for flag in "nzcv"]],
            separators=(",", ":")).encode())
    missing = [index for index, count in enumerate(per_path) if not count]
    if missing:
        raise Reject("path-not-witnessed",
                     f"{len(missing)} of {len(per_path)} paths have no replayed input")
    unexecuted = replayer.body_addresses - replayer.executed
    if unexecuted:
        raise Reject("instruction-not-executed",
                     f"{len(unexecuted)} decoded instructions never ran")
    text = render(contract)
    receipt = {
        "entry": f"{start:#010x}",
        "body_sha256": hashlib.sha256(contract.body.code_bytes()).hexdigest(),
        "literal_sha256": literal_digest(image, contract),
        "contract": text,
        "paths": len(contract.paths),
        "infeasible_sides_pruned": contract.pruned,
        "cases": dict(sorted(labels.items())),
        "cases_skipped": dict(sorted(skipped.items())),
        "cases_per_path": per_path,
        "comparison_sites": len(boundary),
        "comparison_boundary_hits": sum(len(seen) for seen in boundary.values()),
        "instructions_executed": len(replayer.executed),
        "unicorn_itstate_repairs": replayer.itstate_repairs,
        "accesses_compared": accesses,
        "vectors_sha256": vectors.hexdigest(),
    }
    return Proof(contract, text, shape(contract), receipt, _digest(receipt))
