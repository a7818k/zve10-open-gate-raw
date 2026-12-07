#!/usr/bin/env python3
"""Derive the complete local contract of a small Thumb-2 leaf function.

A *leaf* here is a function whose body, decoded by recursive descent from its
entry, contains no call, no indirect branch other than its return, no ``SVC``
and no system or coprocessor instruction. For such a body this module does two
things and refuses (``Reject``) as soon as one of them cannot be done exactly:

1. **Decode.** Follow control flow from the entry only. Nothing is decoded by
   a linear sweep, an ``IT`` block is decoded as one unit so every member has
   its condition, and a target outside the body, inside another instruction or
   inside an ``IT`` block is a rejection.
2. **Derive.** Execute the body symbolically over the entry registers. Every
   conditional instruction whose condition is not already decided forks the
   path; the result is a *trace tree* whose leaves are returns. Each path
   lists, in program order, the memory it reads and writes as expressions of
   the entry registers and of earlier reads, and the register values it
   returns. Loops are followed only as far as their conditions are concrete;
   a data-dependent loop exhausts the step or path budget and is rejected.

``thumb_leaf_replay`` then checks a derived contract against the original
bytes under Unicorn; a contract is only recorded after that replay.

What a contract is and is not: it is a statement about the instructions
between the entry and the return, under the assumptions in ``ASSUMPTIONS``.
It says nothing about callers, about what a touched address means, about
memory-mapped side effects, or about timing. A function is accepted only when
it keeps r4-r11 and SP, returns to the entry LR, and its visible behaviour
depends on nothing but r0-r3, stack arguments and memory.

This module holds no firmware knowledge. ``avcam_leaf_specs`` applies it to
the ``av-cam.bin`` function table.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import struct

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone import arm as cs_arm

MASK = 0xFFFFFFFF
AL = 15
CC_NAMES = {1: "eq", 2: "ne", 3: "hs", 4: "lo", 5: "mi", 6: "pl", 7: "vs", 8: "vc",
            9: "hi", 10: "ls", 11: "ge", 12: "lt", 13: "gt", 14: "le"}
ARG_REGS = ("r0", "r1", "r2", "r3")
CALLEE_SAVED = ("r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11")
GENERAL = tuple(f"r{i}" for i in range(13))
_REG_ALIASES = {"sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12"}

ASSUMPTIONS = (
    "the instruction and literal-pool bytes are the ones in the image",
    "every access succeeds: no data abort, no alignment fault",
    "addresses below the entry SP down to the recorded stack depth are private to the call",
    "no exception, interrupt or other task changes the registers or the touched memory",
)

SVC_NAMES = {"svc"}
#: Instructions with a separate flag-setting form (``adds`` beside ``add``).
FLAG_FORMS = frozenset({"add", "adc", "sub", "sbc", "rsb", "and", "orr", "eor", "bic", "orn",
                        "mov", "mvn", "lsl", "lsr", "asr", "ror", "mul"})
SYSTEM_NAMES = {
    "bkpt", "udf", "cps", "mrs", "msr", "mrc", "mrc2", "mcr", "mcr2", "mrrc", "mrrc2",
    "mcrr", "mcrr2", "cdp", "cdp2", "ldc", "ldc2", "ldcl", "stc", "stc2", "stcl", "wfi",
    "wfe", "sev", "yield", "hvc", "smc", "rfe", "srs", "dmb", "dsb", "isb", "pld", "pli",
    "pldw", "clrex", "ldrex", "ldrexb", "ldrexh", "ldrexd", "strex", "strexb", "strexh",
    "strexd", "setend", "dbg", "eret", "bxj",
}


class Reject(Exception):
    """The function is outside what this tool can state exactly."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Limits:
    max_instructions: int = 160
    max_steps: int = 320
    max_paths: int = 32
    max_events: int = 96
    max_expression_nodes: int = 160


class CodeImage:
    """Read-only bytes mapped at one base address."""

    def __init__(self, data: bytes, base: int) -> None:
        self.data = data
        self.base = base
        self.end = base + len(data)

    def read(self, address: int, size: int) -> bytes:
        if not (self.base <= address and address + size <= self.end):
            raise Reject("outside-image", f"{address:#x}+{size}")
        offset = address - self.base
        return self.data[offset:offset + size]


# --------------------------------------------------------------------------
# Expressions: tuples, constant-folded, with sums kept in one linear form.
# --------------------------------------------------------------------------

PREDICATES = {"eq", "ult", "slt", "lnot", "land", "lor", "cadd", "vadd", "vshc"}


def const(value: int) -> tuple:
    return ("c", value & MASK)


def term_key(term: tuple) -> str:
    return repr(term)


def linear(expr: tuple) -> tuple[int, dict]:
    if expr[0] == "c":
        return expr[1], {}
    if expr[0] == "sum":
        return expr[1], dict(expr[2])
    return 0, {expr: 1}


def _from_linear(constant: int, terms: dict) -> tuple:
    items = tuple(sorted(((term, coeff & MASK) for term, coeff in terms.items()
                          if coeff & MASK), key=lambda item: term_key(item[0])))
    constant &= MASK
    if not items:
        return ("c", constant)
    if constant == 0 and len(items) == 1 and items[0][1] == 1:
        return items[0][0]
    return ("sum", constant, items)


def add(*exprs: tuple) -> tuple:
    constant, terms = 0, {}
    for expr in exprs:
        k, part = linear(expr)
        constant += k
        for term, coeff in part.items():
            terms[term] = terms.get(term, 0) + coeff
    return _from_linear(constant, terms)


def scale(expr: tuple, factor: int) -> tuple:
    k, terms = linear(expr)
    return _from_linear(k * factor, {term: coeff * factor for term, coeff in terms.items()})


def sub(a: tuple, b: tuple) -> tuple:
    return add(a, scale(b, -1))


def mul(a: tuple, b: tuple) -> tuple:
    if a[0] == "c":
        return scale(b, a[1])
    if b[0] == "c":
        return scale(a, b[1])
    first, second = sorted((a, b), key=term_key)
    return ("mul", first, second)


def umax(expr: tuple) -> int:
    """An upper bound of the unsigned value; ``MASK`` when nothing is known."""
    kind = expr[0]
    if kind == "c":
        return expr[1]
    if kind == "ld":
        return (1 << (8 * expr[2])) - 1
    if kind == "and":
        return min(umax(expr[1]), umax(expr[2]))
    if kind == "lsr":
        return umax(expr[1]) >> expr[2]
    if kind in PREDICATES:
        return 1
    return MASK


def and_(a: tuple, b: tuple) -> tuple:
    if a[0] == "c":
        a, b = b, a
    if a[0] == "c":
        return const(a[1] & b[1])
    if b[0] == "c":
        if b[1] == 0:
            return const(0)
        if b[1] == MASK:
            return a
        if a[0] == "and" and a[2][0] == "c":
            return and_(a[1], const(a[2][1] & b[1]))
        if b[1] & (b[1] + 1) == 0 and umax(a) <= b[1]:
            return a
        return ("and", a, b)
    if a == b:
        return a
    first, second = sorted((a, b), key=term_key)
    return ("and", first, second)


def or_(a: tuple, b: tuple) -> tuple:
    if a[0] == "c":
        a, b = b, a
    if a[0] == "c":
        return const(a[1] | b[1])
    if b[0] == "c":
        if b[1] == 0:
            return a
        if b[1] == MASK:
            return const(MASK)
        return ("or", a, b)
    if a == b:
        return a
    first, second = sorted((a, b), key=term_key)
    return ("or", first, second)


def xor(a: tuple, b: tuple) -> tuple:
    if a[0] == "c":
        a, b = b, a
    if a[0] == "c":
        return const(a[1] ^ b[1])
    if b[0] == "c":
        if b[1] == 0:
            return a
        if a[0] == "xor" and a[2][0] == "c":
            return xor(a[1], const(a[2][1] ^ b[1]))
        return ("xor", a, b)
    if a == b:
        return const(0)
    first, second = sorted((a, b), key=term_key)
    return ("xor", first, second)


def not_(a: tuple) -> tuple:
    return xor(a, const(MASK))


def _single_power_term(expr: tuple) -> tuple[tuple, int] | None:
    """``(term, m)`` when ``expr`` is exactly ``term << m``."""
    if expr[0] == "sum" and expr[1] == 0 and len(expr[2]) == 1:
        term, coeff = expr[2][0]
        if coeff & (coeff - 1) == 0:
            return term, coeff.bit_length() - 1
    return None


def shl(a: tuple, amount: int) -> tuple:
    if amount >= 32:
        return const(0)
    return scale(a, 1 << amount)


def lsr(a: tuple, amount: int) -> tuple:
    if amount == 0:
        return a
    if amount >= 32:
        return const(0)
    if a[0] == "c":
        return const(a[1] >> amount)
    shifted = _single_power_term(a)
    if shifted is not None:
        term, m = shifted
        if m == amount:
            return and_(term, const(MASK >> amount))
        if m > amount:
            return scale(and_(term, const(MASK >> m)), 1 << (m - amount))
        return and_(lsr(term, amount - m), const(MASK >> amount))
    if a[0] == "lsr":
        return lsr(a[1], a[2] + amount)
    return ("lsr", a, amount)


def asr(a: tuple, amount: int) -> tuple:
    if amount == 0:
        return a
    amount = min(amount, 32)
    if a[0] == "c":
        return const(apply_op("asr", a[1], amount))
    shifted = _single_power_term(a)
    if shifted is not None and shifted[1] == amount and amount < 32:
        return sx(32 - amount, shifted[0])
    return ("asr", a, amount)


def ror(a: tuple, amount: int) -> tuple:
    amount %= 32
    if amount == 0:
        return a
    if a[0] == "c":
        return const(apply_op("ror", a[1], amount))
    return ("ror", a, amount)


def sx(bits: int, a: tuple) -> tuple:
    if bits >= 32:
        return a
    if a[0] == "c":
        return const(apply_op("sx", bits, a[1]))
    low = (1 << bits) - 1
    if a[0] == "and" and a[2] == const(low):
        a = a[1]
    if a[0] == "sx" and a[1] <= bits:
        return a
    return ("sx", bits, a)


def eq(a: tuple, b: tuple) -> tuple:
    constant, terms = linear(sub(a, b))
    if not terms:
        return const(int(constant == 0))
    if len(terms) == 1:
        (term, coeff), = terms.items()
        if coeff == 1:
            return ("eq", term, const(-constant))
        if coeff == MASK:
            return ("eq", term, const(constant))
    if len(terms) == 2 and constant == 0 and sorted(terms.values()) == [1, MASK]:
        positive = next(term for term, coeff in terms.items() if coeff == 1)
        negative = next(term for term, coeff in terms.items() if coeff == MASK)
        return ("eq", positive, negative)
    return ("eq", _from_linear(0, terms), const(-constant))


def ult(a: tuple, b: tuple) -> tuple:
    if a[0] == "c" and b[0] == "c":
        return const(int(a[1] < b[1]))
    if a == b or b == const(0):
        return const(0)
    if b[0] == "c" and umax(a) < b[1]:
        return const(1)
    return ("ult", a, b)


def slt(a: tuple, b: tuple) -> tuple:
    if a[0] == "c" and b[0] == "c":
        return const(apply_op("slt", a[1], b[1]))
    if a == b:
        return const(0)
    shifted = _single_power_term(a)
    if b == const(0) and shifted is not None:
        # The sign of ``term << m`` is bit ``31 - m`` of ``term``.
        return lnot(eq(and_(shifted[0], const(1 << (31 - shifted[1]))), const(0)))
    return ("slt", a, b)


def lnot(p: tuple) -> tuple:
    if p[0] == "c":
        return const(1 - (p[1] & 1))
    if p[0] == "lnot":
        return p[1]
    return ("lnot", p)


def land(p: tuple, q: tuple) -> tuple:
    if p[0] == "c":
        return q if p[1] else const(0)
    if q[0] == "c":
        return p if q[1] else const(0)
    return ("land", p, q)


def lor(p: tuple, q: tuple) -> tuple:
    if p[0] == "c":
        return const(1) if p[1] else q
    if q[0] == "c":
        return const(1) if q[1] else p
    return ("lor", p, q)


def _op(name: str, *args) -> tuple:
    """A non-linear node, folded when every expression operand is constant."""
    if all(not isinstance(arg, tuple) or arg[0] == "c" for arg in args):
        return const(apply_op(name, *[arg[1] if isinstance(arg, tuple) else arg for arg in args]))
    return (name, *args)


def to_signed(value: int) -> int:
    return value - (1 << 32) if value & 0x80000000 else value


def _shift(kind: str, value: int, amount: int, carry: int) -> tuple[int, int]:
    """ARM register-amount shift: ``(result, carry_out)`` for ``amount`` 0..255."""
    if amount == 0:
        return value, carry
    if kind == "lsl":
        if amount > 32:
            return 0, 0
        return (value << amount) & MASK, (value >> (32 - amount)) & 1
    if kind == "lsr":
        if amount > 32:
            return 0, 0
        return (value >> amount) & MASK if amount < 32 else 0, (value >> (amount - 1)) & 1
    if kind == "asr":
        amount = min(amount, 32)
        value = to_signed(value)
        return (value >> min(amount, 31)) & MASK, (value >> (amount - 1)) & 1
    if kind == "ror":
        amount %= 32
        result = ((value >> amount) | (value << (32 - amount))) & MASK if amount else value
        return result, result >> 31
    raise ValueError(kind)


def apply_op(name: str, *v) -> int:
    """Concrete semantics of every non-linear expression node."""
    if name == "mul":
        return (v[0] * v[1]) & MASK
    if name == "and":
        return v[0] & v[1]
    if name == "or":
        return v[0] | v[1]
    if name == "xor":
        return v[0] ^ v[1]
    if name == "lsr":
        return v[0] >> v[1]
    if name == "asr":
        return (to_signed(v[0]) >> min(v[1], 31)) & MASK
    if name == "ror":
        return ((v[0] >> v[1]) | (v[0] << (32 - v[1]))) & MASK
    if name == "sx":
        low = v[1] & ((1 << v[0]) - 1)
        return (low - (1 << v[0])) & MASK if low >> (v[0] - 1) else low
    if name == "eq":
        return int(v[0] == v[1])
    if name == "ult":
        return int(v[0] < v[1])
    if name == "slt":
        return int(to_signed(v[0]) < to_signed(v[1]))
    if name == "lnot":
        return 1 - (v[0] & 1)
    if name == "land":
        return v[0] & v[1] & 1
    if name == "lor":
        return (v[0] | v[1]) & 1
    if name == "cadd":
        return (v[0] + v[1] + v[2]) >> 32
    if name == "vadd":
        result = (v[0] + v[1] + v[2]) & MASK
        return ((v[0] ^ result) & (v[1] ^ result)) >> 31
    if name == "mulhu":
        return (v[0] * v[1]) >> 32
    if name == "mulhs":
        return ((to_signed(v[0]) * to_signed(v[1])) >> 32) & MASK
    if name == "vsh":
        return _shift(v[0], v[1], v[2] & 0xFF, 0)[0]
    if name == "vshc":
        return _shift(v[0], v[1], v[2] & 0xFF, v[3])[1]
    if name == "clz":
        return 32 - v[0].bit_length()
    if name == "rev":
        return int.from_bytes(v[0].to_bytes(4, "little"), "big")
    raise ValueError(f"unknown expression node {name}")


def evaluate(expr: tuple, inputs: dict, loads: dict, memo: dict) -> int:
    """Concrete value of ``expr`` given entry registers and load results."""
    cached = memo.get(expr)
    if cached is not None:
        return cached
    kind = expr[0]
    if kind == "c":
        value = expr[1]
    elif kind == "in":
        value = inputs[expr[1]]
    elif kind == "ld":
        value = loads[expr[1]]
    elif kind == "sum":
        value = expr[1]
        for term, coeff in expr[2]:
            value += evaluate(term, inputs, loads, memo) * coeff
        value &= MASK
    else:
        value = apply_op(kind, *[evaluate(arg, inputs, loads, memo) if isinstance(arg, tuple)
                               else arg for arg in expr[1:]])
    memo[expr] = value
    return value


def exceeds(expr: tuple, limit: int) -> bool:
    """True when the expression tree has more than ``limit`` nodes.

    Sub-expressions are shared, so a mixing loop can build a value whose tree
    doubles at every step. The walk stops at ``limit`` nodes, which keeps the
    check, and everything done later with an accepted value, bounded.
    """
    stack = [expr]
    seen = 0
    while stack:
        node = stack.pop()
        seen += 1
        if seen > limit:
            return True
        if node[0] == "sum":
            stack.extend(term for term, _coeff in node[2])
        elif node[0] not in ("c", "in", "ld"):
            stack.extend(arg for arg in node[1:] if isinstance(arg, tuple))
    return False


def symbols(expr: tuple, into: set) -> set:
    """Collect the ``in`` and ``ld`` leaves of an expression."""
    stack = [expr]
    while stack:
        node = stack.pop()
        if node[0] in ("in", "ld"):
            into.add(node)
        elif node[0] == "sum":
            stack.extend(term for term, _coeff in node[2])
        elif node[0] != "c":
            stack.extend(arg for arg in node[1:] if isinstance(arg, tuple))
    return into


# --------------------------------------------------------------------------
# Decoder: recursive descent, one IT block at a time.
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Insn:
    address: int
    size: int
    raw: bytes
    name: str
    text: str
    cc: int
    setflags: bool
    writeback: bool
    ops: tuple
    it_member: bool

    @property
    def end(self) -> int:
        return self.address + self.size


@dataclass
class Body:
    start: int
    end: int
    insns: dict[int, Insn]
    returns: tuple[int, ...]
    backward_branches: int

    def code_bytes(self) -> bytes:
        return b"".join(self.insns[pc].raw for pc in sorted(self.insns))

    @property
    def body_end(self) -> int:
        return max(insn.end for insn in self.insns.values())


def it_block_length(halfword: int) -> int:
    """Number of instructions an ``IT`` halfword conditions; 0 when it is not ``IT``."""
    if halfword & 0xFF00 != 0xBF00 or not halfword & 0xF:
        return 0
    mask = halfword & 0xF
    return 4 - ((mask & -mask).bit_length() - 1)


def it_member_conditions(halfword: int) -> list[int]:
    """Capstone ``cc`` values (condition + 1) for each member of an ``IT`` block."""
    first = (halfword >> 4) & 0xF
    mask = halfword & 0xF
    conditions = [first]
    for index in range(1, it_block_length(halfword)):
        bit = (mask >> (4 - index)) & 1
        conditions.append(first if bit == (first & 1) else first ^ 1)
    return [condition + 1 for condition in conditions]


def _reg_name(ins, reg: int) -> str:
    name = ins.reg_name(reg)
    return _REG_ALIASES.get(name, name)


def _normalise(ins, it_member: bool) -> Insn:
    name = ins.insn_name()
    if name in SVC_NAMES:
        raise Reject("svc", f"{ins.address:#x} {ins.mnemonic} {ins.op_str}")
    if name in SYSTEM_NAMES or name[:1] in ("v", "f"):
        raise Reject("system-or-coprocessor", f"{ins.address:#x} {ins.mnemonic} {ins.op_str}")
    ops = []
    for op in ins.operands:
        if op.type == cs_arm.ARM_OP_REG:
            ops.append(("reg", _reg_name(ins, op.reg), op.shift.type, op.shift.value))
        elif op.type == cs_arm.ARM_OP_IMM:
            ops.append(("imm", (-op.imm if op.subtracted else op.imm) & MASK))
        elif op.type == cs_arm.ARM_OP_MEM:
            if op.mem.scale != 1 or op.subtracted:
                raise Reject("unsupported-instruction", f"{ins.mnemonic} {ins.op_str}")
            ops.append(("mem",
                        _reg_name(ins, op.mem.base) if op.mem.base else None,
                        _reg_name(ins, op.mem.index) if op.mem.index else None,
                        op.mem.disp, op.shift.type, op.shift.value))
        else:
            raise Reject("unsupported-instruction", f"{ins.mnemonic} {ins.op_str}")
    if name == "movs":
        name = "mov"
    if name == "hint" and ins.mnemonic.startswith("nop"):
        name = "nop"
    return Insn(ins.address, ins.size, bytes(ins.bytes), name,
                f"{ins.mnemonic} {ins.op_str}".strip(), ins.cc or AL,
                _sets_flags(ins, name), bool(ins.writeback), tuple(ops), it_member)


def _sets_flags(ins, name: str) -> bool:
    """Whether the instruction is the flag-setting form.

    Capstone 5.0 reports ``update_flags`` for some 32-bit forms that do not set
    flags (``adc.w``, ``sbc.w``), so the mnemonic decides and, for the 32-bit
    data-processing encodings, the S bit of the instruction word must agree.
    """
    mnemonic = ins.mnemonic.removesuffix(".w")
    cc = ins.cc or AL
    if cc != AL and mnemonic.endswith(CC_NAMES.get(cc, "?")):
        mnemonic = mnemonic[:-2]
    if name not in FLAG_FORMS:
        return False
    sets = mnemonic == name + "s"
    if not sets and mnemonic not in (name, name + "w"):
        raise Reject("decoder-disagreement", f"mnemonic {ins.mnemonic} at {ins.address:#x}")
    if ins.size == 4 and name not in ("cmp", "cmn", "tst", "teq"):
        hw1, hw2 = struct.unpack("<HH", bytes(ins.bytes))
        data_processing = (hw1 & 0xFE00 == 0xEA00
                           or hw1 & 0xFA00 == 0xF000 and not hw2 & 0x8000
                           or hw1 & 0xFF80 == 0xFA00 and hw2 & 0xF0F0 == 0xF000)
        if data_processing and bool(hw1 >> 4 & 1) != sets:
            raise Reject("decoder-disagreement", f"S bit of {ins.mnemonic} at {ins.address:#x}")
    return sets


def _is_return(insn: Insn) -> bool:
    if insn.name == "bx":
        return insn.ops[0][1] == "lr"
    if insn.name == "pop":
        return any(op[1] == "pc" for op in insn.ops)
    if insn.name == "mov" and insn.ops[0][1] == "pc":
        return insn.ops[1][0] == "reg" and insn.ops[1][1] == "lr"
    return False


def _static_class(insn: Insn) -> str | None:
    """Rejection reason for an instruction this tool never follows."""
    name = insn.name
    if name in ("bl", "blx"):
        return "call"
    if name in ("tbb", "tbh"):
        return "indirect-branch"
    if name == "bx" and not _is_return(insn):
        return "indirect-branch"
    writes_pc = bool(insn.ops) and insn.ops[0][0] == "reg" and insn.ops[0][1] == "pc"
    if name in ("ldm", "ldmdb"):
        writes_pc = any(op[1] == "pc" for op in insn.ops[1:])
    if name in ("cmp", "cmn", "tst", "teq", "push", "str", "strb", "strh", "b", "stm", "stmdb"):
        writes_pc = False
    if writes_pc and not _is_return(insn):
        return "indirect-branch"
    return None


def _decode_block(md: Cs, image: CodeImage, pc: int, end: int) -> list:
    """One instruction at ``pc``, or an ``IT`` instruction with all its members.

    Each call starts from a fresh decoder state, so a member of an ``IT`` block
    gets its condition only when the block is decoded from its ``IT``; the
    member conditions are recomputed from the ``IT`` halfword and compared.
    """
    halfword = struct.unpack("<H", image.read(pc, 2))[0]
    members = it_block_length(halfword)
    window = image.read(pc, min(end - pc, 2 + 4 * members if members else 4))
    decoded = list(md.disasm(window, pc, count=1 + members))
    if len(decoded) != 1 + members:
        raise Reject("undecodable", f"{pc:#x}")
    if members:
        expected = it_member_conditions(halfword)
        if decoded[0].insn_name() != "it" or [ins.cc for ins in decoded[1:]] != expected:
            raise Reject("decoder-disagreement", f"IT block at {pc:#x}")
    elif (decoded[0].cc or AL) != AL and decoded[0].insn_name() != "b":
        raise Reject("decoder-disagreement", f"conditional outside IT at {pc:#x}")
    return decoded


def direct_call_sites(image: CodeImage, start: int, end: int,
                      max_instructions: int = 20000) -> dict[int, int]:
    """``{site: target}`` for every ``BL`` reached by recursive descent from ``start``.

    This is the permissive walk used to confirm that an address is called: it
    continues past calls, stops a path at an indirect branch or at bytes it
    cannot decode, and never leaves ``[start, end)``.
    """
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    seen: set[int] = set()
    sites: dict[int, int] = {}
    queue = [start]
    while queue and len(seen) < max_instructions:
        pc = queue.pop()
        if pc in seen or pc & 1 or not start <= pc < end:
            continue
        try:
            decoded = _decode_block(md, image, pc, end)
        except Reject:
            continue
        falls_through = True
        for ins in decoded:
            seen.add(ins.address)
            name = ins.insn_name()
            conditional = (ins.cc or AL) != AL and name != "it"
            target = next((op.imm & MASK for op in ins.operands
                           if op.type == cs_arm.ARM_OP_IMM), None)
            if name == "bl" and target is not None:
                sites[ins.address] = target
            elif name in ("b", "cbz", "cbnz") and target is not None:
                queue.append(target)
                falls_through = conditional or name != "b"
            elif name in ("bx", "tbb", "tbh") or (
                    name in ("pop", "ldm", "ldr", "mov", "add")
                    and ins.op_str.startswith("pc") or name == "pop" and "pc" in ins.op_str):
                falls_through = conditional
        if falls_through:
            queue.append(decoded[-1].address + decoded[-1].size)
    return sites


def decode_body(image: CodeImage, start: int, end: int, limits: Limits = Limits()) -> Body:
    """Recursive-descent decode of ``[start, end)`` from ``start``.

    ``end`` is an outer bound (for the av-cam table, the next indexed start);
    the body is whatever control flow reaches inside it.
    """
    if start & 1:
        raise Reject("odd-entry", f"{start:#x}")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    insns: dict[int, Insn] = {}
    heads: set[int] = set()
    targets: set[int] = set()
    returns: list[int] = []
    backward = 0
    queue = [start]
    while queue:
        pc = queue.pop()
        if pc in heads:
            continue
        if pc & 1 or not start <= pc < end:
            raise Reject("target-outside-body", f"{pc:#x}")
        if pc in insns:
            raise Reject("target-inside-it-block", f"{pc:#x}")
        decoded = _decode_block(md, image, pc, end)
        heads.add(pc)
        block = [_normalise(ins, len(decoded) > 1 and index > 0)
                 for index, ins in enumerate(decoded)]
        falls_through = True
        for index, insn in enumerate(block):
            if insn.address in insns:
                raise Reject("overlapping-decode", f"{insn.address:#x}")
            insns[insn.address] = insn
            if len(insns) > limits.max_instructions:
                raise Reject("body-too-large", f"more than {limits.max_instructions} instructions")
            reason = _static_class(insn)
            if reason is not None:
                raise Reject(reason, f"{insn.address:#x} {insn.text}")
            last = index == len(block) - 1
            conditional = insn.cc != AL
            if insn.name in ("b", "cbz", "cbnz"):
                if not last:
                    raise Reject("branch-inside-it", f"{insn.address:#x}")
                target = insn.ops[-1][1]
                targets.add(target)
                if target <= insn.address:
                    backward += 1
                queue.append(target)
                falls_through = conditional or insn.name != "b"
            elif _is_return(insn):
                returns.append(insn.address)
                if not conditional:
                    if not last:
                        raise Reject("branch-inside-it", f"{insn.address:#x}")
                    falls_through = False
        if falls_through:
            queue.append(block[-1].end)
    occupied: set[int] = set()
    for insn in insns.values():
        for address in range(insn.address, insn.end, 2):
            if address in occupied:
                raise Reject("overlapping-decode", f"{address:#x}")
            occupied.add(address)
    for target in targets:
        if target not in heads:
            raise Reject("target-inside-it-block", f"{target:#x}")
    if not returns:
        raise Reject("no-return")
    return Body(start, end, insns, tuple(sorted(returns)), backward)


# --------------------------------------------------------------------------
# Trace tree.
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Event:
    kind: str            # "R" or "W"
    address: tuple
    size: int
    value: tuple | None  # stored value, or the forwarded value of a frame read
    load_id: int | None
    frame: bool
    site: int


@dataclass
class Ret:
    kind: str
    site: int
    regs: dict
    flags: dict
    index: int = -1


@dataclass
class Branch:
    predicate: tuple
    site: int
    if_true: object
    if_false: object


@dataclass
class Seg:
    events: list
    end: object


class Pruned:
    """A branch side shown infeasible by single-term interval reasoning."""

    def __repr__(self) -> str:
        return "PRUNED"


PRUNED = Pruned()


@dataclass
class Contract:
    entry: int
    body: Body
    tree: Seg
    paths: list
    loads: list            # load id -> (address expression, size)
    literals: tuple        # (address, size) words read PC-relative
    stack_bytes: int
    pruned: int
    inputs: tuple          # entry registers the visible behaviour depends on
    limits: Limits = field(default_factory=Limits)

    def leaf_paths(self) -> list[tuple[list, Ret]]:
        """``(decisions, Ret)`` per leaf; a decision is ``(Branch, taken)``."""
        out: list[tuple[list, Ret]] = []

        def visit(seg, decisions):
            end = seg.end
            if isinstance(end, Ret):
                out.append((decisions, end))
            elif isinstance(end, Branch):
                for taken, side in ((True, end.if_true), (False, end.if_false)):
                    if side is not PRUNED:
                        visit(side, decisions + [(end, taken)])

        visit(self.tree, [])
        return out


class _State:
    __slots__ = ("regs", "flags", "hint", "frame", "low", "known", "facts", "steps")

    def __init__(self) -> None:
        self.regs = {name: ("in", name) for name in (*GENERAL, "sp", "lr")}
        self.flags = {flag: ("in", f"flag_{flag}") for flag in "nzcv"}
        self.hint = None
        self.frame: dict[int, tuple] = {}
        self.low = 0
        self.known: dict[tuple, bool] = {}
        self.facts: list[tuple[tuple, bool]] = []
        self.steps = 0

    def fork(self) -> "_State":
        other = _State.__new__(_State)
        other.regs = dict(self.regs)
        other.flags = dict(self.flags)
        other.hint = self.hint
        other.frame = dict(self.frame)
        other.low = self.low
        other.known = dict(self.known)
        other.facts = list(self.facts)
        other.steps = self.steps
        return other


def strip_not(pred: tuple) -> tuple[tuple, bool]:
    polarity = True
    while pred[0] == "lnot":
        pred, polarity = pred[1], not polarity
    return pred, polarity


def _atom(base: tuple) -> tuple[tuple, str, int] | None:
    """``(subject, relation, constant)`` for a comparison of one term with a constant."""
    if base[0] not in ("eq", "ult", "slt"):
        return None
    a, b = base[1], base[2]
    if b[0] == "c" and a[0] != "c":
        return a, base[0], b[1]
    if a[0] == "c" and b[0] != "c" and base[0] != "eq":
        return b, base[0] + "-rev", a[1]
    return None


def _atom_holds(relation: str, constant: int, value: int) -> bool:
    if relation == "eq":
        return value == constant
    if relation == "ult":
        return value < constant
    if relation == "ult-rev":
        return constant < value
    if relation == "slt":
        return to_signed(value) < to_signed(constant)
    return to_signed(constant) < to_signed(value)


def feasible(facts: list[tuple[tuple, bool]]) -> bool:
    """False only when the facts about one term contradict each other.

    Every fact used is a comparison of the same term with a constant. Each such
    comparison is constant between consecutive members of the candidate set
    (every constant, its two neighbours, the ends of the unsigned and signed
    ranges, and the term's upper bound), so testing the candidates decides the
    conjunction exactly. Facts of any other shape are treated as satisfiable.
    """
    by_subject: dict[tuple, list[tuple[str, int, bool]]] = {}
    for base, truth in facts:
        atom = _atom(base)
        if atom is not None:
            by_subject.setdefault(atom[0], []).append((atom[1], atom[2], truth))
    for subject, atoms in by_subject.items():
        bound = umax(subject)
        candidates = {0, 0x7FFFFFFF, 0x80000000, MASK, bound, max(bound - 1, 0)}
        for _relation, constant, _truth in atoms:
            candidates.update(((constant - 1) & MASK, constant, (constant + 1) & MASK))
        if not any(value <= bound and all(_atom_holds(relation, constant, value) == truth
                                          for relation, constant, truth in atoms)
                   for value in candidates):
            return False
    return True


def _modified_immediate_carry(insn: Insn, value: int) -> int | None:
    """Carry-out of a Thumb-2 modified immediate, or ``None`` when C is unchanged."""
    if insn.size != 4:
        return None
    hw1, hw2 = struct.unpack("<HH", insn.raw)
    if hw1 & 0xFA00 != 0xF000 or hw2 & 0x8000:
        raise Reject("decoder-disagreement", f"immediate form at {insn.address:#x}")
    imm12 = ((hw1 >> 10) & 1) << 11 | ((hw2 >> 12) & 7) << 8 | (hw2 & 0xFF)
    if imm12 >> 10 == 0:
        low = imm12 & 0xFF
        expanded = (low, low << 16 | low, low << 24 | low << 8,
                    low << 24 | low << 16 | low << 8 | low)[(imm12 >> 8) & 3]
        carry = None
    else:
        unrotated = 0x80 | (imm12 & 0x7F)
        rotation = imm12 >> 7
        expanded = ((unrotated >> rotation) | (unrotated << (32 - rotation))) & MASK
        carry = expanded >> 31
    if expanded != value:
        raise Reject("decoder-disagreement", f"immediate value at {insn.address:#x}")
    return carry


class _Deriver:
    def __init__(self, image: CodeImage, body: Body, limits: Limits) -> None:
        self.image = image
        self.body = body
        self.limits = limits
        self.loads: list[tuple[tuple, int]] = []
        self.literals: set[tuple[int, int]] = set()
        self.paths: list[Ret] = []
        self.low = 0
        self.pruned = 0
        self.inputs: set[str] = set()

    # ---- helpers -------------------------------------------------------

    def _visible(self, expr: tuple, site: int, stack_args: bool = False) -> None:
        """Externally visible values may depend only on r0-r3, memory and stack arguments."""
        for symbol in sorted(symbols(expr, set()), key=term_key):
            if symbol[0] != "in":
                continue
            name = symbol[1]
            if name in ARG_REGS:
                self.inputs.add(name)
            elif name == "sp":
                if not stack_args:
                    raise Reject("stack-address-escapes", f"{site:#x}")
            elif name.startswith("flag_"):
                raise Reject("entry-flags-read", f"{site:#x}")
            else:
                raise Reject("non-argument-input", f"{name} at {site:#x}")

    def _reg(self, st: _State, insn: Insn, name: str) -> tuple:
        if name == "pc":
            return const(insn.address + 4)
        return st.regs[name]

    def _set(self, st: _State, insn: Insn, name: str, value: tuple) -> None:
        if name == "pc":
            raise Reject("indirect-branch", f"{insn.address:#x} {insn.text}")
        if name == "sp":
            constant, terms = linear(value)
            offset = to_signed(constant)
            if terms != {("in", "sp"): 1} or offset > 0 or offset & 3:
                raise Reject("stack-pointer-form", f"{insn.address:#x} {insn.text}")
            self.low = min(self.low, offset)
        if exceeds(value, self.limits.max_expression_nodes):
            raise Reject("expression-too-large", f"{insn.address:#x} {insn.text}")
        st.regs[name] = value

    def _flag(self, st: _State, insn: Insn, flag: str) -> tuple:
        value = st.flags[flag]
        if value is None:
            raise Reject("undefined-flag-use", f"{insn.address:#x} {insn.text}")
        if any(symbol[0] == "in" and symbol[1].startswith("flag_")
               for symbol in symbols(value, set())):
            raise Reject("entry-flags-read", f"{insn.address:#x} {insn.text}")
        return value

    def _condition(self, st: _State, insn: Insn) -> tuple:
        cc = insn.cc
        hint = st.hint
        if hint is not None and hint[0] == "sub":
            a, b = hint[1], hint[2]
            table = {1: lambda: eq(a, b), 2: lambda: lnot(eq(a, b)),
                     3: lambda: lnot(ult(a, b)), 4: lambda: ult(a, b),
                     9: lambda: ult(b, a), 10: lambda: lnot(ult(b, a)),
                     11: lambda: lnot(slt(a, b)), 12: lambda: slt(a, b),
                     13: lambda: slt(b, a), 14: lambda: lnot(slt(b, a))}
            if cc in table:
                return table[cc]()
        flag = lambda name: self._flag(st, insn, name)  # noqa: E731
        same_sign = lambda: eq(flag("n"), flag("v"))  # noqa: E731
        generic = {
            1: lambda: flag("z"),
            2: lambda: lnot(flag("z")),
            3: lambda: flag("c"),
            4: lambda: lnot(flag("c")),
            5: lambda: flag("n"),
            6: lambda: lnot(flag("n")),
            7: lambda: flag("v"),
            8: lambda: lnot(flag("v")),
            9: lambda: land(flag("c"), lnot(flag("z"))),
            10: lambda: lor(lnot(flag("c")), flag("z")),
            11: same_sign,
            12: lambda: lnot(same_sign()),
            13: lambda: land(lnot(flag("z")), same_sign()),
            14: lambda: lor(flag("z"), lnot(same_sign())),
        }
        if cc not in generic:
            raise Reject("unsupported-instruction", f"condition {cc} at {insn.address:#x}")
        return generic[cc]()

    def _set_nz(self, st: _State, result: tuple) -> None:
        st.flags["n"] = slt(result, const(0))
        st.flags["z"] = eq(result, const(0))
        st.hint = None

    def _frame_offset(self, address: tuple, insn: Insn) -> int | None:
        constant, terms = linear(address)
        if ("in", "sp") not in terms:
            for term in terms:
                if ("in", "sp") in symbols(term, set()):
                    raise Reject("variable-stack-address", f"{insn.address:#x} {insn.text}")
            return None
        if terms != {("in", "sp"): 1}:
            raise Reject("variable-stack-address", f"{insn.address:#x} {insn.text}")
        return to_signed(constant)

    def _load(self, st: _State, events: list, insn: Insn, address: tuple, size: int,
              signed: bool = False) -> tuple:
        offset = self._frame_offset(address, insn)
        if offset is not None and offset < 0:
            if offset + size > 0:
                raise Reject("stack-straddle", f"{insn.address:#x} {insn.text}")
            parts = []
            for index in range(size):
                entry = st.frame.get(offset + index)
                if entry is None:
                    raise Reject("uninitialized-stack-read", f"{insn.address:#x} {insn.text}")
                parts.append(entry)
            first = parts[0]
            if all(part == (first[0], first[1] + index, first[2])
                   for index, part in enumerate(parts)):
                value = first[0]
                if first[1] or size != first[2]:
                    value = and_(lsr(value, 8 * first[1]), const((1 << (8 * size)) - 1))
            else:
                value = const(0)
                for index, (source, byte, _width) in enumerate(parts):
                    value = or_(value, shl(and_(lsr(source, 8 * byte), const(0xFF)), 8 * index))
            events.append(Event("R", address, size, value, None, True, insn.address))
        else:
            self._visible(address, insn.address, stack_args=offset is not None)
            load_id = len(self.loads)
            self.loads.append((address, size))
            value = ("ld", load_id, size)
            events.append(Event("R", address, size, None, load_id, False, insn.address))
        return sx(8 * size, value) if signed else value

    def _store(self, st: _State, events: list, insn: Insn, address: tuple, size: int,
               value: tuple) -> None:
        if size < 4:
            value = and_(value, const((1 << (8 * size)) - 1))
        offset = self._frame_offset(address, insn)
        if offset is not None and offset < 0:
            if offset + size > 0:
                raise Reject("stack-straddle", f"{insn.address:#x} {insn.text}")
            for index in range(size):
                st.frame[offset + index] = (value, index, size)
            self.low = min(self.low, offset)
            events.append(Event("W", address, size, value, None, True, insn.address))
        else:
            self._visible(address, insn.address, stack_args=offset is not None)
            self._visible(value, insn.address)
            events.append(Event("W", address, size, value, None, False, insn.address))

    def _operand2(self, st: _State, insn: Insn, op: tuple, want_carry: bool):
        """Value and carry-out (``None`` = C unchanged) of a flexible second operand."""
        if op[0] == "imm":
            carry = _modified_immediate_carry(insn, op[1]) if want_carry else None
            return const(op[1]), (None if carry is None else const(carry))
        value = self._reg(st, insn, op[1])
        kind, amount = op[2], op[3]
        if kind == 0:
            return value, None
        if kind == cs_arm.ARM_SFT_LSL:
            return shl(value, amount), and_(lsr(value, 32 - amount), const(1))
        if kind == cs_arm.ARM_SFT_LSR:
            return lsr(value, amount), and_(lsr(value, amount - 1), const(1))
        if kind == cs_arm.ARM_SFT_ASR:
            return asr(value, amount), and_(lsr(value, min(amount, 32) - 1), const(1))
        if kind == cs_arm.ARM_SFT_ROR:
            result = ror(value, amount)
            return result, and_(lsr(result, 31), const(1))
        raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")

    def _operands(self, st: _State, insn: Insn, want_carry: bool):
        """``(first, second, carry)`` of ``op rd, rn, op2``, ``op rd, op2`` or ``cmp rn, op2``.

        In all three forms the first source is the operand before the last one.
        """
        value, carry = self._operand2(st, insn, insn.ops[-1], want_carry)
        return self._reg(st, insn, insn.ops[-2][1]), value, carry

    def _mem_address(self, st: _State, insn: Insn, op: tuple) -> tuple:
        _kind, base, index, disp, shift_kind, shift_amount = op
        if base == "pc":
            raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
        address = add(st.regs[base], const(disp))
        if index is not None:
            if shift_kind not in (0, cs_arm.ARM_SFT_LSL):
                raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
            address = add(address, shl(self._reg(st, insn, index),
                                       shift_amount if shift_kind else 0))
        return address

    def _literal(self, insn: Insn, disp: int) -> tuple:
        address = ((insn.address + 4) & ~3) + disp
        self.literals.add((address, 4))
        return const(struct.unpack("<I", self.image.read(address, 4))[0])

    def _addressing(self, st: _State, insn: Insn, mem_index: int) -> tuple[tuple, tuple | None]:
        """``(access address, written-back base or None)`` for a load or store."""
        op = insn.ops[mem_index]
        base_value = st.regs[op[1]] if op[1] != "pc" else None
        if not insn.writeback:
            return self._mem_address(st, insn, op), None
        if insn.text.endswith("!"):
            address = self._mem_address(st, insn, op)
            return address, address
        if len(insn.ops) != mem_index + 2 or insn.ops[-1][0] != "imm" or op[2] is not None:
            raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
        return base_value, add(base_value, const(insn.ops[-1][1]))

    # ---- instruction semantics ----------------------------------------

    def _exec(self, st: _State, insn: Insn, events: list):
        """Execute one instruction; return the next pc, or a ``Ret``."""
        name, ops = insn.name, insn.ops
        nxt = insn.end
        reg = lambda index: self._reg(st, insn, ops[index][1])  # noqa: E731

        if name in ("it", "nop"):
            return nxt

        if name == "b":
            return ops[0][1]

        if name == "bx":
            return self._return(st, insn, "bx lr", st.regs["lr"])

        if name == "adr":
            self._set(st, insn, ops[0][1], const(((insn.address + 4) & ~3) + ops[1][1]))
            return nxt

        if name == "movt":
            self._set(st, insn, ops[0][1],
                      or_(and_(reg(0), const(0xFFFF)), const(ops[1][1] << 16)))
            return nxt

        if name in ("mov", "mvn"):
            if ops[0][1] == "pc":
                return self._return(st, insn, "mov pc, lr", st.regs["lr"])
            value, carry = self._operand2(st, insn, ops[1], insn.setflags)
            if name == "mvn":
                value = not_(value)
            self._set(st, insn, ops[0][1], value)
            if insn.setflags:
                self._set_nz(st, value)
                if carry is not None:
                    st.flags["c"] = carry
            return nxt

        if name in ("add", "adc", "sub", "sbc", "rsb", "cmp", "cmn"):
            compare = name in ("cmp", "cmn")
            a, b, _carry = self._operands(st, insn, False)
            if name == "rsb":
                a, b = b, a
            if name in ("sub", "rsb", "cmp"):
                result = sub(a, b)
                flags = (slt(result, const(0)), eq(a, b), lnot(ult(a, b)),
                         _op("vadd", a, not_(b), const(1)))
                hint = ("sub", a, b)
            elif name in ("add", "cmn"):
                result = add(a, b)
                flags = (slt(result, const(0)), eq(result, const(0)),
                         _op("cadd", a, b, const(0)), _op("vadd", a, b, const(0)))
                hint = None
            else:
                carry_in = self._flag(st, insn, "c")
                other = b if name == "adc" else not_(b)
                result = add(a, other, carry_in)
                flags = (slt(result, const(0)), eq(result, const(0)),
                         _op("cadd", a, other, carry_in), _op("vadd", a, other, carry_in))
                hint = None
            if not compare:
                self._set(st, insn, ops[0][1], result)
            if compare or insn.setflags:
                st.flags = dict(zip("nzcv", flags))
                st.hint = hint
            return nxt

        if name in ("and", "orr", "eor", "bic", "orn", "tst", "teq"):
            test = name in ("tst", "teq")
            setflags = test or insn.setflags
            a, b, carry = self._operands(st, insn, setflags)
            result = {"and": and_, "tst": and_, "orr": or_, "eor": xor, "teq": xor,
                      "bic": lambda x, y: and_(x, not_(y)),
                      "orn": lambda x, y: or_(x, not_(y))}[name](a, b)
            if not test:
                self._set(st, insn, ops[0][1], result)
            if setflags:
                self._set_nz(st, result)
                if carry is not None:
                    st.flags["c"] = carry
            return nxt

        if name in ("lsl", "lsr", "asr", "ror"):
            source = reg(0) if len(ops) == 2 else reg(1)
            amount_op = ops[-1]
            if amount_op[0] == "imm":
                amount = amount_op[1]
                fake = ("reg", ops[0][1] if len(ops) == 2 else ops[1][1],
                        {"lsl": cs_arm.ARM_SFT_LSL, "lsr": cs_arm.ARM_SFT_LSR,
                         "asr": cs_arm.ARM_SFT_ASR, "ror": cs_arm.ARM_SFT_ROR}[name], amount)
                result, carry = self._operand2(st, insn, fake, True)
            else:
                amount = self._reg(st, insn, amount_op[1])
                result = _op("vsh", name, source, amount)
                carry = None
                if insn.setflags:
                    previous = st.flags["c"]
                    carry = (None if previous is None
                             else _op("vshc", name, source, amount, previous))
                    if carry is None:
                        st.flags["c"] = None
            self._set(st, insn, ops[0][1], result)
            if insn.setflags:
                self._set_nz(st, result)
                if carry is not None:
                    st.flags["c"] = carry
            return nxt

        if name == "mul":
            result = mul(reg(1) if len(ops) == 3 else reg(0), reg(len(ops) - 1))
            self._set(st, insn, ops[0][1], result)
            if insn.setflags:
                self._set_nz(st, result)
            return nxt

        if name in ("mla", "mls"):
            product = mul(reg(1), reg(2))
            self._set(st, insn, ops[0][1],
                      add(reg(3), product) if name == "mla" else sub(reg(3), product))
            return nxt

        if name in ("umull", "smull"):
            if ops[0][1] == ops[1][1]:
                raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
            a, b = reg(2), reg(3)
            self._set(st, insn, ops[0][1], mul(a, b))
            self._set(st, insn, ops[1][1], _op("mulhu" if name == "umull" else "mulhs", a, b))
            return nxt

        if name in ("uxtb", "uxth", "sxtb", "sxth", "uxtab", "uxtah", "sxtab", "sxtah"):
            if ops[-1][2]:
                raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
            bits = 8 if name.endswith("b") else 16
            source = reg(len(ops) - 1)
            value = (and_(source, const((1 << bits) - 1)) if name[0] == "u"
                     else sx(bits, source))
            if len(ops) == 3:
                value = add(reg(1), value)
            self._set(st, insn, ops[0][1], value)
            return nxt

        if name in ("ubfx", "sbfx"):
            low, width = ops[2][1], ops[3][1]
            field_value = lsr(reg(1), low)
            self._set(st, insn, ops[0][1],
                      and_(field_value, const((1 << width) - 1)) if name == "ubfx"
                      else sx(width, field_value))
            return nxt

        if name in ("bfi", "bfc"):
            low, width = ops[-2][1], ops[-1][1]
            field_mask = ((1 << width) - 1) << low
            kept = and_(reg(0), const(~field_mask))
            if name == "bfi":
                kept = or_(kept, shl(and_(reg(1), const((1 << width) - 1)), low))
            self._set(st, insn, ops[0][1], kept)
            return nxt

        if name in ("clz", "rev"):
            self._set(st, insn, ops[0][1], _op(name, reg(1)))
            return nxt

        if name in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh"):
            size = {"ldr": 4, "ldrb": 1, "ldrh": 2, "ldrsb": 1, "ldrsh": 2}[name]
            target, mem = ops[0][1], ops[1]
            if target == "pc":
                raise Reject("indirect-branch", f"{insn.address:#x} {insn.text}")
            if mem[1] == "pc":
                if name != "ldr" or mem[2] is not None or insn.writeback:
                    raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
                self._set(st, insn, target, self._literal(insn, mem[3]))
                return nxt
            address, written = self._addressing(st, insn, 1)
            value = self._load(st, events, insn, address, size, signed=name.startswith("ldrs"))
            if written is not None:
                if mem[1] == target:
                    raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
                self._set(st, insn, mem[1], written)
            self._set(st, insn, target, value)
            return nxt

        if name in ("str", "strb", "strh"):
            size = {"str": 4, "strb": 1, "strh": 2}[name]
            mem = ops[1]
            address, written = self._addressing(st, insn, 1)
            self._store(st, events, insn, address, size, reg(0))
            if written is not None:
                if mem[1] == ops[0][1]:
                    raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
                self._set(st, insn, mem[1], written)
            return nxt

        if name in ("ldrd", "strd"):
            mem = ops[2]
            address, written = self._addressing(st, insn, 2)
            if name == "ldrd":
                if ops[0][1] == ops[1][1] or "pc" in (ops[0][1], ops[1][1]):
                    raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
                first = self._load(st, events, insn, address, 4)
                second = self._load(st, events, insn, add(address, const(4)), 4)
                if written is not None:
                    self._set(st, insn, mem[1], written)
                self._set(st, insn, ops[0][1], first)
                self._set(st, insn, ops[1][1], second)
            else:
                self._store(st, events, insn, address, 4, reg(0))
                self._store(st, events, insn, add(address, const(4)), 4, reg(1))
                if written is not None:
                    self._set(st, insn, mem[1], written)
            return nxt

        if name == "push":
            names = [op[1] for op in ops]
            base = sub(st.regs["sp"], const(4 * len(names)))
            values = [self._reg(st, insn, reg_name) for reg_name in names]
            self._set(st, insn, "sp", base)
            for index, value in enumerate(values):
                self._store(st, events, insn, add(base, const(4 * index)), 4, value)
            return nxt

        if name == "pop":
            names = [op[1] for op in ops]
            base = st.regs["sp"]
            values = [self._load(st, events, insn, add(base, const(4 * index)), 4)
                      for index in range(len(names))]
            self._set(st, insn, "sp", add(base, const(4 * len(names))))
            target = None
            for reg_name, value in zip(names, values):
                if reg_name == "pc":
                    target = value
                else:
                    self._set(st, insn, reg_name, value)
            if target is not None:
                return self._return(st, insn, "pop pc", target)
            return nxt

        if name in ("ldm", "stm", "stmdb", "ldmdb"):
            base_name = ops[0][1]
            names = [op[1] for op in ops[1:]]
            count = len(names)
            base = st.regs[base_name]
            lowest = sub(base, const(4 * count)) if name.endswith("db") else base
            if name.startswith("stm"):
                if insn.writeback and base_name in names:
                    raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
                values = [self._reg(st, insn, reg_name) for reg_name in names]
                for index, value in enumerate(values):
                    self._store(st, events, insn, add(lowest, const(4 * index)), 4, value)
            else:
                if insn.writeback and base_name in names:
                    raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")
                values = [self._load(st, events, insn, add(lowest, const(4 * index)), 4)
                          for index in range(count)]
            if insn.writeback:
                self._set(st, insn, base_name,
                          lowest if name.endswith("db") else add(base, const(4 * count)))
            if name.startswith("ldm"):
                for reg_name, value in zip(names, values):
                    self._set(st, insn, reg_name, value)
            return nxt

        raise Reject("unsupported-instruction", f"{insn.address:#x} {insn.text}")

    def _return(self, st: _State, insn: Insn, kind: str, target: tuple) -> Ret:
        site = insn.address
        if target != ("in", "lr"):
            raise Reject("return-target-not-lr", f"{site:#x}")
        if st.regs["sp"] != ("in", "sp"):
            raise Reject("stack-imbalance", f"{site:#x}")
        for name in CALLEE_SAVED:
            if st.regs[name] != ("in", name):
                raise Reject("callee-saved-clobbered", f"{name} at {site:#x}")
        for name in (*ARG_REGS, "r12", "lr"):
            if st.regs[name] != ("in", name):
                self._visible(st.regs[name], site)
        ret = Ret(kind, site, {name: st.regs[name] for name in (*GENERAL, "sp", "lr")},
                  dict(st.flags), len(self.paths))
        self.paths.append(ret)
        if len(self.paths) > self.limits.max_paths:
            raise Reject("path-budget", f"more than {self.limits.max_paths} paths")
        return ret

    # ---- exploration ---------------------------------------------------

    def explore(self, st: _State, pc: int) -> Seg:
        events: list[Event] = []
        while True:
            st.steps += 1
            if st.steps > self.limits.max_steps:
                raise Reject("step-budget", f"more than {self.limits.max_steps} steps on a path")
            if len(events) > self.limits.max_events:
                raise Reject("event-budget", f"more than {self.limits.max_events} accesses")
            insn = self.body.insns.get(pc)
            if insn is None:
                raise Reject("target-outside-body", f"{pc:#x}")
            predicate = None
            if insn.name in ("cbz", "cbnz"):
                zero = eq(self._reg(st, insn, insn.ops[0][1]), const(0))
                predicate = zero if insn.name == "cbz" else lnot(zero)
            elif insn.cc != AL and insn.name != "it":
                predicate = self._condition(st, insn)
            if predicate is not None:
                self._visible(predicate, insn.address)
                base, polarity = strip_not(predicate)
                if base[0] == "c":
                    execute = bool(base[1]) == polarity
                elif base in st.known:
                    execute = st.known[base] == polarity
                else:
                    sides = []
                    for taken in (True, False):
                        truth = taken == polarity
                        if feasible(st.facts + [(base, truth)]):
                            other = st.fork()
                            other.known[base] = truth
                            other.facts.append((base, truth))
                            other.steps -= 1
                            sides.append(self.explore(other, pc))
                        else:
                            self.pruned += 1
                            sides.append(PRUNED)
                    if sides[0] is PRUNED and sides[1] is PRUNED:
                        raise Reject("contradictory-path", f"{insn.address:#x}")
                    return Seg(events, Branch(predicate, insn.address, sides[0], sides[1]))
                if not execute:
                    pc = insn.end
                    continue
                if insn.name in ("cbz", "cbnz"):
                    pc = insn.ops[1][1]
                    continue
            outcome = self._exec(st, insn, events)
            if isinstance(outcome, Ret):
                return Seg(events, outcome)
            pc = outcome


def derive(image: CodeImage, start: int, end: int, limits: Limits = Limits()) -> Contract:
    """Decode the body at ``start`` and derive its trace tree."""
    body = decode_body(image, start, end, limits)
    deriver = _Deriver(image, body, limits)
    tree = deriver.explore(_State(), start)
    return Contract(start, body, tree, deriver.paths, deriver.loads,
                    tuple(sorted(deriver.literals)), -deriver.low, deriver.pruned,
                    tuple(sorted(deriver.inputs)), limits)


# --------------------------------------------------------------------------
# Rendering: one ASCII line a reader can check against a decompilation.
# --------------------------------------------------------------------------


def _num(value: int) -> str:
    return str(value) if value < 10 else f"{value:#x}"


class _Printer:
    def __init__(self, contract: Contract, named: set[int]) -> None:
        self.loads = contract.loads
        self.named = named

    def load(self, load_id: int, signed: bool = False) -> str:
        if load_id in self.named:
            name = f"t{load_id}"
            return f"sx{8 * self.loads[load_id][1]}({name})" if signed else name
        address, size = self.loads[load_id]
        return f"{'s' if signed else 'u'}{8 * size}[{self.expr(address)}]"

    def atom(self, expr: tuple) -> str:
        text = self.expr(expr)
        if expr[0] in ("c", "in", "ld", "sx", "ror", "vsh", "vshc", "mulhu", "mulhs",
                       "clz", "rev", "cadd", "vadd"):
            return text
        return f"({text})"

    def expr(self, expr: tuple) -> str:
        kind = expr[0]
        if kind == "c":
            return _num(expr[1])
        if kind == "in":
            return expr[1]
        if kind == "ld":
            return self.load(expr[1])
        if kind == "sum":
            positive, negative = [], []
            for term, coeff in expr[2]:
                if coeff >= 0x80000000:
                    magnitude = (-coeff) & MASK
                    negative.append(self.atom(term) if magnitude == 1
                                    else f"{self.atom(term)}*{_num(magnitude)}")
                else:
                    positive.append(self.atom(term) if coeff == 1
                                    else f"{self.atom(term)}*{_num(coeff)}")
            text = "+".join(positive)
            text += "".join(f"-{item}" for item in negative)
            constant = expr[1]
            if constant >= 0x80000000:
                text += f"-{_num((-constant) & MASK)}"
            elif constant:
                text = f"{text}+{_num(constant)}" if text else _num(constant)
            return text
        if kind == "sx":
            if expr[2][0] == "ld" and 8 * expr[2][2] == expr[1]:
                return self.load(expr[2][1], signed=True)
            return f"sx{expr[1]}({self.expr(expr[2])})"
        if kind == "xor" and expr[2] == const(MASK):
            return f"~{self.atom(expr[1])}"
        if kind in ("and", "or", "xor", "mul"):
            sign = {"and": " & ", "or": " | ", "xor": " ^ ", "mul": "*"}[kind]
            return f"{self.atom(expr[1])}{sign}{self.atom(expr[2])}"
        if kind == "lsr":
            return f"{self.atom(expr[1])} >> {expr[2]}"
        if kind == "asr":
            return f"{self.atom(expr[1])} >>s {expr[2]}"
        if kind == "ror":
            return f"ror({self.expr(expr[1])}, {expr[2]})"
        if kind in ("eq", "ult", "slt", "lnot", "land", "lor"):
            return self.predicate(expr)
        if kind in ("vsh", "vshc"):
            inner = ", ".join(self.expr(arg) for arg in expr[2:])
            return f"{expr[1]}{'_carry' if kind == 'vshc' else ''}({inner})"
        return f"{kind}({', '.join(self.expr(arg) for arg in expr[1:])})"

    def predicate(self, pred: tuple) -> str:
        base, polarity = strip_not(pred)
        if base[0] in ("eq", "ult", "slt"):
            a, b = base[1], base[2]
            if base[0] == "eq":
                sign = "==" if polarity else "!="
            else:
                suffix = "u" if base[0] == "ult" else "s"
                sign = ("<" if polarity else ">=") + suffix
                if a[0] == "c":
                    a, b = b, a
                    sign = (">" if polarity else "<=") + suffix
            return f"{self.atom(a)} {sign} {self.atom(b)}"
        if base[0] in ("land", "lor"):
            joined = (" && " if base[0] == "land" else " || ").join(
                f"({self.predicate(part)})" for part in base[1:])
            return joined if polarity else f"!({joined})"
        text = self.expr(base)
        return f"{text} != 0" if polarity else f"{text} == 0"


def _load_ids(expr: tuple) -> set[int]:
    return {symbol[1] for symbol in symbols(expr, set()) if symbol[0] == "ld"}


def _result_registers(ret: Ret) -> list[str]:
    """r0 always, r1 when it changed: the registers whose values the line spells out."""
    return ["r0"] + (["r1"] if ret.regs["r1"] != ("in", "r1") else [])


def render(contract: Contract) -> str:
    """The contract as one line: inputs, the trace tree, stack use and return.

    The line reads in program order. ``uN[a]`` written inline is the memory at
    that point of the line: a read stays inline only when the function writes
    nothing between the read and every place its value is used. Any other read
    is bound to a name ``tK`` at the point where it happens.
    """
    named: set[int] = set()
    read_at: dict[int, int] = {}

    def use(expr: tuple, stores: int) -> None:
        for load_id in _load_ids(expr):
            if read_at[load_id] != stores:
                named.add(load_id)

    def mark(seg, stores: int) -> None:
        for event in seg.events:
            if event.frame:
                continue
            use(event.address, stores)
            if event.kind == "W":
                use(event.value, stores)
                stores += 1
            else:
                read_at[event.load_id] = stores
        end = seg.end
        if isinstance(end, Ret):
            for name in _result_registers(end):
                use(end.regs[name], stores)
        else:
            use(end.predicate, stores)
            for side in (end.if_true, end.if_false):
                if side is not PRUNED:
                    mark(side, stores)

    mark(contract.tree, 0)
    printer = _Printer(contract, named)

    def emit(seg) -> tuple[str, set[int]]:
        end = seg.end
        if isinstance(end, Ret):
            # r0 and r1 carry results; the other scratch registers are only named.
            shown = _result_registers(end)
            refs: set[int] = set()
            for name in shown:
                refs |= _load_ids(end.regs[name])
            tail = "ret " + ", ".join(f"{name}={printer.expr(end.regs[name])}" for name in shown)
            clobbered = [name for name in ("r2", "r3", "r12", "lr")
                         if end.regs[name] != ("in", name)]
            if clobbered:
                tail += f" (clobbers {','.join(clobbered)})"
        elif PRUNED in (end.if_true, end.if_false):
            # The other side was shown infeasible: the outcome is already decided.
            tail, refs = emit(end.if_false if end.if_true is PRUNED else end.if_true)
        else:
            refs = _load_ids(end.predicate)
            sides = []
            for side in (end.if_true, end.if_false):
                text, side_refs = emit(side)
                refs |= side_refs
                sides.append(text)
            tail = f"if {printer.predicate(end.predicate)} {{ {sides[0]} }} else {{ {sides[1]} }}"
        steps: list[str] = []
        for event in reversed(seg.events):
            if event.frame:
                continue
            width = f"u{8 * event.size}"
            address = printer.expr(event.address)
            if event.kind == "W":
                steps.append(f"{width}[{address}]={printer.expr(event.value)}")
                refs |= _load_ids(event.address) | _load_ids(event.value)
            elif event.load_id in named:
                steps.append(f"t{event.load_id}={width}[{address}]")
                refs |= _load_ids(event.address)
            elif event.load_id in refs:
                refs |= _load_ids(event.address)
            else:
                steps.append(f"read {width}[{address}]")
                refs |= _load_ids(event.address)
        steps.reverse()
        return "; ".join([*steps, tail]), refs

    body, _refs = emit(contract.tree)
    kinds = sorted({ret.kind for ret in contract.paths})
    inputs = ",".join(contract.inputs) if contract.inputs else "none"
    return f"in {inputs}; {body}; stack {contract.stack_bytes}; return by {' or '.join(kinds)}"


def shape(contract: Contract) -> str:
    """A coarse class for stratified sampling: what the body touches."""
    reads = writes = 0

    def count(seg) -> None:
        nonlocal reads, writes
        for event in seg.events:
            if not event.frame:
                if event.kind == "R":
                    reads += 1
                else:
                    writes += 1
        if isinstance(seg.end, Branch):
            for side in (seg.end.if_true, seg.end.if_false):
                if side is not PRUNED:
                    count(side)

    count(contract.tree)
    if reads and writes:
        base = "update"
    elif reads:
        base = "getter"
    elif writes:
        base = "setter"
    elif all(ret.regs[name] == ("in", name) for ret in contract.paths for name in ARG_REGS):
        base = "no-op"
    elif all(ret.regs["r0"][0] == "c" for ret in contract.paths) and not contract.inputs:
        base = "constant"
    else:
        base = "arithmetic"
    if contract.body.backward_branches:
        base += "+loop"
    elif len(contract.paths) > 1:
        base += "+branch"
    return base
