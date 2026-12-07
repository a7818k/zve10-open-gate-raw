# E2629 — Binary64 division inside the photographic color transform

The stock color converter calls its software power routine twice to turn two calibration values into packed halfwords. The power routine uses the binary64 divider at `0x63ac36b8`. The two division results feed an original multiplication and subtraction. This record promotes the existing 620-byte S9R key from DECOMPILED to SPEC_READY for the 64 returned bits.

## Numerical result

The direct calling convention supplies the numerator in r0/r1 and denominator in r2/r3, with the low word first. For finite nonzero operands the firmware normalizes each significand, subtracts the exponents and derives the sign by exclusive OR. A power-of-two denominator has a separate scaling path. The general path subtracts conditionally in groups of four quotient bits. An exactly zero residual ends the loop early. Otherwise it fills both parts of the significand and retains the residual for rounding.

The host oracle decodes each finite magnitude as an integer times a power of two. It determines the result binade using an integer comparison, divides on the binary64 result grid, and compares twice the remainder to the divisor. At a tie it chooses the even encoding. Gradual underflow uses a unit of `2^-1074` and preserves the sign when the rounded magnitude is zero. It requires no host floating-point operations.

| Input encodings, numerator / denominator | Returned encoding | Boundary |
| --- | --- | --- |
| `3ffd55555555555b / 3ff0000000000003` | `3ffd555555555555` | Normal quotient just below the rounding midpoint |
| `3ff2aaaaaaaaaaae / 3ff0000000000003` | `3ff2aaaaaaaaaaab` | Normal quotient just above the midpoint |
| `0015555555555559 / 4000000000000003` | `000aaaaaaaaaaaab` | The low residual word supplies the sticky bit |
| `0000000000000003 / 4017ffffffffffff` | `0000000000000001` | The high residual word supplies the sticky bit |
| `0000000000000003 / 4018000000000000` | `0000000000000000` | Exact half of the least subnormal rounds to zero |
| `0000000000000009 / 4018000000000000` | `0000000000000002` | Exact tie above the least subnormal rounds up |
| `7feffffffffffffe / 3fefffffffffffff` | `7fefffffffffffff` | Largest finite result |
| `7fefffffffffffff / 3fefffffffffffff` | `7ff0000000000000` | Positive overflow |

Both normal midpoint witnesses compare identical high remainder and threshold words at `0x63ac37ea`. The low words decide in opposite directions. The gradual-underflow witnesses enter the shared rounding suffix at `0x63ac3542` with folded residual words `0x10` and `0x01000000`. The observed runs check the live values. All four input-sign combinations reproduce the expected output encodings.

With two all-ones exponent fields the firmware quiets the **first** operand, retaining its sign and fraction payload. This includes first-operand infinity paired with a second-operand NaN. With just one NaN it quiets that operand. Dividing two signed zeros yields a quiet NaN with the first sign. A nonzero finite numerator divided by zero gives signed infinity. Zero divided by a finite nonzero operand gives signed zero. An infinite numerator or denominator with a finite counterpart gives the corresponding signed infinity or zero. The result contract covers the bits in r0/r1. Processor flags, exception signaling and alternate rounding environments remain outside this grade.

## Reachability

The direct replay covers 135 of 141 decoded instruction starts in the 464-byte native divider. The six other starts have local exclusions.

* At `0x63ac37ee` the general normal-round path would need an exact halfway quotient. For normalized 53-bit positive significands A and B, write the scaled division as `A × 2^(52+c) / B`, where c is zero or one. A half integer would require `2 × A × 2^(52+c) = (2Q+1) × B`. The right side has at most 52 factors of two because B is positive and less than `2^53`. The left has at least 53. Exact halfway values after a **subnormal** shift remain reachable and are exercised separately.
* `0x63ac3820` and `0x63ac3824` form an unfetched two-instruction block. Its preceding instruction transfers unconditionally to the shared rounding suffix. No branch from the divider enters this block.
* `0x63ac384e`, `0x63ac3850` and `0x63ac3852` follow the test for an all-ones denominator exponent on the infinite-numerator path. The earlier test at `0x63ac3834` has already consumed every pair with both exponents all ones.

Overflow of a finite division also has a tight boundary. Put H = `2^52`. The normalized significands A and B lie in [H, 2H−1]. For A ≥ B, the normalized ratio is at most `(2H−1)/H`. For A < B, normalization doubles the ratio, and `2A/B ≤ 2−2/B < 2−1/H`. Thus no exact finite-input quotient lies strictly between the largest finite binary64 value and `2^1024`. The adjacent-input witnesses in the table check the change to infinity.

## Stock callers and data flow

The corrected index has 23 direct call sites. At one separate numerical caller, a prepared record supplies a binary64 numerator and two exponent-related fields. Starting at `0x63ac2acc`, the original code copies the denominator to the record, raises the numerator's exponent by 1 through 8 in the admitted cases, and calls the divider at `0x63ac2af8`. Each of 192 cases per profile reaches `0x63ac2afc`. The checker verifies the caller's full private record page, register and stack updates, continuation and return bits.

The photographic replay instead starts at the original wrapper BL at `0x63ae5ce8` with the typed calibration inputs of [E2512](2512-avcam-color-scalar-powered-lanes-and-selector-clear-return.md). The original converter supplies the two powered lanes. At each divider entry, the observer reads both operands. At each return it checks the quotient against exact integer arithmetic, then verifies that the same bits are present as the designated operand at the next multiplication or subtraction. The hook-free controls check the completed packed output using the E2512 independent color model.

In 300 two-lane windows per extract, 180 of 600 lanes bypassed division. The 420 other lanes each supplied one quotient to the original multiplication and one quotient to the original subtraction. At lane value 4,792 the second quotient returned `0xbfa34b19a08b8777` and identical lanes packed to `0x00010001`. At 4,793 the second quotient returned `0xbfa34853eea46aa6` and the packed pair was `0x00020002`. These values came from the stock call chain with staged calibration. Live calibration acquisition and physical image response remain open.

## Fixed ownership and replication

[E6021](6021-avcam-9r-s4-band-v12-subobject-lanes-and-unmapped-closure.md) originally booked `0x63ac36b8` as DECOMPILED. [E6025](6025-avcam-9r-s4-band-v16-uipc-vpool-and-callee-constants-upgrades.md) left the arithmetic tails open. The 620-byte index extent ends at `0x63ac3924` and includes leading parts of adjacent comparison routines. The native division body occupies `[0x63ac36b8, 0x63ac3888)`. Its SHA-256 is `6b4fac8790015d7e6e944492c01946b137215536ce6f46025f44a2b487ded4cb`. The full index span hashes to `58200f805e106807926962bbbc1307fbdd3860a330145f29f7d7f64b8fa38f47`. Shared rounding and special-result code lies in the preceding multiplier region described by [E2619](2619-avcam-binary64-multiplication-in-photographic-vector-lengths.md). Only the existing divider key changes grade.

Each separate extraction of the same official image reproduced 10,394 direct arithmetic cases, the 192 prepared numerical caller cases and 300 photographic windows in both observed and hook-free configurations. The arithmetic verifier checks each complete return, preserved registers and stack bounds. The index, native body and fixed span are hash-checked. The searchable ledgers, extent boundaries and manual records at upstream `3f861ca7` and receiving topic `b8e7d5a0` show the original divider booking. Earlier multiplier, comparator and color-wrapper credits are distinct.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). Also save the `color_power.py` Python fence from [E2512](2512-avcam-color-scalar-powered-lanes-and-selector-clear-return.md) in `PACKET`. Its source SHA-256, with one trailing newline, is `76454ea45110acf9cdf18862652268db8fb02607e14f42ea5baa5f8ccdf2d1f7`. From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in division optical_division; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `division.py` | `65f0afd9550df5782de3e47a933a92f5b7dfd48cf74ea30f4cdc7154d1ae6dcd` |
| `optical_division.py` | `5766da24dade62633dba7a8dc256ceb4496e81094520f258ec0e5673aebe2822` |

## division.py

```python
"""Verify stock binary64 division, including the original numerator preparation."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index
from quotient import divide_bits, HIDDEN, SIGN, INFINITY

BASE, ENTRY, END = 0x635C6000, 0x63AC36B8, 0x63AC3888
BEGIN, CALL, CONT = 0x63AC2ACC, 0x63AC2AF8, 0x63AC2AFC
FRAME, STACK, STOP = 0x14000000, 0x15000000, 0x16000000
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
MASK = (1 << 32) - 1
CODE = ((0x63AC3542, 0x63AC3640), (0x63AC365C, 0x63AC366A),
        (0x63AC3698, END))
FILL = bytes([0xA7]) * 4096
STACK_FILL = bytes([0xD6]) * 4096


def cases():
    seeds = [0, 1, 2, 3, HIDDEN//2-1, HIDDEN//2, HIDDEN//2+1, HIDDEN-1, HIDDEN,
             HIDDEN+1, 2*HIDDEN-1, 2*HIDDEN, 1022*HIDDEN, 1023*HIDDEN-1,
             1023*HIDDEN, 1023*HIDDEN+1, 1024*HIDDEN, INFINITY-HIDDEN,
             INFINITY-1, INFINITY, INFINITY+1, INFINITY+HIDDEN//2, INFINITY+HIDDEN-1]
    seeds += [word | SIGN for word in seeds]
    yield from product(seeds, repeat=2)
    rng = Random(2629)
    for field in range(1, 2047):
        a = field * HIDDEN + rng.getrandbits(52)
        for other in (rng.randrange(1, 2047), min(2046, field+1022), max(1, field-1024)):
            b = other * HIDDEN + rng.getrandbits(52)
            yield a | (rng.getrandbits(1) << 63), b | (rng.getrandbits(1) << 63)
    for field in range(1010, 1090):
        for fraction in (0, 1, HIDDEN//2, HIDDEN-1):
            for delta in (-1, 0, 1):
                yield HIDDEN + fraction, (field * HIDDEN + delta)
                yield HIDDEN + fraction, (field * HIDDEN + delta) | SIGN
    for bit in range(52):
        yield 1 << bit, 1 << (51 - bit)
    # Exact quotients on the guard-bit boundary at every gradual-underflow shift.
    for scale in range(1, 55):
        for significant in (HIDDEN+1, HIDDEN+2, HIDDEN+3, HIDDEN+7, 2*HIDDEN-1):
            yield significant, (1023+scale)*HIDDEN


# Finite inputs for which the high remainder words match at the normal round.
LOW_COMPARE = {
    (0x3ffd55555555555b, 0x3ff0000000000003): (0x0800000000000100, 0x0800000000000180),
    (0x3ff2aaaaaaaaaaae, 0x3ff0000000000003): (0x0800000000000200, 0x0800000000000180),
}
# Inexact subnormal ties in the truncated significand need the residual word.
STICKY = {
    (0x0015555555555559, 0x4000000000000003): 0x10,
    (0x0000000000000003, 0x4017ffffffffffff): 0x01000000,
}


def edge_cases():
    for a, b in (*LOW_COMPARE, *STICKY, (3, 0x4018000000000000), (9, 0x4018000000000000),
                 (INFINITY-2, 1023*HIDDEN-1), (INFINITY-1, 1023*HIDDEN-1)):
        for sign_a, sign_b in product((0, SIGN), repeat=2):
            yield a | sign_a, b | sign_b
    # The odd divisor creates remainder immediately below and above its midpoint.
    divisor = HIDDEN + 1
    for remainder in (divisor//2, divisor//2+1):
        a = 2*divisor - remainder
        for sign_a, sign_b in product((0, SIGN), repeat=2):
            yield sign_a | (1022*HIDDEN + a), sign_b | (1022*HIDDEN + divisor)
    # Exact ties across the greatest subnormal, the least subnormal and signed zero.
    for pattern in (1, 3, 5, HIDDEN-1, 2*HIDDEN-1):
        for sign in (0, SIGN):
            yield sign | pattern, 1024*HIDDEN


def caller_cases():
    rng = Random(26290)
    for scale in range(1, 9):
        for _ in range(24):
            numerator = rng.randrange(990, 1040)*HIDDEN + rng.getrandbits(52)
            denominator = rng.randrange(990, 1040)*HIDDEN + rng.getrandbits(52)
            yield numerator + scale * HIDDEN, denominator, scale


def replay(data, rows, observed, from_caller):
    vm = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB)
    pages = [ENTRY & ~4095]
    if from_caller:
        pages.append(BEGIN & ~4095)
    for page in pages:
        vm.mem_map(page, 4096)
        vm.mem_write(page, data[page-BASE:page-BASE+4096])
        vm.mem_protect(page, 4096, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
    writable = unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE
    vm.mem_map(STACK, 4096, writable)
    if from_caller:
        vm.mem_map(FRAME, 4096, writable)
    digest = sha256()
    pcs = set()
    edges = set()
    seen_call = []
    round_checks = []
    distinguished = {}
    special_inputs = set(edge_cases())

    def trace(machine, pc, width, _):
        nonlocal last
        in_caller = from_caller and BEGIN <= pc < CONT
        assert in_caller or any(lo <= pc and pc + width <= hi for lo, hi in CODE), hex(pc)
        pcs.add(pc)
        edges.add((last, pc))
        last = pc
        if pc == 0x63ac37ea and magnitudes in LOW_COMPARE:
            residual = machine.reg_read(REG[5]) << 32 | machine.reg_read(REG[6])
            threshold = machine.reg_read(REG[3]) << 32 | machine.reg_read(REG[2])
            assert (residual, threshold) == LOW_COMPARE[magnitudes]
            round_checks.append("low comparison")
        if pc == 0x63ac3542 and magnitudes in STICKY:
            assert machine.reg_read(arm.UC_ARM_REG_LR) == STICKY[magnitudes]
            round_checks.append("gradual underflow")
        if pc == ENTRY and from_caller:
            seen_call.append(tuple(machine.reg_read(reg) for reg in REG[:4]))

    if observed:
        vm.hook_add(unicorn.UC_HOOK_CODE, trace)
    saved = [0x62000000+i for i in range(8)]
    stop = CONT if from_caller else STOP
    for a, b, scale in rows:
        last = 0
        seen_call.clear()
        round_checks.clear()
        magnitudes = (a & (SIGN - 1), b & (SIGN - 1))
        expected = divide_bits(a, b)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x30)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        vm.mem_write(STACK, STACK_FILL)
        registers = [a & MASK, a >> 32, b & MASK, b >> 32, *saved, 0]
        if from_caller:
            frame = bytearray(FILL)
            # Equal group exponents cancel in the register exponent difference.
            struct.pack_into("<QII", frame, 8, a-scale*HIDDEN, 17, 17+scale)
            struct.pack_into("<I", frame, 0x110, 31)
            vm.mem_write(FRAME, bytes(frame))
            registers[:4] = [b & MASK, b >> 32, 0, 0]
            registers[6:9] = [31, FRAME, FRAME+0x100]
        for reg, word in zip(REG, registers):
            vm.reg_write(reg, word)
        vm.emu_start((BEGIN if from_caller else ENTRY) | 1, stop, count=1400)
        out = vm.reg_read(REG[0]) | (vm.reg_read(REG[1]) << 32)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        stack = bytes(vm.mem_read(STACK, 4096))
        assert stack[:0x7f0] == STACK_FILL[:0x7f0] and stack[0x800:] == STACK_FILL[0x800:]
        preserved = saved[:]
        if from_caller:
            struct.pack_into("<QQ", frame, 0, b, a)
            assert vm.mem_read(FRAME, 4096) == frame
            preserved[:5] = [a & MASK, a >> 32, 17+scale, FRAME, FRAME+0x100]
            if observed:
                assert seen_call == [(a & MASK, a >> 32, b & MASK, b >> 32)]
        assert [vm.reg_read(reg) for reg in REG[4:12]] == preserved
        if observed and magnitudes in LOW_COMPARE:
            assert round_checks == ["low comparison"]
        if observed and magnitudes in STICKY:
            assert round_checks == ["gradual underflow"]
        assert out == expected, tuple(map(hex, (a, b, out, expected)))
        if (a, b) in special_inputs:
            distinguished[f"{a:016x}/{b:016x}"] = f"{out:016x}"
        digest.update(struct.pack("<QQQ", a, b, out))
    return {"cases": len(rows), "digest": digest.hexdigest(), "directed_results": distinguished}, sorted(pcs), sorted(edges)


def main(image, index):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    data = Path(image).read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    assert sha256(data[ENTRY-BASE:END-BASE]).hexdigest() == "6b4fac8790015d7e6e944492c01946b137215536ce6f46025f44a2b487ded4cb"
    assert sha256(data[ENTRY-BASE:ENTRY+620-BASE]).hexdigest() == "58200f805e106807926962bbbc1307fbdd3860a330145f29f7d7f64b8fa38f47"
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    native_starts = {ins.address for ins in decoder.disasm(data[ENTRY-BASE:END-BASE], ENTRY)}
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT size FROM function WHERE va=?", (ENTRY,)).fetchall() == [(620,)]
        callers = db.execute("SELECT site_va FROM call_edge WHERE callee_va=? ORDER BY site_va",
                             (ENTRY,)).fetchall()
        assert len(callers) == 23 and (CALL,) in callers
        call = list(decoder.disasm(data[CALL-BASE:CALL-BASE+4], CALL))
        assert len(call) == 1 and (call[0].mnemonic, call[0].op_str) == ("bl", f"#{ENTRY:#x}")
    results = {}
    for name, rows in (("direct", [(a,b,0) for a,b in dict.fromkeys((*cases(), *edge_cases()))]),
                       ("caller", list(caller_cases()))):
        observed, pcs, edges = replay(data, rows, True, name == "caller")
        control, _, _ = replay(data, rows, False, name == "caller")
        assert observed == control
        if name == "direct":
            assert len(native_starts) == 141
            assert native_starts - set(pcs) == {
                0x63ac37ee, 0x63ac3820, 0x63ac3824, 0x63ac384e, 0x63ac3850, 0x63ac3852,
            }
        results[name] = {**observed, "pcs": list(map(hex, pcs)),
                         "edges": [[hex(a), hex(b)] for a,b in edges]}
    print(json.dumps({"image": IMAGE_SHA256, "index": logical, "unicorn": unicorn.__version__,
                      "results": results}, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```

## optical_division.py

```python
"""Check live stock quotients and their consumers within the E2512 color replay."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys
from unittest.mock import patch

import color_power as color
from index_identity import IMAGE_SHA256, verify_index
from quotient import divide_bits

DIV = 0x63ac36b8
RECIP, REDUCE = 0x635d6a72, 0x635d6f24
# The power routine passes the first quotient to multiply as operand two and
# the second quotient to subtract as operand one. Each site is an original BL.
CONSUMERS = {0x635d6a82: (RECIP, 2), 0x635d6f48: (REDUCE, 0)}
LANES = (0, 1, 4096, 4792, 4793, 8192, 65536, 131071, 131072, 163840)
BYPASS = {0, 4096, 8192}
REGISTER = color.CALLER_SAVED


def pair(vm, offset):
    return vm.reg_read(REGISTER[offset]) | (vm.reg_read(REGISTER[offset + 1]) << 32)


def observe_case(data, word, x, y):
    lanes = (x, y)
    lane = -1
    pending = None
    returned = None
    consumed = []

    def observe(vm, pc, width, _):
        nonlocal lane, pending, returned
        if pc == color.POWER:
            assert pending is None and returned is None
            lane += 1
            assert lane < 2
        elif pc == DIV:
            assert lane in (0, 1) and pending is None and returned is None
            site = (vm.reg_read(color.a.UC_ARM_REG_LR) & ~1) - 4
            assert site in (RECIP, REDUCE), hex(site)
            pending = (lane, site, pair(vm, 0), pair(vm, 2))
        elif pc in (RECIP + 4, REDUCE + 4):
            assert pending is not None and pending[1] + 4 == pc
            out = pair(vm, 0)
            assert out == divide_bits(*pending[2:])
            returned = (*pending, out)
            pending = None
        else:
            assert pc in CONSUMERS and returned is not None
            source, offset = CONSUMERS[pc]
            assert returned[1] == source and returned[-1] == pair(vm, offset)
            consumed.append(returned)
            returned = None

    start_vm = color.u.Uc.emu_start

    def observed_start(vm, *args, **kwargs):
        for pc in (color.POWER, DIV, RECIP + 4, REDUCE + 4, *CONSUMERS):
            vm.hook_add(color.u.UC_HOOK_CODE, observe, begin=pc, end=pc)
        return start_vm(vm, *args, **kwargs)

    # E2512 owns VM construction and selects Cortex-A9 before installing hooks.
    # Add read-only numerical observers immediately before its observed run.
    with patch.object(color.u.Uc, "emu_start", observed_start):
        result = color.replay(data, word, x, y, color.CALL, True)
    assert color.replay(data, word, x, y, color.CALL, False) == result
    assert lane == 1 and pending is None and returned is None
    assert [(i, s) for i, s, _, _, _ in consumed] == [
        (i, site) for i, value in enumerate(lanes) if value not in BYPASS
        for site in (RECIP, REDUCE)]
    for _, site, a, b, q in consumed:
        if site == RECIP:
            assert (a, b, q) == (0x3ff0000000000000, 0x4000000000000000,
                                 0x3fe0000000000000)
    return result, consumed


def main(image, index):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    data = Path(image).read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for site, target in ((color.CALL, color.WRAPPER), (0x63d90372, color.CONVERTER),
                             (0x635da234, color.POWER), (0x635da276, color.POWER),
                             (RECIP, DIV), (REDUCE, DIV), (0x635d6a82, 0x63ac3464),
                             (0x635d6f48, 0x63ac30fc)):
            assert db.execute("select callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall() == [(target, "bl")]
    digest = sha256()
    per_site = Counter()
    lane_calls = Counter()
    observed = 0
    bypassed = 0
    witnesses = {}
    for low, x, y in product((4096, 32768, 65535), LANES, LANES):
        word = 0xa9770000 | low
        result, calls = observe_case(data, word, x, y)
        observed += 1
        bypassed += int(x in BYPASS) + int(y in BYPASS)
        digest.update(struct.pack("<5I", word, x, y, result, len(calls)))
        for lane, site, a, b, q in calls:
            per_site[site] += 1
            lane_calls[(x, y)[lane]] += 1
            digest.update(struct.pack("<IIQQQ", lane, site, a, b, q))
            if low == 4096 and lane == 0 and site == REDUCE and x == y and x in (4792, 4793):
                witnesses[str(x)] = [hex(v) for v in (a, b, q, result)]
    assert observed == 300 and bypassed == 180
    assert per_site == {RECIP: 420, REDUCE: 420}
    assert lane_calls == {value: 120 for value in LANES if value not in BYPASS}
    assert witnesses == {
        "4792": ["0x3fb63390ada9bf2e", "0xc0026962b08b6eac", "0xbfa34b19a08b8777", "0x10001"],
        "4793": ["0x3fb630256ffeadee", "0xc002693216261246", "0xbfa34853eea46aa6", "0x20002"],
    }
    print(json.dumps({"image": IMAGE_SHA256, "index": logical, "unicorn": color.u.__version__,
                      "cases_per_profile": observed, "bypassed_lanes": bypassed,
                      "checked_quotients": sum(per_site.values()),
                      "by_site": {hex(s): per_site[s] for s in (RECIP, REDUCE)},
                      "case_sha256": digest.hexdigest(), "rounding_witnesses": witnesses},
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```

## quotient.py

```python
"""Returned binary64 encodings from exact signed-magnitude integer ratios."""
HIDDEN = 1 << 52
SIGN = 1 << 63
INFINITY = 2047 * HIDDEN
QUIET = HIDDEN // 2
FRACTION = HIDDEN - 1


def decode_finite(magnitude):
    exponent, fraction = divmod(magnitude, HIDDEN)
    if exponent == 0:
        return fraction, -1074
    return HIDDEN + fraction, exponent - 1075


def divide_bits(a, b):
    """Integer oracle; return the expected encoding, with the stock special selection."""
    first, second = a & (SIGN - 1), b & (SIGN - 1)
    sign = (a ^ b) & SIGN
    if first >= INFINITY and second >= INFINITY:
        return a | QUIET
    if first > INFINITY:
        return a | QUIET
    if second > INFINITY:
        return b | QUIET
    if first == INFINITY:
        return sign | INFINITY
    if second == INFINITY:
        return sign
    if second == 0:
        return (a | INFINITY | QUIET) if first == 0 else sign | INFINITY
    if first == 0:
        return sign

    numerator, numerator_power = decode_finite(first)
    denominator, denominator_power = decode_finite(second)
    difference = numerator_power - denominator_power
    top_bit = numerator.bit_length() - denominator.bit_length()
    if (numerator << max(0, -top_bit)) < (denominator << max(0, top_bit)):
        top_bit -= 1
    exponent = top_bit + difference
    if exponent > 1023:
        return sign | INFINITY
    unit = max(-1074, exponent - 52)
    shift = difference - unit
    units, remainder = divmod(numerator << max(0, shift), denominator << max(0, -shift))
    divisor = denominator << max(0, -shift)
    if remainder * 2 > divisor or (remainder * 2 == divisor and units & 1):
        units += 1
    if exponent < -1022:
        return sign | units
    if units == 2 * HIDDEN:
        units //= 2
        exponent += 1
    if exponent > 1023:
        return sign | INFINITY
    return sign | ((exponent + 1023) * HIDDEN + units - HIDDEN)
```
