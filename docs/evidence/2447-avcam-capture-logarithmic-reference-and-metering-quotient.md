# E2447 — Stock capture logarithmic reference and EC metering quotient

The stock ILCE-6400 v2.00 image exercises two separate exact S9R keys for
local exposure arithmetic. The image is 16,674,456 bytes at 0x635c6000.

| Exact entry | Indexed bytes | Replayed returns per extract | Accounting |
| --- | ---: | ---: | --- |
| 0x63b4d49c | 148 | 550 direct and 12 through the original caller | UNMAPPED → SPEC_READY |
| 0x63b4cf3c | 172 | 1,024 direct | Retain E2129 DECOMPILED with the original producer of the rounding flag and diagnostic branch unresolved |

## Capture logarithmic reference

The original 0x63b4d49c returns zero for input zero. For positive
unsigned input x, let p = floor(log2(x)). Shift x left by 31−p,
take bits 30:21 of the resulting word, add one and divide by two
with truncation to obtain index i. The native Q16 logarithm L(x)
is p × 65,536 plus the selected unsigned halfword from the stock
512-entry table at 0x63e6a074. If i is 512 it uses (p+1) × 65,536.
The converter takes the low 24 bits of L(x)−L(1,000,000),
shifts right by eight, subtracts from 4096 and returns the
low halfword. This explicitly preserves the two's complement wrap
when the input falls below the fixed reference and the low-word
output for larger probes.

The original capture owner 0x63b82fac references the packaged
EC_CaptureRaw_DSLRGP.cpp string. Its verified window at
0x63b83c44 loads 1,000,000, divides by the positive halfword
already in r1 using original signed division, and calls the
converter at 0x63b83c4a. The replay starts after the original
zero check and ends at 0x63b83c4e, ahead of the unsigned halfword
comparison. The original halfword restricts the positive divisor to 1–65,535 and the resulting quotient to 15–1,000,000. The 12 caller fixtures sample that domain. The separate direct fixtures exercise every stock
table cell, the rollover index 512, zero, both sides of the
fixed reference and neighbors of powers of two. This establishes
the local Q16 transform and its original positive-input use.
Physical meaning of the divisor and downstream decisions remain
outside the measured scope.

The actual converter ends at 0x63b4d4bc, exclusive. The index
interval also includes a literal and separately entered code.
Nine exact BL sites establish the entry. The 32-byte executed
converter and 148-byte indexed identity have hashes
01cc8ac658deeb7d827b590b496c855c0fae9493d7fa398651bb97c00296b670 and
b9e5ed272b291ed81d3c021a75a5775263a61669956d1c16427bc786bdd32b2c.
E2123 and E2125 give the identity-matched logarithmic table and
finite optical-coefficient contexts. Their reference to
0x63b4d49c is the exclusive end of a literal range. E7020
lists it as a callee of two other keys. No exact or body-hash
grade for this converter is found at either pinned endpoint.

## EC ratio with diagnostic reporting disabled

The E2129 EC SRP owner 0x63bbd08c uses the original direct BL at
0x63bbd382. Its arguments identify the numerator as a halfword
scaled by 256, the divisor as a halfword, r3 as selector 2 and
the three incoming stack words as 0, 256 and 0. For a nonzero
divisor, the newly verified original rounded branch adds floor(d/2)
to the numerator modulo 2³² and uses native widened division
with both input high words zero. The truncating branch divides
the unmodified unsigned word. On a zero divisor with the report
flag clear, the original uses the supplied nonzero fallback or the
numerator. Selectors zero and one cap the result to 255 and
65535 via a stock ROM row. Selectors greater than one leave
the numerical result alone.

Fixtures distinguish ties, rounding below and above the half
threshold, modulo wrap, both caps, uncapped returns and two zero
divisor fallbacks. The exact numerical function ends at
0x63b4cf9c, exclusive. The known stock caller selects truncation.
The replay grades no independent path through the original
report sequence and does not infer a live producer of the
rounded flag. E2155 already restored this key's E2129 credit
in an ancestor of both pins.

## Reproduction and scope

Save the Python fence as `capture_log.py` under `PACKET`. From the repository root, use Python with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to the two ILCE-6400 v2.00 extractions.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/capture_log.py" "$IMAGE_A" "$INDEX" > "$PACKET/capture-a.json"
PYTHONPATH=. python -B "$PACKET/capture_log.py" "$IMAGE_B" "$INDEX" > "$PACKET/capture-b.json"
cmp "$PACKET/capture-a.json" "$PACKET/capture-b.json"
```

The two extracts have SHA-256
90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
The corrected 58,144-row index has SHA-256
14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd.
The matching receipt SHA-256 is
a16d5c44198cd426d6872fc0ab64338fe13da16626a56d462717b2249e9c9126.
Ownership checks on `d39fa953` and `2ed05404` found no prior conversion grade. The E7042 SPEC_READY threshold helper at `0x63db8372` has a distinct entry.

The verifier uses original read-only image pages, a private stack and
no stubs. It checks allowed program ranges, helper arguments,
ordered non-stack reads, no non-stack writes, return or caller
continuation PC, the restored stack pointer and preserved registers.
An initial rounded-ratio attempt stopped at the original nested
divider 0x63ac4510. A second attempt reached the 350-instruction
cap. The final replay includes the original nested numerical helper
and caps execution at 500 instructions. The longest verified ratio
path was 386 instructions. Both extracts have identical bytes,
so the replay demonstrates repeatability on one release.

## capture_log.py

```python
"""Replay stock local photographic ratio and logarithmic reference conversion."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from tools.research.avcam_leaf_specs import Index

import capstone as cs
import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635C6000
IMAGE = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
RATIO, LOG_CODE = 0x63B4CF3C, 0x63B4D49C
ULOG, UDIV, SDIV, WDIV = 0x63B4D460, 0x635D9B28, 0x635D9DA0, 0x63AC4100
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
STACK, STOP = 0x22000000, 0x23000000
SP = STACK + 0x800
MASK = (1 << 32) - 1
OLD = tuple(0x51510000 + i for i in range(4, 12))
THUMB = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
CODE = {
    "gain": ((LOG_CODE, 0x63B4D4BC), (ULOG, 0x63B4D492)),
    "ratio": ((RATIO, 0x63B4CF9C), (UDIV, 0x635D9DA0), (WDIV, 0x63AC4192), (0x63AC4510, 0x63AC4690)),
}
MAPPED_DATA = {
    "gain": ((0x63B4D494, 0x63B4D49C), (0x63B4D4BC, 0x63B4D4C0),
             (0x63E6A074, 0x63E6A474)),
    "ratio": ((0x63B4CF9C, 0x63B4CFA0), (0x63E3C148, 0x63E3C150)),
}


def log_parts(word):
    power = word.bit_length() - 1
    normalized = word << (31 - power)
    cell = ((normalized >> 21 & 1023) + 1) // 2
    return power, cell


def ulog(table, word):
    power, cell = log_parts(word)
    return ((power + 1) << 16) if cell == 512 else (power << 16) + table[cell]


def log_reads(word):
    _, cell = log_parts(word)
    reads = [(0x63B4D494, 4)]
    if cell != 512:
        reads += [(0x63B4D498, 4), (0x63E6A074 + cell * 2, 2)]
    return reads


def converter_reads(word):
    return log_reads(word) + [(0x63B4D4BC, 4)] + log_reads(1_000_000) if word else []


def log_code(table, word):
    if not word:
        return 0
    delta = (ulog(table, word) - ulog(table, 1_000_000)) & 0xFFFFFF
    return (4096 - (delta >> 8)) & 0xFFFF


def ratio(numerator, divisor, cap, rounded, fallback):
    if divisor:
        bias = divisor // 2 if rounded else 0
        result = ((numerator + bias) & MASK) // divisor
    else:
        result = fallback or numerator
    return min(result, (255, 65535)[cap]) if cap < 2 else result


def execute(raw, label, start, args, expected, helper_args, expected_reads, incoming=(), window=None):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    ranges = CODE[label]
    stock_data = MAPPED_DATA[label]
    end = STOP
    if window:
        ranges += ((start, 0x63B83C4E), (SDIV, 0x635DA022))
        stock_data += ((0x63B83ED8, 0x63B83EDC),)
        end = 0x63B83C4E
    pages = {page for lo, hi in ranges + stock_data
             for page in range(lo & ~4095, (hi - 1 & ~4095) + 4096, 4096)}
    for page in pages:
        vm.mem_map(page, 4096)
        vm.mem_write(page, raw[page - BASE:page - BASE + 4096])
        vm.mem_protect(page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    vm.mem_map(STACK, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    stack = bytearray(b"\x96" * 4096)
    for i, value in enumerate(incoming):
        pack_into("<I", stack, 0x800 + i * 4, value)
    vm.mem_write(STACK, bytes(stack))
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
    for reg, value in zip(REG[4:12], OLD):
        vm.reg_write(reg, value)
    for reg, value in zip(REG, args):
        vm.reg_write(reg, value)
    arity = {ULOG: 1, WDIV: 4, UDIV: 2, SDIV: 2, LOG_CODE: 1, RATIO: 4}
    trace, observed_args, reads = [], [], []

    def step(v, pc, width, _):
        assert any(lo <= pc and pc + width <= hi for lo, hi in ranges), hex(pc)
        trace.append(pc)
        if pc in arity and pc != start and not (pc == UDIV and v.reg_read(arm.UC_ARM_REG_LR) != 0x63B4CF6B):
            observed_args.append((pc, tuple(v.reg_read(r) for r in REG[:arity[pc]])))

    def read(v, access, addr, width, value, _):
        if STACK <= addr and addr + width <= STACK + 4096:
            return
        assert any(lo <= addr and addr + width <= hi for lo, hi in stock_data), (
            hex(v.reg_read(arm.UC_ARM_REG_PC)), hex(addr), width)
        reads.append((addr, width))

    def write(v, access, addr, width, value, _):
        assert SP - 256 <= addr and addr + width <= SP, (hex(addr), width)

    vm.hook_add(uc.UC_HOOK_CODE, step)
    vm.hook_add(uc.UC_HOOK_MEM_READ, read)
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(start | 1, end, count=500)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == end, (args, incoming, hex(vm.reg_read(arm.UC_ARM_REG_PC)), len(trace))
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert tuple(vm.reg_read(r) for r in REG[4:12]) == OLD
    assert vm.reg_read(REG[0]) == expected, (label, args, incoming, hex(expected), hex(vm.reg_read(REG[0])))
    assert observed_args == helper_args, (observed_args, helper_args)
    assert reads == expected_reads, (reads, expected_reads)
    assert vm.mem_read(STACK, 0x700) == stack[:0x700]
    assert vm.mem_read(SP, 0x800) == stack[0x800:]
    return trace, observed_args, reads


def direct_sites(raw, db, callee, expected):
    calls = db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? ORDER BY site_va",
                       (callee,)).fetchall()
    assert calls == expected
    for site, caller in calls:
        one, = THUMB.disasm(raw[site - BASE:site - BASE + 4], site)
        assert one.mnemonic == "bl" and int(one.op_str[1:], 0) == callee
        size, = db.execute("SELECT size FROM function WHERE va=?", (caller,)).fetchone()
        assert caller <= site and site + 4 <= caller + size


def main(image, index):
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    assert uc.__version__ == "2.1.4" and cs.__version__ == "5.0.7"
    raw = Path(image).read_bytes()
    assert len(raw) == 16_674_456 and sha256(raw).hexdigest() == IMAGE
    index = Path(index).resolve()
    assert sha256(index.read_bytes()).hexdigest() == INDEX
    fixed_index = Index(index)
    assert all(fixed_index.shard(key) == "9R" for key in (LOG_CODE, RATIO))
    with sqlite3.connect(index.as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT count(*) FROM function").fetchone() == (58_144,)
        for key, size in ((RATIO, 172), (LOG_CODE, 148)):
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (key,)).fetchone() == (
                size, "code", "prologue")
        for owner, address, text in (
            (0x63B82FAC, 0x63F79C03, "EC_CaptureRaw_DSLRGP.cpp"),
            (0x63BBD08C, 0x63F7A737, "EC: SRP InfoRam : NULL"),
        ):
            assert db.execute(
                "SELECT text FROM string JOIN string_ref ON va=string_va "
                "WHERE function_va=? AND string_va=?", (owner, address)
            ).fetchone() == (text,)
            assert raw[address - BASE:address - BASE + len(text) + 1] == text.encode() + b"\0"
        direct_sites(raw, db, RATIO, [(0x63BBD382, 0x63BBD08C)])
        direct_sites(raw, db, LOG_CODE, [(0x63B83C4A, 0x63B82FAC), (0x63B84A9E, 0x63B848E8),
                     (0x63B84D4C, 0x63B848E8), (0x63B91A4E, 0x63B914E4), (0x63B91A78, 0x63B914E4),
                     (0x63B92F10, 0x63B914E4), (0x63B951CC, 0x63B914E4), (0x63BB0962, 0x63BB056C),
                     (0x63BB119C, 0x63BB0F24)])
    assert unpack_from("<I", raw, 0x63B4D4BC - BASE) == (1_000_000,)
    assert unpack_from("<2I", raw, 0x63E3C148 - BASE) == (255, 65535)
    table = unpack_from("<512H", raw, 0x63E6A074 - BASE)
    gain_cases = sorted({0, 1, *(1_000_000 // d for d in (1, 2, 3, 5, 16, 24, 32, 63, 128, 255, 1024, 65535)),
                         *(262144 + 512 * cell for cell in range(512)),
                         *(p + d for p in (128, 256, 4096, 65536, 2097152, 16777216) for d in (-1, 0, 1)),
                         999_999, 1_000_001, 2_000_000, 0x7FFFFFFF, 0x80000000, MASK})
    assert unpack_from("<I", raw, 0x63B83ED8 - BASE) == (1_000_000,)
    gains = []
    for word in gain_cases:
        model = log_code(table, word)
        operands = [(ULOG, (word,)), (ULOG, (1_000_000,))] if word else []
        gains.append((word, model, execute(raw, "gain", LOG_CODE, (word,), model, operands, converter_reads(word))))
    caller_cases = []
    for divisor in (1, 2, 3, 5, 16, 24, 32, 63, 128, 255, 1024, 65535):
        word = 1_000_000 // divisor
        model = log_code(table, word)
        operands = [(SDIV, (1_000_000, divisor)), (LOG_CODE, (word,)),
                    (ULOG, (word,)), (ULOG, (1_000_000,))]
        reads = [(0x63B83ED8, 4)] + converter_reads(word)
        caller_cases.append((divisor, model, execute(
            raw, "gain", 0x63B83C44, (0, divisor), model, operands, reads, window=True)))
    ratios = []
    for n, d, cap, rounded, fb in product((0, 1, 127, 256, 4096, 77184, 0xFFFF00, MASK),
                                         (0, 1, 2, 3, 5, 256, 4095, 65535),
                                         (0, 1, 2, 0xFF), (0, 1), (0, 256)):
        oracle = ratio(n, d, cap, rounded, fb)
        operands = []
        if d and rounded:
            operands.append((WDIV, ((n + d // 2) & MASK, 0, d, 0)))
        if d and not rounded:
            operands.append((UDIV, (n, d)))
        reads = [(0x63B4CF9C, 4), (0x63E3C148 + cap * 4, 4)] if cap < 2 else []
        trace = execute(raw, "ratio", RATIO, (n, d, 0, cap), oracle, operands, reads, (rounded, fb, 0))
        ratios.append(((n, d, cap, rounded, fb), oracle, trace))
    print(json.dumps({
        "image_sha256": IMAGE, "index_sha256": INDEX,
        "log_code_returns": len(gains), "ratio_returns": len(ratios),
        "original_log_caller_paths": len(caller_cases),
        "caller_trace_sha256": sha256(json.dumps(caller_cases, separators=(",", ":")).encode()).hexdigest(),
        "log_trace_sha256": sha256(json.dumps(gains, separators=(",", ":")).encode()).hexdigest(),
        "ratio_trace_sha256": sha256(json.dumps(ratios, separators=(",", ":")).encode()).hexdigest(),
        "instruction_counts": {group: sorted(Counter(len(case[2][0]) for case in cases).items())
                               for group, cases in (("log_code", gains), ("log_caller", caller_cases), ("ratio", ratios))},
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
