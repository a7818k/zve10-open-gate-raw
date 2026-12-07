# E2386 — Photographic calibration line and region selection

The original photographic color owner at `0x63ae2b24` calls the region selector at `0x63d9158a`, including at `0x63ae2bee`. E2287 identifies the same owner. The selector's original calls at `0x63d91590` and `0x63d915a6` enter the shared predicate through the pre-prologue at `0x63ae28e0`. The predicate calls the line builder from `0x63ae2960` and `0x63ae299c`. The three exact keys belong to S9R in the corrected 58,144-function index.

| Index key | Native entry | Indexed bytes | Returns per extraction | Local instructions | Conditional edges | Transition |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `0x63d91538` | `0x63d91538` | 82 | 768 | 27/27 | 2/2 | `UNMAPPED -> SPEC_READY` |
| `0x63ae28e4` | `0x63ae28e0` | 280 | 7,184 | 91/91 | 10/10 | `DECOMPILED -> SPEC_READY` |
| `0x63d9158a` | `0x63d9158a` | 50 | 898 | 23/23 | 4/4 | `DECOMPILED -> SPEC_READY` |

## Native arithmetic

The line builder takes two unsigned packed points in r0 and r1. Each word contains the low-halfword x and the high-halfword y. Denote these points by `(a,b)` and `(c,d)`. Let `span = b - d` and `bias = trunc(span / 2)` with truncation toward zero. If the span is zero, the function stores signed halfwords 1 and 0 as slope and intercept at r2 and r3 and preserves the first packed point in r0. For nonzero span, define `s32` as wrap to 32 bits followed by signed interpretation. The original signed divider receives the following numerators.

- Slope numerator `s32(256 * (a - c) + bias)`
- Intercept numerator `s32(b * c - d * a + bias)`

Both numerators are divided by `span` with truncation toward zero. The two signed results are stored as low halfwords in order. The full intercept quotient is returned in r0. The standalone tests check the two native division operands, output halfwords, ordered stores, and full r0. Both positive and negative mathematical overflow witnesses use the full u16 endpoint 65,535. Input `(0,65535,65535,0)` has an unwrapped biased intercept numerator of 4,294,868,992. The stock divider sees the signed word −98,304 and returns −1. The mirrored input `(65535,0,0,65535)` sends the signed word 98,304 and divisor −65,535, also returning −1. Both witnesses appear in the receipt.

The original predicate resolves `0x645a3cb4 -> 0x643349b8` through two original PC-relative literals. The verifier supplies a private table at that stock array address. For preset index 0–7, the table exposes unsigned y-min, y-max, x-max, and x-min at halfword indices `0x10+i`, `0x18+i`, `0x20+i`, and `0x28+i`. Two groups of four table halfwords supply the endpoints for the line builder. The predicate requires the unsigned point to lie in the half-open rectangle `xmin <= x < xmax`, `ymin <= y < ymax`. For each line it evaluates the signed slope and intercept as `u16(s32(slope*y + 256*intercept) >> 8)`. The first boundary must be strictly greater than x and the second strictly less than x. All other points return zero.

The region selector checks preset 7 first and uses result 7 if admitted or 10 otherwise. It then checks presets 0 through 6 in ascending order. Each admitted preset replaces the prior result, so the highest admitted index in that group wins. The verifier checks the native predicate arguments and invocation order. The profiles cover all 256 admission masks, matching and rejected rectangle edges, positive and negative line spans, equal-span fallback and full-width coefficient words.

## Packaged calibration bank

Both stock extracts contain 224 zero bytes at `0x643349b8`, including all twelve halfwords for each of the eight presets. With those bytes the original predicate rejected every preset and the original selector returned 10 for all 25 tested points. The points span both unsigned endpoints and the halfword sign boundary on each axis. The half-open rectangle is empty for every zero row. This observation applies to the bytes stored in the updater. The bank contents when a physical camera runs the selector remain unverified.

## Verification and scope

The emulator maps stock instruction pages, the admitted read-only table and pointer slot, and a bounded private stack. The hook admits only the declared native code spans, including the original signed divider. Every call checks the original return sentinel, restored SP, preserved r4–r11 and expected r0. Predicate and selector profiles must leave the coefficient table unchanged. The line builder controls only the two explicit aligned output halfwords. No modeled service, substituted call or synthetic callee return participates.

The oracle describes local photographic numerical processing on stock ILCE-6400 v2.00. The region contract admits prespecified table indices 0–7 and valid table storage. The verifier uses synthetic coefficients to separate arithmetic routes. The meaning and provenance of the actual camera's coefficient presets and physical color response remain outside this evidence.

## Attribution and overlap

Upstream main `4c855a4330ab3b86da7a35988d92831e57c91373` and all 13 then-open PR heads were checked for exact index keys, native entries, and Thumb aliases. The predicate and selector are the existing partial linked replay rows in `linked-decompiled-functions-3.jsonl` and `linked-decompiled-functions-4.jsonl`. None of the open heads has an upgrade for these rows. The line is mentioned as their callee or as the adjacent signed rounding routine's exclusive end in prior records. It has no directly graded ledger row. The prior line grade is inferred from address-level evidence and aggregate accounting. The three keys are distinct from E2383 and E2385. The open changes examined were #836 through #847 and #849.

## Reproduction

Run from the repository root with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Both independently extracted stock images are 16,674,456 bytes at ORIL base `0x635c6000` and match SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index SHA-256 is `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. Save the Python block as `$VERIFIER`.

```sh
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_A" "$INDEX" > "$RECEIPT_A"
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_B" "$INDEX" > "$RECEIPT_B"
cmp "$RECEIPT_A" "$RECEIPT_B"
```

The receipts are byte-identical. SHA-256 is `c9fef1f63456d710bfc4d9b34ff429aa55137e04cb644e8e801680dfded7e17a`. The verifier SHA-256 is `aec9195015c15c2d16b227f61ad08c1e5e6c0cf0f6cb88236e579b2b34154060`.

```python
"""Compare stock calibration-region predicates and selection against one oracle."""
from hashlib import sha256
from itertools import chain, product
import json
from pathlib import Path
from random import Random
from struct import pack, unpack_from
import sys

import capstone as cs
import unicorn as uc
from unicorn import arm_const as arm

from tools.research.avcam_leaf_specs import Index

BASE = 0x635c6000
STOCK = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DB_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
PRED, PRED_KEY, PRED_END = 0x63ae28e0, 0x63ae28e4, 0x63ae29f4
LINE = 0x63d91538
SELECT, SELECT_END = 0x63d9158a, 0x63d915bc
SLOT, BANK = 0x645a3cb4, 0x643349b8
STACK, END = 0x22000000, 0x22001000
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODES = ((PRED, PRED_END), (SELECT, SELECT_END), (LINE, SELECT), (0x635d9da0, 0x635da022))
OFFSETS = (0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58, 0x60, 0x68)


def trunc(numerator, denominator):
    value = abs(numerator) // abs(denominator)
    return -value if (numerator < 0) != (denominator < 0) else value


def s16(value):
    return (value + 32768) % 65536 - 32768


def s32(value):
    return (value + 0x80000000) % 0x100000000 - 0x80000000


def line_params(line):
    a, b, c, d = line
    span = b - d
    if span == 0:
        return 1, 0, a | b << 16
    bias = trunc(span, 2)
    slope = trunc(s32(256 * (a - c) + bias), span)
    intercept = trunc(s32(b * c - d * a + bias), span)
    return s16(slope), s16(intercept), intercept & 0xffffffff


def bound(line, y):
    slope, intercept, _ = line_params(line)
    return (s32(slope * y + 256 * intercept) >> 8) & 65535


def admit(row, x, y):
    ymin, ymax, xmax, xmin, *lines = row
    return int(xmin <= x < xmax and ymin <= y < ymax and
               bound(lines[:4], y) > x > bound(lines[4:], y))


def choose(rows, x, y):
    for i in range(6, -1, -1):
        if admit(rows[i], x, y):
            return i
    return 7 if admit(rows[7], x, y) else 10


def corpus():
    open_row = (10, 100, 100, 10, 80, 30, 80, 10, 20, 30, 20, 10)
    shut_row = (10, 100, 10, 10, 80, 30, 80, 10, 20, 30, 20, 10)
    for mask in range(256):
        yield tuple(open_row if mask & 1 << i else shut_row for i in range(8)), 40, 50
    reversed_line = (*open_row[:4], 20, 10, 80, 30, 10, 10, 30, 30)
    same_y = (*open_row[:4], 10, 30, 20, 30, 5, 30, 6, 30)
    for row, x, y in product((open_row, reversed_line, same_y),
                             (0, 9, 10, 19, 20, 21, 79, 80, 99, 100, 65535),
                             (0, 9, 10, 11, 29, 30, 99, 100, 65535)):
        yield (row,) * 8, x, y
    random = Random(2386)
    for _ in range(160):
        rows = tuple((0, 180, 180, 0, *[random.randrange(0, 180) for _ in range(8)]) for _ in range(8))
        yield rows, random.randrange(181), random.randrange(181)
    for _ in range(160):
        rows = tuple((0, 65535, 65535, 0, *[random.randrange(65536) for _ in range(8)])
                     for _ in range(8))
        yield rows, random.randrange(65536), random.randrange(65536)


def packaged_points(image):
    raw = image[BANK - BASE:BANK - BASE + 0xe0]
    assert raw == bytes(224)
    rows = tuple(tuple(unpack_from("<H", raw, 2 * (offset + preset))[0]
                       for offset in OFFSETS) for preset in range(8))
    assert make_bank(rows) == raw
    for x, y in product((0, 1, 32767, 32768, 65535), repeat=2):
        assert choose(rows, x, y) == 10
        yield rows, x, y


def make_bank(rows):
    bank = bytearray(0xe0)
    for col, offset in enumerate(OFFSETS):
        for preset, row in enumerate(rows):
            where = 2 * (offset + preset)
            bank[where:where+2] = pack("<H", row[col])
    return bank


def replay(image):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    code_pages = {page for begin, end in CODES for page in
                  range(begin & ~0xfff, ((end-1) & ~0xfff) + 0x1000, 0x1000)}
    for page in code_pages:
        vm.mem_map(page, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+0x1000])
    for page in (BANK & ~0xfff, SLOT & ~0xfff):
        vm.mem_map(page, 0x1000, uc.UC_PROT_READ)
    vm.mem_map(STACK, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    vm.mem_write(SLOT, pack("<I", BANK))

    visited = {entry: set() for entry in (PRED, SELECT, LINE)}
    traversed = {entry: set() for entry in visited}
    results = {entry: [] for entry in visited}
    outputs = (STACK + 0x20, STACK + 0x24)
    stores, divides = [], []

    def code(vm, pc, size, _data):
        assert any(begin <= pc < pc + size <= end for begin, end in CODES), hex(pc)
        if start == LINE and pc == 0x635d9da0:
            divides.append(tuple(vm.reg_read(reg) for reg in REG[:2]))
        if pc == PRED:
            entries.append(tuple(vm.reg_read(reg) for reg in REG[:2]))
        if start <= pc < stop:
            trace.append(pc)

    def write(_vm, _access, address, size, value, _data):
        if start == LINE and address in outputs:
            assert size == 2
            stores.append((address, value & 65535))
        else:
            assert SP - 160 <= address < address + size <= SP, hex(address)

    vm.hook_add(uc.UC_HOOK_CODE, code)
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, write)

    for rows, x, y in chain(corpus(), packaged_points(image)):
        table = make_bank(rows)
        vm.mem_write(BANK, bytes(table))
        point = x | y << 16
        cases = [(PRED, PRED_END, i, admit(rows[i], x, y)) for i in range(8)]
        cases.append((SELECT, SELECT_END, 0, choose(rows, x, y)))
        for start, stop, preset, expected in cases:
            trace, entries = [], []
            vm.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
            vm.reg_write(arm.UC_ARM_REG_SP, SP)
            vm.reg_write(arm.UC_ARM_REG_LR, END | 1)
            for i, reg in enumerate(REG):
                vm.reg_write(reg, (point, preset)[i] if i < 2 else 0x55aa0000 | i)
            vm.emu_start(start | 1, END, count=12000)
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
            assert all(vm.reg_read(REG[i]) == 0x55aa0000 | i for i in range(4, 12))
            assert vm.reg_read(REG[0]) == expected, (hex(start), preset, x, y, rows[preset], expected)
            expected_entries = [preset] if start == PRED else [7, 0, 1, 2, 3, 4, 5, 6]
            assert entries == [(point, i) for i in expected_entries]
            assert vm.mem_read(BANK, len(table)) == table
            visited[start].update(trace)
            traversed[start].update(zip(trace, trace[1:]))
            results[start].append([point, preset, expected, len(trace)])
    start, stop = LINE, SELECT
    rng = Random(0x2386)
    vectors = list(product((0, 1, 80, 179), (0, 1, 80, 179), repeat=2))
    vectors.extend(product((0, 1, 32768, 65535), repeat=4))
    vectors.extend(tuple(rng.randrange(65536) for _ in range(4)) for _ in range(256))
    for a, b, c, d in vectors:
        slope, intercept, expected = line_params((a, b, c, d))
        trace, entries, stores, divides = [], [], [], []
        vm.mem_write(outputs[0], b"\x9a" * 8)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END | 1)
        for i, reg in enumerate(REG):
            inputs = (a | b << 16, c | d << 16, *outputs)
            vm.reg_write(reg, inputs[i] if i < len(inputs) else 0x55aa0000 | i)
        vm.emu_start(LINE | 1, END, count=12000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert all(vm.reg_read(REG[i]) == 0x55aa0000 | i for i in range(4, 12))
        assert vm.reg_read(REG[0]) == expected
        assert not entries
        span = b - d
        bias = trunc(span, 2)
        numerator_slope = (256 * (a-c) + bias) & 0xffffffff
        numerator_intercept = (b*c - d*a + bias) & 0xffffffff
        assert divides == ([(numerator_slope, span & 0xffffffff),
                            (numerator_intercept, span & 0xffffffff)] if span else [])
        assert stores == [(outputs[0], slope & 65535), (outputs[1], intercept & 65535)], (a, b, c, d, stores, slope, intercept)
        assert vm.mem_read(outputs[0], 8) == pack("<h2sh2s", slope, b"\x9a"*2, intercept, b"\x9a"*2)
        visited[LINE].update(trace)
        traversed[LINE].update(zip(trace, trace[1:]))
        results[LINE].append([a, b, c, d, slope, intercept, expected, len(trace), divides])
    return results, visited, traversed


def main():
    source, db = map(Path, sys.argv[1:])
    image = source.read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == STOCK
    assert sha256(db.read_bytes()).hexdigest() == DB_SHA
    index = Index(db)
    assert index.rows[PRED_KEY] == (280, "code", "prologue")
    assert index.rows[SELECT] == (50, "code", "prologue")
    assert index.rows[LINE] == (82, "code", "prologue")
    assert PRED not in index.rows
    assert index.shard(PRED_KEY) == index.shard(SELECT) == index.shard(LINE) == "9R"
    assert (0x63ae2960, PRED_KEY) in index.callers[LINE]
    assert (0x63ae299c, PRED_KEY) in index.callers[LINE]
    assert (0x63d91590, SELECT) in index.callers[PRED]
    assert (0x63d915a6, SELECT) in index.callers[PRED]
    assert (0x63ae2bee, 0x63ae2b24) in index.callers[SELECT]
    got, off = [unpack_from("<i", image, address - BASE)[0] for address in (0x63ae29f4, 0x63ae29f8)]
    assert 0x63ae28ec + got + off == SLOT
    assert unpack_from("<I", image, SLOT - BASE)[0] == BANK
    results, visited, traversed = replay(image)
    decoder = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    evidence = {}
    for start, end in ((PRED, PRED_END), (SELECT, SELECT_END), (LINE, SELECT)):
        body = image[start-BASE:end-BASE]
        instructions = list(decoder.disasm(body, start))
        required = set()
        for item in instructions:
            if item.mnemonic in ("beq", "bne", "bhi", "bls"):
                required.add((item.address, int(item.op_str.split("#")[1], 16)))
                required.add((item.address, item.address + item.size))
        assert visited[start] == {i.address for i in instructions}
        assert required <= traversed[start]
        outcomes = sorted({row[2] for row in results[start]}) if start != LINE else ["equal span", "nonzero span"]
        evidence[hex(start)] = {
            "whole_returns": len(results[start]), "local_instructions": len(visited[start]),
            "conditional_branch_edges": len(required),
            "results": outcomes,
            "body_sha256": sha256(body).hexdigest(),
            "receipt_sha256": sha256(json.dumps(results[start]).encode()).hexdigest(),
        }
    witnesses = {}
    for row in results[LINE]:
        if row[:4] in ([0, 65535, 65535, 0], [65535, 0, 0, 65535]):
            witnesses[tuple(row[:4])] = row
    assert len(witnesses) == 2
    assert all(row[5:7] == [-1, 0xffffffff] for row in witnesses.values())
    print(json.dumps({"image_sha256": STOCK, "index_sha256": DB_SHA,
                      "capstone": cs.__version__, "unicorn": uc.__version__, "functions": evidence,
                      "line_overflow_witnesses": list(witnesses.values())}, indent=2))


if __name__ == "__main__":
    main()
```
