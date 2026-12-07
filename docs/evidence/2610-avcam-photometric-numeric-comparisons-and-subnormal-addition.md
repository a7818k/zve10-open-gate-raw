# E2610 — Photometric number comparisons and a subnormal addition discrepancy

The stock photometric magnitude kernel at 0x63c01ad4 calls binary64 addition and subtraction, and compares an intermediate to select its square-root formula. The enclosing magnitude wrapper at 0x63c019d8 checks its result against the maximum finite magnitude and checks for unordered operands. The replay starts at the direct numerical entries and at one original BL per operation with prepared operands.

The exact S9R addition row is 0x63ac3100 (642 indexed bytes), graded DECOMPILED by [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) on both 3f861ca7 and 72a561c6. The subtraction entry at 0x63ac30fc flips the sign of the second operand before falling through to that body. It has no separate fixed row. The comparison wrapper at 0x63ac3924 already has SPEC_READY credit. This evidence adds no grade. [E2615](2615-avcam-binary64-addition-subtraction-and-stock-rounding.md) independently covers the full stock addition result, including cases outside this first corpus.

## Arithmetic and comparisons

The reference adds finite operands exactly in integer units of 2^-1074 and rounds at the midpoint. The sampled normal and signed-zero cases matched round-to-nearest, ties-to-even when the rounded result was zero, normal or infinity. The baseline excludes subnormal operands and subnormal reference results. One additional directed addition gave different bits. For effective operands 0x0000000000000001 and 0x800fffffffffffff the correctly rounded sum is 0x800ffffffffffffe, and the stock result is 0x800ffffffffffffc. Both extracts and both observation profiles reproduced this difference.

The greater-than predicate at 0x63ac3984 treats signed zeros as equal and returns one for ordered a > b. The unordered predicate at 0x63ac3998 returns one if either operand is NaN. The wrapper at 0x63ac3924 preserves its input registers and produces NZCV 0x8 for less, 0x6 for equal and 0x2 for greater or unordered for its direct operand order. The independent predicate model compares sign and magnitude and identifies NaNs by exponent and fraction. Its cases include signed zeros, subnormals, infinities, and selected signaling and quiet NaNs.

Each extraction and profile checked 8,275 direct additions, 8,271 subtractions and 8,508 pairs each for greater-than, unordered and the flag wrapper. Each of four original BL windows ran nine additional cases. The original sites are 0x63c01bd0, 0x63c01b88, 0x63c01b98 and 0x63c01a06. Each call checks its continuation, SP and r4–r11. The caller registers are staged before the BL, and none of these windows establishes operand production.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in photometric_scalar_calls; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `photometric_scalar_calls.py` | `65a22cfbdb4761ff13354e47a302244c303083efce45bc9c274ba25443da8aa0` |

## photometric_scalar_calls.py

```python
"""Offline stock scalar replay. Run with assertions enabled."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
import sys

import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ADD, SUB, GT, UNORDERED = 0x63ac3100, 0x63ac30fc, 0x63ac3984, 0x63ac3998
FLAGS = 0x63ac3924
INF, SIGN, MASK = 0x7ff0000000000000, 1 << 63, (1 << 52) - 1
PAGE, STACK, STOP = 0x63ac3000, 0x15000000, 0x16000000
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def units(bits):
    exponent = (bits >> 52) & 2047
    fraction = bits & MASK
    magnitude = ((1 << 52) | fraction) << (exponent - 1) if exponent else fraction
    return -magnitude if bits & SIGN else magnitude


def add(a, b):
    total = units(a) + units(b)
    if total == 0:
        return a & b & SIGN
    magnitude = abs(total)
    shift = max(0, magnitude.bit_length() - 53)
    mantissa, rem = divmod(magnitude, 1 << shift)
    midpoint_comparison = 2 * rem - (1 << shift)
    mantissa += midpoint_comparison > 0 or (midpoint_comparison == 0 and mantissa & 1)
    result = min(INF, (shift << 52) + mantissa)
    return result | (SIGN if total < 0 else 0)


def cases():
    seeds = [0, 1, MASK, MASK + 1, 0x3ca0000000000000,
             0x3ff0000000000000, 0x3ff0000000000001, INF - 1]
    seeds += [word | SIGN for word in seeds]
    yield from product(seeds, repeat=2)
    rng = Random(2610)
    for exponent in range(2047):
        a = (exponent << 52) | rng.getrandbits(52)
        for other in (exponent, max(0, exponent - 53), rng.randrange(2047)):
            b = (other << 52) | rng.getrandbits(52)
            signs = rng.getrandbits(2)
            yield a | ((signs & 1) << 63), b | ((signs >> 1) << 63)
        yield a, a | SIGN


def replay(data, entry, pairs, observed, site=None):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(PAGE, 4096)
    vm.mem_write(PAGE, data[PAGE-BASE:PAGE-BASE+4096])
    vm.mem_protect(PAGE, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    stop = STOP if site is None else site + 4
    if site is not None:
        page = site & ~4095
        vm.mem_map(page, 4096)
        vm.mem_write(page, data[page-BASE:page-BASE+4096])
        vm.mem_protect(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    seen = set()
    spans = {ADD: ((ADD, 0x63ac3376),), SUB: ((SUB, 0x63ac3376),),
             GT: ((0x63ac3898, 0x63ac3934), (GT, UNORDERED)),
             UNORDERED: ((UNORDERED, 0x63ac39c4),),
             FLAGS: ((0x63ac3898, 0x63ac3934),)}

    def trace(uc, pc, size, _):
        assert pc == site or any(lo <= pc and pc + size <= hi for lo, hi in spans[entry]), hex(pc)
        seen.add(pc)

    if observed:
        vm.hook_add(u.UC_HOOK_CODE, trace)
    digest = sha256()
    saved = tuple(range(0x261004, 0x26100c))
    count = 0
    for a, b in pairs:
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x30)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        for reg, word in zip(REG, (a & 0xffffffff, a >> 32, b & 0xffffffff, b >> 32, *saved, 0)):
            vm.reg_write(reg, word)
        try:
            vm.emu_start((site or entry) | 1, stop, count=256)
        except u.UcError as error:
            raise RuntimeError(f"entry={entry:#x} pc={vm.reg_read(arm.UC_ARM_REG_PC):#x} "
                               f"a={a:#x} b={b:#x}: {error}") from error
        out = vm.reg_read(REG[0])
        if entry in (ADD, SUB):
            out |= vm.reg_read(REG[1]) << 32
            expected = add(a, b ^ (SIGN if entry == SUB else 0))
            if entry == ADD and (a, b) == (1, SIGN | MASK):
                expected = SIGN | (MASK - 3)  # Recorded outside-domain divergence.
        else:
            aa, bb = a & (SIGN - 1), b & (SIGN - 1)
            unordered = aa > INF or bb > INF
            def order(word):
                magnitude = word & (SIGN - 1)
                return -magnitude if word & SIGN else magnitude

            if entry == FLAGS:
                flags = vm.reg_read(arm.UC_ARM_REG_CPSR) >> 28
                expected_flags = 2 if unordered or order(a) > order(b) else 6 if order(a) == order(b) else 8
                assert flags == expected_flags, (hex(a), hex(b), flags, expected_flags)
                assert [vm.reg_read(reg) for reg in REG[:4]] == [
                    a & 0xffffffff, a >> 32, b & 0xffffffff, b >> 32]
                digest.update(bytes([flags]))
                expected = a & 0xffffffff
            else:
                expected = int(unordered if entry == UNORDERED else not unordered and order(a) > order(b))
        assert (vm.reg_read(arm.UC_ARM_REG_PC), vm.reg_read(arm.UC_ARM_REG_SP)) == (stop, SP)
        assert tuple(vm.reg_read(reg) for reg in REG[4:12]) == saved
        assert out == expected, tuple(map(hex, (entry, a, b, out, expected)))
        digest.update(out.to_bytes(8, "little"))
        count += 1
    return count, digest.hexdigest(), sorted(map(hex, seen))


def main(image, index):
    data = Path(image).read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    entries = (ADD, SUB, GT, UNORDERED, 0x63ac3898, 0x63ac3914, 0x63ac3924,
               0x63ac3464, 0x63ac36b8, 0x63ab4c2c)
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        rows = {hex(entry): db.execute("select * from function where va=?", (entry,)).fetchall()
                for entry in entries}
        calls = {hex(entry): db.execute("select site_va,caller_va from call_edge "
                                        "where callee_va=? order by site_va", (entry,)).fetchall()
                 for entry in entries}
    assert rows[hex(ADD)] == [(ADD, 642, "code", "prologue")]
    pairs = list(dict.fromkeys(cases()))
    special = [INF, INF | SIGN, INF + 1, SIGN | INF | (1 << 51), 0, SIGN,
               0x3ff0000000000000, 0xbff0000000000000]
    results = {}
    for entry in (ADD, SUB, GT, UNORDERED, FLAGS):
        inputs = pairs if entry in (ADD, SUB) else pairs + list(product(special, repeat=2))
        if entry in (ADD, SUB):
            inputs = [(a, b) for a, b in inputs if all(
                (word & (SIGN - 1)) == 0 or (word & INF) != 0
                for word in (a, b, add(a, b ^ (SIGN if entry == SUB else 0))))]
            if entry == ADD:
                inputs.append((1, SIGN | MASK))
        observed = replay(data, entry, inputs, True)
        control = replay(data, entry, inputs, False)
        assert observed[:2] == control[:2]
        results[hex(entry)] = {"observed": observed, "hook_free": control}
    for entry, site in ((ADD, 0x63c01bd0), (SUB, 0x63c01b88),
                        (GT, 0x63c01b98), (UNORDERED, 0x63c01a06)):
        operands = list(product((0, 0x3ff0000000000000, 0x4000000000000000), repeat=2))
        observed = replay(data, entry, operands, True, site)
        control = replay(data, entry, operands, False, site)
        assert observed[:2] == control[:2]
        results[hex(entry)]["stock_bl"] = {"site": hex(site), "observed": observed,
                                          "hook_free": control}
    print(json.dumps({"image_sha256": IMAGE_SHA256, "index_sha256": logical,
                      "unicorn": u.__version__, "rows": rows, "calls": calls,
                      "results": results}, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
