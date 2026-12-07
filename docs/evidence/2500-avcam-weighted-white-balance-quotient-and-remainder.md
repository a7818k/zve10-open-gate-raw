# E2500 — Weighted white-balance quotient and remainder

The white-balance snapshot at `0x63ad699c` computes two weighted means using the four stock selector bytes 0, 1, 2 and 3. Each selected record supplies unsigned halfwords for x, y and weight. Two original UMLAL instructions at `0x63ad69ce` and `0x63ad69d2` accumulate the x and y products in separate 64-bit sums. For each coordinate, the original code passes `sum(w * coordinate) + floor(W/2)` and the positive total weight W to the divider. Its return word contains the rounded x mean in bits 0–15 and the y mean in bits 16–31. [E2283](2283-avcam-white-balance-weighted-pairs-and-history.md), [E2312](2312-avcam-white-balance-history-and-q8-reduction.md), [E2488](2488-avcam-white-balance-neighborhood-score-and-ordinary-return.md)

With unit weights on (100, 301) and (101, 300) and zero weights on the remaining records, the stock result is (101, 301). With all fields at 65,535 the total weight is 262,140 and both means return 65,535. The 132 complete snapshot returns per extraction verify both native calls at `0x63ad69f2` and `0x63ad6a06`, all four argument words at each call and the packed return. These fixtures stage the numerical fields. Runtime calibration provenance and the all-zero weight case remain open.

## Positive-divisor quotient and remainder

The S9R key `0x63ac4160` is the native entry to a 52-byte index row. It accepts N and D as unsigned 64-bit values, low words first, in r0/r1 and r2/r3. The caller supplies an eight-byte destination through the pointer at entry SP. The original BL at `0x63ac416e` returns the quotient of N by D in r0/r1. The wrapper computes the low 64 bits of the product Q×D and subtracts it from N. Its STRD at `0x63ac418a` writes the remainder, and the original return preserves Q. For positive D the contract is `Q = floor(N/D)` and `R = N − Q×D`, with `0 ≤ R < D`. The two photographic calls reach this interface through the stock adapter at `0x63ac4100`.

Each extract passes 5,957 independent Python `divmod` comparisons at each of the wrapper and quotient entries plus a matching hook-free run for every case. The cases include all divisor bit lengths, neighboring exact multiples, high-word numerators and the u64 extrema. Both contexts bound execution to 4,096 instructions and check the return PC, SP and r4–r11. The observed context also checks execution ranges and writable locations. All 16 executable starts of the 52-byte wrapper were observed. Its last halfword is alignment padding. The first caller-fixture setup failed at host buffer conversion. Converting the prepared buffer to bytes allowed the caller replay to run.

The exact keys and Thumb aliases were checked at `68f2794f` and `2ed05404`. The E6012 ledger names the wrapper as a callee of its separate adapter row. Prior white-balance records cover the caller. This record moves the wrapper alone from **UNMAPPED to SPEC_READY**. The baseline trace visits 274 of 292 native instruction starts in the quotient dependency. E2501 supplies the additional correction evidence for its own grade.

## Reproduction

Use two separate extractions of the same stock ILCE-6400 v2.00 image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `IMAGE_A` and `IMAGE_B` to those files. In a temporary directory named by `PACKET`, save the Python fence as `wide_means.py` and the index verifier from [E2450](2450-avcam-makernote-parent-field-windows.md) as `index_identity.py`. Run from the repository root with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. The corrected index's logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/wide_means.py" "$IMAGE_A" "$INDEX" > "$PACKET/wide_means-a.json"
python -B "$PACKET/wide_means.py" "$IMAGE_B" "$INDEX" > "$PACKET/wide_means-b.json"
cmp "$PACKET/wide_means-a.json" "$PACKET/wide_means-b.json"
```

Each extraction produced the same receipt, SHA-256 `aeec1a866ccb73b56f4e5989638a8b27e64a0c9cea513435564a0303b1a0efdb`.

## wide_means.py

```python
"""Replay stock positive-divisor arithmetic using independent integer models."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sqlite3
from struct import pack, pack_into, unpack

import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
DIVMOD, QUOTIENT, SNAPSHOT = 0x63ac4160, 0x63ac4510, 0x63ad699c
WRAPPER = 0x63ac4100
CODE = ((WRAPPER, 0x63ac412c), (DIVMOD, 0x63ac4192), (QUOTIENT, 0x63ac4834),
        (SNAPSHOT, 0x63ad6a14), (0x635d9b28, 0x635da034))
DATA, BANK, STACK, STOP = range(0x25000000, 0x25008000, 8192)
SP = STACK + 2048
REM = DATA + 32
MASK = (1 << 32) - 1
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def limbs(value):
    return value & MASK, value >> 32


def scalar_vectors():
    rng = Random(2500)
    divisors = sorted({1, 3, 5, (1 << 64) - 1} |
                      {max(1, (1 << bit) + delta)
                       for bit in range(64) for delta in (-1, 0, 1)})
    ceiling = (1 << 64) - 1
    for divisor in divisors:
        last_multiple = ceiling // divisor * divisor
        for numerator in sorted({0, 1, divisor - 1, divisor, min(divisor + 1, ceiling),
                                 ceiling, last_multiple, last_multiple - 1,
                                 rng.getrandbits(64), rng.randrange(divisor)}):
            yield numerator, divisor
    for i in range(4096):
        divisor = rng.getrandbits(1 + i % 64) or 1
        numerator = rng.getrandbits(64)
        yield numerator, divisor


def photo_vectors():
    yield [(100, 301, 1), (101, 300, 1), (200, 200, 0), (999, 999, 0)]
    yield [(110, 340, 1), (111, 339, 2), (100, 301, 0), (900, 999, 0)]
    yield [(0, 65535, 65535), (65535, 0, 65535)] * 2
    yield [(65535, 65535, 65535)] * 4
    rng = Random(2501)
    for _ in range(128):
        yield [(rng.randrange(64, 1000), rng.randrange(64, 1000),
                rng.randrange(1, 256)) for _ in range(4)]


class Replay:
    def __init__(self, image, observed):
        self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        self.trace = []
        pages = {p for lo, hi in CODE for p in range(lo & ~4095, (hi + 4095) & ~4095, 4096)}
        for p in sorted(pages | {0x63f6c000}):
            self.vm.mem_map(p, 4096, 5 if p in pages else 1)
            self.vm.mem_write(p, image[p-BASE:p-BASE+4096])
        for page in (DATA, BANK, STACK):
            self.vm.mem_map(page, 4096, 1 if page == BANK else 3)
        if observed:
            self.vm.hook_add(u.UC_HOOK_CODE, self.observe)
            self.vm.hook_add(u.UC_HOOK_MEM_WRITE, self.observe_write)

    def observe(self, vm, pc, width, _):
        assert any(lo <= pc and pc + width <= hi for lo, hi in CODE), hex(pc)
        self.trace.append(pc)
        if pc == WRAPPER:
            self.calls.append(tuple(vm.reg_read(reg) for reg in REGS[:4]))

    def observe_write(self, vm, kind, address, width, value, _):
        assert (SP-256 <= address and address+width <= SP or
                self.entry == DIVMOD and REM <= address and address+width <= REM+8), hex(address)

    def run(self, entry, args, rows=None):
        vm = self.vm
        self.entry = entry
        self.trace.clear()
        self.calls = []
        vm.mem_write(DATA, pack("<II", 0, BANK) + bytes(24) + b"\xa5" * 8)
        vm.mem_write(STACK, b"\xcd" * 4096)
        vm.mem_write(SP, pack("<I", REM))
        if rows is not None:
            bank = bytearray(4096)
            for i, row in enumerate(rows):
                pack_into("<3H", bank, (0x23+i)*8+4, *row)
            vm.mem_write(BANK, bytes(bank))
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x30)
        for i, reg in enumerate(REGS):
            vm.reg_write(reg, args[i] if i < len(args) else 0x55000000+i)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        vm.emu_start(entry | 1, STOP, count=4096)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        for i in range(4, 12):
            assert vm.reg_read(REGS[i]) == 0x55000000+i
        return (*[vm.reg_read(reg) for reg in REGS[:2]], unpack("<Q", vm.mem_read(REM, 8))[0])


def main(image_path, index_path):
    assert __debug__ and u.__version__ == "2.1.4"
    image = image_path.read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert image[0x63f6c06a-BASE:0x63f6c06e-BASE] == bytes(range(4))
    index_digest = verify_index(index_path)
    with sqlite3.connect(index_path.resolve().as_uri() + '?mode=ro', uri=True) as db:
        rows = db.execute("SELECT va,size,region,origins FROM function WHERE va IN (?,?,?,?,?,?,?,?)",
                          tuple(a | bit for a in (WRAPPER, DIVMOD, QUOTIENT, SNAPSHOT)
                                for bit in (0, 1))).fetchall()
    assert [(a, n, r) for a, n, r, _ in rows if a in (DIVMOD, QUOTIENT)] == [
        (DIVMOD, 52, 'code'), (QUOTIENT, 840, 'code')]
    observed, control = Replay(image, True), Replay(image, False)
    coverage = {QUOTIENT: set(), DIVMOD: set(), SNAPSHOT: set()}
    digest = sha256()
    cases = 0
    for numerator, divisor in scalar_vectors():
        args = (*limbs(numerator), *limbs(divisor))
        quotient, remainder = divmod(numerator, divisor)
        for entry in (QUOTIENT, DIVMOD):
            actual = observed.run(entry, args)
            assert actual == control.run(entry, args), (entry, args, actual)
            assert actual[:2] == limbs(quotient), (entry, args, actual)
            assert actual[2] == (remainder if entry == DIVMOD else 0xa5a5a5a5a5a5a5a5)
            coverage[entry].update(observed.trace)
        digest.update(pack("<4Q", numerator, divisor, quotient, remainder))
        cases += 1
    photos = []
    for samples in photo_vectors():
        weight = sum(w for _, _, w in samples)
        numerators = [sum(row[channel]*row[2] for row in samples) + weight//2
                      for channel in (0, 1)]
        x, y = (n // weight for n in numerators)
        actual = observed.run(SNAPSHOT, (DATA,), samples)
        assert actual == control.run(SNAPSHOT, (DATA,), samples)
        assert actual[0] == x | (y << 16)
        assert observed.calls == [(*limbs(n), weight, 0) for n in numerators]
        assert observed.trace.count(DIVMOD) == observed.trace.count(QUOTIENT) == 2
        coverage[SNAPSHOT].update(observed.trace)
        photos.append(dict(samples=samples, numerators=numerators, divisor=weight, xy=[x, y]))
    print(json.dumps(dict(image_sha256=IMAGE_SHA256, index_logical_sha256=index_digest,
                          unicorn=u.__version__, rows=rows, scalar_pairs=cases,
                          scalar_digest=digest.hexdigest(), photo_cases=photos,
                          pcs={hex(entry): [hex(pc) for pc in sorted(pcs)]
                               for entry, pcs in coverage.items()}), indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("index", type=Path)
    args = parser.parse_args()
    main(args.image, args.index)
```
