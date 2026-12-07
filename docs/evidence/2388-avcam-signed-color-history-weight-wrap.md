# E2388 — Signed calibration history across byte-weight wrap

The original signed history updater begins at its exact corrected index key `0x63d908f8`, a 208-byte S9R prologue. E2287 identified its two original BLs at `0x63ae2d4c` and `0x63ae2d72` in the photographic calibration owner `0x63ae2b24`. Both stock paths pass a signed halfword and count four. The same owner calls the region selector verified in E2386. E2287 established a four-slot local contract for non-wrapping weight totals. This replay also verifies byte overflow, narrowing of wide quotients and the original loop endpoints.

## Local contract

For positive count `n`, the original shifts the prior words at slots 0 through `n−2` toward the tail in descending destination order. It inserts the sign-extended sample shifted left by 16 into the head. It sums the unsigned byte weights and uses the low byte of that sum as denominator `W`. The signed 64-bit numerator `S` accumulates the shifted history words times their entire byte weights.

When `W` is zero, the inserted sample remains at the head and no division occurs. That includes nonzero sums divisible by 256. When `W` is nonzero, the routine adds `floor(W/2)` to nonnegative `S` or subtracts it from negative `S`. The original signed divider at `0x63ac40c8` truncates toward zero. The updater stores only the low word of the resulting quotient. For count zero, the original skips both loops, still inserts the sample, and returns without division. The count-zero fixture therefore supplies one writable head word.

For positive counts the native pop restores the scratch words written by the last term. In order, r0–r3 contain the final byte weight, zero, the final history term as a word and its sign extension word. With count zero they retain the original argument words. The camera callers use the updated history record after the call.

## Measured witnesses

| Full unsigned weight sum | Reduced denominator | Measured result |
| ---: | ---: | --- |
| 256 | 0 | No divide. The inserted head remains `0x7fff0000` even though the accumulated signed sum is 547,591,618,571. |
| 257 | 1 | The native divider receives signed −551,903,297,536 and divisor 1. The head receives the low word `0x80000000`. |

Each extraction completed **1,028 whole returns** and covered all **70 local instructions and 10 required conditional edges**. The corpus covers every count from 0 through 255 and all 256 reduced denominators. It checks 1,020 divides, eight no-divide paths, and 942 quotients outside the signed 32-bit range. The verifier compares the original divider's r0–r3 operands, native r0–r3 at return, ordered history stores, restored SP, preserved r4–r11, and the entire private data page.

## Scope and attribution

The emulator executes the original updater, shift/store helper and signed divider in declared stock instruction ranges. No modeled service participates. Aligned history and weight storage are private and disjoint. Counts other than four and wrapped weight sums are numerical stress fixtures. These runs establish the bounded local arithmetic across those fixtures. They leave the field frequency of wrapped totals, the larger caller's behavior and physical calibration effects outside the measured scope.

Upgrade one S9R function, `0x63d908f8`, from `DECOMPILED` to `SPEC_READY`. Commit `910701c9` records its existing E2287 grade. The native start and corrected index key coincide. The audit checked the exact key and Thumb alias in tracked evidence and per-address ledgers on upstream main `4c855a4330ab3b86da7a35988d92831e57c91373`, the active integration branch, and all 15 open upstream PR heads (#836 through #847 and #849 through #851). The only matching credit was E2287.

E2283's unsigned updater is a separate contract. The adjacent `0x63d906d4` has observable mixture arithmetic and three indexed BLs, but its callers did not establish the photographic attribution required for this signed-history slice. Neither receives a new grade here.

## Reproduction

Run from the repository root with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Both stock ILCE-6400 v2.00 extractions have 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index has SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. Save the fenced verifier as `$VERIFIER`.

```sh
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_A" "$INDEX" > "$RECEIPT_A"
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_B" "$INDEX" > "$RECEIPT_B"
cmp "$RECEIPT_A" "$RECEIPT_B"
```

The two receipts are byte-identical. SHA-256 is `b23527255e86d36c18fa46548d1f9f333df51f0e5d951305bd2a7fc4ad995d16`. The verifier SHA-256 is `8333ee54a324d811bdbdc434cd6107b1a738a5016cc0090a57dbe091ab6af3d1`.

```python
"""Verify the original signed Q16 history over byte-weight wrap and count cases."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack
import sys

import capstone as cs
import unicorn as uc
from unicorn import arm_const as arm
from tools.research.avcam_leaf_specs import Index

BASE = 0x635c6000
STOCK = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
ENTRY, END, DIV = 0x63d908f8, 0x63d909b2, 0x63ac40c8
DATA, STACK, RETURN = 0x22000000, 0x22001000, 0x22002000
WEIGHTS, SP = DATA + 0x500, STACK + 0x800
MASK = (1 << 32) - 1
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODES = ((0x63d908f0, END), (DIV, 0x63ac40fe), (0x63ac412c, 0x63ac415e),
         (0x63ac4194, 0x63ac4510), (0x635d9b28, 0x635da022))


def signed(word):
    return (word + (1 << 31)) % (1 << 32) - (1 << 31)


def expected(sample, old, weights):
    head = signed((sample & 65535) << 16)
    count = len(weights)
    values = [head, *old[:max(count - 1, 0)]]
    stores = [(DATA + i * 4, old[i - 1] & MASK) for i in range(count - 1, 0, -1)]
    stores.append((DATA, head & MASK))
    total = sum(weights)
    denominator = total & 255
    numerator = sum(value * weight for value, weight in zip(values, weights))
    registers = (weights[-1], 0, values[-1] & MASK, MASK if values[-1] < 0 else 0) if count else (
        sample & MASK, DATA, WEIGHTS, 0)
    operands = []
    quotient = None
    if denominator:
        bias = denominator // 2
        biased = numerator - bias if numerator < 0 else numerator + bias
        quotient = (abs(biased) // denominator) * (-1 if biased < 0 else 1)
        operands.append((biased & MASK, (biased >> 32) & MASK, denominator, 0))
        values[0] = signed(quotient)
        stores.append((DATA, quotient & MASK))
    return values, stores, registers, operands, total, numerator, quotient


def corpus():
    rng = Random(2388)
    # Equal-sized photographic histories exercise every byte denominator
    # after the full sum has wrapped, with both signs and both zero encodings.
    for weight in range(256):
        yield (32767, [0x7fffffff, 0x7ffffffe, 0x70000000, 0x1357],
               [255, 255, 2, weight])
        yield (-32768, [-0x80000000, -0x7fffffff, -0x70000000, 0x2468],
               [255, 255, 2, weight])
    yield (0, [0, 0, 0, 0], [0, 0, 0, 0])
    yield (0, [0, 0, 0, 0], [1, 2, 3, 4])
    yield (32767, [11, 22, 33, 44], [255, 1, 0, 0])
    yield (-32768, [-2147483648, -1, 0, 99], [255, 2, 0, 0])
    for count in range(256):
        for _ in range(2):
            weights = [rng.randrange(256) for _ in range(count)]
            old = [rng.randrange(-0x80000000, 0x80000000) for _ in range(max(count, 1))]
            yield (rng.randrange(-32768, 32768), old, weights)


def replay(image):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    pages = {page for start, end in CODES for page in
             range(start & ~0xfff, ((end - 1) & ~0xfff) + 0x1000, 0x1000)}
    for page in pages:
        vm.mem_map(page, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+0x1000])
    for page in (DATA, STACK):
        vm.mem_map(page, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    def code(vm, pc, size, _data):
        assert any(lo <= pc < pc + size <= hi for lo, hi in CODES), hex(pc)
        if ENTRY <= pc < END:
            trace.append(pc)
        if pc == DIV:
            divisions.append(tuple(vm.reg_read(reg) for reg in REG[:4]))

    def write(_vm, _access, address, size, value, _data):
        if DATA <= address < WEIGHTS:
            assert size == 4
            actual_stores.append((address, value & MASK))
        else:
            assert SP - 224 <= address < address + size <= SP, hex(address)

    vm.hook_add(uc.UC_HOOK_CODE, code)
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, write)
    visited, edges, modes, reduced, examples = set(), set(), Counter(), set(), {}
    digest = sha256()
    for sample, old, weights in corpus():
        trace, divisions, actual_stores = [], [], []
        count = len(weights)
        before = bytearray([0xaf]) * 0x1000
        before[:len(old)*4] = pack(f"<{len(old)}i", *old)
        before[WEIGHTS-DATA:WEIGHTS-DATA+count] = bytes(weights)
        values, stores, regs, operands, total, numerator, quotient = expected(sample, old, weights)
        after = before.copy()
        after[:len(values)*4] = pack(f"<{len(values)}i", *values)
        vm.mem_write(DATA, bytes(before))
        vm.mem_write(STACK, bytes([0x61]) * 0x1000)
        same = (sample & MASK, DATA, WEIGHTS, count)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        for i, reg in enumerate(REG):
            vm.reg_write(reg, same[i] if i < 4 else 0x55aa0000 | i)
        vm.emu_start(ENTRY | 1, RETURN, count=16000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert all(vm.reg_read(REG[i]) == 0x55aa0000 | i for i in range(4, 12))
        assert tuple(vm.reg_read(reg) for reg in REG[:4]) == regs
        assert actual_stores == stores and divisions == operands
        assert vm.mem_read(DATA, 0x1000) == after
        visited.update(trace)
        edges.update(zip(trace, trace[1:]))
        reduced.add(total & 255)
        modes["whole_returns"] += 1
        modes["divide" if divisions else "no_divide"] += 1
        modes["signed_quotient_outside_word"] += int(quotient is not None and quotient != signed(quotient))
        if (count, weights) in ((4, [255, 1, 0, 0]), (4, [255, 2, 0, 0])):
            examples[str(total)] = {"weight_sum": total, "denominator": total & 255,
                                    "signed_sum": numerator, "native_divider_r0_through_r3": divisions,
                                    "quotient": quotient, "head_word": f"0x{values[0] & MASK:08x}"}
        digest.update(json.dumps([sample, old, weights, actual_stores, divisions, regs]).encode())

    decoder = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    instructions = list(decoder.disasm(image[ENTRY-BASE:END-BASE], ENTRY))
    required = set()
    for item in instructions:
        if item.mnemonic in ("bge", "blt", "cbz"):
            required.add((item.address, int(item.op_str.split("#")[1], 16)))
            required.add((item.address, item.address + item.size))
    assert visited == {item.address for item in instructions}
    assert required <= edges
    assert reduced == set(range(256))
    assert set(examples) == {"256", "257"}
    return {"counts": dict(modes), "count_range_tested": [0, 255],
            "local_instructions": len(visited), "required_conditional_edges": len(required),
            "weight_residues": len(reduced), "examples": examples, "cases_sha256": digest.hexdigest()}


def main():
    image_path, db = map(Path, sys.argv[1:])
    image = image_path.read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == STOCK
    assert sha256(db.read_bytes()).hexdigest() == INDEX_SHA
    index = Index(db)
    assert index.rows[ENTRY] == (208, "code", "prologue") and index.shard(ENTRY) == "9R"
    assert index.callers[ENTRY] == [(0x63ae2d4c, 0x63ae2b24), (0x63ae2d72, 0x63ae2b24)]
    print(json.dumps({"stock_sha256": STOCK, "index_sha256": INDEX_SHA, "entry": hex(ENTRY),
                      "unicorn": uc.__version__, "capstone": cs.__version__,
                      "verification": replay(image)}, indent=2))


if __name__ == "__main__":
    main()
```
