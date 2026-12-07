# E2385 — Signed matrix widening and coefficient seed staging

Two stock Thumb routines prepare photographic color coefficients. The corrected 58,144-function index assigns both to S9R. Each indexed prologue follows the original entry, so each body receives one grade under its index key.

| Corrected index key | Indexed bytes | Native entry | Original witness |
| --- | ---: | --- | --- |
| `0x63d920d2` | 66 | `0x63d920cc` | BL `0x63ae8b88` in `0x63ae8b02` and BL `0x63ae8dd8` in `0x63ae8c68`, the E1805 matrix callers |
| `0x63d922cc` | 62 | `0x63d922c8` | BLs `0x63ae9f8c` and `0x63ae9fe0` in the E2358 color-calibration owner `0x63ae9e98` |

## Original local contracts

The matrix helper reads the nine signed halfwords at r1 +0x00 through +0x10. It sign-extends each lane to a 32-bit word at the same lane index in the destination at r0. The original ordered lane stores are 0, 1, 3, 2, 5, 4, 6, 7, 8. It returns the original destination pointer in r0. This widening is separate from the earlier nine-word transfer in E2383.

The seed helper reads the calibration pointer at r0 +4. It reads the destination slot at r1 +0x34 and dereferences the slot. It writes the following seven destination halfwords and returns the unsigned source halfword at +0x322 in r0.

| Destination offset | Original source |
| --- | --- |
| 0x42 | u16 at +0x318 |
| 0x44 | u16 at +0x31a |
| 0x46 | u16 at +0x31e |
| 0x48 | Zero |
| 0x4a | u16 at +0x320 |
| 0x4c | u16 at +0x322 |
| 0x4e | u16 at +0x326 |

The ordered destination offsets are 0x44, 0x46, 0x42, 0x4c, 0x4a, 0x4e, 0x48.

## Verification and scope

The verifier maps only the original instructions for the selected function, a private data page, and a private stack. It stops on execution outside the admitted instruction addresses or a write outside the private pages and bounded stack span. Each run is limited to 128 instructions and must reach the return sentinel. It verifies the exact ordered stores and values, the full resulting data page including unrelated bytes, restored SP, preserved r4–r11 and the original r0 result. Each test uses disjoint aligned records and does not establish partial-overlap behavior, physical calibration semantics, or later image-processing effects.

Each extraction completed 265 matrix returns covering all 24 local instructions and 262 seed returns covering all 19 local instructions. Neither routine contains a conditional or a call. The corpus rotates signed and unsigned boundary cases through all lanes and adds 256 seeded records per routine. All executed code is stock. No service models, replacement calls or fabricated returns are used.

## Credit audit

Count two S9R `UNMAPPED -> SPEC_READY` transitions. On upstream main `4c855a4330ab3b86da7a35988d92831e57c91373` and all 13 PR heads open during verification, searching both index keys, both exact entries and their Thumb aliases found no direct function credit. The only historical matches in the evidence and mapping paths were E1805 and E1834, where `0x63d920cc` is the exclusive end of the preceding copy routine. They credit other rows. The open changes examined were #836 through #847 and #849. E2383 separately establishes the adjacent copy routine and its original return immediately before the widening entry. The prior grade is inferred from the counts and their address-level evidence because the shard stores aggregate function totals.

## Reproduction

Run from the repository root with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Both stock extractions have 16,674,456 bytes at ORIL base `0x635c6000`, image SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index SHA-256 is `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. Save the Python block as `$VERIFIER`.

```sh
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_A" "$INDEX" > "$RECEIPT_A"
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_B" "$INDEX" > "$RECEIPT_B"
cmp "$RECEIPT_A" "$RECEIPT_B"
```

The receipts are byte-identical. SHA-256 is `d591f8fc1ec890d3e66af1e00fe6bdc2a154801bcfec12307a89ff94ee4b6a2f`.

```python
"""Verify two original photographic color-coefficient preparation routines."""
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys

import capstone as cs
import unicorn as uc
from unicorn import arm_const as arm
from tools.research.avcam_leaf_specs import Index

BASE = 0x635c6000
IMAGE_HASH = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_HASH = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
MATRIX, MATRIX_KEY, MATRIX_END = 0x63d920cc, 0x63d920d2, 0x63d92114
SEED, SEED_KEY, SEED_END = 0x63d922c8, 0x63d922cc, 0x63d92308
DATA, STACK, RETURN = 0x22000000, 0x22001000, 0x22002000
SP = STACK + 0x800
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def set_field(data, offset, width, value):
    data[offset:offset + width] = int(value).to_bytes(width, "little", signed=value < 0)


def fixtures(entry, seed, lanes):
    data = bytearray([0xb1 ^ (seed & 0xff)]) * 0x1000
    src, dst = (0x400, 0x800) if seed & 1 else (0x800, 0x400)
    if entry == MATRIX:
        for i, value in enumerate(lanes):
            set_field(data, src + 2*i, 2, value)
        expected = data.copy()
        for i, value in enumerate(lanes):
            set_field(expected, dst + 4*i, 4, value)
        order = [(DATA + dst + 4*i, 4, lanes[i] & 0xffffffff) for i in (0, 1, 3, 2, 5, 4, 6, 7, 8)]
        return [DATA + dst, DATA + src], data, expected, order, DATA + dst

    obj, handle, slot = (0, 0x100, 0x200)
    for offset, address in ((obj + 4, src), (handle + 0x34, slot), (slot, dst)):
        set_field(data, offset, 4, DATA + address)
    source_offsets = (0x318, 0x31a, 0x31e, 0x320, 0x322, 0x326)
    for offset, word in zip(source_offsets, lanes, strict=True):
        set_field(data, src + offset, 2, word)
    expected = data.copy()
    values = {0x42: lanes[0], 0x44: lanes[1], 0x46: lanes[2], 0x48: 0,
              0x4a: lanes[3], 0x4c: lanes[4], 0x4e: lanes[5]}
    for offset, word in values.items():
        set_field(expected, dst + offset, 2, word)
    order = [(DATA + dst + off, 2, values[off]) for off in (0x44, 0x46, 0x42, 0x4c, 0x4a, 0x4e, 0x48)]
    return [DATA + obj, DATA + handle], data, expected, order, lanes[4]


def run(image, entry, end, cases):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    block = image[entry-BASE:end-BASE]
    decoder = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    expected_pcs = {item.address for item in decoder.disasm(block, entry)}
    vm.mem_map(entry & ~0xfff, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    vm.mem_write(entry, block)
    vm.mem_map(DATA, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    vm.mem_map(STACK, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    def trace(_vm, pc, _size, _data):
        assert pc in expected_pcs, hex(pc)
        visited.append(pc)

    def write(_vm, _access, address, size, value, _data):
        if DATA <= address < DATA + 0x1000:
            stores.append((address, size, value))
        else:
            assert SP - 16 <= address < address + size <= SP, hex(address)

    vm.hook_add(uc.UC_HOOK_CODE, trace)
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, write)
    results = []
    for seed, lanes in enumerate(cases):
        args, before, after, ordered, r0 = fixtures(entry, seed, lanes)
        vm.mem_write(DATA, bytes(before))
        vm.mem_write(STACK, bytes([0x61]) * 0x1000)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        for i, reg in enumerate(R):
            vm.reg_write(reg, args[i] if i < len(args) else 0x55aa0000 | i)
        visited, stores = [], []
        vm.emu_start(entry | 1, RETURN, count=128)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert all(vm.reg_read(R[i]) == 0x55aa0000 | i for i in range(4, 12))
        assert vm.reg_read(R[0]) == r0
        assert set(visited) == expected_pcs and len(visited) == len(expected_pcs)
        assert stores == ordered and vm.mem_read(DATA, 0x1000) == after
        results.append([lanes, r0, stores])
    return {"cases": len(results), "local_instructions": len(expected_pcs),
            "body_sha256": sha256(block).hexdigest(),
            "cases_sha256": sha256(json.dumps(results).encode()).hexdigest()}


def main():
    image_path, db = map(Path, sys.argv[1:])
    image = image_path.read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_HASH
    assert sha256(db.read_bytes()).hexdigest() == INDEX_HASH
    index = Index(db)
    assert index.rows[MATRIX_KEY] == (66, "code", "prologue")
    assert index.rows[SEED_KEY] == (62, "code", "prologue")
    assert all(index.shard(key) == "9R" for key in (MATRIX_KEY, SEED_KEY))
    assert MATRIX not in index.rows and SEED not in index.rows
    for entry, site, caller in (
        (MATRIX, 0x63ae8b88, 0x63ae8b02), (MATRIX, 0x63ae8dd8, 0x63ae8c68),
        (SEED, 0x63ae9f8c, 0x63ae9e98), (SEED, 0x63ae9fe0, 0x63ae9e98),
    ):
        assert (site, caller) in index.callers[entry]
    signed = [-32768, -32767, -1024, -1, 0, 1, 1024, 32766, 32767]
    unsigned = [0, 1, 255, 256, 32768, 65535]
    random = Random(2385)
    matrix_cases = [signed[i:] + signed[:i] for i in range(len(signed))]
    matrix_cases += [[random.randrange(-32768, 32768) for _ in range(9)] for _ in range(256)]
    seed_cases = [unsigned[i:] + unsigned[:i] for i in range(len(unsigned))]
    seed_cases += [[random.randrange(65536) for _ in range(6)] for _ in range(256)]
    print(json.dumps({
        "image_sha256": IMAGE_HASH, "index_sha256": INDEX_HASH,
        "capstone": cs.__version__, "unicorn": uc.__version__,
        "matrix_widen": run(image, MATRIX, MATRIX_END, matrix_cases),
        "coefficient_seed": run(image, SEED, SEED_END, seed_cases),
    }, indent=2))


if __name__ == "__main__":
    main()
```
