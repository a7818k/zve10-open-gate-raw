# E2520 — Panorama aspect fit and native side selection

The fixed panorama routine at `0x636a5d4c` computes a fitted image width, chooses the side used to position an image strip and fills a descriptor for its next call. [E2513](2513-avcam-panorama-aspect-fit-edge-fields-and-crop-inputs.md) measured the fit and the edge calculation separately. This replay executes continuously from `0x636a5f86` to `0x636a6106` with staged positive dimensions, a private stack and disjoint records. The stock code chooses the side.

Each divide or multiply in the following calculations rounds to binary32 before the next operation. The stock routine truncates the positive result and calls its aligner to round down to an even pixel count. For height 360, width 720 and 114 rows, `width / (height / rows)` aligns to **226 pixels**. Exact rational evaluation would yield 228. For height 360, 145 rows and requested width 319, the span from `requested × (height / rows)` aligns to 790. Exact rational evaluation would give 792.

| Context family at +0xe0 | Side for direction 0, 1, 2, 3 at +0xe4 |
| --- | --- |
| 6 | 0, 1, 0, 1 |
| 5 or 7 | 0, 1, 1, 0 |

When span is at least the input width, the three edge words are zero. Otherwise the first is zero and the third is `width + 52 − span`. The middle word is `span − 52` on side zero and zero on side one. The tested records include a negative middle value stored in two's complement, equality at 52 and values on either side. The routine publishes the original dimensions, the fitted size and its Q12 form, and ten subsequent descriptor words. It passes the staged 15,360-byte scratch area in the descriptor and a pointer to a frame byte on the stack.

Each extraction passed 3,960 observed cases and 3,960 hook-free controls. The observer checked 25 ordered descriptor stores per case, both stock aligner calls and their divisors, all four entries in each of the two switch tables and the five outgoing call arguments. Both profiles checked the full final data and stack pages and the scratch region. The verifier stops at the instruction that would call object setup at `0x63c65614`. The earlier producers, setup call and final owner return remain open. Verifier development corrected the observed divider return boundary and the LR left by the second nested call.

At `4ba760fe` and `2ed05404`, the 1,638-byte owner already has a **DECOMPILED** entry and the aligner already has **SPEC_READY** credit. The new window adds **zero grade changes**.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in panorama_edges; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `panorama_edges.py` | `09d627bafd0f04127dbd2c7f0f4075f45e761d857b3d89051172b1d4346e42c8` |

## panorama_edges.py

```python
"""Verify continuous positive panorama aspect fit, switch selection and edge publication."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
START, STOP = 0x636a5f86, 0x636a6106
DATA, SP, SCRATCH = 0x12000000, 0x11000800, 0x13000000
RECORD, CONFIG = DATA+0x800, DATA+0x400
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]
WINDOWS = (
    (START, 0x636a5ffe), (0x636a6002, 0x636a600c), (0x636a6010, 0x636a6056),
    (0x636a605c, 0x636a60a4), (0x636a60c6, STOP), (0x63c669e2, 0x63c669f2),
    (0x635d9b28, 0x635d9b3e), (0x635d9d64, 0x635d9d7a),
)
SIDE = {6: (0, 1, 0, 1), 5: (0, 1, 1, 0), 7: (0, 1, 1, 0)}


def f32(x):
    return struct.unpack("<f", struct.pack("<f", x))[0]


def predict(case):
    width, height, rows, requested, mode, direction = case
    side = SIDE[mode][direction]
    ratio = f32(height / rows)
    fitted = int(f32(width / ratio)) & ~1
    span = int(f32(requested * ratio)) & ~1
    inside = span < width
    edge2 = span - 52 if inside and side == 0 else 0
    edge3 = width + 52 - span if inside else 0
    return side, span, (
        (0, fitted), (12, rows*4096), (4, rows), (8, fitted*4096),
        (16, width), (24, 37), (20, height), (28, 71),
        (32, 0), (36, 0), (40, 0), (44, 0),
        (0x30, 0), (0x34, edge2 & 0xffffffff), (0x38, edge3),
        (0x3c, 8), (0x4c, width*height), (0x40, 0), (0x44, 0),
        (0x48, 0), (0x50, 0), (0x98, SCRATCH), (0x9c, 0x3c00),
        (0xa4, 0), (0xa8, 1),
    )


def replay(image, observe):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {pc & ~4095 for start, end in WINDOWS for pc in range(start, end)}
    for page in pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(DATA, 4096, 3)
    vm.mem_map(SP & ~4095, 4096, 3)
    vm.mem_map(SCRATCH, 0x4000, 3)
    vm.reg_write(a.UC_ARM_REG_C1_C0_2, 0xf00000)
    vm.reg_write(a.UC_ARM_REG_FPEXC, 1 << 30)

    pcs, record_writes, stack_writes = [], [], []
    if observe:
        def code(vm, pc, width, _):
            assert any(lo <= pc and pc + width <= hi for lo, hi in WINDOWS), hex(pc)
            pcs.append(pc)

        def write(vm, _, addr, width, value, __):
            assert width == 4, (hex(addr), width)
            if RECORD <= addr < RECORD + 0xac:
                record_writes.append((addr-RECORD, value))
            else:
                assert addr in (SP-8, SP-4, SP), hex(addr)
                stack_writes.append((addr-SP, value))

        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)

    cases = product((640, 641, 720, 1279, 1280, 1281),
                    ((360, 114), (360, 145), (480, 240), (720, 239), (1080, 241)),
                    (12, 13, 26, 27, 159, 160, 161, 319, 320, 321, 800),
                    sorted(SIDE), range(4))
    coverage, signatures, digest = set(), set(), sha256()
    count = 0
    for width, (height, rows), requested, mode, direction in cases:
        case = (width, height, rows, requested, mode, direction)
        side, span, expected = predict(case)
        data = bytearray(b"\xa5" * 4096)
        stack = bytearray(b"\xc3" * 4096)
        for offset, value in ((0x78, width), (0x7c, height), (0xc4, width*2),
                              (0xc8, width*height), (0xe0, mode), (0xe4, direction)):
            struct.pack_into("<I", data, offset, value)
        struct.pack_into("<H", data, 0xc0, 19)
        struct.pack_into("<I", stack, 0x800+0x1c, SCRATCH)
        struct.pack_into("<HH", stack, 0x800+0x5c, rows, requested)
        struct.pack_into("<HH", stack, 0x800+0x94, 37, 71)
        struct.pack_into("<B", stack, 0x800+0xf7, 0)
        vm.mem_write(DATA, bytes(data))
        vm.mem_write(SP & ~4095, bytes(stack))
        vm.reg_write(a.UC_ARM_REG_CPSR, 0x33)
        vm.reg_write(a.UC_ARM_REG_FPSCR, 0)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        for reg, value in zip(REG, [0, 0, 0, 0, DATA, CONFIG, RECORD, 0, 0xff, 0, 0, 0, 0]):
            vm.reg_write(reg,value)
        pcs.clear()
        record_writes.clear()
        stack_writes.clear()
        vm.emu_start(START | 1, STOP, count=256)
        assert vm.reg_read(a.UC_ARM_REG_PC) == STOP, case
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP, case
        assert vm.reg_read(a.UC_ARM_REG_LR) == 0x63c669ef, case
        assert tuple(vm.reg_read(REG[i]) for i in (0, 1, 2, 3, 5, 6, 8)) == (
            DATA, 19, width*2, CONFIG+0xec, CONFIG, RECORD, side), case
        if observe:
            assert record_writes == list(expected), (case, record_writes, expected)
            assert stack_writes == [(-8, DATA), (-4, 0x636a5fbb), (-8, DATA),
                                    (-4, 0x636a604f), (0, SP+0xf7)], (case, stack_writes)
            assert pcs.count(0x63c669e2) == 2, case
            assert pcs.count(0x635d9b28) == 2, case
            assert (0x636a5ffa in pcs, 0x636a6008 in pcs) == (mode == 6, mode != 6), case
            assert (0x636a6010 in pcs, 0x636a6016 in pcs) == (side == 1, side == 0), case
            coverage.update(pcs)
        struct.pack_into("<III", stack, 0x7f8, DATA, 0x636a604f, SP+0xf7)
        for offset, value in expected:
            struct.pack_into("<I", data, RECORD-DATA+offset, value)
            digest.update(struct.pack("<I", value))
        assert bytes(vm.mem_read(DATA, 4096)) == data, case
        assert bytes(vm.mem_read(SP & ~4095, 4096)) == stack, case
        assert bytes(vm.mem_read(SCRATCH, 0x4000)) == bytes(0x4000), case
        signatures.add((mode, direction, side, (span > width) - (span < width),
                        (span > 52) - (span < 52)))
        count += 1
    assert {s[3] for s in signatures} == {-1, 0, 1}
    assert {s[4] for s in signatures if s[2] == 0 and s[3] == -1} == {-1, 0, 1}
    return dict(cases=count, stores_per_case=25, signatures=sorted(signatures), sha256=digest.hexdigest(),
                pcs=[hex(pc) for pc in sorted(coverage)])


if __name__ == "__main__":
    input_path, index_path = map(Path, sys.argv[1:])
    image = input_path.read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    result = {"index": verify_index(index_path), "stock": IMAGE_SHA256, "unicorn": u.__version__}
    result["observed"] = replay(image, True)
    result["hook_free"] = replay(image, False)
    assert result["observed"] | {"pcs": []} == result["hook_free"]
    print(json.dumps(result, indent=2))
```
