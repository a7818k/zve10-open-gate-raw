# E2513 — Panorama aspect fit, edge fields and crop inputs

[E2508](2508-avcam-panorama-cell-strength-sector-and-crop-origins.md) measured the two crop origins at offsets +0x394 and +0x390. The new prefix follows the original BL at `0x636c63e8` from its argument setup. With prepared positive dimensions 1,920, 240 and 160, the stock code enters the 476-byte crop owner at `0x636c36dc` and reaches object setup at `0x636c8d74`, with the object pointer 60 bytes below entry SP.

Two later stock stores within `0x63c6d1fc` copy descriptor words +4 and +0x0c into the horizontal and vertical pitch fields. The crop-enable value is initially zero or is copied from context byte +0x3a4 after an earlier call. A later routine receives its address. This leaves its final value and the producers of both pitches unresolved. The numerical suffix therefore starts separately at `0x636c37b8`, with the pitches, crop flag and geometry supplied. It publishes the vertical and horizontal Q12 origins, then executes the original BL at `0x636c382a` into `0x63c6d466`. The observer checks the outgoing pointers at the next setup call at `0x63c6a4c8`. For extent 181 and height 240, the signed correction is −503 Q12 units. Division toward negative infinity would give −504.

## Aspect fit and edge fields

At `0x636a5f86` in the distinct owner `0x636a5d4c`, the native window evaluates `width/(height/rows)` with binary32 rounding after each division. The code truncates to a whole pixel and calls the existing aligner at `0x63c669e2` to round down to a multiple of two. It publishes the dimensions, Q12 counterparts and related fields in twelve ordered stores. A 641 × 480 image with 240 rows gives an aligned width of 320 pixels. The stock run stops at `0x636a5fe8`.

A second window starts at `0x636a601a` with the side supplied. It multiplies the requested span by the rounded binary32 ratio `height/rows`, truncates and aligns to two pixels. If the aligned span is at least the input width, all three edge fields are zero. Otherwise the first is zero. The second is zero on one side and the aligned span less 52 on the other. The third is the input width plus 52 less the aligned span. The endpoint is `0x636a60c6`. The fixtures cover both sides, equality at the width limit and both signs of the second field.

Each extract and each observation mode verifies the caller prefix, 1,728 crop suffix cases, 105 aspect fits and 192 edge selections. The observed profiles check allowed native PCs, original call arguments and ordered stores. The hook-free runs compare the final bytes and stop PC. An initial receipt failed in case-count serialization. The numerical checks and final receipts reproduced on both stock extractions. At `2ed05404` and `b65bf021` both containing owners already carry DECOMPILED and the alignment callee already carries SPEC_READY. The three numerical windows add no grade. Actual pitch and crop-mode production, and the pixel consumer after object setup, are still outside the evidence.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in panorama_origins; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `panorama_origins.py` | `f13df28e71ce2f28f536e5d67c2113e0bce3b21824a28eebfdb71a3dd81ee8d0` |

## panorama_origins.py

```python
"""Replay stock numerical windows with observed and hook-free profiles."""
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index
from fractions import Fraction
from struct import pack, unpack


def binary32(value):
    return unpack("<f", pack("<f", value))[0]


def fit(width, height, rows):
    ratio = binary32(binary32(height) / binary32(rows))
    return int(binary32(binary32(width) / ratio)) // 2 * 2


def origins(width, height, rows, offset, horizontal, vertical, extent, left, mode):
    q = 4096
    v = ((height - 1) * q - (rows - 1) * vertical) // 2
    if mode:
        h = (extent * q - height * horizontal) // 2
        h += int(Fraction((extent - height) * q, 2 * height)) + left * q
    else:
        span = width - 1 - 2 * (offset // q)
        h = (span * q - (height - 1) * horizontal) // 2
    assert min(v, h + offset) >= 0
    return h + offset, v


def edge_fields(width, height, rows, requested, right):
    pixels_per_row = binary32(binary32(height) / binary32(rows))
    trim = int(binary32(binary32(requested) * pixels_per_row)) // 2 * 2
    if trim >= width:
        return 0, 0, 0
    return 0, 0 if right else trim - 52, width + 52 - trim


BASE, DATA, SP = 0x635c6000, 0x12000000, 0x11000800
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def replay(image, name, observe):
    crop, edge = name == "crop", name == "edge"
    start, stop = (0x636c37b8, 0x63c6a4c8) if crop else (0x636a5f86, 0x636a5fe8)
    if edge:
        start, stop = 0x636a601a, 0x636a60c6
    windows = ([(start, 0x636c382e), (0x63c6d466, 0x63c6d472)] if crop
               else [(start, stop), (0x63c669e2, 0x63c669f2)])
    windows.append((0x635d9b28, 0x635da022))
    pages = {pc & ~4095 for begin, end in windows for pc in range(begin, end)}
    pages.add(stop & ~4095)
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in pages:
        vm.mem_map(page, 4096, 5)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(DATA, 4096, 3)
    vm.mem_map(SP & ~4095, 4096, 3)
    vm.reg_write(a.UC_ARM_REG_C1_C0_2, 0xf00000)
    vm.reg_write(a.UC_ARM_REG_FPEXC, 1 << 30)
    pcs, writes = set(), []
    if observe:
        def code(vm, pc, width, _):
            assert any(lo <= pc and pc + width <= hi for lo, hi in windows), hex(pc)
            pcs.add(pc)

        def write(vm, _, addr, width, value, __):
            if DATA <= addr < DATA + 4096:
                writes.append((addr - DATA, width, value))
            else:
                assert SP-128 <= addr < SP, hex(addr)

        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)

    if crop:
        cases = product((1280, 1921), (239, 240), (120, 160), (4095, 4096, 4097),
                        (1023, 2049), (2001, 3071), (181, 240, 251), (0, 17), (0, 1, 2))
    elif edge:
        cases = product((640, 641, 1280), (480, 720), (120, 240), (1, 13, 26, 27, 159, 160, 161, 800), (0, 1))
    else:
        cases = product((639, 640, 641, 1279, 1280, 1281, 3841), (480, 720, 1080), (119, 120, 239, 240, 241))
    cases = tuple(cases)
    digest = hashlib.sha256()
    signatures = set()
    for case in cases:
        data = bytearray(b"\xa5" * 4096)
        stack = bytearray(256)
        regs = [0] * 13

        def field(where, value, fmt="I"):
            struct.pack_into("<" + fmt, data, where, value)

        if crop:
            w, h, rows, offset, sx, sy, extent, left, mode = case
            for where, value in ((0x710, DATA+0x800), (0x800, DATA+0x900), (0x904, w),
                                 (0x914, h), (0x91c, rows), (0x92c, offset),
                                 (0x384, sx), (0x38c, sy), (0x3c4, mode)):
                field(where, value)
            field(0x1be, extent, "H")
            field(0x1ba, left, "H")
            regs[5:7] = [DATA, DATA+0x700]
            x,y = origins(*case)
            expected = [(0x394, 4, y), (0x390, 4, x)]
            signatures.add((mode, (extent > h) - (extent < h), offset % 4096))
        elif edge:
            width, height, rows, requested, right = case
            regs[4], regs[6], regs[8] = DATA, DATA+0x700, right
            regs[2], regs[3] = height, rows
            field(0x78, width)
            struct.pack_into("<H", stack, 0x5e, requested)
            values = edge_fields(*case)
            expected = [(0x730+i*4,4,v & 0xffffffff) for i,v in enumerate(values)]
            signatures.add(values)
        else:
            width, height, rows = case
            regs[4], regs[6] = DATA, DATA+0x700
            field(0x78, width)
            field(0x7c, height)
            struct.pack_into("<H", stack, 0x5c, rows)
            struct.pack_into("<HH", stack, 0x94, 37, 71)
            aligned = fit(width, height, rows)
            expected = [(0x700+i,4,v) for i,v in (
                (0,aligned),(12,rows*4096),(4,rows),(8,aligned*4096),(16,width),
                (24,37),(20,height),(28,71),(32,0),(36,0),(40,0),(44,0))]
            signatures.add((aligned,rows))
        writes.clear()
        vm.mem_write(DATA, bytes(data))
        vm.mem_write(SP, bytes(stack))
        vm.reg_write(a.UC_ARM_REG_CPSR, 0x33)
        vm.reg_write(a.UC_ARM_REG_FPSCR, 0)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        for reg, value in zip(REG, regs):
            vm.reg_write(reg,value)
        vm.emu_start(start | 1, stop, count=1000)
        assert vm.reg_read(a.UC_ARM_REG_PC) == stop, case
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP - (16 if crop else 0)
        if crop:
            assert [vm.reg_read(REG[i]) for i in (0,1,6)] == [DATA,DATA+0x800,DATA]
            assert vm.reg_read(a.UC_ARM_REG_LR) == 0x63c6d473
        if observe:
            assert writes == expected, (case,writes,expected)
        for addr, width, value in expected:
            assert width == 4
            field(addr,value)
            digest.update(struct.pack("<I", value))
        assert bytes(vm.mem_read(DATA, 4096)) == data, case
    return dict(cases=len(cases), signatures=len(signatures), sha256=digest.hexdigest(),
                pcs=[hex(pc) for pc in sorted(pcs)])


def prefix(image, observe):
    """Run the original caller into the first non-numerical setup call."""
    ranges = ((0x636c63e4,0x636c63ec),(0x636c36dc,0x636c36e8),(0x636c2370,0x636c237e))
    stop = 0x636c8d74
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {x & ~4095 for x, _ in ranges} | {stop & ~4095}:
        vm.mem_map(page, 4096, 5)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(DATA,4096,3)
    vm.mem_map(SP & ~4095,4096,3)
    data = bytearray(4096)
    for where,value in ((0x710,DATA+0x800),(0x800,DATA+0x900),(0x904,1920),
                        (0x914,240),(0x91c,160)):
        struct.pack_into("<I",data,where,value)
    vm.mem_write(DATA,bytes(data))
    pcs = []
    if observe:
        def code(vm, pc, width, _):
            assert any(lo <= pc and pc + width <= hi for lo,hi in ranges), hex(pc)
            pcs.append(hex(pc))
        vm.hook_add(u.UC_HOOK_CODE, code)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(REG[5],DATA)
    vm.reg_write(REG[6],DATA+0x700)
    vm.emu_start(0x636c63e5,stop,count=32)
    assert vm.reg_read(a.UC_ARM_REG_PC) == stop
    assert vm.reg_read(a.UC_ARM_REG_LR) == 0x636c237f
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP-80
    assert [vm.reg_read(REG[i]) for i in (0,4,6)] == [SP-60,DATA,DATA+0x700]
    assert bytes(vm.mem_read(DATA,4096)) == data
    return dict(stop=hex(stop),lr="0x636c237f",dimensions=[1920,240,160],pcs=pcs)


if __name__ == "__main__":
    assert __debug__ and u.__version__ == "2.1.4"
    source = Path(sys.argv[1])
    image = source.read_bytes()
    assert len(image) == 16674456 and hashlib.sha256(image).hexdigest() == IMAGE_SHA256
    result = {"image": IMAGE_SHA256, "index": verify_index(sys.argv[2]), "unicorn": u.__version__}
    result["prefix"] = {label: prefix(image,observe) for label,observe in
                        (("observed",True),("hook_free",False))}
    for name in ("crop", "fit", "edge"):
        observed = replay(image, name, True)
        control = replay(image, name, False)
        assert observed["sha256"] == control["sha256"]
        result[name] = dict(observed=observed, hook_free=control)
    print(json.dumps(result, indent=2))
```
