# E2441 — Typed focus-frame copies and two axis constraints

Four corrected S9R prologue keys behind the original AF overlap and centered-box routes qualify for **UNMAPPED → SPEC_READY**. The original callers enter ahead of the indexed prologues. Each prefix belongs to the method, supplies the first read, and was executed.

| Fixed key | Index bytes | Native entry | Original BL (owner) | Contract |
| --- | ---: | --- | --- | --- |
| `0x63b05892` | 40 | `0x63b05890` | `0x63da4ff6` (`0x63da4ea0`) | Copy-construct an unsigned-halfword camera frame |
| `0x63b073e2` | 38 | `0x63b073e0` | `0x63dac2d4` (`0x63dac2c4`) | Copy-construct a signed-halfword camera frame |
| `0x63dac206` | 64 | `0x63dac202` | `0x63da5af4` (`0x63da5ac0`) | Move the frame origin into the canvas while preserving extent |
| `0x63dac246` | 126 | `0x63dac244` | `0x63dac2de` (`0x63dac2c4`) | Clip frame origins and extents against the canvas |

The two constructors fetch and install their respective original type words and copy four halfwords from offsets +4, +6, +8, and +10. Stock RTTI identifies `Camera::FC::FrameBase<unsigned short>` and `Camera::FC::FrameBase<short>`. The original clip owner uses the second constructor with a signed origin and raw width/height halfwords, then clips its private stack copy. These constructors are distinct from the numerical assignment in E2433, which retains the existing destination type word.

The original centered-box caller subtracts ten from each supplied center and constructs a 20×20 square. For this 20×20 extent, the first constraint routine sets each origin independently to `max(0, min(origin, limit - extent))` on the tested domain where the canvas can contain the extent. It writes origin halfwords only. The original supplied-rectangle clipper intersects each signed half-open input interval with the positive canvas interval and writes coordinates or extents as needed. Its input fixtures include positive-area rectangles crossing either edge and rectangles that fit inside. Fixtures cross horizontal and vertical placements independently at 640×480, 1440×960 and 6000×4000. The placement and clipping cases exercise both outcomes of each original axis check. E2086 additionally documents the raw halfword behavior on edge values and notes that its grades were assigned to the containing owners.

Each extract produced 81 caller-window returns, 27 per independently selected window. The signed constructor and clip are consecutive calls in one window, so the 81 paths give 108 method returns. The verifier checks the original incoming register arguments, LR continuations, destination pointer in r0, SP, preserved registers, exact ordered stores, source preservation, and guarded destination plus surrounding bytes. The longest path takes 53 native instructions against a 100-instruction cap. The three window inputs include prepared caller register and frame values. The test stops at original caller continuations. The descriptor producer, other-angle diagnostic path, and larger caller behavior are outside the booking.

The native clipper returns at `0x63dac290` after 78 bytes. The fixed 126-byte prologue interval extends beyond that return. A separate caller at `0x63d9ee0e` branches to the next routine at `0x63dac292`. The latter routine receives no credit here.

## Prior credit

Checked pinned upstream `2ed054042736695f1dce2ded0bd6491611523475`, prior photographic topic `078f8280ebeb94f199b91ebae2ce52f3c2780bbb`, and frame-geometry topic `3b0028fc6b2aa28aacf4840a39b0c78e3dc76e71`. Ledger ownership searches for the four keys, earlier native entries and Thumb forms returned zero. E2086's evidence and E2155's manual reconciliation enumerate the separate clip, centered-box and expansion owners. E2086 explicitly excludes shared leaf credits. E2437 confirms the AF caller's unsigned copy without crediting its constructor. E2076's saver and E2433's frame assignment have different keys and contracts. Credit only the four prologues above.

## Reproduction

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. Run from the repository root with Python assertions enabled and Unicorn 2.1.4. The stock ILCE-6400 v2.00 image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The verifier pins each stock extract and the corrected 58,144-function SQLite index by SHA-256. Run once per independent extraction. The full JSON receipts agree byte for byte with SHA-256 `07faa19649f2d844d7f7882ba1f88bda562474b3db744c6b86e4c08ddaa38439`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > receipt-a.json
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

## Executable verifier

```python
"""Replay original stock FRAME copy and clip methods through caller windows."""

from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from tools.research.avcam_leaf_specs import Index

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
SP, SOURCE = 0x22000800, 0x22100000
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]
UNSIGNED, SIGNED = 0x644FA520, 0x644FA4E0
ROWS = (
    (0x63B05890, 0x63B05892, 40, 0x63DA4FF6, 0x63DA4EA0),
    (0x63B073E0, 0x63B073E2, 38, 0x63DAC2D4, 0x63DAC2C4),
    (0x63DAC202, 0x63DAC206, 64, 0x63DA5AF4, 0x63DA5AC0),
    (0x63DAC244, 0x63DAC246, 126, 0x63DAC2DE, 0x63DAC2C4),
)
SLICES = {
    "unsigned_copy": ((0x63DA4FF2, 0x63DA4FFA), (0x63B05890, 0x63B058B0)),
    "signed_copy_and_clip": (
        (0x63DAC2CE, 0x63DAC2E2), (0x63B073E0, 0x63B07400),
        (0x63DAC244, 0x63DAC292),
    ),
    "center_fit": ((0x63DA5AD4, 0x63DA5AF8), (0x63DAC202, 0x63DAC244)),
}
CONSTRUCTOR_DATA = {
    "unsigned_copy": (0x63B058B0, 0x63B058B4, 0x645A4370),
    "signed_copy_and_clip": (0x63B07400, 0x63B07404, 0x645A72E8),
}


def page(address):
    return address & ~0xFFF


def tagged_bytes(tag, fields):
    assert len(fields) == 4
    x, y, w, h = fields
    result = bytearray(12)
    pack_into("<I4H", result, 0, tag, x & 0xFFFF, y & 0xFFFF, w, h)
    return bytes(result)


def exercise(raw, lane, shape, placement):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    ranges = SLICES[lane]
    start, stop = ranges[0]
    literals = CONSTRUCTOR_DATA.get(lane, ())
    code_pages = {p for lo, hi in ranges for p in range(page(lo), hi, 4096)}
    for p in code_pages | {page(value) for value in literals}:
        perms = u.UC_PROT_READ | (u.UC_PROT_EXEC if p in code_pages else 0)
        vm.mem_map(p, 4096, perms)
        vm.mem_write(p, raw[p - BASE:p - BASE + 4096])
    fixture = bytearray(b"\x96" * 4096)
    stack = bytearray(b"\xa5" * 4096)
    W, H = shape
    x_index, y_index = placement
    values = [0xAA000000 + i for i in range(len(REG))]
    expected_call_frames = {}
    expected_writes = []

    def store(fields, offset, include_tag=None):
        if include_tag is not None:
            expected_writes.append((offset, 4, include_tag))
        expected_writes.extend(
            (offset + 4 + field * 2, 2, value & 0xFFFF)
            for field, value in enumerate(fields)
        )

    if lane == "unsigned_copy":
        w, h = W // 5, H // 4
        x, y = (0, W // 3, W - w)[x_index], (0, H // 3, H - h)[y_index]
        fields = (x, y, w, h)
        fixture[:12] = tagged_bytes(UNSIGNED, fields)
        values[0] = SOURCE
        destination = SP + 0x28
        expected_call_frames[0x63B05890] = (destination, SOURCE)
        store(fields, destination, UNSIGNED)
    elif lane == "signed_copy_and_clip":
        w, h = W // 5, H // 4
        x, y = (-w // 3, W // 3, W - w // 2)[x_index], (-h // 3, H // 3, H - h // 2)[y_index]
        fields = (x, y, w, h)
        fixture[:12] = tagged_bytes(SIGNED, fields)
        values[5:8] = [W, H, SOURCE]
        destination = SP + 4
        expected_call_frames[0x63B073E0] = (destination, SOURCE)
        expected_call_frames[0x63DAC244] = (destination, W, H)
        store(fields, destination, SIGNED)
        axes = ((4, x, w, W), (6, y, h, H))
        for offset, origin, extent, _ in axes:
            if origin < 0:
                expected_writes.extend(((destination + offset + 4, 2, origin + extent),
                                        (destination + offset, 2, 0)))
        for offset, origin, extent, limit in axes:
            if origin + extent > limit:
                expected_writes.append((destination + offset + 4, 2, limit - origin))
        x0, y0 = max(x, 0), max(y, 0)
        fields = (x0, y0, min(x + w, W) - x0, min(y + h, H) - y0)
        assert fields[2] > 0 and fields[3] > 0
    else:
        cx, cy = (2, W // 2, W - 3)[x_index], (3, H // 2, H - 4)[y_index]
        values[5:7] = [SOURCE + 0x40, SOURCE]
        pack_into("<2H", fixture, 4, cx, cy)
        pack_into("<2H", fixture, 0x44, W, H)
        destination = SP + 4
        stack[0x804:0x810] = tagged_bytes(SIGNED, (0, 0, 1, 1))
        expected_call_frames[0x63DAC202] = (destination, W, H)
        store((cx - 10, cy - 10, 20, 20), destination)
        axes = ((4, cx - 10, W), (6, cy - 10, H))
        for offset, origin, _ in axes:
            if origin < 0:
                expected_writes.append((destination + offset, 2, 0))
        for offset, origin, limit in axes:
            if origin + 20 > limit:
                expected_writes.append((destination + offset, 2, limit - 20))
        fields = (max(0, min(cx - 10, W - 20)), max(0, min(cy - 10, H - 20)), 20, 20)

    for p, buf, perms in ((SOURCE, fixture, 1), (page(SP), stack, 3)):
        vm.mem_map(p, 4096, perms)
        vm.mem_write(p, bytes(buf))
    for register, value in zip(REG, values):
        vm.reg_write(register, value)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    instructions, writes, frames = [], [], []

    def code(_cpu, pc, width, _unused):
        assert any(lo <= pc and pc + width <= hi for lo, hi in ranges), hex(pc)
        instructions.append(pc)
        if pc in expected_call_frames:
            args = expected_call_frames[pc]
            assert tuple(vm.reg_read(register) for register in REG[:len(args)]) == args
            return_pc = next(site + 4 for entry, _, _, site, _ in ROWS if entry == pc)
            assert vm.reg_read(a.UC_ARM_REG_LR) == return_pc | 1
            if lane == "center_fit":
                assert vm.mem_read(destination, 12) == tagged_bytes(SIGNED, (cx - 10, cy - 10, 20, 20))
            if pc == 0x63DAC244:
                assert vm.mem_read(destination, 12) == fixture[:12]
            frames.append(pc)

    def access(_cpu, kind, address, width, value, _unused):
        if SP - 8 <= address < address + width <= SP:
            return
        if kind == u.UC_MEM_WRITE:
            assert destination <= address < address + width <= destination + 12
            writes.append((address, width, value & ((1 << (8 * width)) - 1)))
        else:
            assert address in literals or SOURCE <= address < address + width <= SOURCE + 0x48 or (
                destination <= address < address + width <= destination + 12)

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    vm.emu_start(start | 1, stop, count=100)
    assert vm.reg_read(a.UC_ARM_REG_PC) == stop
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert vm.reg_read(a.UC_ARM_REG_R0) == destination
    if lane == "signed_copy_and_clip":
        values[4] = values[3]  # The real caller preserves its incoming destination in r4.

    assert [vm.reg_read(register) for register in REG[4:12]] == values[4:12]
    assert frames == list(expected_call_frames)
    assert all(key in instructions for entry, key, *_ in ROWS if entry in frames)
    assert writes == expected_writes, (lane, shape, placement, writes, expected_writes)
    offset = destination - page(SP)
    stack[offset:offset + 12] = tagged_bytes(UNSIGNED if lane == "unsigned_copy" else SIGNED, fields)
    assert vm.mem_read(SP, 2048) == stack[0x800:]
    assert vm.mem_read(SOURCE, 4096) == fixture
    return (lane, shape, placement, fields, instructions, writes)


def verify(image, index):
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    assert u.__version__ == "2.1.4"
    raw = image.read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert sha256(index.read_bytes()).hexdigest() == INDEX_SHA

    def word(address):
        return unpack_from("<I", raw, address - BASE)[0]

    for native, slot, tag, name in (
        (0x63B05890, 0x645A4370, UNSIGNED, b"N6Camera2FC9FrameBaseItEE"),
        (0x63B073E0, 0x645A72E8, SIGNED, b"N6Camera2FC9FrameBaseIsEE"),
    ):
        assert (native + 8 + word(native + 0x20) + word(native + 0x24)) & 0xFFFFFFFF == slot
        assert word(slot) + 8 == tag
        offset = word(word(tag - 4) + 4) - BASE
        assert raw[offset:offset + len(name) + 1] == name + b"\0"

    fixed_index = Index(index)
    assert all(fixed_index.shard(row[1]) == '9R' for row in ROWS)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM function").fetchone() == (58144,)
        sibling = db.execute("SELECT caller_va FROM call_edge WHERE site_va=? AND callee_va=?",
                             (0x63D9EE0E, 0x63DAC292)).fetchall()
        assert sibling == [(0x63D9ECC2,)]
        for native, key, size, site, owner in ROWS:
            assert db.execute("SELECT size, region, origins FROM function WHERE va=?", (key,)).fetchone() == (
                size, "code", "prologue")
            assert db.execute("SELECT va FROM function WHERE va IN (?,?,?)", (native, native | 1, key | 1)).fetchall() == []
            result = db.execute("SELECT caller_va FROM call_edge WHERE site_va=? AND callee_va=?", (site, native)).fetchall()
            assert result == [(owner,)], (hex(site), result)

    runs = [exercise(raw, lane, shape, placement) for lane, shape, placement in
            product(SLICES, ((640, 480), (1440, 960), (6000, 4000)), product(range(3), repeat=2))]
    return {
        "image_sha256": IMAGE_SHA,
        "index_sha256": INDEX_SHA,
        "returns_per_caller": dict(Counter(run[0] for run in runs)),
        "indexed_keys": [hex(row[1]) for row in ROWS],
        "max_instructions": max(len(run[-2]) for run in runs),
        "traces": runs,
    }


if __name__ == "__main__":
    print(json.dumps(verify(*map(Path, sys.argv[1:])), indent=2))
```
