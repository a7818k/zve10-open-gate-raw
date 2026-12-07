# E2442 — Numerical rectangle update step selection

The stock replay supports the S9R transition at `0x63da2ac4` **UNMAPPED → SPEC_READY**. The corrected 58,144-row index identifies a 72-byte prologue. The sole indexed incoming BL, at `0x63da2bb6` in the rectangle update owner `0x63da2b64`, calls `0x63da2ac0`. That four-byte prefix computes the address of the scalar input and is part of the native method.

The fixed interval ends at `0x63da2b0c`. Its final halfword starts a separate method at `0x63da2b0a`, the target of the owner's next call. Only the numerical method ending immediately before that instruction receives credit.

Let `q = u64[object+0x2c8]`. The original entry returns zero if `q > 1000 * u8[object+0x53]`. Otherwise it picks `u8[object+0x4e]` when r1 is zero and `u8[object+0x57]` otherwise. It returns that value unchanged at or below `1000 * u8[object+0x54]`, and divides it by two with upward rounding above that threshold. The comparisons are unsigned and use both words of the scalar. The outer gate takes precedence when the two threshold values are equal or reversed.

The original owner computes the selector in r6 from the prepared rectangle slot in r4. Slots 0 and 2 use the second byte and slots 1 and 3 use the first. Separate bounded windows execute the original selector computation at `0x63da2b78` and the original call and continuation from `0x63da2bb2`. The latter returns from the leaf at `0x63da2bba` and stores its result as the first stack argument to the next geometry call, reached at `0x63da2c2a`. The verifier also checks the four doubled-center coordinates calculated from the two input rectangles in that same window. It stops before the next method. The slot, thresholds, 64-bit scalar, and rectangle records are prepared inputs. The source and physical units of the scalar are unresolved. The tested threshold orderings demonstrate the numeric contract under these inputs.

Both independent ILCE-6400 V2.00 extracts produced 288 exact returns and argument handoffs, including full, rounded-half, and zero steps. Tests cross three positive canvas sizes, four valid slots, three gate orderings, and eight comparison values. Five values test the thresholds and surrounding values. Zero, 2³² and 2⁶⁴ − 1 provide arithmetic controls. Physical acquisition of these values is outside the fixture. For each run, the verifier checks the original incoming arguments, LR and original return, SP, bounded memory, five ordered argument writes and the unchanged source. The longest combined path was 64 native instructions.

The exact fixed key, native entry, and Thumb aliases have no owning grade in current merged branch `b466cc5de575bf140caf11a2d0d889fbf4b95e3e` or upstream `2ed054042736695f1dce2ded0bd6491611523475`. The existing E7020 and E7034 entries in `docs/avcam-map/linked-decompiled-functions-4.jsonl` and `docs/avcam-map/linked-v4-upgrades-1.jsonl` credit the enclosing owner. E2101's separately booked square-side interpolation starts at `0x63da2a68`; `0x63da2ac0` is its exclusive code-range endpoint. E2441's copy and axis constraint methods are distinct.

## Reproduction

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. From the repository root, run with assertions enabled and Unicorn 2.1.4. The stock ILCE-6400 v2.00 image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The verifier pins each stock extract and the corrected function index by SHA-256. The two full receipts match byte for byte with SHA-256 `517f27645a30a70e8945b7e165dc952c76aac12ca765198e2c08f365d4fd4f49`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > receipt-a.json
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

## Executable verifier

```python
"""Measure the stock numeric selector and its handoff to the four-frame owner."""

from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack
import sys

from tools.research.avcam_leaf_specs import Index

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
ENTRY, KEY, CALL, OWNER = 0x63DA2AC0, 0x63DA2AC4, 0x63DA2BB6, 0x63DA2B64
MODE, MODE_END = 0x63DA2B78, 0x63DA2B88
WINDOW, HANDOFF = 0x63DA2BB2, 0x63DA2C2A
CODE = ((MODE, MODE_END), (WINDOW, HANDOFF), (ENTRY, 0x63DA2B0A))
OBJ, SP = 0x22000000, 0x22100800
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def replay(raw, slot, scale, shape, thresholds):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    page = ENTRY & ~4095
    vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(page, raw[page - BASE:page - BASE + 4096])
    fixture = bytearray(b"\x91" * 4096)
    stack = bytearray(b"\xa5" * 4096)
    w, h = shape
    first_x, first_y, rw, rh = w // 4 + slot, h // 4 + slot, w // 8, h // 8
    second_x, second_y = first_x + 7, first_y + 9
    block = slot * 0x34
    pack_into("<4H", fixture, block + 0x20C, first_x, first_y, rw, rh)
    pack_into("<4H", fixture, block + 0x218, second_x, second_y, rw + 3, rh + 4)
    gate, halve = thresholds
    for offset, value in ((0x4E, 7), (0x4F, 13), (0x50, 17), (0x53, gate),
                          (0x54, halve), (0x57, 14), (0x58, 19), (0x59, 23)):
        fixture[offset] = value
    pack_into("<Q", fixture, 0x2C8, scale)
    for address, data, perms in ((OBJ, fixture, 1), (SP & ~4095, stack, 3)):
        vm.mem_map(address, 4096, perms)
        vm.mem_write(address, bytes(data))
    for i, register in enumerate(REG):
        vm.reg_write(register, 0x51000000 + i)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_R4, slot)
    vm.reg_write(a.UC_ARM_REG_R5, OBJ)

    paired = slot in (0, 2)
    selected = 14 if paired else 7
    if scale > 1000 * gate:
        expected = 0
    elif scale > 1000 * halve:
        expected = (selected + 1) // 2
    else:
        expected = selected
    pcs, writes = [], []

    def code(_cpu, pc, width, _unused):
        assert any(lo <= pc and pc + width <= hi for lo, hi in CODE), hex(pc)
        pcs.append(pc)
        if pc == ENTRY:
            assert vm.reg_read(REG[0]) == OBJ
            assert vm.reg_read(REG[1]) == int(paired)
            assert vm.reg_read(a.UC_ARM_REG_LR) == (CALL + 4) | 1
        if pc == CALL + 4:
            assert vm.reg_read(REG[0]) == expected
            assert vm.reg_read(a.UC_ARM_REG_SP) == SP
            assert vm.reg_read(REG[4]) == slot
            assert vm.reg_read(REG[5]) == OBJ
            assert vm.reg_read(REG[6]) == int(paired)

    def access(_cpu, kind, address, width, value, _unused):
        if SP - 16 <= address < address + width <= SP:
            return
        if kind == u.UC_MEM_WRITE:
            assert address in (SP, SP + 4, SP + 8, SP + 12, SP + 16) and width == 4
            writes.append((address - SP, value))
        else:
            assert OBJ <= address < address + width <= OBJ + 0x2D0

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    vm.emu_start(MODE | 1, MODE_END, count=10)
    assert vm.reg_read(a.UC_ARM_REG_PC) == MODE_END
    assert vm.reg_read(REG[6]) == int(paired)
    vm.emu_start(WINDOW | 1, HANDOFF, count=140)
    assert vm.reg_read(a.UC_ARM_REG_PC) == HANDOFF and pcs.count(KEY) == 1
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert vm.reg_read(REG[9]) == expected
    assert tuple(vm.reg_read(register) for register in REG[:4]) == (
        OBJ, 2 * first_x + rw, 2 * second_x + rw + 3, OBJ + block + 0x1F8)
    expected_args = (expected, 0, 23 if paired else 17,
                     2 * first_y + rh, 2 * second_y + rh + 4)
    assert unpack("<5I", vm.mem_read(SP, 20)) == expected_args
    assert writes == [(off, expected_args[off // 4]) for off in (12, 16, 8, 0, 4)]
    assert vm.mem_read(SP + 20, 32) == b"\xa5" * 32
    assert vm.mem_read(OBJ, 4096) == fixture
    return (slot, scale, shape, thresholds, int(paired), expected, pcs, writes)


def verify(image, index):
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    assert u.__version__ == "2.1.4"
    raw = image.read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert sha256(index.read_bytes()).hexdigest() == INDEX_SHA
    assert Index(index).shard(KEY) == "9R"
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM function").fetchone() == (58144,)
        sibling = db.execute("SELECT caller_va FROM call_edge WHERE site_va=? AND callee_va=?",
                             (HANDOFF, 0x63DA2B0A)).fetchall()
        assert sibling == [(OWNER,)]
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (KEY,)).fetchone() == (
            72, "code", "prologue")
        assert db.execute("SELECT va FROM function WHERE va IN (?,?,?)", (ENTRY, ENTRY | 1, KEY | 1)).fetchall() == []
        assert db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=?", (ENTRY,)).fetchall() == [
            (CALL, OWNER)]
    cases = [replay(raw, *case) for case in product(
        range(4), (0, 8000, 12000, 12001, 28000, 28001, 0x100000000, 0xffffffffffffffff),
        ((640, 480), (1440, 960), (6000, 4000)), ((28, 12), (12, 12), (12, 28)),
    )]
    assert {case[-3] for case in cases} == {0, 4, 7, 14}
    return {
        "image_sha256": IMAGE_SHA,
        "index_sha256": INDEX_SHA,
        "indexed_key": hex(KEY),
        "returns": len(cases),
        "results_by_value": dict(sorted(Counter(case[-3] for case in cases).items())),
        "max_instructions": max(len(case[-2]) for case in cases),
        "cases": cases,
    }

if __name__ == "__main__":
    print(json.dumps(verify(*map(Path, sys.argv[1:])), indent=2))
```
