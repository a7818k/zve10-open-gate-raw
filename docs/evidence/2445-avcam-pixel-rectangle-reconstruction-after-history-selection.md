# E2445 — Pixel rectangle reconstruction after center and extent selection

The stock caller sets r6 to 2 at 0x63da2bd6 for all four slots.
It copies ip to [SP+8] at 0x63da2c18 and sets r9 to 1 at 0x63da2c3e.
All four original history calls return with these working values intact.
An earlier isolated replay injected a slot-dependent value into r6. This record supersedes that interpretation by running continuously from the four history calls through the reconstruction.

For an axis, let C and W be the selected doubled center and extent.
Let P and V be the prior output origin and extent. Let T be the
nonnegative small word loaded from [SP+8]. With all intermediates in the
tested coordinate range, the original reconstructs the axis as follows.

```text
Q = trunc_toward_zero((C - W) / 2)
A = 2*Q + W
B = 2*P + V
R = 2*T
S = min(max(B, A-R), A+R)
output = (trunc_toward_zero((S-W) / 2), W)
```

The division helper adds the input sign bit, logically shifts one bit
right, and keeps 16 bits. The clamp returns the signed low halfword.
The joined fixtures keep both subtraction numerators nonnegative and
exercise odd numerators on both axes at each conversion. Negative numerators and signed wrap lie outside the joined fixtures.

On the example in the receipt, the prior, first and candidate source
rectangles are positive-area and entirely inside the 640x480 canvas.
The selected doubled centers (466, 351) and extents (41, 30) reconstruct
origins (212, 160). The transformed targets (465, 350) and prior values
(456, 365) with radius 6 produce clamped values (459, 356). The final
pixel rectangle is (209, 163, 41, 30).

The joined verifier executes continuously from 0x63da2bd0 to 0x63da2d1a
and uses the intermediate hook solely for observation. It supplies
the earlier setup inputs, prior history and three synthetic rectangles
per case. It verifies all four history-call inputs, the accepted values,
ordered object writes, the complete guarded object and allowed code and
memory ranges. All clamp outcomes occur on both axes. With a narrower
initial range of prior origins the cases passed their per-path assertions
but missed X lower clipping, which the coverage assertion rejected.
The expanded range covers X lower clipping without exceeding fixture bounds.

Both stock ILCE-6400 v2.00 extracts reproduce 1,296 uninterrupted paths
and 5,184 calls with 213 instructions on the longest path under a cap of
240. Both receipts have SHA-256
b2da55a27cb91544690f1daa612bbc7a5775eeb84386cba626b60e318d7c1433.
This run ends before the epilogue and does not establish threshold
selection, temporal operation, sensor input provenance or physical behavior.

The stock SHA-256 of owner 0x63da2b64's 444 bytes is
de3ba1e5e47cfbd16bb026bdc2385212065221727d94841f8f07cb33d3a82200.
At d39fa953 and 2ed05404 the E7020 DECOMPILED row and the E7034 SPEC_READY
upgrade row are identical across refs and match that body hash.
The E2443 history receiver at 0x63da2b0c is separately credited.
The joined run adds numerical evidence and zero new grade credit.


## Reproduction

Save the Python fence as `reconstruct.py` in a temporary directory named by `PACKET`. Use Python with assertions and Unicorn 2.1.4 from the repository root. Both extraction paths yielded the same 16,674,456-byte ILCE-6400 v2.00 image, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, mapped at `0x635c6000`. Set `IMAGE_A` and `IMAGE_B` to those images.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/reconstruct.py" "$IMAGE_A" "$INDEX" > "$PACKET/frame-a.json"
python -B "$PACKET/reconstruct.py" "$IMAGE_B" "$INDEX" > "$PACKET/frame-b.json"
cmp "$PACKET/frame-a.json" "$PACKET/frame-b.json"
```

## reconstruct.py

```python
"""Replay stock history selection and reconstruction without mutating the handoff."""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
OWNER, START, HANDOFF, STOP = 0x63DA2B64, 0x63DA2BD0, 0x63DA2C7C, 0x63DA2D1A
HALF, HISTORY, CLAMP = 0x63DA283A, 0x63DA2B0A, 0x63DA2B4C
OBJ, SP = 0x22000000, 0x22100800
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def history(reference, candidate, bound, state, reset):
    if reference != candidate:
        delta = 1 if reference > candidate else -1
        distance = max(0, state * delta)
        if distance < bound:
            distance += 1
        state = distance * delta
    if abs(state) < bound:
        return candidate, state
    return reference, 0 if reset else state


def half(value):
    return value // 2 if value >= 0 else -((-value) // 2)


def rectangle_fits(rectangle, shape):
    x, y, w, h = rectangle
    return 0 <= x < x+w <= shape[0] and 0 <= y < y+h <= shape[1]


def run(raw, shape, slot, cap, direction, phase):
    w, h = shape
    first = (w//3, h//3, 2*(w//32), 2*(h//32)+1)
    dx, dy, dw, dh = direction
    second = (first[0]+dx, first[1]+dy, first[2]+dw, first[3]+dh)
    prior = (first[0]+2*(phase-4), first[1]+2*(4-phase), first[2]+2, first[3]+2)
    assert all(rectangle_fits(rect, shape) for rect in (first, second, prior))

    fixture = bytearray(b"\x91" * 4096)
    slot_offset = 0x34 * slot
    block = OBJ + slot_offset
    for offset, rectangle in ((0x208, first), (0x214, second), (0x220, prior)):
        pack_into("<I4H", fixture, slot_offset+offset, 0x644FA520, *rectangle)
    width_cap, base = (19, 3) if slot in (0, 2) else (13, 5)
    reference = (2*first[0]+first[2], 2*first[1]+first[3], *first[2:])
    candidate = (2*second[0]+second[2], 2*second[1]+second[3], *second[2:])
    operands, accepted, expected_writes = [], [], []
    for i, bound in enumerate((cap, cap, width_cap, width_cap)):
        state = (-bound-1, -bound, -bound+1, -1, 0, 1, bound-1, bound, bound+1)[(phase+i)%9]
        offset = 0x1f8+4*i
        pack_into("<i", fixture, slot_offset+offset, state)
        result, after = history(reference[i], candidate[i], bound, state, i>=2)
        accepted.append(result)
        operands.append((OBJ, reference[i], candidate[i], block+offset, bound, int(i>=2)))
        expected_writes.append((offset, 4, after & 0xFFFFFFFF))

    ax, ay, width, height = accepted
    origin_x, origin_y = half(ax-width), half(ay-height)
    assert rectangle_fits((origin_x, origin_y, width, height), shape)
    targets = (2*origin_x+width, 2*origin_y+height)
    previous = (2*prior[0]+prior[2], 2*prior[1]+prior[3])
    radius = base << 1
    constrained_x, constrained_y = [sorted((p, t-radius, t+radius))[1]
                                     for p, t in zip(previous, targets)]
    final_x, final_y = half(constrained_x-width), half(constrained_y-height)
    final = (final_x, final_y, width, height)
    assert rectangle_fits(final, shape) and min(final) > 0
    expected_writes.extend((offset, 2, value) for offset, value in (
        (0x218, origin_x), (0x21c, width), (0x21e, height), (0x21a, origin_y),
        (0x224, constrained_x), (0x226, constrained_y), (0x224, final_x),
        (0x228, width), (0x22a, height), (0x226, final_y),
    ))

    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    page = START & ~4095
    vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(page, raw[page-BASE:page-BASE+4096])
    vm.mem_map(OBJ, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(OBJ, bytes(fixture))
    vm.mem_map(SP & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(SP & ~4095, b"\xa5" * 4096)
    for i, value in {4:slot, 5:OBJ, 8:width_cap, 9:cap, 12:base}.items():
        vm.reg_write(REG[i], value)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    pcs, stores, calls, handoffs = [], [], [], []

    def code(_cpu, pc, width, _data):
        assert any(lo <= pc < pc+width <= hi for lo, hi in (
            (START, STOP), (HALF, HALF+10), (HISTORY, OWNER)))
        pcs.append(pc)
        if pc == HISTORY:
            incoming = tuple(vm.reg_read(register) for register in REG[:4])
            extra = unpack_from("<2I", vm.mem_read(SP, 8))
            assert incoming + extra == operands[len(calls)]
            calls.append(pc)
        if pc == HANDOFF:
            x, r = (unpack_from("<I", vm.mem_read(SP+offset, 4))[0] for offset in (20, 8))
            y, w, h, m, shift = (vm.reg_read(REG[i]) for i in (11, 7, 0, 6, 9))
            assert (x, y, w, h, m, shift, r) == (*accepted, 2, 1, base)
            handoffs.append((x, y, w, h, m, shift, r))

    def memory(_cpu, event, address, width, value, _data):
        if SP-16 <= address < address+width <= SP+24:
            return
        assert block+0x1f8 <= address < address+width <= block+0x22c
        if event == u.UC_MEM_WRITE:
            stores.append((address-block, width, value))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(START | 1, STOP, count=240)
    assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert len(calls) == 4 and len(handoffs) == 1
    assert pcs.count(HALF) == 4 and pcs.count(CLAMP) == 2
    assert stores == expected_writes, (stores, expected_writes)
    for offset, count, value in expected_writes:
        pack_into("<H" if count == 2 else "<I", fixture, slot_offset+offset, value)
    assert vm.mem_read(OBJ, 4096) == fixture
    assert vm.mem_read(SP+24, 32) == b"\xa5" * 32
    return (shape, slot, cap, direction, phase, first, second, prior, handoffs[0],
            pcs, stores, targets, previous, radius, final)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("index", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert u.__version__ == "2.1.4"
    raw = args.image.read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert sha256(args.index.read_bytes()).hexdigest() == INDEX_SHA
    with sqlite3.connect(args.index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM function").fetchone() == (58144,)
        for key, size in ((OWNER, 444), (0x63DA2B0C, 88)):
            assert db.execute("SELECT size FROM function WHERE va=?", (key,)).fetchone() == (size,)
    shapes = ((640, 480), (1440, 960), (6000, 4000))
    directions = ((-3, 4, 1, -1), (0, -3, 0, 1), (3, 0, -1, 0))
    cases = [run(raw, *case) for case in product(
        shapes, range(4), (0, 4, 7, 14), directions, range(9))]
    regimes = Counter()
    mismatches = Counter()
    for c in cases:
        for i in range(2):
            target, previous, radius = c[11][i], c[12][i], c[13]
            regimes[(str(i), "lower" if previous < target-radius else
                     "upper" if previous > target+radius else "inside")] += 1
            mismatches[(str(i), "first_half_odd")] += (c[8][i]-c[8][i+2]) % 2
            mismatches[(str(i), "second_half_odd")] += (
                sorted((previous, target-radius, target+radius))[1]-c[8][i+2]) % 2
    assert len(regimes) == 6 and all(mismatches.values()), (regimes, mismatches)
    print(json.dumps({
        "image_sha256": IMAGE_SHA, "index_sha256": INDEX_SHA,
        "unicorn_version": u.__version__,
        "start": hex(START), "handoff": hex(HANDOFF), "stop": hex(STOP),
        "joined_cases": len(cases),
        "passes_by_canvas": {"x".join(map(str, shape)): sum(c[0] == shape for c in cases)
                              for shape in shapes},
        "history_calls": 4 * len(cases),
        "highest_instruction_count": max(len(c[9]) for c in cases),
        "axis_regimes": {" ".join(k): v for k, v in sorted(regimes.items())},
        "axis_odd_differences": {" ".join(k): v for k, v in sorted(mismatches.items())},
        "example": next(c[:9] + c[11:] for c in cases if
                        (c[8][0]-c[8][2]) % 2 and (c[8][1]-c[8][3]) % 2),
        "trace_sha256": sha256(json.dumps(cases, separators=(",", ":")).encode()).hexdigest(),
    }, indent=2))


if __name__ == "__main__":
    main()
```
