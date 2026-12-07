# E2519 — Color table length and paired endpoint corrections

The photographic color reader at `0x63ad5fb0` takes an unsigned input word and returns two packed unsigned halfwords. [E2516](2516-avcam-reciprocal-color-table-reader-and-pair-normalization.md) reached its return on the four-row reciprocal path. This replay exercises raw and reciprocal coordinates, recomputation at the table ends, and the stock limits on table length.

The verifier starts at the reader and separately at the original dispatcher BL at `0x63ad64b0`. That BL returns to `0x63ad64b4`. The calibration object and incoming word are staged. Each entry executes the packaged interpolation and clamping code.

## Selecting a segment

The reader clips the input word to 1–65,535 and the signed value `count_byte − 1` to 2–19. The latter is the last one-based segment index. The minimum uses three entries and the maximum uses twenty. The verifier supplies all twenty halfwords per array in its count-boundary controls, including counts 0, 1, 2, 21 and 255. It checks the selected segment just before the two lane lookups. Every interior knot of each tested effective table has probes immediately below, at and above it.

For a descending table the reader advances on equality at an interior knot. With bit 0 of byte +6 clear, it uses the positive halfword knots directly. With bit 0 set, it transforms the query and both selected knots by rounded reciprocal `floor((0x7a120000 + floor(v/2)) / v)`. If the transformed knots are equal, the scalar returns the first ordinate. In the other cases it adds the signed interpolation step, divided toward zero, to the first ordinate. [E2364](2364-avcam-signed-color-interpolation-and-scalar-packing.md) verifies that scalar independently. The paired replays include raw equal endpoints and different positive knots whose reciprocals coincide.

## Correcting both color lanes

At the first segment, A below 1 is pinned to 1. The code uses the original A ordinates as the axis and recomputes B at that boundary. It then tests the updated B against 65,535 and can pin B and recompute A. At the final segment the sequence tests A above 65,535 and then B below 1. In either case equality at the boundary skips that correction. Interior segments proceed directly to the final two independent signed clamps. The routine packs A low and B high.

| Raw input and segment | Initial pair | Pair after both ordered corrections |
| --- | --- | --- |
| 9,600, first | −1,000 and 67,000 | 465 and 65,535 |
| 400, last | 66,500 and −900 | 65,460 and 1 |

The first segment executes its recomputations at `0x63ad60be` and `0x63ad60f8`. The last segment uses `0x63ad6132` and `0x63ad6168`. The verifier checks the five complete 64-bit arguments at every interpolation call, the order of the four conditional calls, and the packed return. Ten reciprocal extrapolation fixtures produce one positive and one negative intermediate with magnitude above 2³². Other cases exercise a constant correction axis, both coordinate policies, exact cutoffs and full-width input clamping.

Both extractions pass 822 fixtures at two entry sites with hooks and again without them, or 1,644 observed and 1,644 hook-free returns per extract. The observed runs cover all 186 local instruction starts and both outcomes of all nine explicit local conditional branches. Early experiments corrected the signed endpoint ordering for the B-triggered recomputations. The oracle derives both cascade examples from the staged table.

## Ownership

The original 506-byte reader ends with its four-byte POP at `0x63ad61a6`. The fixed row spans 528 bytes. Its existing **DECOMPILED** grade from E2516 moves to **SPEC_READY** for positive descending or coincident knots, valid halfword arrays and the local packed output. The proof assumes readable calibration backing for the effective count and positive reciprocal divisors. Live calibration provenance, preparation of the enclosing dispatcher and normalization after the reader return are outside this grade. The scalar, dispatcher and final clamps receive no additional credit.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_edges; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_edges.py` | `c2515fadc1c95d91b6ddb826a44ad6c388f739dfa175053ea35606ce2509b9be` |

## color_edges.py

```python
"""Bounded stock replay of raw-coordinate lookup and paired lane corrections."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

BASE, MODE, POINTER_B = 0x635c6000, 0x12002000, 0x645a5c48
STACK = 0x12000000

def R(i):
    return getattr(a, f"UC_ARM_REG_R{i}")


def contains(ranges, addr, width):
    return any(lo <= addr < addr + width <= hi for lo, hi in ranges)


def clamp(value):
    return min(65535, max(1, value))


def trunc(numerator, divisor):
    assert divisor > 0
    return (abs(numerator) // divisor) * (-1 if numerator < 0 else 1)

from index_identity import IMAGE_SHA256 as SHA, verify_index

ENTRY, END = 0x63AD5FB0, 0x63AD61AA
CALL, CONTINUATION, STOP = 0x63AD64B0, 0x63AD64B4, 0x13000000
KNOTS = (6400, 3200, 1600, 800)
EDGE_CALLS = dict(hot_a_low=0x63AD60BE, hot_b_high=0x63AD60F8,
                  cold_a_high=0x63AD6132, cold_b_low=0x63AD6168)
CODE = ((ENTRY, END), (CALL, CONTINUATION), (0x635d9b28,0x635da034),
        (0x63d115f8,0x63d11606), (0x63d8df78,0x63d8df86), (0x63d90234,0x63d902c6),
        (0x63ac40c8,0x63ac40fe), (0x63ac412c,0x63ac415e), (0x63ac4194,0x63ac4510))



def model(word, lane_a, lane_b, reciprocal, knots, count):
    knots = knots[:max(3, min(20, count))]
    x = clamp(word)
    segment = sum(x <= knot for knot in knots[1:-1])
    left, right = knots[segment:segment + 2]
    values_a = lane_a[segment:segment + 2]
    values_b = lane_b[segment:segment + 2]
    if reciprocal:
        x, left, right = ((0x7A120000 + v // 2) // v for v in (x, left, right))
    calls = []

    def interpolate(point, coordinates, outputs):
        calls.append((point, *coordinates, *outputs))
        x0, x1 = coordinates
        y0, y1 = outputs
        if x0 == x1:
            return y0
        if x1 < x0:
            return y0 + trunc((x0 - point) * (y1 - y0), x0 - x1)
        return y0 + trunc((point - x0) * (y1 - y0), x1 - x0)

    raw_a = interpolate(x, (left, right), values_a)
    raw_b = interpolate(x, (left, right), values_b)
    corrected_a, corrected_b = raw_a, raw_b
    edges = []
    if segment == 0:
        if corrected_a < 1:
            edges.append("hot_a_low")
            corrected_a = 1
            corrected_b = interpolate(1, values_a, values_b)
        if corrected_b > 65535:
            edges.append("hot_b_high")
            corrected_b = 65535
            corrected_a = interpolate(65535, values_b, values_a)
    elif segment == len(knots) - 2:
        if corrected_a > 65535:
            edges.append("cold_a_high")
            corrected_a = 65535
            corrected_b = interpolate(65535, values_a, values_b)
        if corrected_b < 1:
            edges.append("cold_b_low")
            corrected_b = 1
            corrected_a = interpolate(1, values_b, values_a)
    return dict(segment=segment + 1, raw=[raw_a, raw_b], edges=edges, calls=calls,
                corrected=[corrected_a, corrected_b],
                packed=clamp(corrected_a) | (clamp(corrected_b) << 16))


def replay(image, start, word, lane_a, lane_b, reciprocal, expected, observed, knots, count):
    read_ranges = ((ENTRY+0x1fc,ENTRY+0x208), (POINTER_B,POINTER_B+4),
                   (MODE+6,MODE+7), (MODE+0x1f,MODE+0x20), (STACK+1024,STACK+2048),
                   *((MODE+off,MODE+off+2*len(knots)) for off in (0x20,0x48,0x70)))
    engine = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    engine.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    code_pages = {page for lo, hi in CODE for page in range(lo & ~4095, (hi + 4095) & ~4095, 4096)}
    for page in sorted(code_pages | {POINTER_B & ~4095}):
        engine.mem_map(page, 4096, 5 if page in code_pages else 1)
        engine.mem_write(page, image[page - BASE:page - BASE + 4096])
    engine.mem_map(STOP, 4096, 5)
    engine.mem_map(STACK, 4096, 3)
    engine.mem_map(MODE, 4096, 1)
    engine.mem_write(POINTER_B, pack("<I", MODE))
    engine.mem_write(MODE + 6, bytes([0xa0 | reciprocal]))
    engine.mem_write(MODE + 0x1F, bytes([count]))
    for offset, values in ((0x20, lane_a), (0x48, lane_b), (0x70, knots)):
        engine.mem_write(MODE + offset, pack("<" + "H"*len(values), *values))
    engine.reg_write(a.UC_ARM_REG_SP, STACK + 2048)
    engine.reg_write(a.UC_ARM_REG_LR, STOP | 1)
    engine.reg_write(R(0), word)
    for i in range(4, 12):
        engine.reg_write(R(i), 0xFACE0000 + i)
    path, calls, edge_calls, segments, reciprocals = [], [], [], [], []
    stop = CONTINUATION if start == CALL else STOP

    if observed:
        def code(vm, pc, width, _):
            assert contains(CODE, pc, width), hex(pc)
            path.append(pc)
            if pc == 0x63AD6034:
                segments.append(vm.reg_read(R(5)))
            if pc == 0x63D90262:
                reciprocals.append(vm.reg_read(R(1)))
            if pc in EDGE_CALLS.values():
                edge_calls.append(pc)
            if pc == 0x63D90270:
                sp = vm.reg_read(a.UC_ARM_REG_SP)
                calls.append((*[vm.reg_read(R(i)) | (vm.reg_read(R(i + 1)) << 32) for i in (0, 2)],
                              *unpack("<3Q", vm.mem_read(sp, 24))))
        def read(vm, access, addr, width, value, _):
            assert contains(read_ranges, addr, width), (hex(vm.reg_read(a.UC_ARM_REG_PC)), hex(addr), width)

        def write(vm, access, addr, width, value, _):
            assert contains(((STACK + 1024, STACK + 2048),), addr, width)

        engine.hook_add(u.UC_HOOK_CODE, code)
        engine.hook_add(u.UC_HOOK_MEM_READ, read)
        engine.hook_add(u.UC_HOOK_MEM_WRITE, write)
    try:
        engine.emu_start(start | 1, stop, count=4096)
    except u.UcError as error:
        raise RuntimeError(f"Unicorn stopped at {engine.reg_read(a.UC_ARM_REG_PC):#010x}") from error
    assert engine.reg_read(a.UC_ARM_REG_PC) == stop
    assert engine.reg_read(a.UC_ARM_REG_SP) == STACK + 2048
    for i in range(4, 12):
        assert engine.reg_read(R(i)) == 0xFACE0000 + i
    result = engine.reg_read(R(0))
    assert result == expected["packed"], (word, hex(result), expected)
    if observed:
        assert segments == [expected["segment"]]
        assert calls == expected["calls"], (calls, expected)
        assert edge_calls == [EDGE_CALLS[name] for name in expected["edges"]]
        assert len(reciprocals) == 3 * reciprocal
    return result, path


def main():
    assert __debug__ and u.__version__ == "2.1.4"
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    digest = verify_index(sys.argv[2])
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True) as db:
        row = db.execute("SELECT size, region FROM function WHERE va=?", (ENTRY,)).fetchall()
    assert row == [(528,"code")]
    lane_a = (17500, 12500, 8500, 6000)
    lane_b = (6500, 7300, 7900, 8400)
    cases = [
        ("reference", word, lane_a, lane_b, reciprocal, [])
        for reciprocal in (0, 1)
        for word in (0, 400, 799, 800, 801, 1599, 1600, 1601, 2000, 3199, 3200,
                     3201, 6399, 6400, 6401, 7000, 65535, 65536)
    ]
    edges = [
        ("hot_a_low", 9600, (100, 500, 700, 900), (2000, 2400, 2600, 2800)),
        ("hot_b_high", 9600, (1000, 1500, 2000, 2500), (65000, 64000, 63000, 62000)),
        ("cold_a_high", 400, (56000, 58000, 62000, 65000), (2000, 2400, 2800, 3200)),
        ("cold_b_low", 400, (2000, 2500, 3000, 3500), (2400, 1800, 1200, 400)),
    ]
    for name, word, aa, bb in edges:
        cases.append((name, word, aa, bb, 0, [name]))
        cases.append((name + "_control", 6400 if name.startswith("hot") else 800, aa, bb, 0, []))
    cases += [
        ("hot_both", 9600, (1000, 3000, 4000, 5000), (65000, 63000, 61000, 59000),
         0, ["hot_a_low", "hot_b_high"]),
        ("cold_both", 400, (56000, 58000, 62000, 65000), (5000, 4200, 3000, 400),
         0, ["cold_a_high", "cold_b_low"]),
    ]
    cases = [(*case, KNOTS, 4) for case in cases]
    for count in (0, 1, 2, 3, 5, 7, 19, 20, 21, 255):
        # The fixed arrays contain twenty halfwords apiece, regardless of the count byte.
        knots = tuple(50000 - i * 2300 for i in range(20))
        aa = tuple(3900 + ((i*811) % 4919) for i in range(20))
        bb = tuple(16000 - ((i*743) % 8111) for i in range(20))
        active = max(3, min(20, count))
        probes = {1, 65535, 0x10000, 0xffffffff}
        probes.update(k + d for k in knots[:active] for d in (-1, 0, 1))
        for word in sorted(probes):
            for reciprocal in (0, 1):
                cases.append(("array_count", word, aa, bb, reciprocal, None, knots, count))
    # Exercise equal transformed knots, equality at the four correction cutoffs,
    # and recomputation along a constant ordinate. All coordinate divisors are positive.
    tight = (65526, 65525, 30000, 1000)
    for count,knots in ((4,tight),(3,(5000,3500,3500))):
        for word in (1, 3499, 3500, 5000, 65525, 65526, 65527, 65535):
            for reciprocal in (0,1):
                cases.append(("equal_axes",word,lane_a[:count],lane_b[:count],
                              reciprocal,None,knots,count))
    for aa,bb in (((1,200,300,65535),(65535,450,250,1)),
                  ((0,0,500,700),(3200,4800,6000,9000)),
                  ((100,300,600,800),(8000,4000,0,0))):
        for word in (1,400,800,6400,9600,65535):
            for reciprocal in (0,1):
                cases.append(("endpoint_equality",word,aa,bb,reciprocal,None,KNOTS,4))
    for aa, bb in (((30000,200,65535),(22000,65535,1)),
                   ((20000,65535,1),(20000,1,65535))):
        for word in (0,1,2,3,200):
            cases.append(("wide_signed",word,aa,bb,1,None,(65535,64010,64005),3))
    all_seen, receipts, transitions = set(), [], set()
    raw_seen, reciprocal_seen = set(), set()
    result_digest = sha256()
    groups = {}
    for name, word, aa, bb, reciprocal, edge, knots, count in cases:
        expected = model(word, aa, bb, reciprocal, knots, count)
        if name == "wide_signed":
            assert max(expected["raw"]) > 2**32 and min(expected["raw"]) < -(2**32)
        if edge is not None:
            assert expected["edges"] == edge, (name, expected)
        for start in (ENTRY, CALL):
            result, path = replay(image, start, word, aa, bb, reciprocal, expected, True, knots, count)
            assert replay(image, start, word, aa, bb, reciprocal, expected, False, knots, count)[0] == result
            all_seen.update(path)
            transitions.update(zip(path, path[1:]))
            (reciprocal_seen if reciprocal else raw_seen).update(path)
        row_receipt = dict(name=name, input=word, lane_a=aa, lane_b=bb, reciprocal=reciprocal,
                           knots=knots, count=count, **expected)
        result_digest.update(json.dumps(row_receipt,sort_keys=True).encode())
        groups[name] = groups.get(name,0)+1
        if name in ("hot_both", "cold_both"):
            receipts.append(row_receipt)
    dis = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    disassembled = list(dis.disasm(image[ENTRY - BASE:END - BASE], ENTRY))
    instructions = {item.address for item in disassembled}
    left = instructions - all_seen
    assert len(instructions) == 186 and not left
    conditional = ("bne", "blo", "bge", "beq", "bgt", "bhi", "bls", "bhs", "bpl", "bmi", "cbz", "cbnz")
    branch_coverage = {}
    for item in disassembled:
        if item.mnemonic.removesuffix(".w") in conditional:
            targets = {int(item.op_str.split("#")[-1], 0), item.address + item.size}
            seen_targets = sorted(target for target in targets if (item.address, target) in transitions)
            branch_coverage[hex(item.address)] = dict(observed=list(map(hex, seen_targets)),
                missing=list(map(hex, sorted(targets - set(seen_targets)))))
    assert len(branch_coverage) == 9 and all(not row["missing"] for row in branch_coverage.values())
    print(json.dumps(dict(stock_sha256=SHA, index=digest, indexed_row=row, unicorn=u.__version__,
                          local_starts=len(instructions), covered_local=len(all_seen & instructions),
                          raw_local=len(raw_seen & instructions), reciprocal_local=len(reciprocal_seen & instructions),
                          uncovered_local=list(map(hex, sorted(left))), branch_coverage=branch_coverage,
                          case_count=len(cases), case_groups=groups, digest=result_digest.hexdigest(), observed_runs=2*len(cases), control_runs=2*len(cases), cases=receipts), indent=2))


if __name__ == "__main__":
    main()
```
