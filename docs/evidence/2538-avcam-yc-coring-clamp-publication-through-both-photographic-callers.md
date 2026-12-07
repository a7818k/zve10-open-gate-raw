# E2538 — YC coring publication through both photographic callers

The two original Thumb call sites take the same 16-byte output layout through different destinations. The suffix at `0x6399fb6e` forms the destination at `r5+0xe` and the input at `sp+4`. Its BL at `0x6399fb74` returns to `0x6399fb78`. The suffix at `0x6399feb6` forms the destination at `sp+0xc2` and the input at `sp+0xc`. Its BL at `0x6399febc` returns to `0x6399fec0`. Both BLs target `0x6399e6a4`. The corrected stock index identifies the enclosing caller keys `0x6399f718` and `0x6399fbf8` respectively.

Each suffix executes continuously from the two argument-setting instructions through the stock child and its original `pop {r4,r5,r6,pc}`. The observer checks actual input and output registers, BL's LR, the child order, and all writes within the 16-byte destination. The replay compares both complete destination lanes, including each triple, the byte at `+6` or `+14`, and the retained padding at `+7` and `+15`. It also checks native r0, restored SP and r4–r11, source bytes, calibration bytes and output and stack guards. The second destination is deliberately at a two-byte alignment within the prepared caller frame.

The input word at `+0x88` is compared unsigned with six before any shift. For the surviving values, the three masks `0x58`, `0x20` and `0x06` separate modes {3,4,6}, {5} and {1,2}. Mode zero misses all three masks and takes the same diagnostic branch as values above six. All 80 ordinary instruction starts execute in the corpus. The four remaining instructions at `0x6399e71c..0x6399e722` prepare and call the unsupported-mode diagnostic. Its external logger remains outside the verified contract.

The independent oracle uses [E2296](2296-avcam-calc-coring-scalar-route-and-bounded-triples.md)'s scalar divider and clamp equations, [E2326](2326-avcam-yc-cap-coring-and-output-clamps.md)'s SYNC and CAP-mode-five field layouts and signed interpolation rule, and [E2334](2334-avcam-cap-coring-remaining-source-calibrations.md)'s selector-eight CAP field layout with bank and adjustment disabled. [E2331](2331-avcam-cap-coring-source-calibration-branches.md) and E2334 cover the other ordinary CAP calibration selectors through the same parent return. On modes 1 and 2, this packet observes both scalar and SYNC outcomes and covers bypassed and active SYNC adjustment. It exercises each scalar gate rejection across the joined corpus. Modes 3, 4 and 6 each exercise both scalar and CAP outcomes. Mode five goes directly to CAP. Every caller/mode pair has at least two distinct complete numerical outputs. In each lane the cap runs from third to first, lowering fields only when they exceed the current ceiling, initially 511.

Each extraction gives 44 native returns with observers and 44 on fresh emulators with all hooks disabled. The hooked runs verify 476 ordered output stores. The hook-free runs reproduce the same final output, return register, continuation, preserved registers, SP and guarded memory. The two stock extractions yield identical receipts.

[E1851](1851-avcam-yc-coring-layout-and-order.md) granted LOCATED to the sole S9R denominator key `0x6399e6ac`. E2296 at `c198f60e` advanced it to DECOMPILED. E2326 and E2334 advanced CAP `0x6399ded8` and retained CalcCoring's grade. A search of the evidence and ledger history at `9af28bb2` found no later CalcCoring promotion. The corrected index has a single 200-byte prologue-origin code row for this owner, at `0x6399e6ac`. The eight-byte-earlier true Thumb entry `0x6399e6a4` has the two incoming edges and no separate function row. This evidence proposes one DECOMPILED → SPEC_READY promotion for the indexed key's ordinary numerical contract. Caller rows, children, the native alias, and tags receive no additional credit.

The caller prologues and preceding production of the input record are outside the replay. The real pointer slots and packaged tables are preserved. Numerical records are prepared fixtures. Their runtime provenance, behavior after the caller continuations, diagnostic behavior, and photographed image response remain outside scope.

Save the accompanying numerical oracle as `coring_fixtures.py` next to the caller verifier.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in coring_callers; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `coring_callers.py` | `d6837ab8705e8db1a7c084c1c808a69b7c3c4b5763d79e1195e9b4cb65eeee90` |

## coring_callers.py

```python
"""Replay two original callers through ordinary CalcCoring and the native POP."""
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm

from coring_fixtures import CAP, SCALAR, SYNC, scalar, sync_or_mode_five, other_cap
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
TRUE, KEY = 0x6399e6a4, 0x6399e6ac
REPORT, CLAMP, POP = 0x6399e71c, 0x6399e726, 0x6399e766
ROUTES = ((0x6399fb6e, 0x6399f718, 4), (0x6399feb6, 0x6399fbf8, 12))
STACK, OUT_PAGE = 0x24700000, 0x24701000
SP = STACK + 2048
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CAL_SLOTS = (0x645a771c, 0x645a9af4, 0x645a3298, 0x645aa864)
CAP_BANDS = 0x6399e522 + 0x58e751
LITERALS = ((0x6399e768, 0x6399e774), (0x63996f86, 0x63996f8a),
            (0x63996fe8, 0x63996ff0), (0x6399e688, 0x6399e6a4),
            (0x639983fc, 0x63998404), (0x6399df20, 0x6399df28),
            (0x6399dd00, 0x6399dd10), (0x6399db60, 0x6399db64),
            (0x6399decc, 0x6399ded8), (0x6399dd4e, 0x6399dd57),
            (0x6399df78, 0x6399dfa4), (0x63f2cc73, 0x63f2cc77),
            (CAP_BANDS, CAP_BANDS + 4)) + tuple((a, a+4) for a in CAL_SLOTS)
CODE = ((TRUE, REPORT), (CLAMP, POP+2), (SCALAR, 0x63996fe6),
        (SYNC, 0x6399dc78), (0x6399dc92, 0x6399dd00), (0x63998370, 0x639983fc),
        (CAP, 0x6399df20), (0x6399df28, 0x6399df78), (0x6399e06e, 0x6399e3d8),
        (0x6399e49c, 0x6399e676), (0x6399e680, 0x6399e686),
        (0x6399dd10, 0x6399decc), (0x63d40d10, 0x63d40daa),
        (0x639488e8, 0x6394896e), (0x6394897a, 0x63948a24),
        (0x635d9b28, 0x635da022), (0x63d419f2, 0x63d41a04))


def audit(data, index):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    expected = ("add.w", "add", "bl")
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT va,size,region,origins FROM function WHERE va IN (?,?)",
                          (TRUE, KEY)).fetchall() == [(KEY, 200, "code", "prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (TRUE,)).fetchall() == [(start+6, parent, "bl") for start, parent, _ in ROUTES]
        indexed_edges = db.execute("SELECT site_va FROM call_edge WHERE callee_va=?", (KEY,)).fetchall()
        assert indexed_edges == []
    for (start, _, source), destination in zip(ROUTES, ("r0, r5, #0xe", "r0, sp, #0xc2"), strict=True):
        decoded = tuple(decoder.disasm(data[start-BASE:start-BASE+10], start))
        assert tuple(i.mnemonic for i in decoded) == expected
        assert tuple(i.op_str for i in decoded) == (destination, "r1, sp, #4" if source == 4 else "r1, sp, #0xc", f"#{TRUE:#x}")
    instructions = {i.address: (i.mnemonic, i.op_str) for lo,hi in CODE[:2]
                    for i in decoder.disasm(data[lo-BASE:hi-BASE],lo)}
    for pc, op, operands in (
        (TRUE, "ldr.w", "r2, [r1, #0x88]"),
        (0x6399e6aa, "cmp", "r2, #6"),
        (0x6399e6b4, "bhi", "#0x6399e71c"),
        (0x6399e6b6, "movs", "r6, #1"),
        (0x6399e6b8, "lsls", "r6, r2"),
        (0x6399e6ba, "tst.w", "r6, #0x58"),
        (0x6399e6be, "bne", "#0x6399e6fa"),
        (0x6399e6c0, "tst.w", "r6, #0x20"),
        (0x6399e6c4, "bne", "#0x6399e716"),
        (0x6399e6c6, "tst.w", "r6, #6"),
        (0x6399e6ca, "beq", "#0x6399e71c"),
        (POP, "pop", "{r4, r5, r6, pc}"),
    ):
        assert instructions[pc] == (op, operands)
    # Values above six report before the shift. Of the remainder, only zero
    # falls through all three bit tests to the same diagnostic call.
    assert ([m for m in range(7) if (1 << m) & 0x58],
            [m for m in range(7) if (1 << m) & 0x20],
            [m for m in range(7) if (1 << m) & 6]) == ([3,4,6], [5], [1,2])
    excluded = tuple(decoder.disasm(data[REPORT-BASE:CLAMP-BASE], REPORT))
    assert tuple((i.mnemonic,i.op_str) for i in excluded) == (
        ("ldr", "r0, [pc, #0x50]"), ("uxtb", "r1, r2"), ("add", "r0, pc"), ("bl", "#0x6393ff0c"))
    return set(instructions)


def replay(data, route, fixture, observe):
    start, _, source_offset = route
    resume = start+10
    source_address = SP+source_offset
    destination = OUT_PAGE+0x40e if source_offset == 4 else SP+0xc2
    source, calibration, children, initial, result = fixture
    expected_writes = initial.copy()
    fields = {offset: value for offset, _, value in initial}
    for lane in (0, 8):
        bound = 511
        for offset in (lane+4,lane+2,lane):
            value = fields[offset]
            if value > bound:
                expected_writes.append((offset, 2, bound))
            else:
                bound = value
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    code = CODE + ((start, resume),)
    exec_pages = {a&~4095 for lo,hi in code for a in range(lo,hi,2)}
    for page in sorted(exec_pages | {lo&~4095 for lo,_ in LITERALS}):
        vm.mem_map(page, 4096, 5 if page in exec_pages else 1)
        vm.mem_write(page, data[page-BASE:page-BASE+4096])
    fixture_pages = {a&~4095 for start,data_bytes in calibration.items()
                     for a in range(start,start+len(data_bytes))}
    for page in sorted(fixture_pages):
        vm.mem_map(page, 4096, 1)
    for address, contents in calibration.items():
        vm.mem_write(address, bytes(contents))
    stack, output = bytearray(b"\xb9"*4096), bytearray(b"\xd5"*4096)
    stack[source_address-STACK:source_address-STACK+len(source)] = source
    for page, template in ((STACK, stack), (OUT_PAGE, output)):
        vm.mem_map(page, 4096, 3)
        vm.mem_write(page, bytes(template))
    regs = [0x52421000+i for i in range(13)]
    regs[5] = OUT_PAGE+0x400
    for reg,value in zip(R, regs, strict=True):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_LR, 0x24702001)
    visited, seen, writes = set(), [], []
    arguments = []

    def step(cpu, pc, width, _):
        assert any(lo <= pc < pc+width <= hi for lo,hi in code), hex(pc)
        visited.add(pc)
        if pc == TRUE:
            arguments.append(tuple(cpu.reg_read(reg) for reg in R[:2]))
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == resume|1
        if pc in (SCALAR, SYNC, CAP, 0x63998370, 0x6399dd10):
            seen.append(pc)
        if pc == POP:
            assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP-16

    def memory(_, kind, address, width, value, _unused):
        end = address+width
        if SP-512 <= address < end <= SP:
            return
        if kind == u.UC_MEM_WRITE:
            assert destination <= address < end <= destination+16, hex(address)
            writes.append((address-destination, width, value&((1<<(8*width))-1)))
        else:
            allowed = LITERALS + ((source_address,source_address+len(source)), (destination,destination+16))
            assert any(lo <= address < end <= hi for lo,hi in allowed) or any(
                lo <= address < end <= lo+len(contents) for lo,contents in calibration.items()), hex(address)

    if observe:
        vm.hook_add(u.UC_HOOK_CODE, step)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(start|1, resume, count=3000)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == resume
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert [vm.reg_read(reg) for reg in R[4:12]] == regs[4:12]
    if result is None:
        result = SP-16-176-100
    assert vm.reg_read(R[0]) == result, (hex(vm.reg_read(R[0])),hex(result))
    if observe:
        assert seen == children and POP in visited
        assert arguments == [(destination,source_address)]
        assert writes == expected_writes, (writes,expected_writes)
    target_page = STACK if source_offset == 12 else OUT_PAGE
    target = stack if source_offset == 12 else output
    offset = destination-target_page
    for field,width,value in expected_writes:
        target[offset+field:offset+field+width] = value.to_bytes(width,"little")
    assert bytes(vm.mem_read(OUT_PAGE,4096)) == output
    assert bytes(vm.mem_read(STACK,SP-512-STACK)) == stack[:SP-512-STACK]
    assert bytes(vm.mem_read(SP,4096-(SP-STACK))) == stack[SP-STACK:]
    for address, contents in calibration.items():
        assert bytes(vm.mem_read(address,len(contents))) == contents
    return visited, dict(destination=hex(destination), source=hex(source_address),
                         continuation=hex(resume), r0=result, output=target[offset:offset+16].hex(),
                         ordered_stores=expected_writes)


def main(image, index):
    assert __debug__
    data = Path(image).read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == IMAGE_SHA256
    logical_digest = verify_index(index)
    ordinary = audit(data,index)
    visits, counts, cases = set(), Counter(), []
    for route in ROUTES:
        for mode in range(1,7):
            choices = [sync_or_mode_five if mode in (1,2,5) else other_cap]
            if mode != 5:
                choices += [scalar]
            for make in choices:
                for variant in (0,1):
                    fixture = make(mode,variant)
                    observed, result = replay(data, route, fixture, True)
                    _, plain = replay(data, route, fixture, False)
                    assert result == plain
                    visits.update(observed)
                    counts[f"{route[0]:08x}:mode{mode}:{make.__name__}"] += 1
                    cases.append(dict(start=hex(route[0]),mode=mode,variant=variant,family=make.__name__,**result))
    assert len(ordinary) == 80 and ordinary <= visits, sorted(ordinary-visits)
    assert len(cases) == 44
    assert all(len({case["output"] for case in cases if case["start"] == hex(route[0])
                    and case["mode"] == mode}) >= 2 for route in ROUTES for mode in range(1,7))
    print(json.dumps(dict(image=IMAGE_SHA256, index=logical_digest, cases=cases, counts=counts,
                          native_returns_with_hooks=len(cases), native_returns_without_hooks=len(cases),
                          ordered_stores=sum(len(case["ordered_stores"]) for case in cases),
                          ordinary_instruction_starts=list(map(hex,sorted(ordinary)))), indent=2, sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:])
```

## coring_fixtures.py

```python
"""Private numerical records derived from E2296, E2326 and E2334."""
from struct import pack_into

OVERRIDE = 0x6449131d
CAL = 0x644248a8
CAP_CAL, KNOT = 0x64422748, 0x64332340
SCALAR, SYNC, CAP = 0x63996f44, 0x6399da5c, 0x6399ded8
ADJUST = 0x63998370


def stores(values, locations):
    return [(offset, width, value) for (offset, width), value in zip(locations, values, strict=True)]


TAIL = ((10, 2), (2, 2), (12, 2), (4, 2), (14, 1), (6, 1))
SUMS = ((8, 2), (0, 2))


def scalar(mode, variant):
    source = bytearray(0xac)
    pack_into("<I", source, 0x88, mode)
    pack_into("<I", source, 0x2c, 0 if mode <= 2 else 1)
    source[0x79] = 1
    tag, t, a, b, c, d, x, y = ((2, 17, 15, 2, 19, 3, 5, 49),
                                 (3, 24, 90, 8, 58, 11, 76, 80))[variant]
    source[0x7d], source[0x7e] = y, x
    cal = bytearray(0x1b)
    for offset, value in ((0, 1), (0x19, tag), (0x1a, t), (0x10, a),
                          (0x11, b), (0x17, c), (0x18, d)):
        cal[offset] = value
    denominator = 1600 + (100, 25, 50, 75)[tag] * t
    first = a + b*x
    second = 1600*(c+d*y)//denominator
    third = ((1600+100*t)*(c+d*y)//denominator) & 65535
    writes = [(6, 1, tag), (0, 2, first), (2, 2, second), (14, 1, tag),
              (8, 2, first), (10, 2, second), (4, 2, third), (12, 2, third)]
    return source, {OVERRIDE: cal}, [SCALAR], writes, third


def paired_rows(rows, banks, source, variant):
    """Use increasing knots, rising/falling ordinates and interior integer keys."""
    high, low = [], []
    for j, (bank, ko, yo, zo, n, field) in enumerate(rows):
        knots = [12+40*i+j for i in range(n)]
        left = [25+19*j+(45 if variant else 11)*i for i in range(n)]
        right = [105+13*j-(18 if variant else 9)*i for i in range(n)]
        key = knots[1]+20
        pack_into("<H", source, field, key)
        pack_into(f"<{n}H", banks[bank], ko, *knots)
        pack_into(f"<{n}H", banks[0], yo, *left)
        pack_into(f"<{n}H", banks[0], zo, *right)
        high.append((left[1]+left[2]+1)//2)
        low.append((right[1]+right[2])//2)
    return high, low


def sync_or_mode_five(mode, variant):
    source = bytearray(0xac)
    pack_into("<I", source, 0x88, mode)
    source[0x78] = 32 if variant else 4
    source[0x79] = 1
    pack_into("<I", source, 0x2c, int(mode == 2))
    band = 2 if variant else 1
    aux = 1 if variant else 0
    source[0xa4], source[0xa5] = band, aux
    rows = ((0, 8*0x23f, 8*(0x25e+band), 8*(0x24f+band), 4, 0x94),
            (0, 0x10, 0x7c, 0x5c, 4, 0x70),
            (0, 8*(0xaa+aux), 8*(0x10a+aux), 8*(0xfa+aux), 4, 0x76),
            (0, 0x5d0+12*aux, 0x990+12*aux, 0x8d0+12*aux, 6, 0x72))
    cal = bytearray(0x1400)
    high, low = paired_rows(rows, (cal,), source, variant)
    values = (270, 192, 531, 94, 65, 123) if variant else (91, 432, 260, 182, 38, 207)
    offsets = (0x890+2*band, 0x810+2*band, 0x8ae+2*band, 0x82e+2*band, 0x11e0+band, 0x11d0+band)
    for offset, (_, width), value in zip(offsets, TAIL, values, strict=True):
        pack_into("<H" if width == 2 else "<B", cal, offset, value)
    fields = stores(values, TAIL)
    sums = stores((sum(high), sum(low)), SUMS)
    if mode == 5:
        return source, {CAL: cal, OVERRIDE: b"\0"}, [CAP], fields[:-1]+sums+fields[-1:], low[-1]
    result = 0
    writes = sums + fields
    if variant:
        pack_into("<4H", cal, 0, 12, 40, 80, 120)
        pack_into("<4B", cal, 0x984, 1, 21, 61, 71)
        amount = 21 + (72-40)
        writes += stores((sum(high)+amount, sum(low)+amount), SUMS)
        result = sum(low)+amount
    return source, {CAL: cal, OVERRIDE: bytes((int(mode == 2),))}, [SYNC, ADJUST], writes, result


def other_cap(mode, variant):
    source = bytearray(0xac)
    pack_into("<I", source, 0x88, mode)
    pack_into("<I", source, 0x90, 8)
    source[0x79] = 1 if variant == 0 else 0
    cal, knot = bytearray(0x600), bytearray(0x62)
    rows = ((1, 0x50, 0x92, 0x52, 4, 0x70),
            (0, 0x5a, 0x4d0, 0x4c8, 4, 0x76),
            (0, 0x4d8, 0x568, 0x55c, 6, 0x72))
    high, low = paired_rows(rows, (cal, knot), source, variant)
    high.append(27+17*mode)
    low.append(60+9*mode)
    pack_into("<11H", knot, 0x3a, *range(11))
    pack_into("<H", cal, 0x7c, high[-1])
    pack_into("<H", cal, 0x3c, low[-1])
    values = (100+mode, 364, 481, 522, 62+mode, 203-mode) if variant else (310, 71, 240, 176, 54+mode, 93-mode)
    for offset, (_, width), value in zip((0xa0, 0x6c, 0xa2, 0x6e, 0xb1, 0xb0), TAIL, values, strict=True):
        pack_into("<H" if width == 2 else "<B", cal, offset, value)
    return (source, {CAP_CAL: cal, KNOT: knot, OVERRIDE: bytes((variant,))}, [CAP, 0x6399dd10],
            stores(values, TAIL)+stores((sum(high), sum(low)), SUMS), None)
```
