# E2669 — Photographic matrix-set publication through the registered stock entry

The stock ILCE-6400 v2.00 publisher selects a primary matrix and, for configured counts of 6, 7 or 13, a separate matrix for each class slot. Its two native loops scale nine signed coefficients and publish each matrix as 18 ordered bytes. The local contract starts with the registered routine and prepared records and ends at its original epilogue.

## Registered entry and owner boundary

The corrected [E2450](2450-avcam-makernote-parent-field-windows.md) index gives one Shard 9R code/prologue row at `0x63aeb44e`, 362 bytes through the exclusive end `0x63aeb5b8`. The genuine Thumb entry is `0x63aeb448`, six bytes before the fixed key. The executable ranges are `[0x63aeb448,0x63aeb50c)` and `[0x63aeb518,0x63aeb5aa)`. The 12 bytes from `0x63aeb50c` are the inline TBB table. The epilogue's `POP.W` starts at `0x63aeb5a6` and transfers to the supplied Thumb continuation. The following NOP and literals through `0x63aeb5b7` are outside the executed body.

The stock registration table starts at `0x64560f48`. Item 21 at `0x64560ff0` contains key `0x00127800` and Thumb pointer `0x63aeb449` at `0x64560ff4`. All 77 same-stride entries have Thumb pointers within the indexed text range, followed by a zero key. The corrected index has zero direct incoming edges to the native and fixed aliases, and a halfword-aligned Thumb BL scan finds zero calls to either entry. The aligned non-text alias scan finds only the registered pointer. The verifier starts the VM at that authenticated pointer, prepares `r0` and `r1` for the native ABI and sets LR to `0x32000001`. Both profiles require PC `0x32000000` in Thumb state with SP and `r4`–`r11` restored. The supplied continuation is an unmapped replay boundary. A separate window below exercises the original indirect call. Execution from dispatcher entry, registration initialization and the rest of the dispatch loop remain open. [E0505](0505-av-cam-cc-3dlut-and-ec-gamma-pipeline.md) provides the historical CC control item and key. [E2450](2450-avcam-makernote-parent-field-windows.md), [E0505](0505-av-cam-cc-3dlut-and-ec-gamma-pipeline.md)

## Selection and output records

`r0` points to an array of output-record pointers. `r1` points to the root, whose first two words point to the flags and mode records. The primary mode is the byte at `(*(root+4))+0x14`. The selector uses a temporary nine-halfword destination at the publisher's post-prologue `SP+4`. The primary call and return PCs are `0x63aeb486` and `0x63aeb48a`. The second pair is `0x63aeb542` and `0x63aeb546`. The primary matrix goes to `out[0]+0xb0e` before the count call at `0x63aeb4e2`.

The count routine at `0x638a5d3c` resolves `C = 0x6442ec68` through GOT slot `0x645a7ebc` and reads `C[3]`. For counts of 6, 7 and 13, the publisher queries slots `0..count-1` in order through the class routine at `0x638a5d68`. The routine compares the slot with the following codebook bytes in order and returns the first matching class through the stack word at `SP+0x18` in the publisher's frame. Class zero takes the publisher's default arm and classes 1–12 use its TBB table. Slot `s` publishes to `out[s+1]+0x6a4`.

| Class | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Codebook offset | `0x70` | `0x71` | `0x76` | `0x77` | `0x78` | `0x7b` | `0x72` | `0x73` | `0x74` | `0x75` | `0x79` | `0x7a` | `0x7c` |
| Matrix selector | 0 | 1 | 2 | 3 | 3 | 26 | 7 | 8 | 9 | 10 | 0 | 11 | 26 |

Each ordinary fixture uses a nonidentity codebook permutation and disjoint, independently permuted output-record pointers. In the 13-slot level-31 fixture, primary selector 7 is followed by classes `3,9,2,8,1,7,0,6,12,5,11,4,10` and selectors `3,10,2,9,1,8,0,7,26,26,11,3,0`.

Two diagnostics exercise the measured error behavior. A duplicate slot takes the first match. For the omitted slot in the same fixture, the class lookup returns `0xfffffffc`, the publisher clears the local class word, and the slot uses selector zero. The count-8 fixture publishes the primary matrix, preserves every secondary record and returns `0xfffffffc`. The ordinary return leaves the last stored high byte in `r0`, with values 4 to 9 across the corpus.

## Gain, rounding and ordered publication

Bit 3 at `0x643349b8+0x13`, resolved through GOT slot `0x645a3cb4`, enables the gain path. With the bit clear the gain is Q8 unity, 256. With the bit set, the original helper `0x63aea624` takes the unsigned halfword level `L` at flags `+0x16a` and the enable byte at mode `+3`. It returns 256 if the enable byte is zero or `L > 4094`. Otherwise it computes `D = 4095 - L`, `q = floor(1048320 / D)` and `g = min(511,max(256,q))`. Across `1 <= D <= 4095`, `q` is at least 256. At level 31, `D = 4064` and `q = 257`. Rounding the division to nearest would give 258. That same primary matrix has a coefficient of 1286, which becomes 1291 with gain 257 and is stored as `0b 05`. The replay includes the first non-unity gain at level 16, the 510 and 511 results at levels 2043 and 2044, the first quotient above 511 at level 2048, the divisor-one case at level 4094 and the unity bypass at level 4095. [E1828](1828-avcam-color-gain-and-coefficient-banks.md)

After each selector return, the two loops use the original signed quotient and remainder helpers with divisor three to index the temporary matrix in row-major order. For coefficient `x`, the product is `p = x*g`. The original signed rounder returns `sign(p)*floor((abs(p)+128)/256)` and the clamp limits this value to `[-32768,32767]`. The publisher stores the low byte followed by the high byte for each lane. At gain 384, inputs `+1`, `-1`, `+3` and `-3` round to `+2`, `-2`, `+5` and `-5`. The clipping-neighbor matrix includes `+21844` and `-21845`, which reach 32766 and -32768, and `+21845` and `-21846`, which round to 32768 and -32769 before clipping. It publishes `fe 7f 00 80 02 06 ff 7f 00 80 02 06 fe ff 02 00 00 06`. Seven lanes on each side exceed the signed limits before clipping, including secondary outputs. The stress rows use signed-halfword coefficients and preserve Q10 unity row sums. [E1834](1834-avcam-signed-color-rounding-and-matrix-composition.md)

## Replay counts and limits

| Fixture group | Returns per extraction and profile | Matrices per extraction and profile |
| --- | ---: | ---: |
| Valid count 6 | 15 | 105 |
| Valid count 7 | 15 | 120 |
| Valid count 13 | 14 | 196 |
| Missing-class diagnostic, count 13 | 1 | 14 |
| Unsupported count diagnostic, count 8 | 1 | 1 |
| Total | 46 | 436 |

Each of the two separate stock extractions runs every fixture in a traced VM and a fresh uninterrupted hook-free VM. The trace verifies 436 selector returns before gain, the original lookup and pointer reads, the arithmetic arguments and results, 7,848 ordered output-byte stores and 109 selector side-byte stores. Both profiles compare every private record against the predicted final state and agree on the final stack digest. The traced profile checks all 132 owner instruction starts, both outcomes at seven explicit conditional PCs and all ten distinct TBB destinations. It rejects execution outside the allowed native ranges and writes outside the expected output, side byte and stack. The longest observed run uses 17,305 instructions under a 24,000-instruction bound. The owner and its mapped children execute their original instructions without firmware patches, service replies or device access.

The registration, code, GOT pointers, TBB and identity row come from the authenticated stock image. The verifier stages two signed calibration palettes, codebook and count, feature and mode bytes, level, pointer graph and output records. The 44 ordinary cases include three signed-limit stress cases. All ordinary inputs use populated, disjoint records and primary selectors in 0–26. Runtime acquisition of calibration and records, physical calibration provenance, behavior with malformed pointer graphs or out-of-domain selectors, other child divisor contracts, UI meanings and physical imaging output remain open.

## The register value at return

The stock publisher narrows its last signed coefficient to 16 bits, writes the low byte, then shifts right by eight and writes the high byte. Its final POP leaves that high byte, zero-extended, in r0. A separate set of 60 ordinary fixtures per extract and profile exercises all three slot counts with a stock identity primary, a distinct final class matrix, and gains of 256 and 384. All calibration rows retain signed-halfword coefficients and Q10 row sums of 1024. The trace and continuous controls verify the 580 published matrices and the original register return in these fixtures.

At gain 384 an input of −21846 gives −32769 before clipping. The last coefficient is stored as bytes 00 80 and the function returns 128. For input −1 the rounded result is −2, the stored bytes are fe ff, and the function returns 255. At gain 256, increasing the final coefficient from 255 to 256 moves the returned byte from 0 to 1. In every case the last original STRB writes that same value at offset +17 in the last class matrix. The runtime dispatcher’s interpretation of r0 is outside the replay.

## Original dispatcher call

The direct harness supplies its own return address. A separate replay begins at 0x63aeb428 with the caller's loop index and valid records staged. The dispatcher loads item 21 by its table position, reads its Thumb pointer at 0x64560ff4, and calls it with BLX at 0x63aeb438. After the publisher's POP, execution reaches the caller's original continuation at 0x63aeb43a. The value 0x127800 is the registration key. It is not the lookup input in this call window. Three fixtures per extract and profile cover counts 6, 7 and 13, gains 257, 384 and 511, and 29 matrix publications across mapped record-page boundaries. Both profiles check complete record contents and the returned byte. Tracing also verifies the indirect call and the order and values of the matrix writes.

The two rounding operations matter independently. In the blend-4 fixture, the selected coefficient at a midpoint of −59.5 becomes −59. A gain of 384 produces −88.5 before rounding. The publisher rounds to −89 and writes a7 ff. The full dispatcher loop and physical calibration provenance remain open.

## Fixed-row accounting

Across 187 ledgers per pin at `a5a3a21a`, `3f861ca7`, `72a561c6`, `a971506a` and the PR worktree head `66be4010`, the exact-alias audit finds one owner at line 24 of `s4-band-functions-3.jsonl`. [E6021](6021-avcam-9r-s4-band-v12-subobject-lanes-and-unmapped-closure.md) introduced it in `0a6200f1`, moving the fixed row from UNMAPPED to DECOMPILED with 56 of 132 body instructions visited. The audited snapshots contain zero prior manual grades and zero SPEC_READY bookings for this publisher. At `66be4010`, mentions in [E2667](2667-avcam-photographic-matrix-row-selector.md) describe the original call sites and registration while crediting the separate selector at `0x63ad5518`. The class resolver at fixed key `0x638a5d6e` has a separate [E7001](7001-avcam-call-dag-function-contracts-batch-1.md) DAG record. The selector, gain helper, signed rounder, other descendants and neighboring owners receive zero additional credit. [E6021](6021-avcam-9r-s4-band-v12-subobject-lanes-and-unmapped-closure.md), [E2667](2667-avcam-photographic-matrix-row-selector.md), [Class resolver ledger](../avcam-map/dag-functions-8.jsonl#L209)

One E6021 row at `0x63aeb44e` advances from DECOMPILED to SPEC_READY for staged valid photographic matrices and ordinary slot counts 6, 7 and 13.

## Reproduction

Save `matrix_row_selector.py` from [E2667](2667-avcam-photographic-matrix-row-selector.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in matrix_set_publisher matrix_publisher_return matrix_set_dispatch; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `matrix_set_publisher.py` | `b5d9a60f33f5770215dcb7d8ad35289586c27dc4b2d7301b0782fa579deba104` |
| `matrix_publisher_return.py` | `91fd00bb2bdc6c61d71e3ec311fdc9d54554c5697f7778d04c63e346f45cf9d0` |
| `matrix_set_dispatch.py` | `af809b222ede45a9d36073fcb6c7405db24a55a3e2c73c63c7f765b64f82a4ac` |

## matrix_set_publisher.py

```python
#!/usr/bin/env python3
"""Replay the stock matrix-set publisher with the published E2667 selector oracle."""
from argparse import ArgumentParser
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index
from matrix_row_selector import (
    BASE, IMAGE_SIZE, TABLE, IDENTITY, IDENTITY_VALUES,
    B_FEATURE as FEATURE, FEATURE as ROW_FEATURE, B_CODES as CODES,
    Case as SelectorCase, selection,
)

TEXT_END = 0x63DD6000
NATIVE, FIXED, END = 0x63AEB448, 0x63AEB44E, 0x63AEB5B8
REGISTRATION, KEY = 0x64560FF0, 0x127800
GOT = {0x645A3CB4: FEATURE, 0x645A4C00: ROW_FEATURE,
       0x645A6D1C: TABLE, 0x645A7EBC: CODES}
CLASS_OFFSETS = (0x70, 0x71, 0x76, 0x77, 0x78, 0x7B, 0x72,
                 0x73, 0x74, 0x75, 0x79, 0x7A, 0x7C)
SELECTOR_BY_CLASS = (0, 1, 2, 3, 3, 26, 7, 8, 9, 10, 0, 11, 26)
ACCEPTED_COUNTS = (6, 7, 13)
TEXT = (
    (NATIVE, 0x63AEB50C), (0x63AEB518, 0x63AEB5AA),
    (0x63AD5518, 0x63AD5620), (0x638A5D3C, 0x638A5D60),
    (0x638A5D68, 0x638A5E1C), (0x63AEA624, 0x63AEA65C),
    (0x63D8D77A, 0x63D8D788), (0x63D8DCCE, 0x63D8DCD6),
    (0x63D8E18C, 0x63D8E19A), (0x63D8FBB0, 0x63D8FC50),
    (0x63D8FF3A, 0x63D8FF70), (0x63D90114, 0x63D90122),
    (0x63D91508, 0x63D91538), (0x63D1161C, 0x63D11624), (0x635D9B28, 0x635D9D7A), (0x635D9DA0, 0x635DA022),
    (0x635DA034, 0x635DA04E),
)
PAGE, LIMIT = 0x1000, 24000
ROOT, FLAGS, MODE, STATUS, POINTERS = (0x30000000 + i*PAGE for i in range(5))
RECORDS = tuple(0x30100000 + i*PAGE for i in range(14))
STACK, STOP = 0x31000000, 0x32000000
SP, BUFFER, STATUS_BYTE = STACK+PAGE, STACK+PAGE-60, STATUS+0x86
PRIVATE = (ROOT, FLAGS, MODE, STATUS, POINTERS, *RECORDS)
FILL = bytes([0xA5])*PAGE
R = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
SAVED = tuple(0x11220000 + i*0x010101 for i in range(4, 12))
OWNER_BRANCHES = (0x63AEB464, 0x63AEB4DC, 0x63AEB4E8, 0x63AEB4FA,
                  0x63AEB506, 0x63AEB598, 0x63AEB5A2)
READ_SITE = {0x63AEB45C, 0x63AEB46A, 0x63AEB46E, 0x63AEB484,
             0x63AEB48A, 0x63AEB4B0, 0x63AEB500, 0x63AEB546, 0x63AEB56E}
WRITE_SITE = {0x63AEB4D4, 0x63AEB4DA, 0x63AEB590, 0x63AEB596}
CLASS_READ_PCS = (0x638A5D44, 0x638A5D72, 0x638A5D82, 0x638A5D8E,
                  0x638A5D9A, 0x638A5DA6, 0x638A5DB2, 0x638A5DBE,
                  0x638A5DCA, 0x638A5DD6, 0x638A5DE2, 0x638A5DEE,
                  0x638A5DFA, 0x638A5E06)
# The first class comparison instruction is at 0x638a5d72.
TRACE_PC = {
    0x63AEB462, 0x63AEB474, 0x63AEA624, 0x63AEA63A, 0x63AEA63E,
    0x63AEB486, 0x63AEB48A, 0x63AEB4B6, 0x63AEB4BA, 0x63AEB4C2,
    0x63AEB4C6, 0x63AEB4E6, 0x63AEB4F2, 0x63AEB4F6, 0x63AEB542,
    0x63AEB546, 0x63AEB574, 0x63AEB578, 0x63AEB580, 0x63AEB584, 0x63AEB5A6,
}


@dataclass(frozen=True)
class Case:
    name: str
    primary: int
    count: int
    layout: int
    code: int = 1024
    switch: int = 8
    enabled: int = 1
    alternate: int = 0
    active: int = 0
    variant: int = 0
    strength: int = 0
    palette: int = 0
    stress: bool = False
    miss: bool = False


def stock(image, address, size):
    off = address - BASE
    assert 0 <= off <= len(image)-size, (hex(address), size)
    return image[off:off+size]


def calibration(case):
    layout = (
        [(f"standard/{i:02}", 0x200+18*i) for i in range(15)]
        + [(f"extended/{i:02}", 0x1100+18*i) for i in range(9)]
        + [("mix-24/A", 0x332), ("mix-25/A", 0x368), ("stock/identity", None),
           ("override/one", 0x3D4), ("override/other", 0x3E6)]
    )
    rows = {}
    for index, (name, offset) in enumerate(layout):
        if offset is None:
            rows[name] = (IDENTITY, IDENTITY_VALUES)
            continue
        n = index + 29*case.palette
        top_left, bottom_left = 37+5*n, 41+3*n
        yy, yz = 53+7*n, 11+9*n
        rows[name] = (TABLE+offset, (1024+top_left+(n+9), -top_left, -(n+9),
                                    -yy, 1024+yy+yz, -yz,
                                    -bottom_left, -(n+17), 1024+bottom_left+n+17))
    if case.stress:
        # Row sums stay Q10 unity even at the signed arithmetic limits.
        rows["standard/00"] = (TABLE+0x200, (32767, -32768, 1025, 1, -1, 1024, -3, 3, 1024))
        rows["standard/01"] = (TABLE+0x212, (21844, -21845, 1025, 21845, -21846, 1025,
                                           -1, 1, 1024))
    occupied = set()
    for address, values in rows.values():
        span = set(range(address, address+18))
        assert not span & occupied and all(-32768 <= n <= 32767 for n in values)
        assert all(sum(values[i:i+3]) == 1024 for i in (0, 3, 6))
        occupied |= span
    return rows


def prepared(case):
    # This permutation maps class number to its codebook slot value.
    step = (5, 7, 11)[case.layout % 3]
    book = tuple((step*number + case.layout + 1) % 13 for number in range(13))
    assert set(book) == set(range(13))
    if case.miss:
        book = (book[1],) + book[1:]
        assert len(set(range(case.count))-set(book)) == 1
    outputs = tuple(RECORDS[(5*i + case.layout) % 14] for i in range(14))
    return book, outputs


def oracle(case, rows, book, outputs):
    # An unsigned, unrounded quotient forms the Q8 multiplier.
    divide = bool(case.switch & 8 and case.enabled and case.code <= 4094)
    divisor = 4095-case.code if divide else None
    quotient = 1048320//divisor if divide else None
    gain = min(max(quotient, 256), 511) if divide else 256
    accepted = case.count in ACCEPTED_COUNTS
    slots = list(range(case.count)) if accepted else []
    classes = [book.index(slot) if slot in book else None for slot in slots]
    modes = [case.primary] + [SELECTOR_BY_CLASS[c] if c is not None else 0 for c in classes]
    selector_case = SelectorCase(
        context="B", mode=case.primary, palette=case.palette, alternate=case.alternate,
        active=case.active, feature=2 if case.variant else 0, variant=case.variant,
        scene=2 if case.variant else 0, strength=case.strength,
    )
    matrices = []
    for i, selector in enumerate(modes):
        row = selection(selector_case, selector, rows)
        lanes = row["matrix"]
        products = [coefficient*gain for coefficient in lanes]
        rounded = [((-1 if product < 0 else 1) * ((abs(product)+128)//256))
                   for product in products]
        clipped = [min(32767, max(-32768, value)) for value in rounded]
        offset = 0xB0E if i == 0 else 0x6A4
        matrices.append(dict(selector=selector, source=row["source"], lanes=lanes, status=row["status"],
                             product=products, rounded=rounded, clipped=clipped,
                             output=outputs[i]+offset, encoded=pack("<9h", *clipped)))
    r0 = matrices[-1]["encoded"][-1] if accepted else 0xFFFFFFFC
    return divisor, quotient, gain, classes, matrices, r0


def fixture(image, case, rows, book, outputs):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    code = {page for lo, hi in TEXT for page in range(lo & -PAGE, (hi+PAGE-1) & -PAGE, PAGE)}
    data = {addr & -PAGE for addr in [TABLE+0x1100, IDENTITY, FEATURE, ROW_FEATURE,
                                     CODES, REGISTRATION, *GOT]}
    data |= {addr & -PAGE for addr, _ in rows.values()}
    for page in sorted(code | data):
        perms = u.UC_PROT_READ | (u.UC_PROT_EXEC if page in code else 0)
        vm.mem_map(page, PAGE, perms)
        vm.mem_write(page, stock(image, page, PAGE))
    for page in (*PRIVATE, STACK):
        vm.mem_map(page, PAGE, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(page, FILL)

    def put(addr, fmt, *values):
        vm.mem_write(addr, pack("<"+fmt, *values))

    for addr, lanes in rows.values():
        if addr != IDENTITY:
            put(addr, "9h", *lanes)
    put(FEATURE+0x13, "B", case.switch)
    put(ROW_FEATURE+1, "B", 2 if case.variant else 0)
    put(CODES+3, "B", case.count)
    for offset, slot in zip(CLASS_OFFSETS, book):
        put(CODES+offset, "B", slot)
    put(ROOT, "2I", FLAGS, MODE)
    put(ROOT+0x1C, "I", STATUS)
    put(FLAGS+3, "B", case.active)
    put(FLAGS+0x29, "B", case.strength)
    put(FLAGS+0x5A, "B", 2 if case.variant else 0)
    put(FLAGS+0xB8, "B", case.alternate)
    put(FLAGS+0xE4, "I", case.variant)
    put(FLAGS+0x16A, "H", case.code)
    put(MODE+3, "B", case.enabled)
    put(MODE+0x14, "B", case.primary)
    put(POINTERS, "14I", *outputs)
    vm.reg_write(a.UC_ARM_REG_CPSR, 0x33)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
    for i, value in enumerate((POINTERS, ROOT, 0x22222222, 0x33333333, *SAVED, 0x12121212)):
        vm.reg_write(R[i], value)
    return vm


def expected_events(case, book, outputs, predicted):
    divisor, quotient, gain, classes, matrices, _ = predicted
    code = [(0x63AEB462, case.switch >> 3 & 1)]
    reads = [(0x63AEB45C, FEATURE+0x13, 1, case.switch)]
    writes = []
    if case.switch & 8:
        reads += [(0x63AEB46A, FLAGS+0x16A, 2, case.code),
                  (0x63AEB46E, MODE+3, 1, case.enabled)]
        code.append((0x63AEA624, case.code, case.enabled))
        if divisor is not None:
            code += [(0x63AEA63A, 1048320, divisor), (0x63AEA63E, quotient)]
        code.append((0x63AEB474, gain))
    reads.append((0x63AEB484, MODE+0x14, 1, case.primary))
    for i, matrix in enumerate(matrices):
        primary = i == 0
        if not primary:
            slot, class_no = i-1, classes[i-1]
            code += [(0x63AEB4F2, slot, SP-40),
                     (0x63AEB4F6, 0xFFFFFFFC if class_no is None else 0)]
            last_comparison = 13 if class_no is None else class_no+1
            reads += [(pc, CODES+offset, 1, value) for pc, offset, value in
                      zip(CLASS_READ_PCS[1:last_comparison+1],
                          CLASS_OFFSETS[:last_comparison], book[:last_comparison])]
            reads.append((0x63AEB500, SP-40, 4, class_no or 0))
        call, ret = (0x63AEB486, 0x63AEB48A) if primary else (0x63AEB542, 0x63AEB546)
        code += [(call, BUFFER, matrix["selector"], ROOT),
                 (ret, gain, *matrix["lanes"])]
        load = 0x63AEB4B0 if primary else 0x63AEB56E
        for lane, (value, product, rounded, clipped) in enumerate(zip(
                matrix["lanes"], matrix["product"], matrix["rounded"], matrix["clipped"])):
            if primary and lane == 0:
                reads.append((0x63AEB48A, POINTERS, 4, outputs[i]))
            elif not primary and lane == 0:
                reads.append((0x63AEB546, POINTERS+4*i, 4, outputs[i]))
            reads.append((load, BUFFER+2*lane, 2, value & 0xFFFF))
            a0, a1, a2, a3 = ((0x63AEB4B6, 0x63AEB4BA, 0x63AEB4C2, 0x63AEB4C6)
                              if primary else (0x63AEB574, 0x63AEB578, 0x63AEB580, 0x63AEB584))
            code += [(a0, product, 256), (a1, rounded),
                     (a2, 32767, -32768, rounded), (a3, clipped)]
            lo, hi = (0x63AEB4D4, 0x63AEB4DA) if primary else (0x63AEB590, 0x63AEB596)
            dest = matrix["output"]+2*lane
            writes += [(lo, dest, 1, clipped & 255), (hi, dest+1, 1, (clipped >> 8) & 255)]
        if primary:
            reads.append((0x638A5D44, CODES+3, 1, case.count))
            code.append((0x63AEB4E6, 0 if case.count in ACCEPTED_COUNTS else 0xFFFFFFFC))
    code.append((0x63AEB5A6, predicted[-1]))
    return code, reads, writes


def run(image, entry, case, rows, book, outputs, predicted, trace):
    vm = fixture(image, case, rows, book, outputs)
    private = {page: bytearray(vm.mem_read(page, PAGE)) for page in PRIVATE}
    stock_data = {addr & -PAGE for addr in (FEATURE, ROW_FEATURE, CODES, REGISTRATION,
                                           IDENTITY, *GOT, *(addr for addr, _ in rows.values()))}
    original_data = {page: bytes(vm.mem_read(page, PAGE)) for page in stock_data}
    _, _, _, _, matrices, r0 = predicted
    for matrix in matrices:
        dest = matrix["output"]
        private[dest & -PAGE][dest % PAGE:dest % PAGE+18] = matrix["encoded"]
    if case.active:
        private[STATUS][0x86] = matrices[-1]["status"]

    counts = 0
    visited, edges = set(), set()
    last_pc = None
    code, reads, writes, status_events = [], [], [], []

    if trace:
        def code_hook(uc, pc, size, _):
            nonlocal last_pc, counts
            counts += 1
            assert any(lo <= pc and pc+size <= hi for lo, hi in TEXT), ("unexpected PC", hex(pc))
            if NATIVE <= pc < END:
                visited.add(pc)
            if last_pc in OWNER_BRANCHES or last_pc == 0x63AEB508:
                edges.add((last_pc, pc))
            last_pc = pc
            if pc not in TRACE_PC:
                return

            def reg(i, signed=False):
                value = uc.reg_read(R[i])
                return value-2**32 if signed and value >= 2**31 else value

            if pc in (0x63AEB486, 0x63AEB542):
                args = (reg(0), reg(1), reg(2))
            elif pc in (0x63AEB48A, 0x63AEB546):
                args = (reg(7), *unpack("<9h", bytes(uc.mem_read(BUFFER, 18))))
            elif pc in (0x63AEA624, 0x63AEA63A, 0x63AEB4F2):
                args = (reg(0), reg(1))
            elif pc in (0x63AEB4B6, 0x63AEB574):
                args = (reg(0, signed=True), reg(1))
            elif pc in (0x63AEB4C2, 0x63AEB580):
                args = (reg(0), reg(1, signed=True), reg(2, signed=True))
            elif pc in (0x63AEB4BA, 0x63AEB4C6, 0x63AEB578, 0x63AEB584):
                args = (reg(0, signed=True),)
            else:
                args = (reg(0),)
            code.append((pc, *args))

        def mem_hook(uc, access, addr, size, value, _):
            pc = uc.reg_read(a.UC_ARM_REG_PC)
            if access == u.UC_MEM_WRITE:
                if pc in WRITE_SITE:
                    writes.append((pc, addr, size, value & ((1 << (size*8))-1)))
                elif addr == STATUS_BYTE and size == 1 and pc == 0x63AD5618:
                    status_events.append(value)
                else:
                    assert STACK <= addr and addr+size <= SP, ("unexpected write", hex(pc), hex(addr))
            elif pc in READ_SITE or pc in CLASS_READ_PCS:
                actual = int.from_bytes(uc.mem_read(addr, size), "little")
                reads.append((pc, addr, size, actual))

        vm.hook_add(u.UC_HOOK_CODE, code_hook)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, mem_hook)
    try:
        vm.emu_start(entry, STOP, count=LIMIT)
    except (u.UcError, AssertionError) as fault:
        regs = [hex(vm.reg_read(register)) for register in R[:4]]
        raise RuntimeError(f"{case.name}: stopped at {vm.reg_read(a.UC_ARM_REG_PC):#x}, r0-r3={regs}: {fault}") from fault
    pc = vm.reg_read(a.UC_ARM_REG_PC)
    if pc != STOP:
        regs = [hex(vm.reg_read(register)) for register in R[:4]]
        raise RuntimeError(f"{case.name}: instruction cap at {pc:#x}, r0-r3={regs}")
    assert vm.reg_read(a.UC_ARM_REG_CPSR) & 0x20, case.name
    assert vm.reg_read(a.UC_ARM_REG_R0) == r0, (case.name, hex(vm.reg_read(a.UC_ARM_REG_R0)), hex(r0))
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert tuple(vm.reg_read(reg) for reg in R[4:12]) == SAVED
    for page, data in private.items():
        assert vm.mem_read(page, PAGE) == data, (case.name, hex(page), "private page mismatch")
    for page, data in original_data.items():
        assert vm.mem_read(page, PAGE) == data, (case.name, hex(page), "stock data page mismatch")
    if trace:
        for name, actual, expect in zip(("registers", "reads", "writes"), (code, reads, writes),
                                        expected_events(case, book, outputs, predicted)):
            first = next(((pos, x, y) for pos, (x, y) in enumerate(zip(actual, expect))
                          if x != y), None)
            assert first is None and len(actual) == len(expect), (
                case.name, name, first, len(actual), len(expect), actual[-3:], expect[-3:])
        assert status_events == ([m["status"] for m in matrices] if case.active else [])
    result = {
        "r0": r0, "return_pc": STOP, "sp": SP, "saved": SAVED,
        "stack_sha256": sha256(vm.mem_read(STACK, PAGE)).hexdigest(),
        "private_sha256": sha256(b"".join(vm.mem_read(page, PAGE) for page in PRIVATE)).hexdigest(),
    }
    events = {"registers": code, "reads": reads, "writes": writes, "side_bytes": status_events}
    return result, events, counts, visited, edges


def corpus():
    levels = (0, 1, 15, 16, 17, 31, 32, 33, 1023, 1024, 1364, 1365, 1366,
              2042, 2043, 2044, 2045, 2047, 2048, 3072, 4093, 4094, 4095, 4096, 65535)
    for i, level in enumerate(levels):
        yield Case(f"gain-{level}", i+2, ACCEPTED_COUNTS[i % 3], i, code=level, palette=i%2)
    for i in range(9):
        yield Case(f"blend-{i}", 5, ACCEPTED_COUNTS[i%3], i+2, code=1365,
                   active=1, strength=i, palette=i%2)
    yield Case("nonzero-feature-with-bit-clear", 26, 6, 8, code=4094, switch=0xF7)
    yield Case("enable-zero", 0, 7, 7, code=4094, switch=0x88, enabled=0)
    yield Case("enable-nonzero", 1, 13, 9, code=1365, switch=0x88, enabled=255)
    yield Case("alternate-1", 23, 6, 10, alternate=1)
    yield Case("alternate-high", 26, 7, 11, alternate=255)
    yield Case("override-one", 22, 7, 12, active=2, variant=1, alternate=1)
    yield Case("override-other", 26, 13, 13, active=1, variant=0x100, alternate=9)
    yield Case("minimum-and-maximum-unity", 0, 6, 5, switch=0, stress=True)
    yield Case("signed-ties-and-two-sided-clipping", 0, 13, 7, code=1365, stress=True)
    yield Case("clipping-neighbors", 1, 7, 12, code=1365, stress=True)
    yield Case("class-lookup-miss-control", 9, 13, 7, miss=True)
    yield Case("unsupported-count-control", 10, 8, 10)


def direct_and_registration_refs(image):
    # A halfword-aligned Thumb BL scan, independent of the index's start keys.
    direct = []
    insns = (NATIVE, FIXED)
    for off in range(0, TEXT_END-BASE-2, 2):
        first, second = unpack_from("<HH", image, off)
        if first & 0xF800 != 0xF000 or second & 0xD000 != 0xD000:
            continue
        sign = first >> 10 & 1
        i1 = 1 ^ ((second >> 13 & 1) ^ sign)
        i2 = 1 ^ ((second >> 11 & 1) ^ sign)
        delta = (sign << 24) | (i1 << 23) | (i2 << 22) | ((first & 1023) << 12) | ((second & 2047) << 1)
        if sign:
            delta -= 1 << 25
        if BASE + off + 4 + delta in insns:
            direct.append(BASE+off)
    pointers = []
    for value in (NATIVE, NATIVE|1, FIXED, FIXED|1):
        token = pack("<I", value)
        off = image.find(token, TEXT_END-BASE)
        while off >= 0:
            if off % 4 == 0:
                pointers.append((BASE+off, value))
            off = image.find(token, off+1)
    assert direct == [] and pointers == [(REGISTRATION+4, NATIVE|1)]
    return pointers


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("index", type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("assertions must be enabled")
    image = args.image.read_bytes()
    if len(image) != IMAGE_SIZE or sha256(image).hexdigest() != IMAGE_SHA256:
        parser.error("image must be stock ILCE-6400 v2.00 av-cam.bin")
    index_digest = verify_index(args.index)
    with sqlite3.connect(args.index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        row, = db.execute("SELECT * FROM function WHERE va=?", (FIXED,)).fetchall()
        assert row == (FIXED, END-FIXED, "code", "prologue")
        assert not db.execute("SELECT * FROM call_edge WHERE callee_va IN (?,?,?,?)",
                              (NATIVE, NATIVE|1, FIXED, FIXED|1)).fetchall()
        assert not db.execute("SELECT * FROM function WHERE va=?", (NATIVE,)).fetchall()
    assert all(unpack("<I", stock(image, addr, 4))[0] == value for addr, value in GOT.items())
    assert unpack("<9h", stock(image, IDENTITY, 18)) == IDENTITY_VALUES
    registration_base = REGISTRATION-21*8
    registrations = [unpack("<2I", stock(image, registration_base+8*i, 8)) for i in range(77)]
    assert all(BASE <= pointer-1 < TEXT_END and pointer & 1 for _, pointer in registrations)
    assert [i for i, (key, pointer) in enumerate(registrations)
            if key == KEY or pointer == NATIVE|1] == [21]
    key, entry = registrations[21]
    assert (key, entry) == (KEY, NATIVE|1)
    assert unpack("<I", stock(image, registration_base+77*8, 4)) == (0,)
    refs = direct_and_registration_refs(image)

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    owner = {ins.address: (ins.mnemonic, ins.op_str) for lo, hi in TEXT[:2]
             for ins in cs.disasm(stock(image, lo, hi-lo), lo)}
    assert tuple(pc for pc, (op, _) in owner.items()
                 if op.split(".")[0] in ("bne", "blt", "bhi")) == OWNER_BRANCHES
    cases, covered, observed_edges = [], set(), set()
    for case in corpus():
        rows = calibration(case)
        book, output_pointers = prepared(case)
        predicted = oracle(case, rows, book, output_pointers)
        traced, events, count, visited, edges = run(
            image, entry, case, rows, book, output_pointers, predicted, True)
        silent, _, _, _, _ = run(image, entry, case, rows, book, output_pointers, predicted, False)
        assert traced == silent, (case.name, "continuous control mismatch")
        covered |= visited
        observed_edges |= edges
        divisor, quotient, gain, classes, matrices, _ = predicted
        cases.append({
            "case": asdict(case), "codebook": book, "output_pointers": output_pointers,
            "classes": classes, "divisor": divisor, "floor_quotient": quotient, "gain_q8": gain,
            "instructions": count, "owner_instruction_starts": len(visited),
            "owner_edges": sorted(edges), "return_in_both_profiles": traced,
            "matrices": [dict(m, encoded=m["encoded"].hex()) for m in matrices],
            "events": events,
        })
    recoverable_branches = {addr for addr, _ in observed_edges if addr in OWNER_BRANCHES}
    assert recoverable_branches == set(OWNER_BRANCHES)
    assert all(sum(src == pc for src, _ in observed_edges) == 2 for pc in OWNER_BRANCHES)
    assert covered == owner.keys(), (sorted(owner.keys()-covered), sorted(covered-owner.keys()))
    assert sum(src == 0x63AEB508 for src, _ in observed_edges) == 10
    assert any(value > 32767 for case in cases for m in case["matrices"] for value in m["rounded"])
    assert any(value < -32768 for case in cases for m in case["matrices"] for value in m["rounded"])
    ordinary = [item for item in cases if item["case"]["count"] in ACCEPTED_COUNTS
                and not item["case"]["miss"]]
    diagnostic = [item for item in cases if item not in ordinary]
    totals = {
        "ordinary_cases": len(ordinary),
        "ordinary_matrices": sum(len(item["matrices"]) for item in ordinary),
        "diagnostic_cases": len(diagnostic),
        "diagnostic_matrices": sum(len(item["matrices"]) for item in diagnostic),
        "selector_returns_per_profile": sum(len(item["matrices"]) for item in cases),
        "observed_output_byte_stores": sum(len(item["events"]["writes"]) for item in cases),
        "observed_selector_side_byte_stores": sum(len(item["events"]["side_bytes"]) for item in cases),
        "max_observed_instructions": max(item["instructions"] for item in cases),
    }
    assert tuple(totals.values()) == (44, 421, 2, 15, 436, 7848, 109, 17305), totals
    print(json.dumps({
        "evidence": "E2669", "image_sha256": IMAGE_SHA256, "index_logical_sha256": index_digest,
        "unicorn_version": u.__version__, "oril_base": BASE, "fixed_row": row,
        "registration": {"address": REGISTRATION, "key": key, "thumb_entry": entry,
                         "table_base": registration_base, "item": 21, "pointer_refs": refs},
        "index_direct_incoming": [], "raw_thumb_bl_incoming": [], "executed_owner_starts": len(covered),
        "explicit_branch_outcomes": 2*len(OWNER_BRANCHES), "indirect_tbb_targets": 10,
        "owner_edges": sorted(observed_edges), "bound": LIMIT, "totals": totals, "cases": cases,
    }, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
```

## matrix_publisher_return.py

```python
"""Check the returned byte against the last signed coefficient of the last class matrix."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack
import sys

import matrix_set_publisher as stock


def check(image_path, index_path):
    image = image_path.read_bytes()
    assert len(image) == stock.IMAGE_SIZE and sha256(image).hexdigest() == stock.IMAGE_SHA256
    logical = stock.verify_index(index_path)
    key, entry = unpack("<II", stock.stock(image, stock.REGISTRATION, 8))
    assert key == stock.KEY and entry == stock.NATIVE | 1
    # Expected high bytes for unity and gain 384, respectively. Include signed
    # clipping, a negative half tie, and crossings of byte and sign boundaries.
    samples = (
        (-32768, 0x80, 0x80), (-21846, 0xaa, 0x80), (-257, 0xfe, 0xfe),
        (-256, 0xff, 0xfe), (-1, 0xff, 0xff), (0, 0x00, 0x00),
        (255, 0x00, 0x01), (256, 0x01, 0x01), (21845, 0x55, 0x7f),
        (32767, 0x7f, 0x7f),
    )
    receipts = []
    for count in (6, 7, 13):
        # Put class 1 last so the final matrix comes from an editable calibration
        # row. The primary is the immutable stock identity in each fixture.
        for layout in range(39):
            probe = stock.Case("layout", 26, count, layout)
            book, outputs = stock.prepared(probe)
            if book[1] == count - 1:
                break
        assert book[1] == count - 1
        for lane, unity_byte, boosted_byte in samples:
            for feature, expected in ((0, unity_byte), (8, boosted_byte)):
                case = stock.Case("last-signed-lane", 26, count, layout, code=1365, switch=feature)
                rows = stock.calibration(case)
                address, row = rows["standard/01"]
                first = min(32767, 1024 - lane)
                rows["standard/01"] = (address, (*row[:6], first, 1024 - first - lane, lane))
                prediction = stock.oracle(case, rows, book, outputs)
                assert prediction[2] == (384 if feature else 256)
                assert prediction[4][0]["source"] == stock.IDENTITY
                assert prediction[4][-1]["source"] == address
                assert prediction[4][-1]["lanes"][-1] == lane
                assert prediction[-1] == expected
                traced, events, _, _, _ = stock.run(image, entry, case, rows, book, outputs, prediction, True)
                silent, _, _, _, _ = stock.run(image, entry, case, rows, book, outputs, prediction, False)
                assert traced == silent and traced["r0"] == expected
                assert events["writes"][-1] == (0x63aeb596, outputs[count] + 0x6a4 + 17, 1, expected)
                receipts.append([count, lane, prediction[2], expected, traced["private_sha256"]])
    assert len(receipts) == 60
    return {"image": stock.IMAGE_SHA256, "index": logical, "returns_per_profile": len(receipts), "cases": receipts}


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 3:
        raise SystemExit("Usage: python matrix_publisher_return.py IMAGE INDEX with assertions enabled")
    print(json.dumps(check(*map(Path, sys.argv[1:])), indent=2))
```

## matrix_set_dispatch.py

```python
"""Replay stock item 21 from its real BLX caller window using valid staged inputs."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE, PAGE = 0x635C6000, 0x1000
START, CALL, ENTRY, POP, STOP = 0x63AEB428, 0x63AEB438, 0x63AEB448, 0x63AEB5A6, 0x63AEB43A
POINTER_WORD, TABLE, BOOK = 0x64560FF4, 0x6442D768, 0x6442EC68
FLAGS, MODE, ROOT, POINTERS = (0x30000000 + k*PAGE for k in range(4))
STACK, SP = 0x30004000, 0x30005000
STOCK_CODE = ((START, STOP), (ENTRY, 0x63AEB50C), (0x63AEB518, 0x63AEB5AA),
              (0x63AD5518, 0x63AD5620), (0x638A5D3C, 0x638A5D60),
              (0x638A5D68, 0x638A5E1C), (0x63AEA624, 0x63AEA65C),
              (0x63D8D77A, 0x63D8D788), (0x63D8DCCE, 0x63D8DCD6),
              (0x63D8E18C, 0x63D8E19A), (0x63D8FF3A, 0x63D8FF70),
              (0x63D91508, 0x63D91538), (0x635D9B28, 0x635D9D7A),
              (0x635D9DA0, 0x635DA022), (0x635DA034, 0x635DA04E))
GOT = {0x645A3CB4: 0x643349B8, 0x645A6D1C: TABLE, 0x645A7EBC: BOOK}
OFFSETS = (0x70, 0x71, 0x76, 0x77, 0x78, 0x7B, 0x72, 0x73, 0x74, 0x75, 0x79, 0x7A, 0x7C)
SELECTORS = (0, 1, 2, 3, 3, 26, 7, 8, 9, 10, 0, 11, 26)
ROW = {n: (1130+n, -115-n, 9, -17-n, 1002, 39+n, -3, 46+n, 981-n)
       for n in range(15)}
ROW[0] = (1023, 127, -126, 128, -128, 1024, 129, -129, 1024)
ROW[1] = (21844, -21845, 1025, 21845, -21846, 1025, -127, 127, 1024)
ROW[26] = (1024, 0, 0, 0, 1024, 0, 0, 0, 1024)
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]

def scaled(x, gain):
    # Python divmod keeps a nonnegative remainder even for negative values.
    floor, remainder = divmod(x * gain, 256)
    value = floor + int(remainder > 128 or (remainder == 128 and x > 0))
    return max(-32768, min(32767, value))

def stock(image, address, size):
    return image[address-BASE:address-BASE+size]

def replay(image, count, level, primary, permutation, observe):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    code_pages = {lo & -PAGE for lo, _ in STOCK_CODE}
    code_pages.update((hi-1) & -PAGE for _, hi in STOCK_CODE)
    data_pages = {x & -PAGE for x in (*GOT, *GOT.values(), 0x63E696D4, POINTER_WORD)}
    for page in sorted(code_pages | data_pages):
        perms = u.UC_PROT_READ | (u.UC_PROT_EXEC if page in code_pages else 0)
        vm.mem_map(page, PAGE, perms)
        vm.mem_write(page, stock(image, page, PAGE))
    output_pages = [0x31000000 + n*0x3000 for n in range(14)]
    private = {p: bytearray(bytes([0xA5])*PAGE) for p in (FLAGS, MODE, ROOT, POINTERS)}
    private.update({p: bytearray(bytes([(p//PAGE)%251])*2*PAGE) for p in output_pages})
    for addr, contents in (*private.items(), (STACK, bytearray([0x7B])*PAGE)):
        vm.mem_map(addr, len(contents), u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(addr, bytes(contents))
    def stage(address, data):
        vm.mem_write(address, data)
        for page, contents in private.items():
            if page <= address < page+len(contents):
                contents[address-page:address-page+len(data)] = data
                return
    for idx, lanes in ROW.items():
        assert all(sum(lanes[row:row+3]) == 1024 for row in (0, 3, 6))
        if idx != 26:
            stage(TABLE+0x200+18*idx, pack("<9h", *lanes))
    stage(0x643349B8+0x13, b"\x08")
    stage(BOOK+3, bytes([count]))
    # Permutation maps the query slot to class ID. Stage the inverse bytes.
    for slot, cls in enumerate(permutation):
        stage(BOOK+OFFSETS[cls], bytes([slot]))
    stage(ROOT, pack("<2I", FLAGS, MODE))
    stage(FLAGS+3, b"\0")
    stage(FLAGS+0xB8, b"\0")
    stage(FLAGS+0x16A, pack("<H", level))
    stage(MODE+3, b"\x01")
    stage(MODE+0x14, bytes([primary]))
    order = [output_pages[(11*n+3) % 14] for n in range(14)]
    pointers = [page + (0x4F0 if n == 0 else 0x958)
                for n, page in enumerate(order)]
    stage(POINTERS, pack("<14I", *pointers))
    modes = [primary] + [SELECTORS[cls] for cls in permutation[:count]]
    gain = min(511, 1048320//(4095-level))
    matrices, writes = [], []
    for n, (page, selector) in enumerate(zip(order, modes)):
        dest = pointers[n]+(0xB0E if n == 0 else 0x6A4)
        matrix = [scaled(x, gain) for x in ROW[selector]]
        encoded = pack("<9h", *matrix)
        private[page][dest-page:dest-page+18] = encoded
        writes.extend((dest+i, 1, value) for i, value in enumerate(encoded))
        matrices.append(dict(selector=selector, dest=dest, lanes=matrix, le=encoded.hex()))
    vm.reg_write(a.UC_ARM_REG_CPSR, 0x33)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, 0x33000001)
    saved = [21*8, POINTERS, ROOT, 0x33333333,
             0x89999999, 0x99999999, 0xAAAAAAAA, 0xBBBBBBBB]
    for reg, value in zip(REG[4:12], saved):
        vm.reg_write(reg, value)
    call_results, observed_writes = [], []
    if observe:
        def code(uc, pc, size, _):
            assert any(lo <= pc and pc+size <= hi for lo, hi in STOCK_CODE), hex(pc)
            if pc in (CALL, ENTRY, POP):
                call_results.append((pc, [uc.reg_read(reg) for reg in REG[:4]],
                                     uc.reg_read(a.UC_ARM_REG_LR)))
        def memory(uc, access, addr, size, value, _):
            pc = uc.reg_read(a.UC_ARM_REG_PC)
            if access == u.UC_MEM_READ and pc == 0x63AEB436:
                assert (addr, size) == (POINTER_WORD, 4)
            if access == u.UC_MEM_WRITE and not STACK <= addr < SP:
                observed_writes.append((addr, size, value & 0xFF))
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(START | 1, STOP, count=24000)
    assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert vm.reg_read(a.UC_ARM_REG_CPSR) & 0x20
    saved[0] += 8
    assert [vm.reg_read(reg) for reg in REG[4:12]] == saved
    assert vm.reg_read(REG[0]) == int(matrices[-1]["le"][-2:], 16)
    for page, contents in private.items():
        assert vm.mem_read(page, len(contents)) == contents, hex(page)
    if observe:
        assert observed_writes == writes
        assert [x[0] for x in call_results] == [CALL, ENTRY, POP]
        assert call_results[0][1] == [POINTERS, ROOT, saved[3], ENTRY|1]
        assert call_results[1][2] == STOP|1
    return {"count": count, "level": level, "gain": gain, "class_order": permutation,
            "return": STOP, "matrices": matrices,
            "stack_digest": sha256(vm.mem_read(STACK, PAGE)).hexdigest()}, call_results

from index_identity import verify_index
if not __debug__ or len(sys.argv) != 3:
    raise SystemExit("Pass IMAGE and INDEX with assertions enabled")
verify_index(Path(sys.argv[2]))
image = Path(sys.argv[1]).read_bytes()
assert sha256(image).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
assert stock(image, POINTER_WORD, 4) == pack("<I", ENTRY|1)
cases = [(6, 16, 0, (1, 0, 12, 4, 7, 3, 8, 2, 9, 5, 11, 6, 10)),
         (7, 1365, 1, (12, 1, 6, 2, 4, 9, 0, 8, 5, 11, 3, 10, 7)),
         (13, 4094, 0, (9, 1, 11, 5, 3, 4, 12, 10, 0, 2, 8, 6, 7))]
receipts = []
for case in cases:
    assert sorted(case[-1]) == list(range(13))
    traced, events = replay(image, *case, True)
    plain, _ = replay(image, *case, False)
    assert traced == plain
    receipts.append(dict(traced, dispatcher_events=events))
print(json.dumps(receipts, indent=2))
```
