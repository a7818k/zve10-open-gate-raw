# E2540 — Autofocus rectangle overlap and inclusive point membership

At `0940e7683a738346dd3ce065a0c4a3bd8174d290`, two exact ILCE-6400 v2.00 S9R rows support **UNMAPPED → SPEC_READY** for the measured normal record contracts. Each caller branches to the actual native entry four bytes before the fixed prologue. Three original caller windows reproduce 912 complete method returns per extraction and observation mode. The observed paths cover every instruction in both native bodies.

| Fixed key | Indexed size | Native entry | Caller start → BL → stop | Fixed caller key | Cases per mode per extract |
| --- | ---: | --- | --- | --- | ---: |
| `0x63dac342` | 164 B | `0x63dac33e` | `0x63da1746 → 0x63da1780 → 0x63da1784` | `0x63da1724` | 364 |
| `0x63cd17b8` | 44 B | `0x63cd17b4` | `0x63d9c6e6 → 0x63d9c6ea → 0x63d9c6ee` | `0x63d9c6cc` | 274 |
| `0x63cd17b8` | 44 B | `0x63cd17b4` | `0x63d9c7cc → 0x63d9c7d2 → 0x63d9c7d6` | `0x63d9c7b2` | 274 |

## Native overlap score

The caller calculates two center halfwords in its state at +0x54 and +0x56. It then invokes the original unsigned-halfword frame constructor at `0x63b05890` twice, using the fixed source at state +0x3b8 and a caller-selected list entry at base + 12 × ordinal + 8. The verifier stages both source frames, the independent center source, and the loop state. The original constructor copies into two distinct stack temporaries, resolving the stock type table through the packaged slot at `0x645a4370`. The two temporaries reach the score leaf through the real BL. The caller resumes at its original comparison against 0x40. The replay stops before that comparison.

Both axis origins and extents are u16 at +4, +6, +8, and +10. For each axis subtract the greater origin from the smaller far edge using widened sums. If either difference is zero or negative, the overlap area is zero. Otherwise the leaf multiplies the two differences after adding one to each. If either source rectangle has zero area, the score is zero. Otherwise, for the verified extent domain through 6000 × 4000, the firmware shifts the overlap area left eight bits modulo 2³², executes the original unsigned division at `0x635d9b28` with the **second** rectangle's area as divisor, and keeps the quotient's low 16 bits. Full overlap can score above 256. For example, two coincident unit rectangles score 1024, while two coincident 6000 × 4000 rectangles score 77 after the shift wraps. The first and second axes each have a separate touching case and a one-unit penetration case in the corpus. The score routine changes only its private save area.

## Native point containment

The frame temporary at caller SP+4 has u16 x, y, width and height at +4/+6/+8/+10. The point subrecord has u16 x and y at +4 and +6. The first caller moves its prepared point pointer into r1. The eye-selection caller computes its point subrecord address at +0x1c in the prepared observation. The stock leaf returns exactly one when both point coordinates are inside the corresponding inclusive bounds from origin to origin + extent. The sums are widened and neither record is modified. Eight frames exercise positive and zero extents, exact and adjacent boundary points, independent horizontal and vertical rejection, and widened far-edge sums above 65535. Each window yields 98 hits and 176 misses across two canaries.

## Verification and identity

Each replay uses executable stock pages, private read-only inputs, and private stack/output pages. The observer enforces the declared code ranges and verifies the actual incoming r0/r1/LR and caller-visible ordered stores. Both modes assert the real continuation, SP, LR, preserved registers including the caller's computed selector address, numerical output and entire private memory images. The longest observed paths use 158 instructions for overlap and 22 for containment against a cap of 256. A fresh VM per window runs the control with zero hooks, using the same stock bytes and independently calculated numerical and memory expectations. The two extracts produce identical receipts.

Each fixed row and full native body has a unique byte identity in the image. The corrected 58,144-row SQLite index resolves both rows to S9R and contains exactly the three listed inbound BLs across the native/prologue/Thumb aliases. The indexed role is code/prologue. The overlap fixed row extends into the following code after its last native return. Only the body through `0x63dac3b0` is claimed. Containment has three native return sites, all visited.

The exact alias and hash audit covers the receiving pin and both upstream ancestors. It includes decimal and even/odd hexadecimal forms, row and native-body SHA-256, structured ledgers, prose evidence, tracked research tooling and matching historical patches. [E1826](1826-avcam-frame-containment-distance-and-placement.md) exercises the containment leaf through four separately credited unsigned-frame methods. [E2250](2250-avcam-eye-selection-area-geometry.md) likewise credits its three eye-selection owners and excludes support routines. The E7034-attributed decompilation and E7040 upgrade references for the stored-point window belong to the separate caller at `0x63d9c6cc`. [E2092](2092-avcam-centered-extent-bounds-and-paired-tracking-rectangles.md), [E2098](2098-avcam-four-rectangle-adjustment-origin-and-midpoint.md) and [E2101](2101-avcam-square-geometry-adapters-and-knot-interpolation.md) use the overlap entry as an exclusive bound for a different routine. E7020 cites the overlap native address under the larger caller's row. The [E2155](2155-avcam-s9r-accounting-reconciliation.md) manual roster carries no target aliases. The [E2534](2534-avcam-autofocus-rectangle-assignment-and-history-copies.md) assignments have separate fixed keys. Credit belongs only to the two enumerated rows.

The point sources and prepared loop are fixtures. The data producers before each start, the AF selection decision after the score, broader face behavior and physical-camera behavior remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in af_geometry; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `af_geometry.py` | `8474b569e1603dc448bc50a6706eab77b61ccf6887262ee85d2b0fe372f19e41` |

## af_geometry.py

```python
"""Verify original AF overlap and face/eye point containment from caller windows."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index
from tools.research import avcam_shards as shards

BASE = 0x635c6000
DATA = 0x11000000
OBJECT = 0x11001000
STACK = 0x12000000
SP = STACK + 0x800
FRAME_TYPE = 0x644fa520
TYPE_SLOT = 0x645a4370
REG = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
SCORE = 0x63dac342
INSIDE = 0x63cd17b8
ROWS = {
    SCORE: (0x63dac33e, 164, 0x63dac3b4),
    INSIDE: (0x63cd17b4, 44, 0x63cd17e4),
}
# Start, BL, corrected caller key, corrected callee key.
WINDOWS = {
    "overlap": (0x63da1746, 0x63da1780, 0x63da1724, SCORE),
    "stored-point": (0x63d9c6e6, 0x63d9c6ea, 0x63d9c6cc, INSIDE),
    "eye-point": (0x63d9c7cc, 0x63d9c7d2, 0x63d9c7b2, INSIDE),
}
SCORE_FIRST = ((0, 0, 0, 20), (0, 0, 20, 0), (0, 0, 20, 12),
               (4, 2, 7, 9), (30, 12, 1, 1), (12, 24, 120, 60), (0, 0, 6000, 4000))
SCORE_SECOND = ((0, 0, 0, 10), (0, 0, 10, 0), (0, 0, 21, 12),
                (20, 1, 10, 10), (19, 1, 10, 10), (4, 12, 7, 8),
                (4, 11, 7, 8), (2, 3, 5, 6), (0, 0, 1, 1),
                (25, 10, 14, 14), (3, 5, 47, 21),
                (639, 479, 1, 1), (0, 0, 6000, 4000))
CONTAIN_FRAMES = ((0, 0, 0, 0), (10, 11, 0, 4), (10, 11, 5, 0),
                  (11, 17, 7, 13), (0, 0, 640, 480), (637, 477, 3, 3),
                  (65525, 65531, 16, 20), (32764, 32765, 16, 14))


def inside_cases():
    for frame in CONTAIN_FRAMES:
        x, y, width, height = frame
        axes = [sorted({max(0, min(65535, point)) for point in
                       (origin-1, origin, origin+extent//2, origin+extent, origin+extent+1)})
                for origin, extent in ((x, width), (y, height))]
        for point in product(*axes):
            yield frame, point


def overlap(first, second):
    ax, ay, aw, ah = first
    bx, by, bw, bh = second
    dx = min(ax + aw, bx + bw) - max(ax, bx)
    dy = min(ay + ah, by + bh) - max(ay, by)
    area = (dx + 1) * (dy + 1) if min(dx, dy) > 0 else 0
    if aw * ah == 0 or bw * bh == 0:
        return 0
    return ((area * 256 % (1 << 32)) // (bw * bh)) & 0xffff


def read_stock(image, address, size):
    assert BASE <= address and address + size <= BASE + len(image)
    return image[address-BASE:address-BASE+size]


def prepare(label, fixture, seed):
    regs = [0x70190100 + i for i in range(13)]
    pages = {DATA: bytearray([seed])*4096, STACK: bytearray([seed ^ 0xff])*4096}
    stop = WINDOWS[label][1] + 4
    expected_writes = []
    if label == "overlap":
        first, second, ordinal = fixture
        regs[4], regs[6], regs[8], regs[9], regs[10] = DATA, DATA+0x800, OBJECT, DATA+0x400, ordinal
        selected = regs[9] + 12*ordinal + 8
        pages[OBJECT] = bytearray([seed ^ 0x38])*4096
        pack_into("<I4H", pages[DATA], 0x3b8, FRAME_TYPE, *first)
        pack_into("<I4H", pages[DATA], selected-DATA, FRAME_TYPE, *second)
        centers = (91 + 21//2, 71 + 17//2)
        pack_into("<4H", pages[DATA], 0x80c, 91, 71, 21, 17)
        args = (SP+0x1c, SP+0x10)
        value = overlap(first, second)
        memory = {page: contents.copy() for page, contents in pages.items()}
        for address, width, value_to_store in (
            (OBJECT+0x54, 2, centers[0]), (OBJECT+0x56, 2, centers[1]),
            (args[0], 4, FRAME_TYPE), *((args[0]+4+2*i, 2, v) for i, v in enumerate(first)),
            (args[1], 4, FRAME_TYPE), *((args[1]+4+2*i, 2, v) for i, v in enumerate(second)),
        ):
            expected_writes.append((address, width, value_to_store))
            pack_into("<I" if width == 4 else "<H", memory[address & ~4095], address & 4095, value_to_store)
        pack_into("<6I", memory[STACK], SP-STACK-24, *regs[4:9], stop | 1)
    else:
        frame, point = fixture
        offset = 0x200 if label == "stored-point" else 0x41c
        regs[4] = DATA + (offset if label == "stored-point" else 0x400)
        args = (SP+4, DATA+offset)
        pack_into("<I4H", pages[STACK], SP-STACK+4, FRAME_TYPE, *frame)
        pack_into("<I2H", pages[DATA], offset, 0x12556678, *point)
        x, y, width, height = frame
        px, py = point
        value = int(x <= px <= x+width and y <= py <= y+height)
        memory = {page: contents.copy() for page, contents in pages.items()}
        pack_into("<2I", memory[STACK], SP-STACK-8, regs[4], stop | 1)
    saved = regs[4:12]
    if label == "overlap":
        saved[-1] = selected
    return regs, saved, pages, memory, args, value, expected_writes


def replay(image, label, observe):
    start, call, _, key = WINDOWS[label]
    entry, _, end = ROWS[key]
    stop = call + 4
    executable = [(start, stop), (entry, end)]
    if key == SCORE:
        executable += [(0x635d9b28, 0x635d9d7a), (0x63b05890, 0x63b058b0)]
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    exec_pages = {page for lo, hi in executable for page in range(lo & ~4095, (hi+4095)&~4095, 4096)}
    for page in exec_pages | ({TYPE_SLOT & ~4095} if key == SCORE else set()):
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in exec_pages else 0))
        vm.mem_write(page, read_stock(image, page, 4096))
    for page in (DATA, STACK, OBJECT) if key == SCORE else (DATA, STACK):
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_WRITE if page != DATA else 0))
    pcs, incoming, writes = [], [], []
    if observe:
        def code(vm, pc, width, _):
            assert any(lo <= pc and pc+width <= hi for lo, hi in executable), hex(pc)
            pcs.append(pc)
            if pc == entry:
                incoming.append(tuple(vm.reg_read(register) for register in (*REG[:2], a.UC_ARM_REG_LR)))

        def write(vm, _, address, width, value, __):
            if not SP-24 <= address < SP:
                writes.append((address, width, value))
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    cases = product(SCORE_FIRST, SCORE_SECOND, (0, 2)) if key == SCORE else inside_cases()
    outcomes, visited = {}, set()
    count = longest = 0
    digest = sha256()
    for fixture, seed in product(cases, (0xe3, 0x16)):
        pcs.clear()
        incoming.clear()
        writes.clear()
        regs, saved, initial, memory, args, expected_value, expected_writes = prepare(label, fixture, seed)
        for page, data in initial.items():
            vm.mem_write(page, bytes(data))
        vm.reg_write(a.UC_ARM_REG_CPSR, 0x33)
        for register, value in zip(REG, regs):
            vm.reg_write(register, value)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.reg_write(a.UC_ARM_REG_LR, 0x13000001)
        vm.emu_start(start | 1, stop, count=256)
        assert vm.reg_read(a.UC_ARM_REG_PC) == stop
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert vm.reg_read(a.UC_ARM_REG_LR) == (0x63dac3a2 if key == SCORE and
                    fixture[0][2]*fixture[0][3] and fixture[1][2]*fixture[1][3] else stop) | 1
        result = vm.reg_read(REG[0])
        assert result == expected_value, (label, fixture, result, expected_value)
        for i, expected in enumerate(saved, 4):
            assert vm.reg_read(REG[i]) == expected, (label, i)
        for page, model in memory.items():
            got = vm.mem_read(page, 4096)
            assert got == model, (label, fixture, hex(page), [(hex(i), x, y)
                                    for i, (x, y) in enumerate(zip(got, model)) if x != y][:12])
            digest.update(got)
        if observe:
            assert incoming == [(*args, stop | 1)]
            assert writes == expected_writes, (writes, expected_writes)
            visited.update(pcs)
            longest = max(longest, len(pcs))
        digest.update(result.to_bytes(4, "little"))
        count += 1
        outcomes[str(result)] = outcomes.get(str(result), 0) + 1
    return {"cases": count, "digest": digest.hexdigest(), "outcomes": outcomes,
            "longest": longest, "pcs": list(map(hex, sorted(visited)))}


def audit_index(image, index):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    rows = {}
    with shards._connect(Path(index)) as connection:
        signals = shards._signals(connection)
    domains = shards._propagate(shards._own_domains(signals), signals)
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for key, (entry, size, end) in ROWS.items():
            assert db.execute("select * from function where va between ? and ?", (entry, key+1)).fetchall() == [
                (key, size, "code", "prologue")]
            assert domains.get(key, "9R") == "9R"
            inbound = db.execute("select * from call_edge where callee_va between ? and ? order by 1",
                                 (entry, key+1)).fetchall()
            expected = [(site, owner, entry, "bl") for _, site, owner, k in WINDOWS.values() if key == k]
            assert inbound == expected
            for site, _, target, _ in inbound:
                bl, = decoder.disasm(read_stock(image, site, 4), site)
                assert (bl.mnemonic, bl.op_str) == ("bl", f"#{target:#x}")
            row = read_stock(image, key, size)
            body = read_stock(image, entry, end-entry)
            assert image.count(row) == image.count(body) == 1
            rows[hex(key)] = {"entry": hex(entry), "size": size, "shard":"9R",
                              "index_sha256": sha256(row).hexdigest(),
                              "body_sha256": sha256(body).hexdigest(),
                              "inbound": [[hex(site), hex(owner)] for site, owner, _, _ in inbound],
                              "native_body_pcs": [hex(i.address) for i in decoder.disasm(body, entry)]}
    return rows


def main(image_arg, index):
    image = Path(image_arg).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert unpack_from("<I", read_stock(image, TYPE_SLOT, 4))[0] + 8 == FRAME_TYPE
    report = {"image": IMAGE_SHA256, "index": verify_index(index),
              "rows": audit_index(image, index), "windows": {}}
    for label, (start, call, owner, key) in WINDOWS.items():
        observed = replay(image, label, True)
        control = replay(image, label, False)
        assert all(observed[field] == control[field] for field in ("cases", "digest", "outcomes"))
        report["windows"][label] = {"start": hex(start), "call": hex(call), "stop": hex(call+4),
                                   "owner": hex(owner), "key": hex(key),
                                   "observed": observed, "hook_free": control}
    for key, record in report["rows"].items():
        covered = {pc for run in report["windows"].values() if run["key"] == key for pc in run["observed"]["pcs"]}
        record["unvisited_body_pcs"] = [pc for pc in record["native_body_pcs"] if pc not in covered]
        assert not record["unvisited_body_pcs"], (key, record["unvisited_body_pcs"])
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    main(*sys.argv[1:])
```
