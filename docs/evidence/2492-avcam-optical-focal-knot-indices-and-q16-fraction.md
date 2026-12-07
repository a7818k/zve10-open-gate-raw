# E2492 — Optical focal-knot indices and rounded Q16 fraction

The 102-byte optical helper at `0x63d1b0d6` selects two knot indices and computes their Q16 interpolation fraction. The fixed 9R row advances from **DECOMPILED to SPEC_READY** for nonempty, nondecreasing byte-valued knot tables and unsigned halfword Q7 focal inputs. The stock lens-grid caller loads a byte count and halfword focal value. Each extraction verifies 372 instrumented returns and 372 hook-free controls. The original optical caller is exercised continuously in [E2490](2490-avcam-active-distortion-parent-return.md).

## Numerical contract

For one to 255 knots, a focal value below the first knot gives two copies of index zero. A focal value at or above the last knot gives two copies of the final index. Both clamps write and return fraction zero. In the interior, the upper index is the first knot greater than the focal integer part and the lower index is its predecessor. An exact interior hit therefore gives distinct indices and fraction zero. Three ordered little-endian word stores publish the lower index, upper index and fraction. R0 also returns the fraction.

Let `d = focal − 128 × lower_knot` and `g = upper_knot − lower_knot`. The unrounded fraction is `512 × d / g`. The stock code adds half its positive divisor before signed division. The byte and halfword bounds keep both operands within signed 32-bit range. An exact half tie would require `1024 × d = (2k+1) × g`. Every positive gap is at most 255, so its power-of-two factor is too small for that equality. With gap 205, two directed cases distinguish the closest fractions below and above a half for that gap. Distance 1 gives `2 + 102/205` and returns 2, while distance 204 gives `509 + 103/205` and returns 510. The two gap-255 controls come closest across all legal gaps. Distances 191 and 64 give fractional parts 127/255 and 128/255, each 1/510 from a half, and round to 383 and 129 respectively. With knots 2 and 8, focal 640 gives (0, 1, 32768). A repeated exact lower endpoint consumes all equal knots before selecting the upper index.

The complete indexed body decodes to 47 instructions. Across the fixtures, stock execution visits 46. The unvisited zero-span arm at `0x63d1b12e` requires equal selected endpoints. The scan establishes `lower_knot ≤ floor(focal/128) < upper_knot` before division, so its span is strictly positive even with duplicate table entries. The body provides no contract for an empty table. The first 1,024-instruction replay exhausted its budget on the maximum-length table; the completed runs use a 4,096-instruction bound.

## Call and grade verification

The main corpus runs 332 cases from the original grid BL at `0x638851ee`. Eight directed cases then run at each of the five indexed BLs, with prepared arguments and returns to their respective continuations. They cover both clamps, a duplicated knot, positive fractions and the rounded cases above. Each run compares the entire guarded destination page, all three outputs, R0, SP, and the callee-saved registers. The observed paths also check store order and native division. Full argument preparation at every enclosing caller and physical lens calibration are outside the measured contract.

Both upstream `2ed05404` and topic `f0210122` carry the exact E7034 DECOMPILED row at this address. An E7034 upgrade that cites this helper as a callee belongs to a different owner, `0x63d1b2ce`. Earlier optical evidence used the focal result inside the grid. This record counts only the 102-byte helper. The border extrapolator and its nested `0x63d1a9fe` helper already have SPEC_READY credit. [Original row](../avcam-map/linked-v4-decompiled-functions-4.jsonl#L781) · [Caller upgrade](../avcam-map/linked-v4-upgrades-1.jsonl#L861)

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extractions. Each image contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image base is `0x635c6000`. Set `PACKET` to a temporary directory. Save the Python fence as `focal_knots.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Use Capstone 5.0.7.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/focal_knots.py" "$IMAGE_A" "$INDEX" > "$PACKET/focal-a.json"
python -B "$PACKET/focal_knots.py" "$IMAGE_B" "$INDEX" > "$PACKET/focal-b.json"
cmp "$PACKET/focal-a.json" "$PACKET/focal-b.json"
```

Both receipts have SHA-256 `7618f9ba658b749a93b1867578df28a1be5ceda52a54cd0093133932565317b6`.

## focal_knots.py

```python
"""Replay the optical focal-knot helper from its original Thumb call."""
from bisect import bisect_right
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, END = 0x63d1b0d6, 0x63d1b13c
CALLER, CALL, STOP = 0x638851b0, 0x638851ee, 0x638851f2
DIV, DIV_END = 0x635d9da0, 0x635da034
PRIVATE, SP, TABLE = 0x25000000, 0x25001800, 0x25002000
OUT = (0x25003010, 0x25003030, 0x25003050)
REGS = [getattr(a, f'UC_ARM_REG_R{i}') for i in range(13)]
RO = u.UC_PROT_READ
RX = RO | u.UC_PROT_EXEC
RW = RO | u.UC_PROT_WRITE
SITES = (0x63881f46, 0x63884a2a, CALL, 0x63d1b158, 0x63d1b2ec)


def signed32(n):
    return ((n + (1 << 31)) & 0xffffffff) - (1 << 31)


def expected(knots, focal):
    upper = bisect_right(knots, focal // 128)
    if upper == 0:
        return 0, 0, 0
    if upper == len(knots):
        return upper - 1, upper - 1, 0
    lower = upper - 1
    span = (knots[upper] - knots[lower]) * 128
    distance = focal - 128 * knots[lower]
    # The nearer integer to distance * 65536 / span; all terms are nonnegative.
    return lower, upper, (2 * distance * 65536 + span) // (2 * span)


def run(image, knots, focal, observed, site=CALL):
    stop_pc = site+4
    extents = ((ENTRY, END), (site, stop_pc), (DIV, DIV_END))
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(image) + 4095) & ~4095, RO)
    vm.mem_write(BASE, image)
    for start, stop in extents:
        page = start & ~4095
        vm.mem_protect(page, ((stop + 4095) & ~4095) - page, RX)
    vm.mem_map(PRIVATE + 0x1000, 4096, RW)
    vm.mem_map(TABLE, 4096, RO)
    vm.mem_map(PRIVATE + 0x3000, 4096, RW)
    vm.mem_write(TABLE, bytes(knots))
    vm.mem_write(SP, pack('<II', *OUT[1:]))
    sentinels = bytes([0xa5]) * 4096
    vm.mem_write(PRIVATE + 0x3000, sentinels)
    for register, value in zip(REGS, [TABLE, len(knots), focal, OUT[0], *range(4, 13)]):
        vm.reg_write(register, value)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    trace, stores, failures = [], [], []

    def boundary(reason, address, width):
        failures.append((reason, hex(address), width, hex(vm.reg_read(a.UC_ARM_REG_PC)),
                         [hex(vm.reg_read(r)) for r in REGS[:4]]))
        vm.emu_stop()

    def step(_, address, width, __):
        if not any(start <= address and address + width <= end for start, end in extents):
            boundary('unexpected instruction', address, width)
        else:
            trace.append(address)

    def access(_, kind, address, width, value, __):
        is_write = kind == u.UC_MEM_WRITE
        if SP - 128 <= address and address + width <= (SP if is_write else SP + 8):
            return
        if not is_write and TABLE <= address and address + width <= TABLE + len(knots):
            return
        if is_write and width == 4 and address in OUT:
            stores.append((address, value & 0xffffffff))
            return
        boundary('unexpected memory access', address, width)

    if observed:
        vm.hook_add(u.UC_HOOK_CODE, step)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    vm.emu_start(site | 1, stop_pc, count=4096)
    assert not failures, failures
    assert vm.reg_read(a.UC_ARM_REG_PC) == stop_pc, (knots, focal, hex(vm.reg_read(a.UC_ARM_REG_PC)))
    actual = [vm.reg_read(r) for r in REGS[4:12]]
    assert actual == list(range(4, 12)), actual
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    result = expected(knots, focal)
    assert signed32(vm.reg_read(REGS[0])) == result[2]
    page = bytearray(sentinels)
    for address, value in zip(OUT, result):
        offset = address & 4095
        page[offset:offset+4] = pack('<I', value & 0xffffffff)
    assert bytes(vm.mem_read(PRIVATE + 0x3000, 4096)) == page
    assert unpack('<II', vm.mem_read(SP, 8)) == OUT[1:]
    if observed:
        assert trace[:2] == [site, ENTRY] and trace[-1] == END - 2
        assert stores == [(address, value & 0xffffffff) for address, value in zip(OUT, result)]
    return result, trace


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    index_path = Path(sys.argv[2])
    index_digest = verify_index(index_path)
    with sqlite3.connect(index_path.resolve().as_uri() + '?mode=ro', uri=True) as db:
        key = db.execute('select va,size,region,origins from function where va=?', (ENTRY,)).fetchone()
        assert key[:3] == (ENTRY, 102, 'code'), key
        actual = db.execute("SELECT site_va FROM call_edge WHERE callee_va=? AND kind='bl' ORDER BY site_va",
                            (ENTRY,)).fetchall()
        assert tuple(site for (site,) in actual) == SITES
        links = [(CALL, CALLER, ENTRY), (0x63d1b120, ENTRY, DIV)]
        for site, caller, callee in links:
            assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',
                              (site,)).fetchall() == [(caller, callee, 'bl')]
    cases = {
        row: sorted({0, 65535, 640, *(128 * k + d for k in row for d in (-129, -128, -1, 0, 1, 17, 63, 64, 127, 128, 129) if 0 <= 128*k+d <= 65535),
                     *((128 * (left + right) // 2) + d for left, right in zip(row, row[1:]) for d in (-2, -1, 0, 1, 2))})
        for row in ((5,), (2, 8), (2, 5, 9), (2, 4, 7, 11, 12),
                    (2, 2, 4, 4, 8, 8), (7, 7, 7), (0, 255), (0, 128, 255), tuple(range(255)))
    }
    # Keep one full-size table while sampling focal positions throughout its range.
    cases[tuple(range(255))] = sorted({0, 1, 127, 128, 129, 640, 32767, 65535,
                                      *(i * 128 + d for i in range(0, 255, 17) for d in (0, 1, 127))})
    report = []
    visited = set()
    for knots, focal_values in cases.items():
        for focal in focal_values:
            result, trace = run(image, knots, focal, True)
            assert result == run(image, knots, focal, False)[0]
            visited.update(pc for pc in trace if ENTRY <= pc < END)
            report.append((list(knots), focal, result))
    boundary_cases = [
        ((0, 205), 1, (0, 1, 2)),        # 2 + 102/205, just below half.
        ((0, 205), 204, (0, 1, 510)),    # 509 + 103/205, just above half.
        ((0, 255), 191, (0, 1, 383)),
        ((0, 255), 64, (0, 1, 129)),
        ((2, 8), 640, (0, 1, 32768)),
        ((2, 4, 4, 8), 512, (2, 3, 0)),
        ((5,), 639, (0, 0, 0)),
        ((5,), 65535, (0, 0, 0)),
    ]
    for site in SITES:
        for knots, focal, wanted in boundary_cases:
            result, trace = run(image, knots, focal, True, site)
            assert result == wanted == run(image, knots, focal, False, site)[0]
            visited.update(pc for pc in trace if ENTRY <= pc < END)
            report.append((list(knots), focal, result, hex(site)))
    body = image[ENTRY-BASE:END-BASE]
    decoded = {i.address for i in Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(body, ENTRY)}
    missing = decoded - visited
    assert missing == {0x63d1b12e}, [hex(i) for i in sorted(missing)]
    print(json.dumps(dict(index_sha256=index_digest, image_sha256=IMAGE_SHA256, key=key,
                          body_sha256=sha256(body).hexdigest(), links=links,
                          unicorn=u.__version__, decoded=len(decoded), visited=len(visited),
                          unreachable=sorted(map(hex, missing)), cases=report), sort_keys=True))


if __name__ == '__main__':
    if not __debug__ or u.__version__ != "2.1.4":
        raise RuntimeError("Run with assertions enabled and Unicorn 2.1.4")
    main()
```
