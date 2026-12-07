# E2622 — Panorama block alignment, rectangle containment and geometry publication

The panorama caller doubles the image area and rounds the result up to a 4,096-byte boundary. A separate panorama path pads two image dimensions to 64 pixels, checks that the nested rectangles fit, and publishes two records. The following three fixed S9R entries have distinct ownership.

| Fixed key | Native behavior | Grade |
| --- | --- | --- |
| `0x63d2afb2`, 14 bytes | The entry at `0x63d2afb0` rounds a positive size up to a positive quantum and returns a full word. | UNMAPPED → SPEC_READY |
| `0x63d2aef6`, 68 indexed bytes | The predicate at `0x63d2aeec` checks both levels of nesting on both axes of a ten-halfword rectangle record. | UNMAPPED → SPEC_READY |
| `0x63d2aca6`, 554 indexed bytes | A prepared suffix pads the dimensions, calls the predicate and publishes the geometry. | UNMAPPED → LOCATED |

## Alignment and containment

For positive word inputs `n` and `q` with `n − 1 + q` representable in 32 bits, the first helper returns `q × ceil(n / q)`. The native prefix subtracts one. The indexed body adds the quantum, calls the unsigned divider, multiplies by the saved quantum, and returns. Its 64 direct cases include non-power-of-two quanta, exact multiples, neighboring sizes and results exceeding 65,535. The six cases starting at `0x638bdad2` let the original panorama caller load both halfword dimensions, compute the doubled area and invoke the helper at `0x638bdae2`. Each stops on return to `0x638bdae6`. The two-byte prefix is inside the preceding [E2618](2618-avcam-panorama-extent-alignment-and-two-stitch-descriptors.md) fixed span. E2618 covers the halfword-returning helper that ends before this prefix.

For each axis, the rectangle predicate tests `first_origin + middle_extent ≤ outer_extent` and `second_origin + inner_extent ≤ middle_extent`. All ten fields are unsigned halfwords. The greatest possible sum is 131,070, so the signed word comparisons implement those inequalities exactly. The result word is zero when all four comparisons pass and one otherwise. The native body occupies `[0x63d2aeec, 0x63d2af28)`. Its first comparison sets flags before the indexed push, and the 68-byte index span extends beyond the predicate's last return.

Per extract and observation profile, 174 direct cases exercised the predicate. The 162 directed cases independently vary each edge by −1, 0 or +1 pixel for both a 640 × 480 frame and a 65,535 × 65,535 frame. The oracle computes acceptance from the four chosen gaps. An edge sum of 65,535 passes on equality, and 65,536 exceeds the outer bound. The traced cases visit every one of the 30 native instruction starts and all three return sites. The hook-free runs compare the result, preserved registers, SP, stack guards and complete destination pages. [E1784](1784-avcam-rectangle-and-fill-diagnostics.md) separately shows acceptance and rejection through the original JPG, Rcrt and BRC callers.

## Geometry publication and attribution

The stock BL at `0x638bd7ee` identifies the entry `0x63d2aca6`. Twelve prepared windows start at `0x63d2ae70`, reach the original containment call at `0x63d2ae92` and stop at `0x63d2aeba` after publication. The verifier supplies width, height, source size, three frame fields and a geometry record with zero origins. The suffix writes six descriptor halfwords, including the padded outer dimensions and original inner and middle dimensions. It then writes seven output halfwords containing the three frame fields, source dimensions and unpadded dimensions. The oracle checks all thirteen stores in order and both complete output pages. The earlier coordinate calculation and the owner's return remain open. The original harness was corrected for the two register updates made by this suffix and the order of its three stack fields.

Each extraction reproduced 256 traced cases and 256 hook-free controls across the four entry windows. The fixed index, actual BL instructions and six edges are checked independently of SQLite file layout. The stock extractions come from the same official build. The experiment uses scratch records and exercises no pixel consumer.

The credit audit covered upstream `3f861ca7` and the photographic branches at `72a561c6` and `9e3ebeb6`. [E2265](2265-avcam-still-image-block-count-and-descriptor.md) explicitly excludes the full-word ceiling helper from its two awards. E1784 withholds separate function credit for the predicate. [E2261](2261-avcam-still-image-rectangle-rounding.md) credits the alignment owner and axis helper. [E2270](2270-avcam-panorama-rectangle-floor-and-residual-alignment.md) books the floor helper and the 2,376-byte parent `0x638bcb38`. Its two floor-call references within `0x63d2aca6` identify a different, 554-byte owner. All three grades in this record apply once to the indicated fixed keys.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in panorama_geometry; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `panorama_geometry.py` | `bacec639c1d0ce59f1fa212ca9da0a18869c095c8a7a63d9a3938324a147eedd` |

## panorama_geometry.py

```python
"""Replay stock rectangle arithmetic with and without observation."""
import hashlib
import itertools
import json
from pathlib import Path
import sqlite3
import struct
import sys

from index_identity import verify_index

import capstone
import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
ALIGN = 0x63d2afb0
PAN_ALIGN, PAN_STOP = 0x638bdad2, 0x638bdae6
FIT = 0x63d2aeec
WINDOW, STOP = 0x63d2ae70, 0x63d2aeba
STACK, DATA, AUX, RET = (0x22000000 + 4096 * i for i in range(4))
SP = STACK + 2048
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
if not __debug__:
    raise RuntimeError("Run with Python assertions enabled")
image, idx = map(Path, sys.argv[1:])
blob = image.read_bytes()
digest = hashlib.sha256(blob).hexdigest()
assert len(blob) == 16674456
assert digest == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
index_digest = verify_index(idx)
cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
edges = [(0x638bdae2, 0x638bd9d0, ALIGN), (0x638bb4ec, 0x638bb184, ALIGN), (0x638bb400, 0x638bb184, 0x63d2aad8),
         (0x63d2ab0e, 0x63d2aad8, FIT), (0x638bd7ee, 0x638bd520, 0x63d2aca6),
         (0x63d2ae92, 0x63d2aca6, FIT)]
with sqlite3.connect(idx.resolve().as_uri() + "?immutable=1", uri=True) as db:
    assert db.execute("select count(*) from function").fetchone() == (58144,)
    rows = {}
    for entry, size in [(ALIGN + 2, 14), (FIT + 10, 68), (0x63d2aca6, 554)]:
        row = db.execute("select size,region,origins from function where va=?", (entry,)).fetchall()
        assert row == [(size, "code", "prologue")], (hex(entry), row)
        rows[hex(entry)] = size
    for site, owner, target in edges:
        assert (owner, target) in db.execute(
            "select caller_va,callee_va from call_edge where site_va=?", (site,)).fetchall()
        i = next(cs.disasm(blob[site-BASE:site-BASE+4], site))
        assert i.mnemonic == "bl" and int(i.op_str[1:], 16) == target

def execute(entry, end, regs, data, aux, stack, expected, observe, alias):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    # The caller also loads a literal from the page following its BL.
    pages = {address & ~4095 for address in (ALIGN, PAN_ALIGN, PAN_ALIGN + 0x940, FIT, WINDOW, 0x635d9b28)}
    for page_start in pages:
        vm.mem_map(page_start, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page_start, blob[page_start - BASE:page_start - BASE + 4096])
    vm.mem_map(STACK, 4 * 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    for addr, value in [(STACK, stack), (DATA, data), (AUX, aux)]:
        vm.mem_write(addr, bytes(value))
    seed = [regs.get(i, 0x19830000 + i) for i in range(13)]
    for reg, value in zip(R, seed):
        vm.reg_write(reg, value)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_LR, RET | 1)
    trace = []
    writes = []
    if observe:
        def code(_, pc, size, __):
            assert any(a <= pc and pc + size <= b for a,b in (
                (PAN_ALIGN, PAN_STOP), (ALIGN, ALIGN + 16), (FIT, 0x63d2af28), (WINDOW, STOP),
                (0x63d2af9e, ALIGN), (0x635d9b28, 0x635d9d7a))), hex(pc)
            trace.append(pc)
        def write(_, access, addr, size, val, __):
            if addr >= DATA:
                writes.append((addr, size, val))
            else:
                assert SP - 8 <= addr and addr + size <= SP
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(entry | 1, end, count=128)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == end
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    if entry == PAN_ALIGN:
        literal = ((0x638bdade + 4) & ~3) + 0x92c
        seed[8] = struct.unpack_from("<I", blob, literal - BASE)[0]
    if entry == WINDOW:
        seed[4] = struct.unpack_from("<H", data, 0x112)[0]
        seed[5] = struct.unpack_from("<H", expected[1], 0x26)[0]
    assert [vm.reg_read(reg) for reg in R[4:12]] == seed[4:12], hex(entry)
    assert vm.reg_read(R[0]) == expected[0]
    assert vm.mem_read(DATA, 4096) == expected[1]
    assert vm.mem_read(AUX, 4096) == expected[2]
    assert vm.mem_read(STACK, 2040) == stack[:2040]
    assert vm.mem_read(SP, 2048) == stack[2048:]
    if observe:
        assert alias in trace
        assert writes == expected[3]
        if entry == FIT:
            predicate_pcs.update(trace)
            stop_pairs.update(zip(trace, trace[1:]))
    return len(trace)

def cases():
    for n, unit in itertools.product((1, 63, 64, 65, 480, 1080, 2160, 65535),
                                     (2, 4, 16, 64, 256, 0x800000)):
        yield ALIGN, RET, {0:n, 1:unit}, {}, {}, {}, ((n - 1) // unit + 1) * unit, [], ALIGN + 2
    for unit in (3, 5, 33, 1000):
        for size in (2 * unit - 1, 2 * unit, 2 * unit + 1, 70000):
            blocks, remainder = divmod(size, unit)
            rounded = unit * (blocks + bool(remainder))
            yield ALIGN, RET, {0: size, 1: unit}, {}, {}, {}, rounded, [], ALIGN + 2
    for w, h in ((64, 48), (128, 16), (129, 16), (640, 480), (1920, 1080), (6000, 4000)):
        blocks, remainder = divmod(2 * w * h, 4096)
        yield (PAN_ALIGN, PAN_STOP, {4: DATA}, {0x3c: (w, h)}, {}, {},
               (blocks + bool(remainder)) * 4096, [], ALIGN + 2)
    for w,h in ((64,48),(640,480),(1920,1080),(6000,4000)):
        for edge in (0,1,7):
            x,y = 4,2
            mw,mh = w-x-edge,h-y-edge
            a,b = 2,1
            rect = (w,h,x,y,mw,mh,a,b,mw-a-edge,mh-b-edge)
            assert all(rect)
            yield FIT, RET, {0:DATA}, {0x14:rect}, {}, {}, 0, [], FIT + 10
    # Fit the middle and inner rectangles on each axis independently.
    # Right and bottom edges differ by -1, 0, or +1 pixel.
    for outer_w, outer_h in ((640, 480), (65535, 65535)):
        for gaps in itertools.product((-1, 0, 1), repeat=4):
            gx, gy, ix, iy = gaps
            x, y, a, b = 4, 2, 2, 1
            mw, mh = outer_w - x - gx, outer_h - y - gy
            iw, ih = mw - a - ix, mh - b - iy
            rect = (outer_w, outer_h, x, y, mw, mh, a, b, iw, ih)
            assert all(0 <= field <= 65535 for field in rect)
            rejected = int(any(gap < 0 for gap in gaps))
            yield FIT, RET, {0:DATA}, {0x14:rect}, {}, {}, rejected, [], FIT + 10
    for w,h in ((64,48),(640,480),(1916,1078),(6000,4000)):
        for a,b,c in ((1,2,3),(4,6,8),(10,20,30)):
            padded_w, padded_h = ((n + 63) & ~63 for n in (w,h))
            writes = [(DATA+off,2,val) for off,val in
                      [(0x14,padded_w),(0x1c,w),(0x1e,h),(0x24,w),(0x26,h),(0x16,padded_h)]]
            writes += [(AUX+2*i,2,val) for i,val in enumerate((a,b,c,w+4,h+2,w,h))]
            yield (WINDOW, STOP, {4:DATA+0x100,5:DATA,6:AUX,7:w,8:h},
                   {0x14:(0,)*10,0x110:(w+4,h+2)}, {}, {0x830:(c,b,a)}, 0, writes, FIT + 10)

def page(fields):
    result = bytearray(b"\xa5" * 4096)
    for off, values in fields.items():
        struct.pack_into("<" + "H" * len(values), result, off, *values)
    return result

predicate_pcs = set()
stop_pairs = set()
summary = {}
for entry,end,regs,fields,aux_fields,frame,ret,writes,alias in cases():
    data, aux, stack = map(page, (fields,aux_fields,frame))
    out, aux_out = data.copy(), aux.copy()
    for addr,size,value in writes:
        region, start = (aux_out,AUX) if addr >= AUX else (out,DATA)
        struct.pack_into("<H", region, addr-start, value)
    count = 0
    for observed in (False, True):
        count = execute(entry,end,regs,data,aux,stack,(ret,out,aux_out,writes),observed,alias)
    item = summary.setdefault(hex(entry), {"cases_per_profile":0,"max_instructions":0})
    item["cases_per_profile"] += 1
    item["max_instructions"] = max(item["max_instructions"],count)
predicate_body = {ins.address for ins in cs.disasm(blob[FIT-BASE:0x63d2af28-BASE], FIT)}
assert predicate_pcs == predicate_body
for branch, first, second in (
    (0x63d2aef8, 0x63d2af20, 0x63d2aefa),
    (0x63d2af04, 0x63d2af20, 0x63d2af06),
    (0x63d2af0e, 0x63d2af24, 0x63d2af10),
):
    assert (branch, first) in stop_pairs and (branch, second) in stop_pairs
print(json.dumps(dict(image=digest,index=index_digest,rows=rows,edges=edges,
                      unicorn=u.__version__,capstone=capstone.__version__,predicate_instructions=len(predicate_pcs),cases=summary),indent=2))
```
