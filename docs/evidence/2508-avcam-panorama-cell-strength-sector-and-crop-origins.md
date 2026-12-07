# E2508 — Panorama cell strength, sector and crop origins

The stock FeaturePanorama routine indexed at `0x63bac764` passes four unsigned halfwords from each grid cell to `0x63dbbce0`. The classifier writes two bytes, strength followed by class. The original loop indexes its 9 × 11 grid as `11*row + column`. The replay starts at the argument setup at `0x63bacea6` and returns after the BL at `0x63baceec`. It supplies disjoint input and output records, with the original marker pointer four bytes into the selected input record. The four accompanying marker stores therefore copy the little-endian third and fourth input halfwords. The first, interior and final cells and all 99 offsets have measured cases. The full calling loop and physical meanings of the halfwords remain open.

## Strength and sector

Write the input fields as P, Q, x and y. If x or y is 0 or 65,535 the result is (0, 12). Otherwise the following attenuation calculation precedes the ratio ramp. Its three integer divisions round down.

| Condition in evaluation order | Scaled value |
| --- | --- |
| `max(x,y) ≤ 8192` and `y ≤ 8191` | `floor(min(x,y)/32)` |
| `min(x,y) ≤ 8191` | `floor(256*min(x,y)/max(x,y))` |
| Remaining cases | `floor(2097152/max(x,y))` |

Confidence is the smaller of 255 and 256 minus the scaled value. The native ratio is `floor(256*Q/P)` for positive P. For P = 0 the helper directly returns `256*Q`. The firmware narrows the ratio to a halfword **before** comparing against the ramp thresholds. A narrowed value at or below 128 yields ramp 0, and a value at or above 240 yields 256. Between them the ramp is `floor((ratio−128)*256/112)`. Strength is `floor(confidence*ramp/256)`.

Strengths through 29 return class 12. For higher strengths the routine computes two signed expressions, `A = 100*x − 50*(y+8192)` and `B = 87*(8192−y)`. Their absolute magnitudes and the two comparisons at 26/100 select a sector within the quadrant, as given in the verifier. Their products with 100 and 26 fit in signed 32 bits for the admitted fields. The signs of A and B transform the sector into class 0 through 11. At P = 256, Q = 240 and y = 8,000, x = 7,264 returns (29, 12), while x = 7,232 returns (30, 6). At the latter x/y, P = 1 and Q = 256 give a quotient of 65,536, narrowed to zero, so the result is (0, 12).

Both stock extracts execute 7,644 direct and 7,644 caller cases in observed profiles, followed by the same cases without hooks. Every case checks the full private data page pair, both result bytes and expected registers. Observed runs also check the ordered stores and call path. The native body has 97 executable starts from `0x63dbbce0` to the exclusive end at `0x63dbbdce`. All 97 execute, and all 14 local conditional branches take both successors. The fixtures cover all 13 classes, including threshold ties, neighbors and the narrowed ratio. The original positive-only fixture corpus missed the 29/30 boundary pair and the zero and maximum halfword paths. The expanded corpus includes directed cases for each.

## Separate crop-origin calculation

The panorama encoder with fixed key `0x636c36dc` calculates two Q12 origins at offsets +0x394 and +0x390. The first published word halves the residual of `(dim14−1)*4096 − (dim1c−1)*vertical_step`. The other calculation selects the available horizontal span according to the crop-enable word at +0x3c4. With cropping disabled it removes twice the integral input offset from `dim04−1`, subtracts `(dim14−1)*horizontal_step` in Q12, halves the residual and adds the input offset. With cropping enabled it uses the cropped extent and includes the signed truncating adjustment `((extent−dim14)*4096)/(2*dim14)`.

On each extraction, 8,028 prepared suffix cases and their hook-free controls check both ordered word stores, both outgoing pointers and all fixture bytes. The suffix starts at `0x636c37b8` and stops at `0x636c382a` with nonnegative staged residuals. A separate original caller-prefix replay reaches the first dependency at `0x636c2370`. Three intervening calls and their status checks separate that prefix from the measured suffix. The 476-byte crop owner therefore retains DECOMPILED.

## Fixed ownership

The exact classifier key, Thumb alias, indexed bytes and original incoming call were audited at `e4c35db9` and `2ed05404`. The fixed 242-byte S9R row contains one 238-byte native body. Its existing E7020 grade is DECOMPILED. This record promotes it to **SPEC_READY** for the four-halfword, two-byte numerical interface. The E7043 upgrade already covers its Q8 ramp at key `0x63dbbcae`, native `0x63dbbcaa`. E1944 already credits the quotient at `0x63db832e`. The sector leaf at `0x63dbbc5a` has no exact row. These dependencies receive zero additional credit.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in panorama_cells; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `panorama_cells.py` | `69dd0aead3579718d3dd01ca366c36455f9683f1eabfc05760e49febfc10bf9c` |

## panorama_cells.py

```python
"""Bounded stock crop-origin and panorama-cell classifier replays."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from itertools import chain
from random import Random
from struct import pack
import json
import sys
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635C6000
DATA = 0x12000000
SP = 0x11000800
RET = 0x13000000
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
MASK = 0xffffffff


def words(*v):
    return pack("<" + "I" * len(v), *(x & MASK for x in v))


def sdiv(n, d):
    return (abs(n) // d) * (-1 if n < 0 else 1)


def crop_model(w, h, out_h, input_offset, step_h, step_v, crop_h, crop_offset, enabled):
    center_v = ((((h - 1) << 12) - (out_h - 1) * step_v) & MASK) // 2
    if enabled:
        center_h = ((crop_h << 12) - h * step_h) & MASK
        center_h = input_offset + center_h // 2 + sdiv((crop_h - h) << 12, 2 * h) + (crop_offset << 12)
    else:
        useful = w - 1 - 2 * (input_offset >> 12)
        center_h = input_offset + ((((useful << 12) - (h - 1) * step_h) & MASK) // 2)
    return center_h & MASK, center_v


def classifier_model(p, q, x, y):
    if x in (0, 65535) or y in (0, 65535):
        return 0, 12
    if max(x, y) <= 8192 and y <= 8191:
        scaled = min(x, y) // 32
    elif min(x, y) <= 8191:
        scaled = min(x, y) * 256 // max(x, y)
    else:
        scaled = 2097152 // max(x, y)
    confidence = min(255, 256 - scaled)
    ratio = (256 * q // p if p else 256 * q) & 0xffff
    ramp = 0 if ratio <= 128 else 256 if ratio >= 240 else (ratio - 128) * 256 // 112
    strength = confidence * ramp // 256
    if strength <= 29:
        return strength, 12
    a, b = 100 * x - 50 * (y + 8192), 87 * (8192 - y)
    aa, bb = abs(a), abs(b)
    if aa > bb:
        sector = int(100 * bb >= 26 * aa)
    else:
        sector = 2 if 100 * aa >= 26 * bb else 3
    if a > 0 and b <= 0:
        sector = 12 - sector
    elif a <= 0 < b:
        sector = 6 - sector
    elif a <= 0 and b <= 0:
        sector = 6 + sector
    return strength, sector if sector < 12 else 0


def edge_cells():
    # Keep the input and result records disjoint for all 99 cell offsets.
    pairs = ((0,0), (0,1), (0,255), (0,256), (0,65535), (1,0),
             (1,255), (1,256), (1,257), (65535,65535), (65535,32768))
    for i, (p, q, x, y) in enumerate(product(
            [0,1,65535], [0,1,255,256,65535], [0,1,8192,65534,65535], [0,1,8192,65534,65535])):
        yield p, q, x, y, (i%99)//11, i%11
    for i in range(99):
        yield *pairs[i%len(pairs)], 5000+i, 3000+5*i, i//11, i%11
    # Integers on and to either side of the three absolute-angle comparisons.
    for d, roots in ((4000, (5480,-1480)), (2600, (10000,-7400)),
                     (5000, (3631,1369))):
        for sign, root, delta in product((-1,1), roots, (-1,0,1)):
            x, y = 8192+sign*root+delta, 8192+sign*d
            if 0 <= x <= 65535:
                yield 256, 240, x, y, 4, 5
    for x in (7231, 7232, 7263, 7264, 7295, 7296):
        yield 256, 240, x, 8000, 4, 5
    for strength_input in range(120,245):
        yield 256,strength_input,3010,7001,6,6
    rng = Random(2508)
    for i in range(256):
        yield *(rng.getrandbits(16) for _ in range(4)), (i%99)//11, i%11

def run(image, mode, observe, caller=True):
    ranges = {
        "crop": ((0x636c37b8, 0x636c382a), (0x635d9da0, 0x635da022)),
        "classifier": (
            (0x63bacea6, 0x63baceec), (0x63dbbce0, 0x63dbbdce),
            (0x63dbbc5a, 0x63dbbc82), (0x63dbbcaa, 0x63dbbce0),
            (0x63db832e, 0x63db833e), (0x635d9b28, 0x635da022),
        ),
    }[mode]
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {page for start, end in ranges for page in range(start & ~4095, ((end - 1) & ~4095) + 1, 4096)}
    for page in pages:
        vm.mem_map(page, 4096, 5)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(SP & ~4095, 4096, 3)
    vm.mem_map(DATA, 8192, 3)
    pcs, writes, outputs = set(), [], set()
    successors = {}
    previous = None
    if observe:
        def code(vm, pc, width, _):
            assert any(a <= pc and pc + width <= b for a, b in ranges), hex(pc)
            nonlocal previous
            if previous in cell_branches:
                successors.setdefault(previous, set()).add(pc)
            previous = pc
            pcs.add(pc)

        def write(vm, _, address, width, value, __):
            if SP - 128 <= address < SP:
                return
            assert DATA <= address and address + width <= DATA + 8192, hex(address)
            writes.append((address - DATA, width, value))

        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)

    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cell_start, cell_end = 0x63dbbce0, 0x63dbbdce
    inst = list(cs.disasm(image[cell_start-BASE:cell_end-BASE], cell_start))
    cell_branches = {i.address for i in inst if i.mnemonic.split('.')[0] in ('beq','bhi','bhs','bls','ble')}
    if mode == "crop":
        corpus = product((1280, 1920, 3841), (239, 240, 768, 1080), (160, 240, 600),
                         (0, 4095, 52 * 4096 + 17), (1024, 4096, 8192), (1024, 2048),
                         (380, 1080, 1081, 3000), (0, 17), (0, 1))
    else:
        ratios = ((256, 96), (256, 128), (256, 129), (256, 159), (256, 192),
                  (256, 239), (256, 240), (256, 256), (255, 271), (4095, 9071))
        extent = (1, 31, 32, 255, 3000, 4095, 4096, 7000, 8191, 8192, 8193, 9000, 16384, 32768, 65534)
        corpus = ((*q, x, y, row, col) for q, x, y, (row, col) in
                  product(ratios, extent, extent, ((0, 0), (4, 5), (8, 10))))
    if mode == 'classifier':
        corpus = chain(corpus, edge_cells())
    digest = sha256()
    cases = 0
    for fixture in corpus:
        data = bytearray(b"\xa5" * 8192)
        expect_writes = []
        writes.clear()
        reg = list(range(13))
        if mode == "crop":
            w, h, out, offset, xstep, ystep, crop_h, crop_offset, enabled = fixture
            if (not enabled and w - 1 - 2 * (offset >> 12) < h - 1 and xstep > 4096
                or not enabled and ((w - 1 - 2 * (offset >> 12)) << 12) < (h - 1) * xstep
                or ((h - 1) << 12) < (out - 1) * ystep
                or enabled and (crop_h << 12) < h * xstep):
                continue
            fields = ((0x710, words(DATA+0x800)), (0x800, words(DATA+0x900)),
                      (0x904, words(w)), (0x914, words(h)), (0x91c, words(out)),
                      (0x92c, words(offset)), (0x384, words(xstep)), (0x38c, words(ystep)),
                      (0x3c4, words(enabled)), (0x1be, pack("<H", crop_h)),
                      (0x1ba, pack("<H", crop_offset)))
            for addr, value in fields:
                data[addr:addr+len(value)] = value
            reg[5:7] = [DATA, DATA+0x700]
            target, stop = 0x636c37b8, 0x636c382a
            x, y = crop_model(*fixture)
            expect_writes = [(0x394, 4, y), (0x390, 4, x)]
        else:
            p, q, x, y, row, col = fixture
            i = row * 11 + col
            src, dst, side = 0x1534 + i*8, 0x81e + i*2, 0x690 + i*4
            marks = pack("<2H", x, y)
            data[src:src+8] = pack("<4H", p, q, x, y)
            if caller:
                reg[4:9] = [DATA, col, DATA+0x1000, row, DATA+src+4]
                target, stop = 0x63bacea6, 0x63baceec
                expect_writes.extend((side+j+2, 1, v) for j, v in enumerate(marks))
            else:
                reg[0:2] = [DATA+src, DATA+dst]
                target, stop = 0x63dbbce0, RET
            a, b = classifier_model(p, q, x, y)
            expect_writes.extend(((dst, 1, a), (dst+1, 1, b)))
        vm.mem_write(DATA, bytes(data))
        vm.mem_write(SP-256, b"\x7e"*256)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
        for register, value in zip(R, reg):
            vm.reg_write(register, value)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RET|1)
        vm.emu_start(target|1, stop, count=1000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop, fixture
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP, fixture
        for address, width, value in expect_writes:
            data[address:address+width] = value.to_bytes(width, "little")
        got = bytes(vm.mem_read(DATA, 8192))
        assert got == data, (mode, fixture, expect_writes, writes,
                             [(hex(i), a, b) for i,(a,b) in enumerate(zip(got,data)) if a!=b][:16])
        if mode == "crop":
            assert (vm.reg_read(R[0]), vm.reg_read(R[1])) == (DATA, DATA+0x700)
        else:
            assert vm.reg_read(R[0]) == b, fixture
            outputs.add((a,b))
            saved = dict(enumerate(reg[4:12], start=4))
            if caller:
                saved.update({5: col+1, 8: DATA+src+12})
            assert all(vm.reg_read(R[i]) == value for i, value in saved.items())
        if observe:
            assert writes == expect_writes, (fixture, writes, expect_writes)
        for address, width, _ in expect_writes[-2:]:
            digest.update(got[address:address+width])
        cases += 1
    if mode == 'classifier':
        assert {k for a,k in outputs} == set(range(13))
        assert {29,30}.issubset({a for a,k in outputs})
        if observe:
            assert {i.address for i in inst} == {pc for pc in pcs if cell_start<=pc<cell_end}
            assert all(len(successors.get(pc, ())) == 2 for pc in cell_branches), {hex(pc): successors.get(pc) for pc in cell_branches if len(successors.get(pc,())) != 2}
    return dict(cases=cases, result_sha256=digest.hexdigest(),
                sectors=sorted({b for a,b in outputs}), local_branches=len(cell_branches) if mode=='classifier' else None,
                observed_pcs=[hex(pc) for pc in sorted(pcs)])


def crop_entry_prefix(image, observe):
    """Check the outer original BL and the exact boundary before resource handling."""
    ranges = ((0x636c63e4, 0x636c63ec), (0x636c36dc, 0x636c36e8))
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {0x636c2000} | {start & ~4095 for start, _ in ranges}:
        vm.mem_map(page, 4096, 5)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(SP & ~4095, 4096, 3)
    pcs = []
    if observe:
        def code(vm, pc, width, _):
            assert any(a <= pc and pc + width <= b for a,b in ranges), hex(pc)
            pcs.append(hex(pc))
        vm.hook_add(u.UC_HOOK_CODE, code)
    vm.reg_write(R[5], DATA)
    vm.reg_write(R[6], DATA+0x700)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.emu_start(0x636c63e5, 0x636c2370, count=20)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == 0x636c2370
    assert vm.reg_read(arm.UC_ARM_REG_LR) == 0x636c36e9
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP-40
    assert [vm.reg_read(R[i]) for i in (0,1,5,6)] == [DATA,DATA+0x700,DATA,DATA+0x700]
    return dict(boundary="0x636c2370", return_lr="0x636c36e9", frame_bytes=40, observed_pcs=pcs)


if __name__ == "__main__":
    if not __debug__ or u.__version__ != '2.1.4':
        raise RuntimeError('Run with assertions enabled and Unicorn 2.1.4')
    image = Path(sys.argv[1]).read_bytes()
    assert sha256(image).hexdigest() == IMAGE_SHA256
    result = dict(sha256=IMAGE_SHA256, unicorn=u.__version__, index=verify_index(sys.argv[2]))
    result["crop_entry_prefix"] = {profile: crop_entry_prefix(image, hook)
                                   for profile, hook in (("observed", True), ("hook_free", False))}
    for mode in ("crop", "classifier"):
        for caller in ((True,) if mode == "crop" else (True, False)):
            tag = mode if caller else mode + "_direct"
            result[tag] = {profile: run(image, mode, hook, caller)
                           for profile, hook in (("observed", True), ("hook_free", False))}
            assert result[tag]["observed"]["result_sha256"] == result[tag]["hook_free"]["result_sha256"]
    assert result["classifier"]["observed"]["result_sha256"] == result["classifier_direct"]["observed"]["result_sha256"]
    print(json.dumps(result, indent=2))
```
