# E2391 — Selected YKNEE owner output routes

The stock ILCE-6400 v2.00 owner at `0x63bc8098` is an exact 388-byte S9R prologue. The corrected index identifies five incoming BLs, including `0x63bb2722` in `0x63bb25c0`. The original owner invokes E2330's pair publisher at BL `0x63bc810c`. This replay starts at the owner entry and ends at its normal return.

## Admitted photographic route

The source marker at +0xb8a is nonzero, so the source bytes at +0x490 through +0x495 replace the owner's initial output bytes at +0x08 through +0x0d. The staged source word at +0xbc4 is zero and source byte +0x492 is one. The resulting control byte at output +0x0a leaves the preferred pair calculation's bin limits unchanged. The calibration byte at bank +0x120 is two.

On this route, styles 28 and 29 choose code seven and style 31 chooses code eight. For source word +0x2d8 equal to 1, 2 or 3, the original ratio helper at `0x63bc821c` rounds `0x6d80 / (219 + code)`. Other tested values use `0x7f80 / (255 + code)`. Positive rounding adds half the divisor, truncated to an integer, before the original divide. Nonzero byte `0x6449abf8` overrides the result. At the subsequent owner instruction `0x63bc8110`, the private stack slots +0x0c through +0x0f contain the ratio, style code, 64 and 80, respectively. E2330 supplies the latter pair through the stock calls and stores.

The packaged GOT base is `0x645a21e4`. Original slots resolve the calibration record at `0x64333ef8` and the software result record at `0x6416e348`. The verifier stages private data pages at the resolved addresses.

## Final publication

The owner tests seven calibration bits independently. The masked values feed these variables, with distinct fallback values when their bits are clear.

| Mask byte and bit | Replacement when set | Fallback |
| --- | --- | --- |
| +0x19a bit 0 | f from +0x19b | 80 |
| +0x19a bit 1 | e from +0x19c | 64 |
| +0x19d bit 0 | d from +0x19e | Style code |
| +0x19d bit 1 | flag from +0x19f | 1 |
| +0x19d bit 2 | enable from Boolean conversion of +0x1a0 | 0 for classifier values 1–3, otherwise 1 |
| +0x1a1 bit 0 | c from +0x1a2 | Computed ratio |
| +0x1a1 bit 1 | v from +0x1a3 | Bank +0x196 for classifier values 1–3, otherwise zero |

The following rows list final output bytes in ascending offset order within each span. In the fixed and ordinary routes, the owner publishes `e,f,d,c` at +0x15 through +0x18 before writing the +0x0e through +0x14 span. The disabled route also overwrites +0x15 through +0x18 with its fixed values. All routes finish by writing the enable byte to software result +0x611.

| Route | Native condition | Output +0x0e through +0x14 | Output +0x15 through +0x18 | r0 |
| --- | --- | --- | --- | --- |
| Disabled | Calibration +0x243 is zero | 64, 0, 0, 1, enable, 128, 0 | 64, 0, 0, 128 | 1 |
| Fixed | Calibration +0x243 is nonzero and input word +0x474 equals one | 64, 0, 0, 1, enable, 128, 0 | e, f, d, c | v |
| Ordinary | Calibration +0x243 is nonzero and input word +0x474 differs from one | e, f, d, flag, enable, c, v | e, f, d, c | v |

## Verification and credit

Each stock extraction completed 870 native returns, with 290 per route and 136 distinct owner instructions observed. The corpus covers all 128 calibration mask combinations on each route, both numeric dividend families, all three selected styles, a zero ratio override, and multiple nonzero override bytes. The verifier checks the original call sequence and divider arguments, the child's four stack bytes, every ordered output and software-result write, read and write bounds, input and output canaries, original r0, restored SP and preserved r4–r11. A 4,000-instruction cap applies to each profile. The mapped stock code and read-only literals are limited to the admitted owner and original descendant paths. No modeled services, substituted calls or fabricated returns are used.

Advance one S9R function at `0x63bc8098` from `UNMAPPED` to `DECOMPILED`. Other styles, absent source markers, nonzero pair modes, other bank selectors and the excluded bin adjustments remain outside this caller proof. Physical calibration behavior and later image processing are also outside scope. E2330 credits the child `0x63bc89d8` separately. The owner and Thumb alias appear only as call relationships in the prior evidence and linked ledgers. Upstream main `4c855a4330ab3b86da7a35988d92831e57c91373`, the active local branch, and all 15 open upstream heads were checked. The audit covered PRs #836 through #847 and #849 through #851. The earlier owner grade is inferred from the evidence ledger and aggregate counters.

## Reproduction

Run from the repository root using assertions, Capstone 5.0.7 and Unicorn 2.1.4. Both 16,674,456-byte stock extractions at base `0x635c6000` match SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index SHA-256 is `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. Save the fenced Python source as `$VERIFIER`.

```sh
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_A" "$INDEX" > "$RECEIPT_A"
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_B" "$INDEX" > "$RECEIPT_B"
cmp "$RECEIPT_A" "$RECEIPT_B"
```

The receipts are byte-identical. SHA-256 is `be0a1d310d488db7714a3f982d774eb9f632256436fbb89ccb581414a3a9a48e`. The verifier SHA-256 is `ac582e7c1a0494c6de6c002871a6848983473f3f0ff1bb1fb4f91eb11731d4f2`.

```python
"""Verify the selected native YKNEE owner routes through their normal return."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import capstone as cs
import unicorn as uc
from unicorn import arm_const as arm
from tools.research.avcam_leaf_specs import Index

BASE = 0x635c6000
STOCK = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
OWNER, OWNER_END = 0x63bc8098, 0x63bc820e
PAIR, RATIO, PUBLISH, OUTPUT = 0x63bc89d8, 0x63bc821c, 0x63b4d624, 0x63bc8698
MODE, ROUND = 0x63dba9b6, 0x63db508e
BANK, SCORE, GOT, OVERRIDE = 0x64333ef8, 0x6416e348, 0x645a21e4, 0x6449abf8
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
REC, CONTROL, OUT, STACK, RETURN = (0x22000000 + i*0x1000 for i in range(5))
SP = STACK + 0x800
OWNER_SP = SP - 0x30
CODES = ((OWNER, OWNER_END), (RATIO, 0x63bc826c), (0x63bc845a, 0x63bc8464),
         (0x63bc846e, 0x63bc848c), (OUTPUT, 0x63bc87a0), (PAIR, 0x63bc8a42),
         (0x63bc8c18, 0x63bc8cc2), (0x63bc8d50, 0x63bc8db8),
         (0x63bc8a42, 0x63bc8a46), (PUBLISH, 0x63b4d636),
         (0x63dba9aa, 0x63dba9be), (ROUND, 0x63db50c2), (0x635d9b28, 0x635da022))
ROM_DATA = ((0x63bc8210, 0x63bc821c), (0x63bc84ac, 0x63bc84cc),
            (0x63bc87a0, 0x63bc87ac), (0x63b4d638, 0x63b4d640),
            (0x63bc8db8, 0x63bc8dd4), (0x63bc8cc2, 0x63bc8cc7),
            (0x63e3c0b8, 0x63e3c148),
            (0x645a2554, 0x645a2558), (0x645ac434, 0x645ac438),
            (0x645a8194, 0x645a8198))
WATCH = {OUTPUT, RATIO, ROUND, PAIR, PUBLISH, MODE, 0x63bc8110, 0x63bc8116}


def stock_word(image, address):
    return unpack_from("<I", image, address-BASE)[0]


def authenticate(image):
    assert 0x63bc80bc + stock_word(image, 0x63bc8210) == GOT
    assert 0x63bc822e + stock_word(image, 0x63bc84ac) == GOT
    assert 0x63bc86aa + stock_word(image, 0x63bc87a0) == GOT
    for literal, slot, target in (
        (0x63bc8214, 0x645a2554, BANK), (0x63bc8218, 0x645ac434, SCORE),
        (0x63bc84c8, 0x645a8194, OVERRIDE),
    ):
        assert GOT + stock_word(image, literal) == slot
        assert stock_word(image, slot) == target
    assert all(stock_word(image, 0x63e3c0b8 + 4*style) == 0 for style in (28, 29, 31))


def cases():
    styles = (28, 29, 31)
    modes = (0, 1, 2, 3, 4, 0xffffffff)
    overrides = (0, 37, 255)
    routes = ("off", "fixed", "ordinary")
    forced = (0, 1, 255)
    for masks, route in product(range(128), routes):
        yield styles[masks % 3], modes[masks % 6], overrides[masks // 7 % 3], route, masks, forced[masks // 3 % 3]
    for style, mode, override, route, force in product(styles, modes, overrides, routes, forced):
        yield style, mode, override, route, 127 if force else 0x51, force


def prepare(case, variant):
    style, mode, override, route, masks, force = case
    marker = (1, 0x80, 0xff)[variant % 3]
    idx = 8 if style == 31 else 7
    special = mode in (1, 2, 3)
    numerator, denominator = ((0x6d80, 219 + idx) if special else (0x7f80, 255 + idx))
    ratio = override or (numerator + denominator // 2) // denominator
    cal = [33, 92, 127, 223, 64, 129]
    cal = [(x + 11*variant) & 255 for x in cal]
    # 19b, 19c, 19e, 19f, 1a2, 1a3
    f = cal[0] if masks & 1 else 80
    e = cal[1] if masks & 2 else 64
    d = cal[2] if masks & 4 else idx
    flag = cal[3] if masks & 8 else 1
    c = cal[4] if masks & 32 else ratio
    r0 = cal[5] if masks & 64 else (0x96 if special else 0)
    enabled = int(bool(force)) if masks & 16 else int(not special)

    record = bytearray([0xa3]) * 0x1000
    marker_record = bytes((variant & 255, (variant * 13) & 255, 1, 25, 77, 211))
    record[0x490:0x496] = marker_record
    for address, value in ((0x2d8, mode), (0xbc4, 0),
                           (0x474, 1 if route == "fixed" else (0, 2, 0x101)[variant % 3])):
        record[address:address+4] = pack("<I", value)
    record[0xb8a], record[0xba0] = marker, style

    bank = bytearray((i*7 + 31*variant) & 255 for i in range(0x1000))
    for address, value in (
        (0x120, 2), (0x195, 0), (0x196, 0x96),
        (0x19a, 0x80 | (masks & 3)), (0x19b, cal[0]), (0x19c, cal[1]),
        (0x19d, 0x80 | ((masks >> 2) & 7)), (0x19e, cal[2]), (0x19f, cal[3]),
        (0x1a0, force), (0x1a1, 0x80 | ((masks >> 5) & 3)), (0x1a2, cal[4]),
        (0x1a3, cal[5]), (0x243, 0 if route == "off" else (1, 0x80)[variant % 2]),
    ):
        bank[address] = value

    default = [(8, 0), (9, 4), (10, 1), (12, 0), (13, 0), (11, 8)]
    score_writes = [
        (SCORE+0x1bbe, 1, marker),
        (SCORE+0x615, 1, 0), (SCORE+0x1bbe, 1, marker),
        (SCORE+0x612, 1, idx), (SCORE+0x613, 1, ratio),
        (SCORE+0x1bbe, 1, marker), (SCORE+0x60f, 1, 0),
        (SCORE+0x20ac, 4, 0), (SCORE+0x60c, 1, bank[0x2a7]),
        (SCORE+0x60d, 1, bank[0x2a2]), (SCORE+0x60e, 1, bank[0x2a3]),
        (SCORE+0x20b0, 1, 80), (SCORE+0x20b1, 1, 64),
    ]
    writes = [(OUT+0x80+off, 1, value) for off, value in default]
    writes.append(score_writes[0])
    writes.extend((OUT+0x88+i, 1, value) for i, value in enumerate(marker_record))
    writes.extend(score_writes[1:])
    writes.extend((OUT+0x80+off, 1, value) for off, value in ((0x16, f), (0x15, e), (0x17, d), (0x18, c)))
    if route == "off":
        tail = [(0x15,64),(0xe,64),(0x16,0),(0x17,0),(0x18,128),(0xf,0),
                (0x10,0),(0x11,1),(0x12,enabled),(0x13,128),(0x14,0)]
        r0 = 1
    elif route == "fixed":
        tail = [(0xe,64),(0x11,1),(0xf,0),(0x10,0),(0x12,enabled),(0x13,128),(0x14,0)]
    else:
        tail = [(0xf,f),(0xe,e),(0x10,d),(0x11,flag),(0x12,enabled),(0x13,c),(0x14,r0)]
    writes.extend((OUT+0x80+off, 1, value) for off, value in tail)
    writes.append((SCORE+0x611, 1, enabled))
    return record, bank, writes, r0, (marker, idx, ratio, numerator, denominator)


def replay(image):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    pages = {}

    def map_pages(start, end, perm):
        for page in range(start & ~0xfff, ((end-1)&~0xfff)+0x1000, 0x1000):
            if page not in pages:
                vm.mem_map(page, 0x1000, perm)
                pages[page] = perm
                if BASE <= page < BASE+len(image):
                    vm.mem_write(page, image[page-BASE:page-BASE+0x1000])
            assert pages[page] & perm == perm

    for lo, hi in CODES:
        map_pages(lo, hi, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    for lo, hi in ROM_DATA:
        map_pages(lo, hi, uc.UC_PROT_READ)
    for lo, hi in ((REC, REC+0x1000), (CONTROL, CONTROL+0x1000), (BANK, BANK+0x1000),
                   (OVERRIDE, OVERRIDE+1)):
        map_pages(lo, hi, uc.UC_PROT_READ)
    for lo, hi in ((OUT, OUT+0x1000), (STACK, STACK+0x1000), (SCORE, SCORE+0x20b2)):
        map_pages(lo, hi, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    readonly = (*ROM_DATA, (REC, REC+0x1000), (CONTROL, CONTROL+0x1000),
                (BANK, BANK+0x1000), (OVERRIDE, OVERRIDE+1),
                (OUT+0x80, OUT+0x99), (SP-0x150, SP))
    score_areas = ((SCORE+0x60c, SCORE+0x616), (SCORE+0x1bbe, SCORE+0x1bbf),
                   (SCORE+0x20ac, SCORE+0x20b2))

    def code(vm, pc, size, _data):
        assert any(lo <= pc < pc+size <= hi for lo, hi in CODES), hex(pc)
        if OWNER <= pc < OWNER_END:
            owner_pcs.add(pc)
        if pc in WATCH:
            observations.append((pc, tuple(vm.reg_read(reg) for reg in R[:4])))
        if pc == 0x63bc8110:
            assert vm.mem_read(OWNER_SP+0xc, 4) == bytes([ratio, idx, 64, 80])

    def memory(vm, access, addr, size, value, _data):
        if access == uc.UC_MEM_READ:
            assert any(lo <= addr < addr+size <= hi for lo, hi in readonly), (
                hex(vm.reg_read(arm.UC_ARM_REG_PC)), hex(addr), size)
            return
        if SP-0x150 <= addr < addr+size <= SP:
            return
        assert (OUT+0x88 <= addr < addr+size <= OUT+0x99 or
                any(lo <= addr < addr+size <= hi for lo, hi in score_areas)), (hex(addr), size)
        writes.append((addr, size, value & ((1 << 8*size)-1)))

    vm.hook_add(uc.UC_HOOK_CODE, code)
    vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    digest, routes, owner_pcs = sha256(), Counter(), set()
    for i, case in enumerate(cases()):
        style, mode, over, route, _, _ = case
        record, bank, expected, expected_r0, observed = prepare(case, i)
        marker, idx, ratio, numerator, denominator = observed
        writes, observations = [], []
        vm.mem_write(REC, bytes(record))
        vm.mem_write(CONTROL, bytes([0xa4])*0x1000)
        vm.mem_write(BANK, bytes(bank))
        vm.mem_write(OVERRIDE, bytes([over]))
        vm.mem_write(OUT, bytes([0x9d])*0x1000)
        vm.mem_write(SCORE, bytes([0x67])*0x20b2)
        vm.mem_write(STACK, bytes([0x6a])*0x1000)

        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        for n, reg in enumerate(R):
            vm.reg_write(reg, (REC, CONTROL, OUT+0x80)[n] if n < 3 else 0x55aa0000 | n)
        vm.emu_start(OWNER | 1, RETURN, count=4000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == RETURN, case
        assert vm.reg_read(arm.UC_ARM_REG_R0) == expected_r0, case
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert all(vm.reg_read(R[n]) == 0x55aa0000 | n for n in range(4, 12))
        assert writes == expected, (case, writes, expected)
        assert [pc for pc, _ in observations] == [
            PUBLISH, OUTPUT, PUBLISH, RATIO, MODE, ROUND, PAIR, PUBLISH, 0x63bc8110, MODE, 0x63bc8116]
        for pc, args in observations:
            if pc == PUBLISH:
                assert args[0] == marker
            if pc == OUTPUT:
                assert args == (REC, OUT+0x80, OWNER_SP+0xd, OWNER_SP+0xc)
            if pc == RATIO:
                assert args[:3] == (REC, idx, style)
            if pc == ROUND:
                assert args[:2] == (numerator, denominator)
            if pc == PAIR:
                assert args == (REC, CONTROL, OUT+0x80, OUT+0x84)

        output = bytearray([0x9d])*0x1000
        score = bytearray([0x67])*0x20b2
        for where, size, value in expected:
            data, base = (output, OUT) if OUT <= where < OUT+0x1000 else (score, SCORE)
            data[where-base:where-base+size] = value.to_bytes(size, "little")
        assert vm.mem_read(OUT, len(output)) == output and vm.mem_read(SCORE, len(score)) == score
        assert vm.mem_read(REC, len(record)) == record and vm.mem_read(BANK, len(bank)) == bank
        routes[route] += 1
        digest.update(json.dumps([case, writes, observations, expected_r0]).encode())
    return dict(returns=sum(routes.values()), route_counts=dict(routes), observed_owner_instructions=len(owner_pcs),
                ordered_trace_sha256=digest.hexdigest())


def main():
    source, db = map(Path, sys.argv[1:])
    image = source.read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == STOCK
    assert sha256(db.read_bytes()).hexdigest() == INDEX_SHA
    index = Index(db)
    assert index.rows[OWNER] == (388, "code", "prologue") and index.shard(OWNER) == "9R"
    assert (0x63bb2722, 0x63bb25c0) in index.callers[OWNER]
    assert (0x63bc810c, OWNER) in index.callers[PAIR]
    authenticate(image)
    print(json.dumps({"stock_sha256": STOCK, "index_sha256": INDEX_SHA, "entry": hex(OWNER),
                      "capstone": cs.__version__, "unicorn": uc.__version__,
                      "verification": replay(image)}, indent=2))


if __name__ == "__main__":
    main()
```
