# E2579 — Lens-shading calibration thresholds and auxiliary record publication

E2579 extends [E2574](2574-avcam-lens-shading-profile-search-and-bank-publication.md)'s positive-geometry contract for the ILCE-6400 v2.00 lens-mount profile producer. The stock parent starts at `0x6398ba28`. Original BLs `0x6398ba42` and `0x6398ba82` enter `0x63985de0` and return to `0x6398ba46` and `0x6398ba86`. Staged geometry and all divisor values consumed by the ordinary coefficient derivation are positive. Source, destination, stack, local stock record and original calibration pages are compared with the independent oracle.

## Directed arithmetic

The verifier derives the following boundaries from independently read stock tables and staged input values. Each runs one unit below, at equality, and one unit above, through each of the three dispatch selectors 0, 1 and 4.

| Boundary | Compared values |
| --- | --- |
| Profile knot | Signed source geometry and transformed knot 8. Exact equality keeps scanning. |
| First calibration threshold | `cal+0x1da` versus the minimum of the initial fifteen positive-divisor ratios. |
| Second calibration threshold | `cal+0x1dc` versus the same minimum, giving precedence to a strict two-row decrement. |
| Gain limit | Rounded terminal coefficient after initial gain, compared to the output cap before optional gain reduction. |
| Gain unity | Rounded terminal coefficient at, below and above 4096 with a cap below unity. |
| Cap unity | Configured cap at, below and above 4096 with terminal coefficient above unity. |
| Lower context edge | Endpoint geometry compared to `cal+0x1e8`. |
| Upper context edge | Endpoint geometry compared to `cal+0x1e6`. |
| Shading threshold | Published coefficient × denominator shifted right by 12, compared to the descending stock row-12 threshold at column 28. |
| Shading fractional edge | The first positive quotient `floor(16 × (sample − low) / (high − low))` greater than 8 for the same column. |

The primary E2574 path retains all three complete positive-denominator layouts. Mode 0 samples the packaged column/weight layout with positive complements, mode 1 uses constant 16384 and resets the upper candidate row to zero, and mode 2 uses 16384 minus 512 times position. Mode 3 starts with a zero divisor by construction. Values above 3 omit the complete denominator row in this function. Neither the zero-divisor case nor those nonstandard layouts is executed. No runtime producer proof here establishes their validity for ordinary photography.

## Auxiliary record publication

The previously unverified mode-5 continuation is controlled by a separate byte at `0x6433bc70+0x1f`. It performs ordinary local record writes before the normal four-bank publication. The stock slot at `0x645a6094` resolves the destination `0x6435cc38`. No native call or external service is involved in this continuation. It reads the source record ID at offset zero and uses the original halfword branch table at `0x639863fa`. The table selects four local layouts.

| Source record IDs | Native handler | Denominator, final coefficient, stock ordinate, knot offsets |
| --- | --- | --- |
| 1 | `0x6398650e` | `0x31c,0x35c,0x39c,0x3dc` |
| 2, 6–9, 12–15 | `0x6398641a` | `0xb94,0xbd4,0xc14,0xc54` |
| 3, 4, 10, 11 | `0x6398648c` | `0xfd0,0x1010,0x1050,0x1090` |
| 16 | `0x63986586` | `0x31c,0x35c,0x39c,0x3dc` |

ID 5 and IDs outside 1–16 bypass the record. The original handler stores six scalar bytes, three halfwords, three rows of 32 halfwords, and 14 knots. The scalar fields encode selected rows, switch, split, divisor, classified shade, original minimum, cap, and actual gain. The fixed-split path publishes the split as its lower row. The record's stock ordinate row uses the final upper candidate, including the mode-1 reset. A cap below unity exposes an otherwise masked width detail: the gain-reduction numerator is the low unsigned 32 bits of gain multiplied by (cap minus 4096), followed by unsigned division and a halfword truncation.

For every fixture, the replay resets the two destination pages to their original extracted contents and compares both entire pages against independently constructed bytes. This checks preserved gaps, shared row lanes and each metadata layout, including bypass. The observer separately checks the actual handler PC and the original source and destination publication order. The hook-free VM independently reaches the same native return and checks all resulting pages. The fixture does not establish when physical firmware selects record mode 5.

## Instruction coverage and classifier thresholds

Using E2579's 846 ordinary cases instrumented with actual PC and successor counters, the stock child executes 778 distinct starts. A linear Thumb decode has 805 starts after bypassing the 32-byte routed-record TBH array. Five of those starts decode the classifier and denominator TBB data, leaving 800 actual instruction starts. The 22 unexecuted instruction starts have the following explanations.

| Starts | Contract reason |
| --- | --- |
| 12 at 0x63985e3a through 0x63985e4a and 0x63985e76 / 0x63985e86 through 0x63985e92 | Diagnostic fallback requires context outside 0–5. Within 0–5, either bit mask 0x3b or context-2 mask 4 is set. |
| 3 at 0x63985f6a through 0x63985f70 | The stock classifier returns level 5–9. Its base byte is clamped to 5–9 and the interior threshold calculation stays between the clamped byte and nine. |
| 4 at 0x63986098 through 0x639860a4 | In the initial 15-sample scan the largest packaged column at positions 10–24 is 7 for cap 10 and 11 for cap 15. The distinct 32-cell sampler cap arm at 0x6398617a really runs. |
| 1 at 0x639861a6 | Denominator mode 3 is excluded from the positive-divisor contract. |
| 2 at 0x6398637a and 0x6398637e | The stock numeric projection maps levels 5–9 to columns 16, 19, 22, 25 and 28, so neither clamp fires. |

The branch at 0x639863b6 has one observed successor, though both successors are valid instruction starts already reached elsewhere. Its high <= low predicate cannot hold for the packaged ramp. All 13 adjacent row pairs at each of the five projected columns are strictly descending.

## Classifier threshold continuation

The original E2579 active classifier fixtures nearly flatten the source geometry and use thresholds 1 and 2, reaching the above-threshold result while leaving the interior and low/equal results under-sampled. [E1875](1875-avcam-yc-coefficient-banks-and-shading-gain.md) already verifies its leaf, and [E2112](2112-avcam-yc-shading-grid-level-selection.md) reuses it through a different caller. The private observer adds admitted all-positive geometry that forces quotient 30, 31, 32, 39, 40 or 41. It crosses ordered thresholds 31 and 40, equal thresholds 31, output bases 5, 8 and 9, both layouts, all six contexts and all three dispatcher selectors. The remaining E2579 oracle checks all published fields and final caller state. Per extract, each profile passes 648 returns. The trace sees 162 interior-return PCs, 378 low/equal fallbacks, and 108 upper returns. These cases are separate from the original 846 cases.

Both stock extractions completed 846 traced and 846 hook-free returns for the main corpus, including 90 directed cases and 429 auxiliary bypasses per observation profile. The two original calls account for 282 and 564 returns. A separate set of 648 returns per profile per extract measures the classifier thresholds. The program compares all 128 output halfwords, the source result and the two auxiliary-record pages to its independent model.

The 2,402-byte S9R index entry at `0x63985de8` corresponds to native entry `0x63985de0` and the return at `0x639866d0`. [E2573](2573-avcam-lens-mount-shading-profile-selection-and-knot-scaling.md) booked this owner as DECOMPILED on topic `1bc4978c`. [E1873](1873-avcam-yc-rounding-and-yknee-recurrence.md) and E1875 booked other routines. E2574 covered the ordinary return without a second booking. E2579 promotes this owner once to SPEC_READY for staged, disjoint photographic records in contexts 0–5, either of the two packaged geometry layouts, and denominator modes 0–2 with all consumed divisors positive. This includes the auxiliary mode-5 publication. Selection of these fixture values by a physical lens or camera remains unverified.

During development, store comparisons exposed two errors in the expected auxiliary fields. The final model uses the fixed-split override for the exported lower row and the low unsigned 32 bits of the gain-reduction product when the cap is below unity.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in shading_directed shading_classifier; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `shading_directed.py` | `b24d1498c3f20e9456baeeec372ce1fe176e2c40a7bfb474d7fad6a69221cd73` |
| `shading_classifier.py` | `2d0f2d8bcaf056736a74b0431bdd4f854606d44a1fec16e6acf9876b6328432c` |

## shading_directed.py

```python
"""Replay stock profile search, coefficient derivation and ordinary bank publication."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack_into, unpack_from
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
DISPATCH, ENTRY, LIMIT = 0x6398ba28, 0x63985de0, 0x63986002
PUBLISH, END = 0x639865fc, 0x639866d4
RAMP = 0x63e6315a
MODE, MODE_SLOT = 0x6441d848, 0x645acd50
ROUTE_MODE, ROUTE_SLOT = 0x6433bc70, 0x645a8420
RECORD, RECORD_SLOT = 0x6435cc38, 0x645a6094
RECORD_PAGE = RECORD & -4096
LAYOUTS = {
    0x6398641a: ((0xb88,0xb89,0xb8a,0xb8b,0xb8c,0xc8c),(0xb8e,0xb90,0xb92),(0xb94,0xbd4,0xc14,0xc54)),
    0x6398648c: ((0xfc4,0xfc5,0xfc6,0xfc7,0xfc8,0x10c8),(0xfca,0xfcc,0xfce),(0xfd0,0x1010,0x1050,0x1090)),
    0x6398650e: ((0x74c,0x74d,0x74e,0x74f,0x750,0x850),(0x752,0x754,0x756),(0x31c,0x35c,0x39c,0x3dc)),
    0x63986586: ((0x310,0x311,0x312,0x313,0x314,0x414),(0x316,0x318,0x31a),(0x31c,0x35c,0x39c,0x3dc)),
}
ROUTES = (0,0x6398650e,0x6398641a,0x6398648c,0x6398648c,0,0x6398641a,0x6398641a,0x6398641a,0x6398641a,0x6398648c,0x6398648c,0x6398641a,0x6398641a,0x6398641a,0x6398641a,0x63986586,0)
DIRECTED = tuple((name,delta) for name in ("knot","threshold_first","threshold_second","gain_limit","gain_unity","cap_unity","context_low","context_high","shade_high","shade_round") for delta in (-1,0,1))
SCALE = 0x63d44cc2
CAL, SLOT = 0x64335c58, 0x645a99a8
COPY, CLASSIFY, ROUND = 0x63ab8098, 0x63983538, 0x63d41986
SRC, DST, STACK = 0x25000000, 0x25001000, 0x25002000
SP = STACK + 0x800
FRAME = SP - 0x160
TABLES = {
    5: 0x63e634da, 6: 0x63e634f6, 7: 0x63e63512,
    8: 0x63e6352e, 9: 0x63e63136,
}
AUX = {False: (0x63f2c0bd, 0x63f2c073), True: (0x63f2c09d, 0x63f2c0e9)}
CODE = ((DISPATCH, 0x6398ba86), (ENTRY, END),
        (COPY, 0x63ab82e0), (CLASSIFY, 0x639835be),
        (ROUND, 0x63d419a8), (SCALE, 0x63d44cd6), (0x635d9b28, 0x635da034))
REG = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))


class Replay:
    def coefficient_row(self, row):
        return unpack_from('<32H', self.image, RAMP-BASE+64*row)

    def __init__(self, image, traced):
        self.image = image
        self.traced = traced
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        executable = {p for start, end in CODE for p in range(start & -4096, (end+4095) & -4096, 4096)}
        ro = (ENTRY + 0x904, SLOT, CAL, CAL+0x3ff, RAMP, MODE, MODE_SLOT, ROUTE_MODE, ROUTE_SLOT, RECORD_SLOT, RECORD_PAGE, RECORD_PAGE+4096, *TABLES.values(), *AUX[True], *AUX[False])
        for page in sorted(executable | {loc & -4096 for loc in ro}):
            vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in executable else 0))
            vm.mem_write(page, image[page-BASE:page-BASE+4096])
        for page in (SRC, DST, STACK):
            vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_protect(RECORD_PAGE,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        self.stock_record=image[RECORD_PAGE-BASE:RECORD_PAGE-BASE+8192]
        if traced:
            vm.hook_add(u.UC_HOOK_CODE, self.observe)

    def observe(self, vm, pc, width, _):
        assert any(start <= pc < pc+width <= end for start, end in CODE), hex(pc)
        r=lambda j: vm.reg_read(REG[j])
        if pc==0x63985fce:
            self.stores.append((r(2)+2,2,r(0)&65535))
        elif pc==0x63985ffc:
            self.stores.append((r(4)-0x1c,2,r(0)&65535))
        elif pc in (0x639863d4,0x639863dc):
            self.publications.append((r(4)+(0xcd if pc==0x639863d4 else 0xd0),
                                      1 if pc==0x639863d4 else 4,
                                      r(5)&255 if pc==0x639863d4 else r(3)))
        elif pc in (0x6398661c,0x6398662a,0x6398663c,0x63986648):
            channel=(0x6398661c,0x6398662a,0x6398663c,0x63986648).index(pc)
            self.publications.append((r(5)+64*channel,2,r(0)&65535))
        elif pc in (0x6398667a,0x6398668a,0x6398669a,0x639866a4):
            channel=(0x6398667a,0x6398668a,0x6398669a,0x639866a4).index(pc)
            address=vm.reg_read(arm.UC_ARM_REG_LR)+r(5) if channel==0 else r(6)+64*channel
            self.publications.append((address,2,r(0)&65535))
        elif pc in (0x639866b8,0x639866bc,0x639866c0,0x639866c4):
            channel=(0x639866b8,0x639866bc,0x639866c0,0x639866c4).index(pc)
            self.publications.append((r(5)+r(3) if channel==0 else r(2)+64*channel,2,r(1)&65535))
        if pc in (LIMIT, 0x6398611c, 0x639862b0, PUBLISH, *LAYOUTS):
            self.checkpoints[pc] = (tuple(vm.reg_read(x) for x in REG), bytes(vm.mem_read(FRAME,0x13c)))
        if pc in (SCALE, 0x6398ba42, 0x6398ba82, ENTRY, CLASSIFY, ROUND, COPY):
            count = {ROUND: 2, COPY: 3, CLASSIFY: 1}.get(pc, 2)
            self.calls.append((pc, *(vm.reg_read(reg) for reg in REG[:count])))

    def direct(self, name, delta, block):
        curve=unpack_from('<14h',self.image,TABLES[9]-BASE)
        geometry=12000
        gain=256
        limit=8192
        a,b=3000,15000
        threshold=(0,0)
        if name=="knot":
            geometry=16384-curve[9]+delta
        if name.startswith("threshold"):
            knots=[16384-v for v in curve[1:]]
            row=next((k for k in range(13,0,-1) if knots[k-1]<geometry),0)
            d=16384-geometry
            minimum=min(4096, *((n*4096+d//2)//d & 65535
                                for n in self.coefficient_row(row)[10:25]))
            threshold=(minimum+delta,0) if name.endswith("first") else (0,minimum+delta)
        if name=="gain_limit":
            geometry=13000
            d=16384-geometry
            ordinate=self.coefficient_row(12)[-1]
            limit=((ordinate*4096+d//2)//d & 65535)+delta
            a=b=0
        if name=="gain_unity":
            geometry=16384-self.coefficient_row(12)[-1]+delta
            limit=4095
            a=b=0
        if name=="cap_unity":
            geometry=13000
            limit=4096+delta
            a=b=0
        if name=="context_low":
            geometry=a+delta
        if name=="context_high":
            geometry=b+delta
        if name.startswith("shade"):
            high=self.coefficient_row(12)[28]
            low=self.coefficient_row(13)[28]
            d=high if name=="shade_high" else low+((9*(high-low)+15)//16)
            geometry=16384-(d+delta)
            a,b=16384,16385
        block[0x1d6:0x1d9]=bytes((12,32,1))
        block[0x1e1]=0
        block[0x1e0]=int(name in ("gain_limit","gain_unity","cap_unity"))
        block[0x2b2]=0
        pack_into('<HH',block,0x1da,*threshold)
        pack_into('<H',block,0x1de,limit)
        pack_into('<HH',block,0x1e6,b,a)
        return geometry,gain

    def case(self, selector, context, i, directed=None, routed=False, classifier_fixture=None):
        vm = self.vm
        src, dst = bytearray([0x59])*4096, bytearray([0xa3])*4096
        block = bytearray(self.image[CAL-BASE:CAL-BASE+0x400])
        pack_into('<I', src, 0x64, selector)
        pack_into('<I', src, 0x7c, context)
        layout = i % 2 == 0
        src[0xcc] = 16 if layout else 17
        geometry=(500,5000,9000,11000,13000,14500,15500,16000)[(i+context)%8]
        coefficients=tuple(geometry + ((j*7+i)%9)*5 for j in range(16))
        pack_into('<16h', src, 0xa4, *coefficients)
        mode=(i+context)%3
        src[0xfc]=int(i%5==1)
        src[0x122]=int(i%3==0)
        curves=bytes((17+i*31+j*19)%256 for j in range(128))
        dst[0x104:0x184]=curves
        vm.mem_write(MODE+0xc,bytes([mode]))
        dst[0x101] = (5, 127, 255)[i % 3]
        count = (0, 1, 4, 12, 13, 255)[i % 6]
        divisor = (31, 32, 63, 64, 128, 129, 255)[i % 7]
        override = i % 3
        block[0x1d5] = 1 if i % 2 else 2
        block[0x1d6:0x1d9] = bytes((count, divisor, 117))
        block[0x1e0]=int(i%4!=0)
        block[0x1d8]=1 if (i//2)%2 else 117
        pack_into('<HH',block,0x1da,*((0,0),(65535,0),(65535,65535))[(i//4)%3])
        block[0x1e1:0x1e4] = bytes((override, 12-count if count <= 12 else 0, 203))
        opt = (0, 1, 0x2107, 65535)[i % 4]
        pack_into('<H', block, 0x1de, opt)
        pack_into('<HH', block, 0x1e6, 15000, 3000)
        active = i % 7 not in (0, 6)
        level = 5 + (i // 2) % 5
        block[0x2b2:0x2b6] = bytes((1 if active else (0 if i%2 else 2), 1, 2, level))
        record_id=i%18
        pack_into('<I',src,0,record_id)
        publication=ROUTES[record_id] if routed else 0
        vm.mem_write(ROUTE_MODE+0x1f,bytes([5 if routed else 0]))
        vm.mem_write(RECORD_PAGE,self.stock_record)
        if directed:
            name,delta=directed
            geometry,gain=self.direct(name,delta,block)
            coefficients=(geometry,)*16
            pack_into('<16h',src,0xa4,*coefficients)
            mode=0
            src[0xcc]=17
            layout=False
            src[0xfc]=0
            vm.mem_write(MODE+0xc,b"\0")
            dst[0x101]=gain-1
            divisor=block[0x1d7]
            override=0
            opt=unpack_from('<H',block,0x1de)[0]
            active=False
        if classifier_fixture is not None:
            degree, threshold_pair, base_level = classifier_fixture
            geometry=12000
            coefficients=(geometry,)*16
            ca=8 if layout else 5
            cb=15 if layout else 10
            # This gives native quotient degree exactly, by floor with 16×.
            values=list(coefficients)
            values[ca]=16384-(degree*(16384-values[cb])+15)//16
            coefficients=tuple(values)
            assert all(0<x<16384 for x in coefficients)
            pack_into('<16h',src,0xa4,*coefficients)
            lower,upper=threshold_pair
            block[0x2b2:0x2b6]=bytes((1,lower,upper,base_level))
            measured=16*(16384-coefficients[ca])//(16384-coefficients[cb])
            assert measured==degree
            level = (9 if lower==upper or measured<lower else base_level if measured>=upper
                     else base_level+(9-base_level)*(upper-measured)//(upper-lower))
            active=True
        for location, data in ((CAL, block), (SRC, src), (DST, dst), (STACK, bytes([0xcd])*4096)):
            vm.mem_write(location, bytes(data))
        for j, reg in enumerate(REG):
            vm.reg_write(reg, 0x59800000+j)
        vm.reg_write(REG[4], CAL)
        vm.reg_write(REG[5], SRC)
        vm.reg_write(REG[6], DST)
        saved = tuple(vm.reg_read(x) for x in REG[4:12])
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        self.calls, self.stores, self.publications, self.checkpoints = [], [], [], {}
        route = 0x6398ba42 if selector == 1 else 0x6398ba82
        resume = route+4
        vm.ctl_flush_tb()
        vm.emu_start(DISPATCH | 1, resume, count=20000)
        actual_pc=vm.reg_read(arm.UC_ARM_REG_PC)
        assert actual_pc == resume, (selector,context,i,mode,hex(actual_pc),hex(resume),[hex(vm.reg_read(x)) for x in REG])
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(x) for x in REG[4:12])==saved
        level = level if active else 9
        alternate = bool(override and context == 2)
        split = block[0x1e2 if alternate else 0x1d6]
        split = split if split <= 12 else 4
        divisor = divisor if 32 <= divisor <= 128 else 64
        table = TABLES[level]
        first, second = AUX[layout]
        route = 0x6398ba42 if selector == 1 else 0x6398ba82
        expected_calls = [(route, SRC, DST), (ENTRY, SRC, DST),
                          (COPY, FRAME+0xe0, first, 32), (COPY, FRAME+0xc0, second, 32)]
        if active:
            expected_calls.append((CLASSIFY, SRC))
        expected_calls.append((COPY, FRAME+0x100, table, 28))
        raw_table = self.image[table-BASE:table-BASE+28]
        terms = unpack_from('<14h', raw_table)
        result = []
        for j in range(14):
            if j < split:
                result.append((0x4000 - terms[j+1]) & 65535)
            else:
                value = terms[j] * 32
                expected_calls.append((ROUND, value & 0xffffffff, divisor))
                q = (abs(value) + divisor//2) // divisor
                result.append((0x4000 - (q if value >= 0 else -q)) & 65535)
        assert list(unpack_from('<14H', vm.mem_read(FRAME+0x11c, 28))) == result
        assert vm.mem_read(FRAME+0x100, 28) == raw_table
        for offset, target in ((0xe0, first), (0xc0, second)):
            assert vm.mem_read(FRAME+offset, 32) == self.image[target-BASE:target-BASE+32]
        context_high,context_low=unpack_from("<HH",block,0x1e6)
        expected = {0x14: divisor, 0x1c: 0 if context==2 else context_low,
                    0x20: block[0x1e3 if alternate else 0x1d8], 0x24: opt or 8192,
                    0x28: DST, 0x30: 0 if context==2 else context_high, 0x34: level}
        if self.traced:
            prefix_regs,prefix_frame=self.checkpoints[LIMIT]
            for offset, word in expected.items():
                assert unpack_from('<I',prefix_frame,offset)[0] == word
            assert prefix_regs[8] == dst[0x101]+1
            assert prefix_regs[9] == ((15 if layout else 10)*level+5)//10
            assert self.stores == [(FRAME+0x11c+2*j, 2, value) for j,value in enumerate(result)]

        cap=15 if layout else 10
        columns=self.image[first-BASE:first-BASE+32]
        weights=self.image[second-BASE:second-BASE+32]
        sampled=[16384-(coefficients[cap] if col>=cap else
                        (coefficients[col]*(256-w)+coefficients[col+1]*w+128)//256)
                 for col,w in zip(columns,weights)]
        scaled_level=(cap*level+5)//10
        idx=next((k for k in range(13,0,-1) if result[k-1]<coefficients[scaled_level]),0)
        scan_idx=idx
        ratios=[(n*4096 + d//2)//d & 65535
                for n,d in zip(self.coefficient_row(idx)[10:25],sampled[10:25])]
        minimum=min([4096]+ratios)
        switch=next((j+9 for j,x in enumerate(ratios) if x==minimum and x<4096),32)
        h1,h2=unpack_from('<HH',block,0x1da)
        lo=idx-max(0,min(idx,2 if h2>minimum else 1 if h1>minimum else 0))
        denominators=(sampled,[16384]*32,[16384-512*j for j in range(32)])[mode]
        if mode==1:
            idx=0
        cores=[]
        post_calls=[]
        for j,d in enumerate(denominators):
            if expected[0x20]==1:
                n=self.coefficient_row(split)[j]
            elif j<switch:
                n=self.coefficient_row(lo)[j]
            else:
                x,y=j-switch,31-j
                n,m=self.coefficient_row(idx)[j],self.coefficient_row(lo)[j]
                n=(n*x+m*y+(x+y)//2)//(x+y)
                post_calls.append((ROUND,self.coefficient_row(idx)[j]*x+self.coefficient_row(lo)[j]*y,x+y))
            post_calls.append((ROUND,n*4096,d))
            cores.append((n*4096+d//2)//d & 65535)
        if self.traced:
            scan_regs,scan_frame=self.checkpoints[0x6398611c]
            assert scan_regs[9:11]==(scan_idx,lo), (selector,context,i,mode,idx,lo,scan_regs[9:11], result, coefficients[scaled_level])
            assert unpack_from('<I',scan_frame,0x18)[0]==minimum
            assert unpack_from('<I',scan_frame,0x2c)[0]==switch
            _,core_frame=self.checkpoints[0x639862b0]
            assert unpack_from('<32H',core_frame,0x80)==tuple(denominators)
            assert unpack_from('<32H',core_frame,0x40)==tuple(cores)
            consumed=expected_calls+[(ROUND,n*4096,d)
                                     for n,d in zip(self.coefficient_row(scan_regs[9])[10:25],sampled[10:25])]+post_calls
            assert self.calls[:len(consumed)]==consumed, (i,mode, [(a,b) for a,b in zip(self.calls,consumed) if a!=b][:6],len(self.calls),len(consumed))
        g=dst[0x101]+1
        limit=expected[0x24]
        adjusted=(4096+(((cores[-1]-4096)*g&0xffffffff)>>8))&65535
        if directed:
            name,delta=directed
            basis={"knot":coefficients[scaled_level]-result[8],
                   "threshold_first":h1-minimum,"threshold_second":h2-minimum,
                   "gain_limit":limit-adjusted,"context_low":coefficients[cap]-expected[0x1c],
                   "context_high":coefficients[cap]-expected[0x30]}
            if name=="gain_unity":
                # Varying the geometry by one tick moves the rounded ratio
                # by at least one, in the same direction.
                x=adjusted-4096
                assert (x>0)-(x<0)==delta
            if name=="cap_unity":
                assert limit-4096==delta and adjusted>4096
            if name in basis:
                assert basis[name]==delta,(name,delta,basis[name])
        if not src[0xfc] and block[0x1e0] and adjusted>limit and adjusted>4096:
            g=(g*(limit-4096)&0xffffffff)//(adjusted-4096) & 65535
        a,b=expected[0x1c],expected[0x30]
        if a!=b and coefficients[cap]<a:
            g=0
        elif a!=b and coefficients[cap]<b:
            g=g*(coefficients[cap]-a)//(b-a) & 65535
        final=[min(limit,(4096+((max(4096,x)-4096)*g>>8))&65535) for x in cores]
        col=max(16,min(31,(31*level+5)//10))
        predicted=(final[col]*denominators[col]>>12)&65535
        if directed and name.startswith("shade"):
            high,low=self.coefficient_row(12)[col],self.coefficient_row(13)[col]
            edge=high if name=="shade_high" else low+((9*(high-low)+15)//16)
            assert predicted-edge==delta
        record=bytearray(self.stock_record)
        if publication:
            byte_spots,half_spots,row_spots=LAYOUTS[publication]
            rb=RECORD-RECORD_PAGE
            for off,value in zip(byte_spots,(idx,split if expected[0x20]==1 else lo,switch,split,divisor,0)):
                record[rb+off]=value
            for off,value in zip(half_spots,(minimum,limit,g)):
                pack_into('<H',record,rb+off,value)
            for off,lane in zip(row_spots,(denominators,final,self.coefficient_row(idx),result)):
                pack_into(f'<{len(lane)}H',record,rb+off,*lane)
        shade=0
        for j in range(13,0,-1):
            high=self.coefficient_row(j-1)[col]
            if predicted<high:
                low=self.coefficient_row(j)[col]
                shade=j-int(high>low and ((16*(predicted-low)&0xffffffff)//(high-low)&65535)>8)
                break
        if publication:
            record[rb+byte_spots[-1]]=shade
        assert vm.mem_read(RECORD_PAGE,len(record))==record,(selector,context,i,record_id,[(hex(RECORD_PAGE+k),a,b) for k,(a,b) in enumerate(zip(vm.mem_read(RECORD_PAGE,len(record)),record)) if a!=b][:16])
        src[0xcd]=shade
        pack_into('<I',src,0xd0,1)
        scales=[]
        writes=[(SRC+0xcd,1,shade),(SRC+0xd0,4,1)]
        for j in range(32):
            for c in range(4):
                k=32*c+j
                z=4096 if selector==4 else final[j]
                if selector==4 or src[0x122]:
                    scales.append((SCALE,z,curves[k]))
                    z=min(16383,(z*curves[k])>>7)
                pack_into('<H',dst,k*2,z)
                writes.append((DST+k*2,2,z))
        assert vm.mem_read(SRC,4096) == src and vm.mem_read(DST,4096) == dst, (selector,context,i,mode,shade,bytes(vm.mem_read(SRC+0xcd,1)).hex(),final[:3],bytes(vm.mem_read(DST,6)).hex())
        assert vm.mem_read(CAL,len(block)) == block
        assert vm.mem_read(STACK, FRAME-64-STACK) == bytes([0xcd])*(FRAME-64-STACK)
        if self.traced:
            assert set(self.checkpoints)&LAYOUTS.keys()==({publication} if publication else set())
            assert self.publications==writes,(self.publications[:6],writes[:6])
            assert [x for x in self.calls if x[0]==SCALE]==scales
        assert unpack_from('<32H',vm.mem_read(FRAME+0x40,64))==tuple(final)
        assert unpack_from('<32H',vm.mem_read(FRAME+0x80,64))==tuple(denominators)
        paths=(f"denominator_mode_{mode}",f"scan_row_{scan_idx}",f"decrement_{scan_idx-lo}",
               "fixed_split" if expected[0x20]==1 else "selected_rows",
               "unity_scaled" if selector==4 else "computed_scaled" if src[0x122] else "computed_raw",
               f"shade_level_{shade}", f"switch_{switch}", f"record_handler_{publication:#x}")
        if directed:
            paths+=(f"edge_{name}_{delta:+d}",)
        return route, level, bytes(vm.mem_read(FRAME+0x40,0xf8))+bytes(src[0xcd:0xd4])+bytes(dst[:256])+bytes(record),paths


def validated_inputs(image_path, index_path):
    image = Path(image_path).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA256
    for pointer,address in ((SLOT,CAL),(MODE_SLOT,MODE),(ROUTE_SLOT,ROUTE_MODE),(RECORD_SLOT,RECORD)):
        assert unpack_from('<I',image,pointer-BASE)==(address,)
    body=image[ENTRY-BASE:END-BASE]
    row=image[ENTRY+8-BASE:ENTRY+8-BASE+2402]
    assert image.count(row)==image.count(body)==1
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site in (0x6398ba42,0x6398ba82):
        call,=md.disasm(image[site-BASE:site-BASE+4],site)
        assert (call.mnemonic,call.op_str)==("bl",f"#{ENTRY:#x}")
    index = Path(index_path).resolve()
    identity = verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size from function where va between ? and ?', (ENTRY, ENTRY+9)).fetchall() == [(ENTRY+8, 2402)]
        sites = db.execute('select site_va,caller_va from call_edge where callee_va=? order by site_va', (ENTRY,)).fetchall()
        assert sites == [(0x6398ba42,0x6398b7d8),(0x6398ba82,0x6398b7d8)]
    actual=unpack_from('<16H',image,0x639863fa-BASE)
    assert tuple(0 if offset==0x101 else 0x639863fa+2*offset for offset in actual)==ROUTES[1:17]
    return image, identity, row, body


def main():
    image, identity, row, body = validated_inputs(*sys.argv[1:])
    receipt = {}
    for observer in (True, False):
        replay = Replay(image, observer)
        digest = sha256()
        routes, levels, coverage = Counter(), set(), Counter()
        for selector in (0,1,4):
            for context in range(6):
                for i in range(42):
                    route, level, output, paths = replay.case(selector, context, i, routed=(i//18)%2==0)
                    digest.update(output)
                    routes[hex(route)] += 1
                    levels.add(level)
                    coverage.update(paths)
        for selector in (0,1,4):
            for i,edge in enumerate(DIRECTED):
                route,level,output,paths=replay.case(selector,0,i,edge,True)
                digest.update(output)
                routes[hex(route)]+=1
                coverage.update(paths)
        assert levels == set(range(5,10))
        receipt['traced' if observer else 'hook_free'] = dict(routes=routes, levels=sorted(levels), profiles_sha256=digest.hexdigest(),coverage=coverage)
    assert receipt['traced'] == receipt['hook_free']
    print(json.dumps(dict(receipt, image=IMAGE_SHA256, index=identity, indexed_sha256=sha256(row).hexdigest(), body_sha256=sha256(body).hexdigest(), child_returns=["0x6398ba46","0x6398ba86"]), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
```

## shading_classifier.py

```python
"""Verify the classifier's ordinary threshold routes through the stock profile producer."""
from collections import Counter
from hashlib import sha256
import json
import sys

from shading_directed import Replay, validated_inputs


class ThresholdReplay(Replay):
    def __init__(self, image, traced, returns):
        self.returns = returns
        super().__init__(image, traced)

    def observe(self, vm, pc, width, data):
        if 0x63983538 <= pc < 0x639835be:
            self.returns[pc] += 1
        super().observe(vm, pc, width, data)


def main():
    image, _, _, _ = validated_inputs(*sys.argv[1:])
    observed = Counter()
    rows = {}
    for traced in (True, False):
        replay = ThresholdReplay(image, traced, observed)
        digest = sha256()
        count = 0
        for selector in (0, 1, 4):
            for context in range(6):
                for degree in (30, 31, 32, 39, 40, 41):
                    for thresholds in ((31, 40), (31, 31)):
                        for base in (5, 8, 9):
                            fixture = (degree, thresholds, base)
                            _, _, output, _ = replay.case(
                                selector, context, context, routed=True, classifier_fixture=fixture,
                            )
                            count += 1
                            digest.update(output)
        rows[str(traced)] = {"count": count, "sha256": digest.hexdigest()}
    assert rows["True"] == rows["False"]
    returns = (0x639835b4, 0x639835b8, 0x639835bc)
    assert all(observed[address] for address in returns)
    print(json.dumps({"profiles": rows, "return_pc_counts": {
        hex(address): observed[address] for address in returns
    }}, indent=2))


if __name__ == "__main__":
    main()
```
