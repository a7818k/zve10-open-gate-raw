# E2574 — Lens-shading profile search and four-bank publication

Stock ILCE-6400 v2.00 code searches the [E2573](2573-avcam-lens-mount-shading-profile-selection-and-knot-scaling.md) 14-knot profile, derives a 32-cell coefficient row, stores the shading level in the source record, and publishes four 32-cell banks. Both original parent dispatch BLs at `0x6398ba42` and `0x6398ba82` run from the original dispatcher at `0x6398ba28` through the child entry `0x63985de0` and return to `0x6398ba46` and `0x6398ba86`. Fixtures use positive geometry and keep external routed publication inactive. E2574 retains **DECOMPILED** for fixed row `0x63985de8`.

## Independent numerical model

The original E2573 knot construction runs before the new window at `0x63986002`. The new search checks profile entries 12 down to 0 for the first signed knot strictly lower than the signed source halfword at the scaled level index. It returns the found index plus one, or zero. The compare starts at knot 12 rather than 13, even though all 14 knots are populated.

The firmware samples 15 source geometry values at columns 10 through 24 of the two E2573 layout tables. For a table position below the layout cap, two signed coefficients are interpolated using the packaged byte weight as a fraction of 256 with +128 before the arithmetic shift. At and above the cap it uses the endpoint. The denominator is 16384 minus the sampled value. The next step uses the matching 15 stock ramp ordinates from the selected row at `0x63e6315a` with row stride 64. Each ratio is rounded from ordinate × 4096 divided by geometry denominator, with ties rounded up in the positive domain. A strict running minimum begins at 4096 and records the first minimum's local index plus nine. The default switch is 32. Two unsigned calibration thresholds independently control the one- or two-row downward adjustment, bounded at zero, with the two-row adjustment taking precedence.

The tested denominator layouts are the sampled 32 columns, a flat 16384, and the descending linear ramp `16384 − 512 × column`. The flat layout also resets the upper candidate row to zero. A fixed calibration parameter of 1 uses the split-indexed packaged row across all 32 cells. The other parameter path uses the adjusted row until the switch, then blends it with the upper candidate using weights `31 − column` and `column − switch` respectively. The same positive rounding rule divides each resulting numerator × 4096 by its cell's denominator. The code observer checks the native divider operands, selected rows, switch, intermediate row and denominators.

The native gain path widens destination byte `+0x101` before adding one, can reduce the gain using the tail coefficient and limit, and can scale it using two context bounds. Each raw coefficient receives the unity floor of 4096 before the gain multiplication, then the calculated coefficient is capped at the calibration limit, which defaults to 8192 when supplied as zero. The independent model checks the final 32 halfwords and predicts the source byte `+0xcd` from the calibrated threshold ramp and source word `+0xd0` equal to 1. Selector 4 publishes four unity-derived banks using the destination gain-curve bytes. Selectors 0 and 1 publish the computed cells, optionally scaled by those bytes when source `+0x122` is set. Each multiplication uses the unsigned curve byte divided by 128 with truncation and caps the result at 16383. The code observer checks all native scale arguments and ordered published stores. The hook-free profile independently checks the final source and destination pages, stack output rows, register preservation and original return.

## Scope and credit

Both dispatches use the exact [E2450](2450-avcam-makernote-parent-field-windows.md) index identity and the original BLs. The fixed 2,402-byte row begins eight bytes after the native entry; the native span through the actual POP at `0x639866d0` is 2,292 bytes. Row and body are unique in both stock extracts. The exact two-pin audit checks `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `1bc4978cdcb0af6254578cf3df041d7ac916a4d1`. [E1873](1873-avcam-yc-rounding-and-yknee-recurrence.md) and [E1875](1875-avcam-yc-coefficient-banks-and-shading-gain.md) identify the enclosing function in earlier evidence for their distinct numeric callees. E2573 books the same fixed owner on the current topic.

The ordinary return here takes the route-mode byte branch at `0x639863e8` directly to `0x639865fc`. The external mode-5 continuation at `0x639863ec` through `0x639865fc` can publish auxiliary state to a global object based on source selector. Its ordinary caller ownership and layout remain open. Denominator layout 3 begins at zero and rises by 512 per column. That boundary and other zero or negative denominators lie outside positive geometry. This evidence therefore adds a traced ordinary return without a grade change. It stops at the child return into the parent dispatch.

Each extract produced 756 code-observed and 756 hook-free returns. Each positive denominator layout contributed 252 cases per profile. All 14 candidate rows and each of the zero-, one- and two-row adjustments occur. There are 321 fixed-row cases and 435 selected-row cases. The native output cases comprise 336 raw computed, 168 curve-scaled computed and 252 curve-scaled unity publications. The complete receipts match byte for byte with SHA-256 `da203ea430cb5cb82d03dfd4f5a135eca55ad48c24f2aeced9ffc6f1485b2326`.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in shading_profile_return; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `shading_profile_return.py` | `da203ea430cb5cb82d03dfd4f5a135eca55ad48c24f2aeced9ffc6f1485b2326` |

## shading_profile_return.py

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
        ro = (ENTRY + 0x904, SLOT, CAL, CAL+0x3ff, RAMP, MODE, MODE_SLOT, ROUTE_MODE, ROUTE_SLOT, *TABLES.values(), *AUX[True], *AUX[False])
        for page in sorted(executable | {loc & -4096 for loc in ro}):
            vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in executable else 0))
            vm.mem_write(page, image[page-BASE:page-BASE+4096])
        for page in (SRC, DST, STACK):
            vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(ROUTE_MODE+0x1f,b"\0")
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
        if pc in (LIMIT, 0x6398611c, 0x639862b0, PUBLISH):
            self.checkpoints[pc] = (tuple(vm.reg_read(x) for x in REG), bytes(vm.mem_read(FRAME,0x13c)))
        if pc in (SCALE, 0x6398ba42, 0x6398ba82, ENTRY, CLASSIFY, ROUND, COPY):
            count = {ROUND: 2, COPY: 3, CLASSIFY: 1}.get(pc, 2)
            self.calls.append((pc, *(vm.reg_read(reg) for reg in REG[:count])))

    def case(self, selector, context, i):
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
        expected = {0x14: divisor, 0x1c: 0 if context==2 else 3000,
                    0x20: block[0x1e3 if alternate else 0x1d8], 0x24: opt or 8192,
                    0x28: DST, 0x30: 0 if context==2 else 15000, 0x34: level}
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
        if not src[0xfc] and block[0x1e0] and adjusted>limit and adjusted>4096:
            g=g*(limit-4096)//(adjusted-4096) & 65535
        a,b=expected[0x1c],expected[0x30]
        if a!=b and coefficients[cap]<a:
            g=0
        elif a!=b and coefficients[cap]<b:
            g=g*(coefficients[cap]-a)//(b-a) & 65535
        final=[min(limit,(4096+((max(4096,x)-4096)*g>>8))&65535) for x in cores]
        col=max(16,min(31,(31*level+5)//10))
        predicted=(final[col]*denominators[col]>>12)&65535
        shade=0
        for j in range(13,0,-1):
            high=self.coefficient_row(j-1)[col]
            if predicted<high:
                low=self.coefficient_row(j)[col]
                shade=j-int(high>low and ((16*(predicted-low)&0xffffffff)//(high-low)&65535)>8)
                break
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
            assert self.publications==writes,(self.publications[:6],writes[:6])
            assert [x for x in self.calls if x[0]==SCALE]==scales
        assert unpack_from('<32H',vm.mem_read(FRAME+0x40,64))==tuple(final)
        assert unpack_from('<32H',vm.mem_read(FRAME+0x80,64))==tuple(denominators)
        paths=(f"denominator_mode_{mode}",f"scan_row_{scan_idx}",f"decrement_{scan_idx-lo}",
               "fixed_split" if expected[0x20]==1 else "selected_rows",
               "unity_scaled" if selector==4 else "computed_scaled" if src[0x122] else "computed_raw",
               f"shade_level_{shade}", f"switch_{switch}")
        return route, level, bytes(vm.mem_read(FRAME+0x40,0xf8))+bytes(src[0xcd:0xd4])+bytes(dst[:256]),paths


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA256
    for pointer,address in ((SLOT,CAL),(MODE_SLOT,MODE),(ROUTE_SLOT,ROUTE_MODE)):
        assert unpack_from('<I',image,pointer-BASE)==(address,)
    body=image[ENTRY-BASE:END-BASE]
    row=image[ENTRY+8-BASE:ENTRY+8-BASE+2402]
    assert image.count(row)==image.count(body)==1
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site in (0x6398ba42,0x6398ba82):
        call,=md.disasm(image[site-BASE:site-BASE+4],site)
        assert (call.mnemonic,call.op_str)==("bl",f"#{ENTRY:#x}")
    index = Path(sys.argv[2]).resolve()
    identity = verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size from function where va between ? and ?', (ENTRY, ENTRY+9)).fetchall() == [(ENTRY+8, 2402)]
        sites = db.execute('select site_va,caller_va from call_edge where callee_va=? order by site_va', (ENTRY,)).fetchall()
        assert sites == [(0x6398ba42,0x6398b7d8),(0x6398ba82,0x6398b7d8)]
    receipt = {}
    for observer in (True, False):
        replay = Replay(image, observer)
        digest = sha256()
        routes, levels, coverage = Counter(), set(), Counter()
        for selector in (0,1,4):
            for context in range(6):
                for i in range(42):
                    route, level, output, paths = replay.case(selector, context, i)
                    digest.update(output)
                    routes[hex(route)] += 1
                    levels.add(level)
                    coverage.update(paths)
        assert levels == set(range(5,10))
        receipt['traced' if observer else 'hook_free'] = dict(routes=routes, levels=sorted(levels), profiles_sha256=digest.hexdigest(),coverage=coverage)
    assert receipt['traced'] == receipt['hook_free']
    print(json.dumps(dict(receipt, image=IMAGE_SHA256, index=identity, indexed_sha256=sha256(row).hexdigest(), body_sha256=sha256(body).hexdigest(), child_returns=["0x6398ba46","0x6398ba86"]), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
```
