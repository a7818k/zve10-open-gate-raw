# E2548 — YC iris brackets and red and blue coefficient seeds

Both stock YC callers log the photographic inputs as focus ratio, zoom, iris and gamma table. In the first caller, the iris read at source +0x0e also feeds the stock diagnostic at `0x6394d4de`. The second caller uses a prepared zero-extended iris halfword, publishes it at record +4 and formats it at `0x6394dcda`. Its later diagnostic at `0x6394dd02` identifies the result halfwords as I0 and I1. The source of the secondary iris threshold and its runtime units remain open.

| Computation | Fixed key | First native instruction | Indexed bytes | Caller BL sites |
| --- | --- | --- | ---: | --- |
| Iris bracket and threshold | `0x6394c5ae` | `0x6394c5ac` | 268 | `0x6394d0fe`, `0x6394da06` |
| Red and blue coefficient seeds | `0x6394c7de` | `0x6394c7dc` | 204 | `0x6394d2ea`, `0x6394ddfa` |

### Iris knots

The result contains the lower and upper knot indices at +0x10 and +0x12 and their published values at +0x1c and +0x1e. On an unsigned nondecreasing halfword axis, an interior query uses the last knot at or below it and the first knot strictly above it. Queries outside the range select the nearest endpoint for both indices. A count of zero or one reads the first backing halfword and selects index zero twice. Even the zero-count fixture supplies that readable halfword. For a count of at least two with a query strictly below the first knot, enabled override immediately seeds both output values with the threshold.

The override byte must equal 1. When the selected knots straddle the threshold as lower < threshold ≤ upper, a query at or above the threshold replaces the lower value alone. A smaller query replaces both. For other brackets, the final pass replaces both values when the query is at or below the threshold and otherwise preserves them. All replacements preserve the two indices. The table object and halfword arrays are staged because the packaged table pointer at `0x6435c708` is zero. Each caller returned from 1,755 fixtures, including duplicated and constant knots, the 255-entry case and equality at the threshold. All 101 original instructions executed.

### Red and blue coefficient seeds

Each ordinary caller loads two signed input bytes. A mode byte of exactly 1 selects two separate calibration bytes instead. The override decoder subtracts 256 only for bytes above 128. Consequently the same raw byte 0x80 reaches the positive limit through calibration and the negative limit through the caller input. Each value clips independently to [−16,16]. Its sign selects one of two signed halfword slopes per channel at calibration +0x14 through +0x1a. The signed product of the clipped magnitude and selected slope is shifted right by four with arithmetic rounding toward negative infinity. Each result is published to at most 16 halfword cells in its own plane, at +0 and +0x20. The subsequent stock conversion and the caller's table_r1 and table_b1 formatting establish the red and blue plane order. The physical units of the slopes remain unresolved.

In both callers the byte at destination +0x48 enables use of these planes. The separate count at +0x49 is produced as 11 when either of two source words is nonzero and 16 when both are zero. The two words are at +0x654/+0x650 in the first caller and +0x4c0/+0x758 in the second. For counts 11 and 16 the verifier starts before these tests and reaches the return after the original call without intervention. Additional prepared caller suffixes exercise counts 0, 1, 7, 15, 17 and 255. Each caller passed 10,368 fixtures covering signed and unsigned 0x80, positive and negative slope extrema, and the 16-cell cap. Every one of the 79 original instructions executed. The observed paths check ordered stores and the hook-free controls check the resulting guarded output and restored caller registers.

The iris and red/blue routines have separate DECOMPILED owners recorded in the [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) and [E7027](7027-avcam-linked-scale-engine-v3-and-batch-1.md) ledgers. Searching the fixed keys, native entries, Thumb aliases and stock body hashes at upstream `3f861ca7` and the existing research branch at `e2424fee` found one grade per key. The neighboring bracket routine at `0x6394c6ba` already has SPEC_READY credit. This evidence promotes the two local numerical contracts for valid disjoint records. It uses constructed calibration and photographic requests on two extractions of the same stock build.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in lens_tables; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `lens_tables.py` | `6880f8ca93c6ce034f0a9de84469a62024b7c923403ecf1bfca463b1173464e1` |

## lens_tables.py

```python
"""Verify the optical knot pair and the signed two-lane YC adjustment at both callers."""
from bisect import bisect_right
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
STACK, SP, SOURCE, TABLE = 0x12000000, 0x12000400, 0x12100000, 0x12200000
KNOT = 0x6394c5ac
AXIS = 0x6394c7dc
COUNT, ENABLE, TABLE_REF = 0x644939dd, 0x644939d9, 0x6435c708
MODE, XBYTE, YBYTE, GAINS = 0x64493a01, 0x644939f6, 0x64493a17, 0x6441ec48
POINTERS = {0x645a8b48: MODE, 0x645a9b5c: XBYTE, 0x645ab08c: YBYTE, 0x645aaff0: GAINS}
# entry, end of code, fixed key, indexed bytes, first and second caller windows
METHODS = (
    (KNOT, 0x6394c69e, 0x6394c5ae, 268, ((0x6394d0f6,0x6394d0fe),(0x6394da00,0x6394da06))),
    (AXIS, 0x6394c892, 0x6394c7de, 204, ((0x6394d2da,0x6394d2ea),(0x6394ddea,0x6394ddfa))),
)
OWNERS = (0x6394d058, 0x6394d8b8)
REGS = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]


def knot_fields(knots, count, query, threshold, override):
    right = bisect_right(knots, query)
    if count <= 1 or right == 0:
        lo = hi = 0
    elif right >= count:
        lo = hi = count - 1
    else:
        lo, hi = right-1, right
    low, high = knots[lo], knots[hi]
    if override == 1:
        if low < threshold <= high and query >= threshold:
            low = threshold
        elif query <= threshold or (count >= 2 and query < knots[0]):
            low = high = threshold
    return lo, hi, low, high


def axis_fields(raw, override, factors):
    if override:
        x, y = (v if v <= 128 else v-256 for v in raw)
    else:
        x, y = (v if v < 128 else v-256 for v in raw)
    def weighted(value, positive, negative):
        return min(abs(value), 16) * (negative if value < 0 else positive) // 16
    return weighted(x,*factors[:2]), weighted(y,*factors[2:])


def knot_inputs():
    tables = ((0, (123,)), (1, (55001,)), (2, (88, 88)), (2, (97, 501)),
              (6, (5, 5, 27, 98, 98, 60123)), (255, tuple(83 + 211*i for i in range(255))))
    for count, values in tables:
        probes = {0, 1, 32767, 65535}
        for knot in (values[0],values[len(values)//2],values[-1]):
            probes.update(max(0,min(65535,knot+d)) for d in (-1,0,1))
        for query, threshold, mode in product(sorted(probes), sorted(probes), (0,1,2)):
            yield count, values, query, threshold, mode


def axis_inputs():
    points = (0,1,15,16,17,127,128,129,239,240,241,255)
    for x, y in product(points, repeat=2):
        # Vary the register and calibration sources independently at each byte boundary.
        for mode, count, factors in product((0,1,2), (0,1,7,11,15,16,17,255),
              ((0,0,0,0), (32767,-32768,-2033,1777), (-1603,3023,3007,-17))):
            yield (x,y), (255-y,255-x), mode, count, factors


def run(image, method, caller, observed):
    entry,end,key,size,windows = method
    start,site = windows[caller]
    stop = site+4
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    codepage = {v & ~4095 for v in (entry,end-1,start,stop)}
    if entry == AXIS and caller == 1:
        codepage.add(0x6394e000)  # Original caller literal pool.
    for page in codepage | {v & ~4095 for v in (*POINTERS.keys(), COUNT, TABLE_REF, MODE, GAINS)}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in codepage else 0))
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for page in (SOURCE,TABLE):
        vm.mem_map(page,4096,u.UC_PROT_READ)
    vm.mem_write(TABLE_REF,pack('<I', TABLE))
    vm.mem_write(TABLE+8,pack('<I', TABLE+512))
    native = {i.address for i in Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(image[entry-BASE:end-BASE],entry)}
    seen, stores, at_entry = set(), [], []
    dest = SP + ((0x11c,0x174) if entry == KNOT else (0x78,0xd0))[caller]
    if observed:
        def code(machine, pc, width, _):
            assert first_pc <= pc < stop or pc in native, hex(pc)
            if pc in native:
                seen.add(pc)
            if pc == entry:
                at_entry.append(tuple(machine.reg_read(r) for r in (*REGS[:3],arm.UC_ARM_REG_LR)))
        def write(_, access, addr, width, value, __):
            if SP-28 <= addr and addr+width <= SP:
                return
            assert dest <= addr and addr+width <= dest+0x50
            stores.append((addr-dest,width,value))
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    initial = bytes([0xab])*4096
    digest = sha256()
    cases = 0
    fixtures = knot_inputs() if entry == KNOT else axis_inputs()
    for fixture in fixtures:
        vm.mem_write(STACK,initial)
        first_pc = start
        args = [0x77550000+i for i in range(13)]
        args[5 if not caller else 4] = SOURCE
        expected = bytearray(initial)
        off = dest-STACK
        if entry == KNOT:
            count,knots,query,threshold,mode = fixture
            vm.mem_write(TABLE+512,pack('<'+'H'*len(knots),*knots))
            vm.mem_write(COUNT,bytes([count]))
            vm.mem_write(ENABLE,bytes([mode]))
            if caller == 0:
                vm.mem_write(SOURCE+0xe,pack('<H',query))
                vm.mem_write(SOURCE+0x46,pack('<H',threshold))
            else:
                args[9] = query
                vm.mem_write(SP+0x24,pack('<I',threshold))
                pack_into('<I',expected,SP-STACK+0x24,threshold)
            lo,hi,low,high = knot_fields(knots,count,query,threshold,mode)
            for offset,value in ((0x10,lo),(0x12,hi),(0x1c,low),(0x1e,high)):
                pack_into('<H',expected,off+offset,value)
            abi = (dest,query,threshold,stop|1)
        else:
            inputs,calib,mode,count,factors = fixture
            vm.mem_write(SOURCE+(0x4c5,0x1a9)[caller],bytes(inputs))
            for addr,value in ((MODE,mode),(XBYTE,calib[0]),(YBYTE,calib[1])):
                vm.mem_write(addr,bytes([value]))
            vm.mem_write(GAINS+0x14,pack('<4h',*factors))
            if count in (11,16):
                first_pc = (0x6394d2b2,0x6394ddc0)[caller]
                flag_offsets = ((0x654,0x650),(0x4c0,0x758))[caller]
                flags = ((0,0) if count==16 else ((0x10000,0),(0,0x10000),(1,1))[sum(inputs)%3])
                for offset,flag in zip(flag_offsets,flags):
                    vm.mem_write(SOURCE+offset,pack('<I',flag))
                vm.mem_write(SOURCE+(0x4ac,0x9c)[caller],pack('<I',2))
                args[(6,7)[caller]]=0x645a21e4
            else:
                vm.mem_write(dest+0x49,bytes([count]))
            expected[off+0x48:off+0x4a] = bytes([1,count])
            x,y = axis_fields(calib if mode==1 else inputs,mode==1,factors)
            ordered = ([(0x49,1,count)] if first_pc!=start else []) + [(0x48,1,1)]
            for lane in range(min(count,16)):
                for offset,value in ((2*lane,x),(0x20+2*lane,y)):
                    pack_into('<h',expected,off+offset,value)
                    ordered.append((offset,2,value & 65535))
            abi = tuple((v if v<128 else v-256)&0xffffffff for v in inputs)+(dest,stop|1)
        for reg, value in zip(REGS, args):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        stores.clear()
        at_entry.clear()
        vm.emu_start(first_pc|1,stop,count=7000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REGS[4:12]] == args[4:12]
        if observed:
            assert at_entry == [abi]
            if entry == AXIS:
                assert stores==ordered, (fixture,stores,ordered)
            else:
                assert all(width==2 and addr in (0x10,0x12,0x1c,0x1e) for addr,width,_ in stores)
        # Compare the entire private page except the native register save area.
        output = bytes(vm.mem_read(STACK,4096))
        assert output[:SP-STACK-28]==expected[:SP-STACK-28] and output[SP-STACK:]==expected[SP-STACK:], (hex(entry),fixture)
        digest.update(output[off:off+0x50])
        cases += 1
    if observed:
        assert seen==native,(hex(entry),[hex(x) for x in sorted(native-seen)])
    return dict(cases=cases,digest=digest.hexdigest(),instructions=len(seen))


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical = verify_index(sys.argv[2])
    for slot,destination in POINTERS.items():
        assert unpack_from('<I',image,slot-BASE)[0]==destination
    assert unpack_from('<I',image,TABLE_REF-BASE)[0]==0
    results = {}
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True) as db:
        for method in METHODS:
            entry,end,key,size,windows=method
            assert db.execute('select size from function where va=?',(key,)).fetchall()==[(size,)]
            assert db.execute('select va from function where va=?',(entry,)).fetchall()==[]
            edges = db.execute('select caller_va,site_va from call_edge where callee_va=? order by site_va',(entry,)).fetchall()
            assert edges==list(zip(OWNERS,[site for _,site in windows]))
            for caller in range(2):
                observed=run(image,method,caller,True)
                control=run(image,method,caller,False)
                assert (observed['digest'],observed['cases'])==(control['digest'],control['cases'])
                results[hex(windows[caller][1])]=observed
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,caller_windows=results),sort_keys=True,indent=2))


if __name__ == '__main__':
    main()
```
