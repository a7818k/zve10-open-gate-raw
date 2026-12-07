# E2461 — YC dark-frame four-lane sums and published means

The two original E2457 caller paths each pass a photo sample-grid descriptor into an original four-lane reducer, convert the four signed sums to rounded means, and store them in their own result layouts. Replay continues from the native instructions that prepare the reduction call through the last actual mean store. This evidence credits two new local reduction contracts at exact S9R rows.

| Fixed key | True entry | Index bytes | Prior grade at both pins | Supported movement |
| --- | --- | ---: | --- | --- |
| `0x63943964` | `0x63943964` | 324 | DECOMPILED (E7020) | DECOMPILED → SPEC_READY |
| `0x63945c9c` | `0x63945c9c` | 282 | DECOMPILED (E7020) | DECOMPILED → SPEC_READY |
| `0x639438b8` | `0x639438b8` | 172 | DECOMPILED (E7020) | Retain DECOMPILED |
| `0x63945db6` | `0x63945db4` | 62 | SPEC_READY (E7042) | No additional credit |

The four-row ownership audit found the same exact grades at `2ed05404` and `65ef8e79`. E2457 credits two different fixed entries for the median filter. These replays start after that filter and the caller's preceding accumulator clear. Both reduction upgrades together contribute **0.0004127683 dashboard percentage points** at the fixed 58,144-function denominator (30% weight and 0.4 score per transition).

## Dark-frame sample reductions

The descriptor carries an original plane pointer at +4, u16 pitch and row count at +8 and +0xa, then x, y, width and height at +0xc through +0x12. The two reducers independently clear the low bit of each rectangle parameter and compare the resulting extents with the descriptor dimensions. The second reducer also checks the rounded area against 262,144 pixels. A complete readable plane and an independent 32-byte accumulation record are supplied.

The admitted contract uses a positive halfword pitch and row count, word-aligned private descriptor and accumulator records, and a distinct halfword-aligned readable sample plane of `2 × pitch × rows` bytes. Its last byte and all computed sample addresses fit in the 32-bit address space. Rounded rectangles must fit that plane for accumulation. Each lane receives `(rounded width / 2) × (rounded height / 2)` samples. The initial lane sums and all intermediate sums fit signed 32 bits, and initial nonnegative counts plus the lane sample count fit signed 32 bits so the native mean caller receives an ordinary positive count after a nonempty reduction. The verifier checks conservative bounds using the full u16 sample range. Overflow and aliased records are outside the contract.

For each admitted sample, the reducers add `(sample >> 2) − black` to a signed 32-bit lane sum and increment that lane's 32-bit count. The low bits of the local row and column select lane `2 × (row mod 2) + column mod 2`. The two four-word banks at accumulator offsets 0x00 and 0x10 hold the sums and counts. Both routines preserve supplied initial values except for these additions. Their original GOT path resolves the same unsigned halfword coefficient at `0x6433c5ea`. It is zero in both packaged reset images. The additional prepared coefficients 96 and 378 distinguish mixed and negative lane sums. Their live producer and calibrated units remain open.

The direct tests include three nonempty pitched rectangles, one rectangle rounded down to an empty grid, warm accumulator banks, and ordinary typed geometry limits. The extent tests present a readable plane and a requested rectangle that exceeds its declared width or height. The second routine's area limit corpus uses a readable 520 × 520 plane and a requested 514 × 514 rectangle. The original routines publish 3 or 0x13 for excessive axis extent, and 0x12 for excessive area on the second route. These cases take normal returns and preserve the accumulation record. No memory fault is introduced. Between successful and rejected numerical requests, the two reducers cover all 81 and 87 callable body PCs, respectively.

## Original publication

The first E2457-related owner `0x63943f60` calls the reducer at `0x6394417a` with the descriptor at `SP+0x9c` and accumulator at `SP+0x7c`. When the staged ordinary mode permits, original mean calls at `0x639441a6`, `0x639441b4`, `0x639441c2` and `0x639441d0` produce four signed Q6 words at output +0x80 through +0x8c.

The second owner `0x63945df4` references the stock YC detection frame and average color-lane reports. Its original call at `0x63946166` takes the descriptor at `SP+0xb5c` and selects the corresponding 32-byte statistics record. The original mean calls at `0x63946170`, `0x6394617e`, `0x6394618e` and `0x6394619a` emit the corresponding integer means. The four signed low-halfword fields are stored at output +0x100, +0x140, +0x180 and +0x1c0. In both paths, the native caller uses sum and count as separate arguments. The first caller shares its setup with the original `job_YC_DarkCorr_Set_DetectFrame_CPU` path described in E2457.

The first mean chooses a common scale shift (k = max(0, bit_length(|sum|) − 25)), shifts the magnitude left by `6−k` and shifts the positive count right by `k`. It adds half of that adjusted count, saturates the biased numerator to signed word maximum, divides using the original signed divider and restores the sign. Large sums can therefore lose count precision before division. The second mean instead adds half the original count, saturates the biased numerator, divides at integer precision and restores the sign. The separate scalar corpus reproduces signed results, rounding, saturation and the ordinary empty-count return. The first scalar's signed minimum input and insufficient adjusted count branch remain outside the test corpus, so its grade remains DECOMPILED. The second scalar's E7042 credit is already booked.

The nine ordinary publication cases per caller cross three prepared geometries with the three coefficient values (packaged zero, 96 and 378). The geometry tuples are (pitch, rows; x, y; width, height). They are `(8, 8; 2, 2; 4, 4)`, `(12, 10; 3, 3; 7, 5)` and `(16, 12; 4, 2; 8, 8)`. The middle request becomes `(x=2, y=2, width=6, height=4)` after the original low-bit clearing. Samples span positive in-range halfwords. All nine windows use zeroed private accumulator words, a writable status record with status sentinel 0xd7 and a separate canary-filled result record. The first caller uses ordinary mode zero at object +0x49. The second caller uses statistics selector zero at SP+0x18 and r6 points to that selected accumulator. Its four integer results fit signed halfwords in the tested cases. Other earlier caller modes and nonrepresentable output values are outside the publication claim.

Each extraction verifies 26 first and 27 second direct accumulator returns, nine consecutive reducer-to-publication windows per owner, and 66 first and 50 second direct mean returns. Each caller window executes one original reducer and four original mean calls and checks all resulting fields. It verifies the native return boundary, preserved registers, SP, read-only sample memory, descriptor bytes, and exact final accumulation record. No helper is replaced. The longest path takes 1,033 instructions under a 20,000-instruction cap.

## Reproduction

Run from the checkout root with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock ORIL images. Each image has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, base `0x635c6000` and length 16,674,456. Set `INDEX` to the corrected stock index with logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Its historical file SHA-256 was `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

Save the Python verifier below as `$PACKET/replay2461.py` and save the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) next to it.

```sh
PACKET=$(mktemp -d)
# Save replay2461.py and the E2450 index_identity.py in "$PACKET".
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2461.py" "$IMAGE_A" "$INDEX" > "$PACKET/2461-a.json"
python -B "$PACKET/replay2461.py" "$IMAGE_B" "$INDEX" > "$PACKET/2461-b.json"
cmp "$PACKET/2461-a.json" "$PACKET/2461-b.json"
shasum -a 256 "$PACKET/2461-a.json"
```

The two replay receipts have SHA-256 `d221fbeec2ea87c04c28741b3aa7e284f040c34f88007a95a426eb2f0cc3efaa`. The second-extraction replay also used a separately rebuilt index with different image-path metadata and the same logical SHA-256.

## replay2461.py

```python
"""Verify original YC dark-frame sample reductions in two stock caller windows."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
SP, SOURCE, STATUS, DEST, RET = 0x21000800, 0x21100000, 0x21200000, 0x21202000, 0x21204000
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
SUMS = (0x63943964, 0x63945c9c)
MEANS = (0x639438b8, 0x63945db4)
FIXED_ROWS = ((SUMS[0],324),(SUMS[1],282),(MEANS[0],172),(MEANS[1]+2,62))
ENDS = (0x63943a60,0x63945daa,0x63943960,0x63945dee)
BODY = dict(zip((*SUMS,*MEANS),ENDS,strict=True))
CALLERS = ((0x63943f60,0x63944174,0x639441d8,0x6394417a,0x639441a6,0x9c,0x7c,0x80),
           (0x63945df4,0x63946154,0x639461c0,0x63946166,0x63946170,0xb5c,0x420,0x100))
COEFFICIENT = 0x6433c5ea
M = (1 << 31)-1


def average(total, count, integer_path):
    if count == 0:
        return 0, (0x10 if integer_path else 1)
    mag = min(abs(total), M)
    if integer_path:
        value = min(M,mag+count//2)//count
        return (-value if total < 0 else value), None
    scale = max(0,mag.bit_length()-25)
    n = count >> scale
    if n == 0:
        return 0,2
    value = min(M,(mag << (6-scale)) + n//2)//n
    return (-value if total < 0 else value), None


def reduce_grid(samples, stride, x, y, w, h, black, initial):
    assert 0 < stride <= 0xffff and len(samples) % stride == 0
    rows = len(samples) // stride
    assert 0 < rows <= 0xffff and SOURCE + 2 * len(samples) <= 1 << 32
    assert all(0 <= field <= 0xffff for field in (x, y, w, h, black))
    xx, yy, ww, hh = [n & ~1 for n in (x, y, w, h)]
    assert xx + ww <= stride and yy + hh <= rows
    assert len(initial) == 8 and all(0 <= count <= M for count in initial[4:])
    assert all(0 <= sample <= 0xffff for sample in samples)
    # Conservatively bound every intermediate sum, regardless of sample order.
    per_lane = (ww // 2) * (hh // 2)
    assert all(-1 - M <= total - black * per_lane <= total <= M
               and total + max(0, 0x3fff - black) * per_lane <= M for total in initial[:4])
    assert all(count + per_lane <= M for count in initial[4:])
    sums, counts = list(initial[:4]), list(initial[4:])
    for row,column in product(range(hh),range(ww)):
        lane = (row % 2)*2 + (column % 2)
        sums[lane] += (samples[(yy+row)*stride+xx+column]//4)-black
        counts[lane] += 1
    return sums+counts


def verify(image_file, index_file):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    raw = Path(image_file).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    assert u.__version__ == "2.1.4" and capstone.__version__ == "5.0.7"
    digest = verify_index(index_file)
    cs = capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    def stock(a,n):
        assert BASE <= a and a+n <= BASE+len(raw)
        return raw[a-BASE:a-BASE+n]

    def word(a):
        return struct.unpack("<I",stock(a,4))[0]

    for pc,lit,offset in ((0x63943980,0x63943a60,0x63943a64),(0x63945cb8,0x63945dac,0x63945db0)):
        got = (pc+4+word(lit))&0xffffffff
        assert got == 0x645a21e4 and got+word(offset) == 0x645a9a60
        assert word(0x645a9a60)+0x7a == COEFFICIENT
    black_stock, = struct.unpack("<H",stock(COEFFICIENT,2))
    assert black_stock == 0
    assert word(0x63943960) == word(0x63945df0) == 0x80000001
    with sqlite3.connect(Path(index_file).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for entry,n in FIXED_ROWS:
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchall()==[(n,"code","prologue")]
        for (owner,_,_,grid,avg,*_), acc, mean in zip(CALLERS,SUMS,MEANS,strict=True):
            for site,entry in ((grid,acc),(avg,mean)):
                assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[(owner,entry,"bl")]
                assert next(cs.disasm(stock(site,4),site)).op_str==f"#{entry:#x}"
        context = dict(db.execute("select text,function_va from string_ref join string on va=string_va "
                                  "where function_va in(0x63943c00,0x63945df4)"))
        assert context["YC: Not supported!!:job_YC_DarkCorr_Set_DetectFrame_CPU L%d"]==0x63943c00
        assert context["YC: lga_ave_r_L[%x]=%x"]==0x63945df4

    static = {entry:{i.address for i in cs.disasm(stock(entry,end-entry),entry)} for entry,end in BODY.items()}
    pcs = {entry:set() for entry in BODY}
    coverage = Counter()
    hash_output = sha256()

    def run(which, *, descriptor=None, samples=b"", acc=None, black=0, summed=None, count=None, window=False):
        first = which == 0
        owner,start,stop,_,_,doff,soff,outoff = CALLERS[which]
        status = STATUS if first else STATUS+0xb
        if descriptor is None:
            start,stop = MEANS[which],RET
            code = ((start,BODY[start]),(0x635d9da0,0x635da034))
            expected_reg = average(summed,count,not first)[0]&0xffffffff
            expected_status = average(summed,count,not first)[1]
        elif not window:
            start,stop = SUMS[which],RET
            code = ((start,BODY[start]),)
            expected_reg = acc[1]
            expected_status = acc[2]
        else:
            code = ((start,stop),(SUMS[which],BODY[SUMS[which]]),(MEANS[which],BODY[MEANS[which]]),
                    (0x635d9da0,0x635da034))
            expected_reg = None
            expected_status = None
        vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        size=(len(raw)+4095)&~4095
        vm.mem_map(BASE,size,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(BASE,raw)
        vm.mem_write(COEFFICIENT,struct.pack("<H",black))
        vm.mem_map(SP&~4095,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(SOURCE,max(4096,(len(samples)+4095)&~4095),u.UC_PROT_READ)
        vm.mem_map(STATUS,0x3000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_write(STATUS,bytes([0xd7])*4096)
        vm.mem_write(STATUS+0x49,b"\0")
        vm.mem_write(DEST,bytes([0xcd])*4096)
        if descriptor is not None:
            vm.mem_write(SOURCE,samples)
            vm.mem_write(SP+doff,descriptor)
            vm.mem_write(SP+soff,struct.pack("<8i",*acc[3]))
        registers = {0:0,1:0,2:0,4:status,5:DEST,6:SP+soff,7:0x11220007,8:0x11220008,9:0x11220009,
                     10:0x1122000a,11:0 if window else 0x1122000b}
        if descriptor is None:
            registers.update({0:status,1:summed&0xffffffff,2:count})
        elif not window:
            registers.update({0:status,1:SP+doff,2:SP+soff})
        for i,value in registers.items():
            vm.reg_write(REG[i],value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        insns = 0
        visits = Counter()
        def step(machine,pc,width,_):
            nonlocal insns
            insns+=1
            assert any(a<=pc and pc+width<=b for a,b in code),hex(pc)
            for entry,end in BODY.items():
                if entry<=pc<end:
                    pcs[entry].add(pc)
                    if pc==entry:
                        visits[entry]+=1
        vm.hook_add(u.UC_HOOK_CODE,step)
        vm.emu_start(start|1,stop,count=20000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        if expected_reg is not None:
            actual=vm.reg_read(REG[0])
            assert actual==expected_reg, (hex(actual),hex(expected_reg),which,summed,count)
        assert all(vm.reg_read(REG[i])==registers[i] for i in range(4,12))
        if descriptor is not None:
            result = struct.unpack("<8i",vm.mem_read(SP+soff,32))
            assert list(result)==acc[0], (result,acc[0],which)
            assert vm.mem_read(SP+doff,len(descriptor))==descriptor
            hash_output.update(struct.pack("<8i",*result))
            if window:
                fmt, offsets = ("<i",range(outoff,outoff+16,4)) if first else ("<h", range(outoff,outoff+0x100,0x40))
                expected = [average(v,n,not first)[0] for v,n in zip(result[:4],result[4:])]
                value_size = struct.calcsize(fmt)
                if not first:
                    assert all(-(1 << 15) <= value < 1 << 15 for value in expected)
                actual = [struct.unpack(fmt, vm.mem_read(DEST+offset, value_size))[0] for offset in offsets]
                assert actual == expected, (actual, expected, which)
                publication = bytearray([0xcd]) * 4096
                for offset, value in zip(offsets, expected, strict=True):
                    struct.pack_into(fmt, publication, offset, value)
                assert vm.mem_read(DEST, len(publication)) == publication
                assert visits[SUMS[which]]==1 and visits[MEANS[which]]==4
                for selected,val in zip(offsets,expected,strict=True):
                    hash_output.update(struct.pack(fmt,val))
        actual_status = vm.mem_read(status+(0xb if first else 0),1)[0]
        if expected_status is not None:
            assert actual_status==expected_status,(actual_status,expected_status)
        else:
            assert actual_status==0xd7,(actual_status,which,window)
        coverage["maximum_instructions"]=max(coverage["maximum_instructions"],insns)
        coverage[f"{'window' if window else 'scalar' if descriptor is None else 'accumulator'}_{which}"]+=1

    for which in range(2):
        for black, rectangle, warm in product((black_stock,96,378),
                                              ((8,8,2,2,4,4),(12,10,3,3,7,5),(16,12,4,2,8,8),(10,8,2,2,1,1)),
                                              (False,True)):
            stride,full_h,x,y,w,h=rectangle
            samples=[1+(i*137+59*full_h)%1023 for i in range(stride*full_h)]
            req=struct.pack("<II6H",0,SOURCE,stride,full_h,x,y,w,h)
            for caller in (False,True):
                if caller and (w==1 or warm):
                    continue
                initial=[-33,43,-17,9,2,3,4,5] if warm else [0]*8
                model=reduce_grid(samples,stride,x,y,w,h,black,initial)
                run(which,descriptor=req,samples=struct.pack(f"<{len(samples)}H",*samples),
                    black=black,acc=(model,h&~1,None,initial),window=caller)
        # These ordinary typed ROI requests reach native boundary checks with
        # complete, readable planes. No memory fault or external failure is injected.
        for stride, height, x, y, w, h, status in (
                (12, 12, 10, 4, 4, 4, 3 if which == 0 else 0x13),
                (12, 12, 4, 10, 4, 4, 3 if which == 0 else 0x13)):
            request = struct.pack("<II6H",0,SOURCE,stride,height,x,y,w,h)
            unchanged = [20,-15,11,-9,4,3,2,1]
            run(which,descriptor=request,samples=bytes(stride*height*2),
                acc=(unchanged,STATUS if which == 0 else STATUS+0xb,status,unchanged))
        if which == 1:
            stride = height = 520
            request = struct.pack("<II6H",0,SOURCE,stride,height,2,2,514,514)
            unchanged = [20,-15,11,-9,4,3,2,1]
            run(which,descriptor=request,samples=bytes(stride*height*2),
                acc=(unchanged,STATUS+0xb,0x12,unchanged))
        for total,n in product((0,1,-1,127,-127,31991,-31991), (1,2,3,4,5,16,128)):
            run(which,summed=total,count=n)
        # A rounded-to-even empty region produces zero counts in an ordinary reduction.
        run(which,summed=0,count=0)
        if which==0:
            # Positive typed lane counts support all magnitude bands with ordinary
            # 14-bit residual bounds; no fabricated count underflow is exercised.
            for mag, sign in product((0x2000000-1,0x2000000,0x4000000,0x8000000,0x10000000,
                                      0x20000000,0x40000000,M),(-1,1)):
                n=max(128,(mag+16382)//16383)
                run(which,summed=sign*mag,count=n)

    assert all(pcs[entry] == static[entry] for entry in SUMS)
    return {"image_sha256":IMAGE_SHA256,"index_logical_sha256":digest,"output_sha256":hash_output.hexdigest(),
            "observations":dict(coverage),"entries":{
                hex(e):{"callable_end":hex(end),"executed_pcs":len(pcs[e]),"static_pcs":len(static[e]),
                        "unobserved_pcs":[hex(a) for a in sorted(static[e]-pcs[e])],
                        "native_body_sha256":sha256(stock(e,end-e)).hexdigest()}
                for e,end in BODY.items()}}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:]),indent=2,sort_keys=True))
```
