# E2533 — Inverse color lookup through piecewise, table and matrix projection

[E2532](2532-avcam-inverse-color-calibration-widths-segments-and-caller-stores.md) verified the scalar that consumes this lookup. The lookup itself enters at `0x63ad6624`. Its 564-byte fixed S9R key at `0x63ad662c` has the earlier E7036 DECOMPILED grade. The last native return ends at `0x63ad681c`. Both calibration pointer slots retain their stock addresses. The fixtures stage private numerical records at their destinations. The low half of r0 returns a level. On the two projection routes the upper half holds the difference between projected and input high lanes modulo 65,536.

| Route | Selection and numerical operation | Example packed return |
| --- | --- | --- |
| Piecewise | With matrix clear and the two table enables not both set, four projection lines and the lower, middle and upper normalizer regions determine the result. The tests vary the configurable slopes, center averaging and quadratic correction. | (4,000, 36,000) → `0x2694398c` |
| Table | With both table flags enabled, selector thresholds choose the projection bucket. A second table controls the projection. A descending five-entry table then converts the projected coordinate using raw or reciprocal interpolation. | (7,000, 10,000), raw → `0x63872228` |
| Matrix | Bit 4 at +1 in the first calibration object selects this route. Two positive input halfwords enter the scaled log2 transform. The signed Q20 rotations use half ties away from zero. The gain step adds half a Q20 unit and divides toward zero. The biased second coordinate narrows to a signed halfword before endpoint and attenuation selection. | (1, 1) → `0x0227bca2` |

The observed replay records the selector bucket before its end correction at `0x63ad5aee` and the selected normalization segment at `0x63ad61f0`. Under each of the four flag profiles (weighted or averaged projection crossed with raw or reciprocal normalization), native replay reaches selector buckets 0–5, each of the four interpolation segments, and coordinates below and above the knots. Input `(12000,4000)` reaches selector bucket 2 and normalization segment 3 in all four profiles.

| Table input | Projected pair | Selected bucket, segment | Raw return | Reciprocal return |
| --- | --- | --- | --- | --- |
| (5000, 20000) | (10475, 42883) | 0, 1 | `0x59632c07` | `0x59632b53` |
| (1000, 10000) | (9696, 46345) | 0, 1 | `0x8df930af` | `0x8df93173` |

The second row runs above the highest knot (45,000), extrapolates through the first segment and wraps the residue of 36,345 into the upper halfword. The outputs in this table match with either projection selector policy. At high lane 2,048, low lanes 4,489 and 4,490 straddle the first selector threshold. The matching weighted raw outputs are `0x7fa42146` and `0x878223c3`, with equality advancing from bucket 0 to bucket 1.

At matrix input `(2,2)`, equal coefficients keep the unadjusted second rotation at zero. Changing the second bias from 32,767 to 32,768 crosses the signed halfword boundary and switches the selected endpoint and attenuation. The native corrected coordinates change from `(61419,32767)` to `(42217,-32768)`, and the packed value from `0x00008241` to `0x8080bd7f`. An unbounded second coordinate would stay positive and select the wrong record fields. At the same input with both matrix coefficients set to +32 or −32 and zero second-coordinate bias, the first Q20 rotation is exactly ±1/2 before rounding. The native rotations are +1 and −1, with packed outputs `0x0000c7ff` and `0x0000c800`, respectively.

The ordinary matrix branch selects 65,535 for a corrected first coordinate at or below 31,250 and uses the rounded reciprocal above that bound. The two log values are bounded for positive halfword inputs, and their products with signed 32-bit coefficients fit the signed 64-bit subtotal. On the two negative subtotal paths, subtracting 524,288 cannot change the sign. On the positive second-coordinate attenuation path, the product of a nonnegative signed halfword and an unsigned byte plus 128 cannot be negative. These bounds explain the two untaken local branch outcomes and the one unexecuted predicated instruction.

Each extraction produced 492 returns with observation and 492 without it. The original owner executed 170 of 171 native instruction starts and 18 of 20 explicit branch outcomes. All fifteen indexed BLs target the pre-prologue entry. One complete prepared call window is executed for each fixture in addition to the direct entry. This advances one row to SPEC_READY for the tested local matrix, piecewise and table contracts. The matrix requires both lanes positive. The table scope uses positive strictly descending five-entry normalization knots and representable projected lanes. Other table shapes, projection overflow handlers, live calibration and other dynamic caller continuations remain open. The earlier lookup grade is documented in [E7036](7036-avcam-linked-scale-engine-v5-and-s9r-sync.md).

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_lookup; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_lookup.py` | `82d250344b4863209cd3f7813bd6ab59e80c2c87dc7103ba2aecfcde34232b2c` |

## color_lookup.py

```python
"""Model and replay the stock inverse color lookup against private extracted inputs."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from math import log2
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import sys

import capstone
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, KEY, END = 0x63ad6624, 0x63ad662c, 0x63ad681c
CALLER, CALLER_STOP, STOP = 0x63af7e74, 0x63af7e94, 0x17620000
GATE, CFG = 0x643349b8, 0x64338060
GATE_SLOT, CFG_SLOT = 0x645a3cb4, 0x645a5c48
STACK, SP = 0x17610000, 0x17610800
SCALE, K = 1 << 20, 2048000000
R = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
CODE = (
    (ENTRY, END), (CALLER, CALLER_STOP), (0x63ad5e50, 0x63ad5f10),
    (0x63ad5f18, 0x63ad5f62), (0x63ad6374, 0x63ad6472),
    (0x63ad61b8, 0x63ad6286), (0x63ad5a98, 0x63ad5b68), (0x63ad5b70, 0x63ad5c06),
    (0x63d90114, 0x63d90122), (0x63d901de, 0x63d9020c), (0x63d90234, 0x63d90314),
    (0x63d906d4, 0x63d9072c), (0x63d9031a, 0x63d9033e),
    (0x63d8dcce, 0x63d8dcd6), (0x63d8df78, 0x63d8df86), (0x63d8d77a, 0x63d8d788),
    (0x63d8e614, 0x63d8e61c), (0x63d8e18c, 0x63d8e19a), (0x63d115f8, 0x63d11606),
    (0x635d9b28, 0x635da034), (0x635da050, 0x635da088),
    (0x63ac40c8, 0x63ac40fe), (0x63ac412c, 0x63ac415e), (0x63ac4194, 0x63ac4510),
    (0x63ab4564, 0x63ab45d6), (0x635d6398, 0x635d6680), (0x635d6736, 0x635d67b8), (0x63ac30fc, 0x63ac39c4),
)
DATA = (
    (GATE, GATE+0xc90), (CFG, CFG+0x500), (GATE_SLOT, GATE_SLOT+4), (CFG_SLOT, CFG_SLOT+4),
    (0x63ad681c, 0x63ad682c), (0x63ad5f10, 0x63ad5f18), (0x63ad5f64, 0x63ad5f70),
    (0x63ad6474, 0x63ad6480), (0x63ad6288, 0x63ad6294), (0x63ad5b68, 0x63ad5b70),
    (0x63ad5c08, 0x63ad5c10), (0x635da088, 0x635da098), (0x635d6680, 0x635d6736), (0x63af7f14, 0x63af7f18),
    (SP-1024, SP),
)
START_REGS = tuple(0x56300000+i for i in range(13))
PIVOT, DIVISOR, QUADRATIC_BIAS = 4500, 2048, 4200


def contains(ranges, address, size):
    return any(lo <= address < address+size <= hi for lo, hi in ranges)


def pages(ranges):
    return {p for lo, hi in ranges for p in range(lo & ~4095, (hi+4095) & ~4095, 4096)}


def clip(value, lo, hi):
    return max(lo, min(hi, value))


def trunc(num, den):
    sign = -1 if (num < 0) != (den < 0) else 1
    return sign*(abs(num)//abs(den))


def signed(value, width):
    return (value+(1 << (width-1))) % (1 << width) - (1 << (width-1))


def round_div(num, den):
    return trunc(num + (den//2 if num >= 0 else -(den//2)), den)


def piecewise_project(lo, hi, max_lo, min_hi):
    score = 4*lo-hi
    if score <= 0x4ff7:
        x, y, gradient = 0x7428, 0x2908, 0x40
    elif score <= 0x83d7:
        x, y, gradient = 0x6428, 0x2d08, 0x66
    elif score <= 0xbfff:
        x, y, gradient = 0x5028, 0x3500, 0xae
    else:
        x, y = 0x4000, 0x4000
        gradient = ((max_lo-0x4000)*256+(0x4000-min_hi)//2)//(0x4000-min_hi) if max_lo>0x4000>min_hi else 0x125
    offset = trunc((y-lo+((gradient*(x-hi)+128)>>8))*256, (gradient+64)*4)
    return clip(lo+offset, 0, 65535), clip(hi+4*offset, 0, 65535)


def piecewise_normalize(coord, center, min_hi, flags, limit):
    if coord > 0x5028:
        gradient = 0x71 if coord > 0x6428 else 0x4b
        output = 0x16a8+((gradient*(coord-0x6428)+128)>>8)
    else:
        if coord > 0x4000:
            den = 0x5028-0x4000
            gradient = ((4300-center)*256+den//2)//den
        elif min_hi < 0x4000:
            den = 0x4000-min_hi
            gradient = ((center-2400)*256+den//2)//den
        else:
            gradient = 0x72
        output = center+((gradient*(coord-0x4000)+128)>>8)
    if output < center:
        if not flags & 64:
            output = (output+center)//2
    elif output > limit and not flags & 32:
        output = trunc(signed((output-PIVOT)**2, 32), DIVISOR)+QUADRATIC_BIAS
    return clip(output, 0, 65535)


def table_project(lo, hi, bases, gradients, anchors, projection_gradients, average):
    thresholds = tuple(x+((hi*m+1024)>>11) for x, m in zip(bases, gradients))
    assert tuple(sorted(set(thresholds))) == thresholds
    index = sum(lo >= bound for bound in thresholds)
    if index == 0:
        local = gradients[0]
    elif index == len(thresholds):
        local = gradients[-1]
    elif average:
        local = (gradients[index-1]+gradients[index]+1)//2
    else:
        lo_bound, hi_bound = thresholds[index-1:index+1]
        local = ((hi_bound-lo)*gradients[index-1]+(lo-lo_bound)*gradients[index])//(hi_bound-lo_bound)
    bucket = index
    index = min(index, len(thresholds)-1)
    x, y = anchors[index]
    gradient = projection_gradients[index]
    den = local+gradient
    offset = trunc(local*(x-lo+((gradient*(y-hi)+1024)>>11)), den)
    output_lo, output_hi = lo+offset, hi+trunc(offset*2048, local)
    assert 1 <= output_lo <= 65535 and 1 <= output_hi <= 65535, (lo,hi,output_lo,output_hi)
    return output_lo, output_hi, bucket


def table_normalize(coord, knots, levels, reciprocal):
    index = next((i for i in range(1,len(knots)-1) if coord > knots[i]), len(knots)-1)
    x0, x1 = knots[index-1:index+1]
    y0, y1 = levels[index-1:index+1]
    if reciprocal:
        y0, y1 = ((K+y//2)//y for y in (y0, y1))
    output = y0 + trunc((coord-x0)*(y1-y0), x1-x0) if x0 != x1 else y0
    if reciprocal:
        output = (K+max(1, output)//2)//max(1, output)
    return clip(output, 1, 65535), index


def matrix_model(lo, hi, params):
    a0, a1, gain, bias_x, bias_y, x_pos, x_neg, y_pos, y_neg, s_pos, s_neg = params
    log_lo, log_hi = (int(8192*log2(v)+0.5) for v in (lo, hi))
    rotated_x = round_div(a0*log_hi+a1*log_lo, SCALE)
    rotated_y = round_div(a0*log_lo-a1*log_hi, SCALE)
    x = trunc(gain*rotated_x + SCALE//2, SCALE)+bias_x
    y = signed(rotated_y+bias_y, 16)
    endpoint_x, endpoint_y, attenuation = (x_neg,y_neg,s_neg) if y<0 else (x_pos,y_pos,s_pos)
    if y != endpoint_y:
        den = endpoint_y-y
        x = endpoint_x-trunc((endpoint_x-x)*endpoint_y+(den>>1), den)
    residue = round_div(y*attenuation, 256)
    value = trunc(K+(x>>1), x) & 65535 if x>0x7a12 else 65535
    return value, residue, (log_lo, log_hi, rotated_x, rotated_y, x, y)


def cells(buffer, at, fmt, values):
    raw = pack("<"+fmt*len(values), *values)
    buffer[at:at+len(raw)] = raw


def fixture(case):
    (lo, hi), route, profile = case
    gate, cfg = bytearray(0xc90), bytearray(0x500)
    if route == "matrix":
        a0, a1, g, bx, by, xp, xn, yp, yn, sp, sn = profile
        gate[1] = 0x91
        cells(gate, 0xc60, "i", (a0,a1,g,bx,by,xp,xn,yp,yn))
        cells(gate, 0xc84, "B", (sp,sn))
        value, residue, details = matrix_model(lo,hi,profile)
    else:
        gate_flag, cfg_flag, min_hi, max_lo, center, flags, limit = profile
        gate[0], cfg[0], gate[0xe] = gate_flag, cfg_flag, flags
        cells(gate, 0x630, "H", (max_lo,min_hi))
        cells(gate, 0xc50, "b", (center-3200,))
        cells(gate, 0xc54, "H", (limit,PIVOT,DIVISOR,QUADRATIC_BIAS))
        if route == "piecewise":
            projected_lo, coord = piecewise_project(lo,hi,max_lo,min_hi)
            value = piecewise_normalize(coord,center,min_hi,flags,limit)
        else:
            assert gate_flag & cfg_flag & 1
            bases = (4000,9200,14400,19600,24800)
            gradients = (490,530,600,710,760)
            projection_gradients = (460,580,570,780,700)
            knots = (45000,36000,27000,18000,9000)
            levels = (12000,8900,6200,4600,3200)
            anchors = tuple(zip((10000,13000,16500,19500,23300),knots))
            cfg[0x1f], cfg[4], cfg[6] = len(knots), (flags & 128), flags & 1
            for pos, fmt, seq in ((0x20,"H",tuple(x for x,y in anchors)),
                                  (0x48,"H",knots), (0x70,"H",levels),
                                  (0x98,"H",projection_gradients), (0xe8,"H",gradients), (0x110,"I",bases)):
                cells(cfg,pos,fmt,seq)
            projected_lo, coord, bucket = table_project(lo,hi,bases,gradients,anchors,projection_gradients,bool(flags&128))
            value, segment = table_normalize(coord,knots,levels,bool(flags&1))
        residue, details = coord-hi, (projected_lo,coord)
        if route == "table":
            details += (bucket, segment)
    return gate, cfg, (residue & 65535)<<16 | value, details


def replay(stock, case, caller, observed):
    gate, cfg, expected, details = fixture(case)
    lo, hi = case[0]
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    code_pages = pages(CODE)
    for page in sorted((code_pages | pages(DATA))-{STACK}):
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in code_pages else 0))
        vm.mem_write(page, stock[page-BASE:page-BASE+4096])
    vm.mem_write(GATE, bytes(gate))
    vm.mem_write(CFG, bytes(cfg))
    vm.mem_map(STACK,4096,u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    for reg,value in zip(R,START_REGS):
        vm.reg_write(reg,value)
    vm.reg_write(a.UC_ARM_REG_FPEXC,1<<30)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
    vm.reg_write(R[0],hi<<16|lo)
    path, seen = [], set()
    selector_buckets, normalizer_segments = [], []

    def code(_vm, pc, width, _):
        assert contains(CODE,pc,width), ("unexpected PC",hex(pc),case)
        seen.add(pc)
        if ENTRY <= pc < END:
            path.append(pc)
        if pc in (0x63ad664a,0x63ad6652):
            assert vm.reg_read(R[0]) == details[pc==0x63ad6652]
        if pc == 0x63ad6730:
            assert signed(vm.reg_read(R[10]),32)==details[2]
            assert signed(vm.reg_read(R[7]),32)==details[3]
        if pc == 0x63ad67ce:
            assert signed(vm.reg_read(R[1]),32)==details[4], (case, signed(vm.reg_read(R[1]),32),details)
            assert vm.reg_read(R[4]) == expected>>16
        if pc == 0x63ad5aee:
            selector_buckets.append(vm.reg_read(R[9]))
        if pc == 0x63ad61f0:
            normalizer_segments.append(vm.reg_read(R[6]))
        if pc == 0x63d9031a:
            assert vm.reg_read(R[0]) == details[1]<<16|details[0], (case,hex(vm.reg_read(R[0])),details)
            assert vm.reg_read(R[1]) == ((details[1]-hi)&65535)

    def mem(_vm, access, addr, width, _value, _):
        allowed = DATA if access == u.UC_MEM_READ else ((SP-1024,SP),)
        assert contains(allowed,addr,width), ("unexpected memory",hex(vm.reg_read(a.UC_ARM_REG_PC)),hex(addr),width)

    if observed:
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,mem)
    end = CALLER_STOP if caller else STOP
    vm.emu_start((CALLER if caller else ENTRY)|1,end,count=16000)
    assert vm.reg_read(a.UC_ARM_REG_PC) == end
    actual = vm.reg_read(R[0])
    assert actual == expected, (case,hex(actual),hex(expected),details)
    assert vm.mem_read(GATE,len(gate))==gate and vm.mem_read(CFG,len(cfg))==cfg
    assert vm.mem_read(STACK,3072)==b"\xa5"*1024 + vm.mem_read(STACK+1024,1024) + b"\xa5"*1024
    if caller:
        assert vm.reg_read(a.UC_ARM_REG_SP)==SP-32
        assert vm.mem_read(SP-32,4)==vm.mem_read(SP-20,4)==pack("<I",expected)
        assert vm.reg_read(R[5])==expected>>16
    else:
        assert vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(reg) for reg in R[4:12])==START_REGS[4:12]
    if observed:
        assert (0x63ad5e50 in seen)==(case[1]=="piecewise")
        assert (0x63ad5b70 in seen)==(case[1]=="table")
        assert (0x63ad61b8 in seen)==(case[1]=="table")
        assert (0x635da050 in seen)==(case[1]=="matrix")
        if case[1] == "table":
            assert selector_buckets == [details[2]] and normalizer_segments == [details[3]], (case, details, selector_buckets, normalizer_segments)
        else:
            assert not selector_buckets and not normalizer_segments
    return expected, details, path, seen


def fixtures():
    for pair, profile in product(
        ((4000,36000),(8600,34000),(12000,33000),(15000,33000),(23500,30000),
         (27500,29500),(30500,28700),(11000,10000),(20000,13000),(0,65535),(65535,0)),
        ((0x80,0x81,16384,16384,3200,0x60,65535),
         (0x81,0x80,12000,20000,3242,0xa0,65535),
         (0x81,0x80,12000,16384,3160,0xc0,5100),
         (0x80,0x80,16384,20000,3290,0x40,7000)),
    ):
        yield pair, "piecewise", profile
    for pair, flags in product(((7000,10000),(10000,20000),(15000,26000),(21000,17000),
                                (28000,18000),(35000,25000),(20480,18000),(5000,20000),(1000,10000),(12000,4000),(4489,2048),(4490,2048)), (0,1,128,129)):
        yield pair, "table", (0x81,0x81,16384,16384,3200,flags,65535)
    pairs = ((1,1),(1024,4096),(4096,1024),(12345,23456),(16000,31000),(65535,65535))
    for pair, (a0,a1,g), (bx,by) in product(pairs,
        ((210000,-135000,750000), (-220000,86000,630000), (0,0,600000),
         (190000,150000,-750000), (-150000,-150000,-700000)),
        ((43000,1700),(15000,-4000),(42000,-2000),(0x7a12,19000),(0x7a13,-18000)),
    ):
        yield pair, "matrix", (a0,a1,g,bx,by,49000,41000,19000,-18000,83,117)

    for coeff in (-32,32):
        yield (2,2), "matrix", (coeff,coeff,750000,40000,0,49000,41000,19000,-18000,0,255)
    for bias_y in (32767,32768):
        yield (2,2), "matrix", (64,64,750000,40000,bias_y,49000,41000,19000,-18000,0,255)


def run(image, index):
    stock = Path(image).read_bytes()
    assert __debug__ and len(stock)==16674456 and sha256(stock).hexdigest()==IMAGE_SHA256
    assert u.__version__=="2.1.4" and capstone.__version__=="5.0.7"
    digest = verify_index(index)
    decode = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("SELECT va,size,region,origins FROM function WHERE va IN (?,?)",(KEY,ENTRY)).fetchall()==[(KEY,564,"code","prologue")]
        callers = db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",(ENTRY,)).fetchall()
        assert len(callers)==15
        assert not db.execute("SELECT site_va FROM call_edge WHERE callee_va=?",(KEY,)).fetchall()
    for site, _, kind in callers:
        ins, = decode.disasm(stock[site-BASE:site-BASE+4],site)
        assert ins.mnemonic==kind=="bl" and int(ins.op_str[1:],0)==ENTRY
    for slot,dest in ((GATE_SLOT,GATE),(CFG_SLOT,CFG)):
        assert unpack_from("<I",stock,slot-BASE)==(dest,)
    counts, coverage, edges, dependencies = Counter(), set(), set(), {}
    trace = sha256()
    examples, width_cases = {}, {}
    table_coverage = {}
    named_pairs = {(5000,20000): ("first_segment", (10475,42883,0,1), (0x59632c07,0x59632b53)),
                   (1000,10000): ("upper_extrapolation", (9696,46345,0,1), (0x8df930af,0x8df93173))}
    table_examples = {}
    for case, caller in product(fixtures(), (False,True)):
        value, details, path, seen = replay(stock,case,caller,True)
        assert replay(stock,case,caller,False)[:2]==(value,details)
        examples.setdefault(case[1], {
            "input": list(case[0]), "profile": list(case[2]), "details": list(details),
            "packed_output": hex(value), "low_halfword": value & 65535,
            "signed_high_halfword": signed(value>>16,16),
        })
        if case[1] == "table":
            flags = case[2][5]
            bucket, segment = details[2:]
            partitions = table_coverage.setdefault(flags, {"selector_buckets":set(), "normalizer_segments":set(), "coordinate_regions":set()})
            partitions["selector_buckets"].add(bucket)
            partitions["normalizer_segments"].add(segment)
            coordinate = details[1]
            region = "upper" if coordinate > 45000 else "lower" if coordinate < 9000 else "interior"
            partitions["coordinate_regions"].add(region)
            if case[0] in named_pairs:
                name, projected, outputs = named_pairs[case[0]]
                assert details == projected and value == outputs[flags&1]
                table_examples.setdefault(name,{})[flags] = hex(value)
            if flags == 0 and case[0][1] == 2048:
                assert (bucket,value) == {4489:(0,0x7fa42146),4490:(1,0x878223c3)}[case[0][0]]
                table_examples.setdefault("strict_threshold",{})[case[0][0]] = hex(value)
        if case[1] == "matrix" and case[0] == (2,2):
            bias = case[2][4]
            if bias:
                assert (details[4:],value) == {
                    32767: ((61419,32767),0x00008241),
                    32768: ((42217,-32768),0x8080bd7f),
                }[bias]
                width_cases["y_bias_"+str(bias)] = {"coordinates":list(details[4:]),"output":hex(value)}
            else:
                coeff=case[2][0]
                assert (details[2],value) == {-32:(-1,0x0000c800),32:(1,0x0000c7ff)}[coeff]
                width_cases["q20_half_"+str(coeff)] = {"rotation":details[2],"output":hex(value)}
        coverage.update(path)
        edges.update(zip(path,path[1:]))
        dependencies.setdefault(case[1],set()).update(seen-set(path))
        counts[case[1]+("_caller" if caller else "_direct")]+=1
        trace.update(repr((case,caller,value,details,sorted(seen))).encode("ascii")+b"\n")
    owner = list(decode.disasm(stock[ENTRY-BASE:END-BASE],ENTRY))
    branches = [ins for ins in owner if ins.mnemonic.startswith("b") and ins.mnemonic not in ("bl","b","b.w")]
    outcomes = {}
    for ins in branches:
        destinations = (ins.address+ins.size,int(ins.op_str.split("#")[-1],0))
        outcomes[hex(ins.address)] = {hex(x):(ins.address,x) in edges for x in destinations}
    missing = {ins.address for ins in owner} - coverage
    assert len(owner)==171 and missing=={0x63ad67c8}
    assert len(branches)==10
    assert {(at,dest) for at, choices in outcomes.items() for dest, seen in choices.items() if not seen} == {
        ("0x63ad66a2","0x63ad66b6"), ("0x63ad66f0","0x63ad6704"),
    }
    assert sum(counts.values())==492
    assert set(table_coverage)=={0,1,128,129}
    for partitions in table_coverage.values():
        assert partitions["selector_buckets"]==set(range(6))
        assert partitions["normalizer_segments"]==set(range(1,5))
        assert partitions["coordinate_regions"]=={"upper","lower","interior"}
    table_coverage = {flag:{k:sorted(v) for k,v in partitions.items()} for flag,partitions in table_coverage.items()}
    print(json.dumps({"image":IMAGE_SHA256,"examples":examples,"table_examples":table_examples,"table_coverage":table_coverage,"width_cases":width_cases,"index":digest,"cases_per_run":counts,"trace_sha256":trace.hexdigest(),
                      "callers":[[hex(site),hex(caller)] for site,caller,_ in callers],
                      "owner_native_decoded":len(owner),"fixed_row_executed":len([p for p in coverage if p>=KEY]),
                      "owner_visited":len(coverage),"owner_unvisited":[hex(ins.address) for ins in owner if ins.address not in coverage],
                      "branch_outcomes":outcomes,"dependency_instructions":{key:len(pcs) for key,pcs in dependencies.items()}},sort_keys=True))


if __name__=="__main__":
    run(*sys.argv[1:])
```
