# E2518 — YC aperture gain from calibration to the adjusted word

The stock sharpening caller executes the BL at `0x6399f352` and resumes at `0x6399f356` with the adjusted gain in the destination word. The caller supplies its output pointer in r0 and a request record in r1. The register value remaining in r0 is scratch. The replay starts at the BL with valid disjoint records and private, staged positive calibration rows.

## How the gain is computed

The packaged pointer slots select calibration banks A at `0x64332340` and B at `0x64422748`. Four independent request halfwords select factors. The axes can run in either direction. [E2514](2514-avcam-yc-byte-and-halfword-calibration-interpolators.md) describes the signed, 32-bit interpolation numerator and halfword result.

| Request key | Axis and factor selection |
| --- | --- |
| +0x70 | Four knots at A+0x50, ordinates at B+0x16. |
| +0x72 | Six knots at B+0x4d8. Selectors 7, 11, 12 and 13 with byte +0x62 clear use B+0x4fc. Selectors 8 and 20 use B+0x508. Selector 27 uses B+0x4f0. Selector 28 supplies constant 128. Other cases use B+0x4e4. |
| +0x76 | Four knots at B+0x5a. The B+0x4fc group uses B+0x498, the B+0x508 group uses B+0x4a0, and selector 27 uses B+0x490. Other cases use B+0x62. |
| +0x94 | Selector 15 uses four knots at A+0x14 with ordinates at B+0x212. A nonzero word +0x68 selects A+0x1c and B+0x254 for selectors 8 and 20 or for selector 18 with word +0x50 equal to 6. The default uses A+0x3a and B+0. Both of the latter axes contain eleven knots. |

Let `P` be the unsigned product of the four factors. Its maximum for four halfwords leaves room for the rounding constant in 64 bits. The first store is the low 32 bits of `(P + 2²⁰) >> 21`. Selector 9 enables the final halfword addition in [E1865](1865-avcam-yc-apgain-composition.md). Its adjustment helper also selects among scalar subtraction with a zero floor, curve subtraction, replacement, scalar addition and preservation of the first store. The replay builds the expected store sequence from the request and original factor values. It includes all fourteen adjustment input combinations in the verifier, both values of the final-add flag, and independent width-discriminating values at +0x50, +0x62 and +0x68.

The initial corpus reached all 247 executable instructions but did not exercise a carry from rounding or a shifted result above 32 bits. With factors 65,532, 65,535, 65,535 and 65,535, the product is `0xfff9000efff30004`. Adding the rounding constant carries into the high word and the initial store is `0xc8007800`. In selector 28, first, third and fourth factors 65,504, 65,504 and 65,528 give `0xfee01800` with its fixed second factor of 128. A separate set of four factors produces `0xffff9f21` before an addition that wraps the stored word.

Each extraction reproduced 2,700 original-call returns with hooks and 2,700 without hooks. Every case checked the native return, preserved registers, SP and the output word with guard bytes. The observed executions also checked every interpolator's ordinate pointer and result and every ordered word store, including 182 cases with a rounding carry and eight with wrap at the final addition.

## Fixed grade

The corrected index has one 808-byte S9R row at `0x6399ec98`. The 794 bytes from that entry to `0x6399efb2` include the 22-entry halfword branch table. All 247 decoded instruction starts outside that table executed. The calibration values used in live shooting and their optical effects remain unmeasured.

At `4ba760fe` and upstream `2ed05404`, the 187 ledgers and prior manual source bookings show no grade for this owner. The E1865 source change `303f6767` credits three other named routines, including the adjustment helper. [E2446](2446-avcam-yc-sharpening-gain-dispatch-and-output-clamps.md) credits the enclosing CalcApgain owner. [E2515](2515-avcam-yc-four-knot-calibration-record-composition.md) previously measured the multiplication suffix. This record moves the one S9R calculation from **UNMAPPED to SPEC_READY** for the local memory-output contract. The parent's preceding calculations, final publication and return are outside this run.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in gain_calibration; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `gain_calibration.py` | `5b60439c6d26d91643b4f5cdece2fc25387c018dfe00bfc22dc74d940062fb48` |

## gain_calibration.py

```python
"""Measure the original CalcApgain call's output word under staged calibration."""
from hashlib import sha256
from itertools import product
from math import prod
from pathlib import Path
import json
import sqlite3
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
A, B = 0x64332340, 0x64422748
SRC, OUT, SP = 0x21000000, 0x21001008, 0x21003000
CALL, RETURN = 0x6399f352, 0x6399f356
ENTRY, END = 0x6399ec98, 0x6399efb2
MASK = 0xffffffff


def put(buf, offset, fmt, *values):
    struct.pack_into('<' + fmt, buf, offset, *values)


def interpolate(key, axis, values):
    points = sorted(zip(axis, values))
    if key <= points[0][0]:
        return points[0][1]
    if key >= points[-1][0]:
        return points[-1][1]
    for (lo, y), (hi, z) in zip(points, points[1:]):
        if key <= hi:
            slope = z - y
            span = hi - lo
            bias = (span // 2) * ((slope > 0) - (slope < 0))
            word = (slope * (key-lo) + bias) & MASK
            signed = word if word < 2**31 else word - 2**32
            return (y + (abs(signed)//span) * ((signed > 0) - (signed < 0))) & 65535
    raise AssertionError(key)


# Each tuple supplies the six independent adjustment fields, in native priority order.
ADJUST = (
    (0,0,0,0,0,0), (1,9,4,1,1,5), (4,8,2,1,1,5),
    (5,12,9,1,1,5), (9,9,4,1,1,5), (0,9,2,1,1,5),
    (0,12,2,1,1,5), (0,8,2,1,1,5), (0,0,4,1,1,5),
    (0,0,9,1,1,5), (0,0,2,1,1,5), (0,0,0,0x10000,1,5),
    (0,0,0,0x10000,2,5), (0,0,0,0x10000,2,2)
)
CONSTANTS = (
    (1,1,1,1), (64,64,256,1), (65532,65535,65535,65535),
    (59899,56831,44801,55635), (4096,1024,73,512),
    (65504,128,65504,65528)
)


def cases():
    selectors = [0, *range(1,31), 0x10007, MASK]
    for route, byte, flag, kind in product(selectors, (0,7), (0,0x10000), (6,0x10006)):
        for phase in range(8):
            yield route, byte, flag, kind, phase, (phase+route) % len(ADJUST), ()
    for route, factors, adj in product((1,8,9,15,18,27,28), CONSTANTS, range(len(ADJUST))):
        yield route, 0, 0x10000, 6, 2, adj, factors


def stage(case):
    route, byte, flag, kind, phase, adj, fixed = case
    source, bank_a, bank_b = bytearray(256), bytearray(256), bytearray(0x700)
    # Offsets and widths are independently transcribed from the actual callers.
    parameters = ((0x90,'I',route), (0x62,'B',byte), (0x68,'I',flag), (0x50,'I',kind))
    for off, fmt, val in parameters:
        put(source,off,fmt,val)
    fields = ADJUST[adj]
    for off,val in zip((0x34,0x38,0x18,0x28,0x54,0x58),fields):
        put(source,off,'I',val)
    keys = [(0,1,12,27,102,1005,40000,65535)[(phase+i)%8] for i in range(4)]
    for off,key in zip((0x70,0x72,0x76,0x94),keys):
        put(source,off,'H',key)

    def axis(buf, off, count):
        vals = [1,65001,65002,65004,65006,65010,65012,65015,65019,65030,65050][:count]
        if phase % 4 < 2:
            vals = [3+24*i for i in range(count)]
        if phase % 2:
            vals.reverse()
        put(buf,off,'H'*count,*vals)
        return vals

    def ordinates(off, count, factor):
        if fixed:
            vals = [fixed[factor]] * count
        else:
            vals = [1 + (off*23 + 62791*i + i*i*73) % 65534 for i in range(count)]
        put(bank_b,off,'H'*count,*vals)
        return vals

    first = axis(bank_a,0x50,4)
    six = axis(bank_b,0x4d8,6)
    four = axis(bank_b,0x5a,4)
    axis(bank_b,0x574,2)
    last_axes = {off:axis(bank_a,off,n) for off,n in ((0x14,4),(0x1c,11),(0x3a,11))}
    # Fill all selectable rows. A mistaken choice sees another valid calibration value.
    rows = {0x16:ordinates(0x16,4,0)}
    for off in (0x4e4,0x4f0,0x4fc,0x508):
        rows[off] = ordinates(off,6,1)
    for off in (0x62,0x490,0x498,0x4a0):
        rows[off] = ordinates(off,4,2)
    for off,n in ((0,11),(0x254,11),(0x212,4)):
        rows[off] = ordinates(off,n,3)
    if route in (7,11,12,13) and byte == 0:
        six_row, four_row = 0x4fc, 0x498
    elif route in (8,20):
        six_row, four_row = 0x508, 0x4a0
    elif route == 27:
        six_row, four_row = 0x4f0, 0x490
    else:
        six_row, four_row = 0x4e4, 0x62
    if route == 15:
        last_axis, last_row = 0x14, 0x212
    elif flag and (route in (8,20) or (route == 18 and kind == 6)):
        last_axis, last_row = 0x1c, 0x254
    else:
        last_axis, last_row = 0x3a, 0
    factors = []
    calls = []
    for i,off,grid in ((0,0x16,first),(1,six_row,six),(2,four_row,four),(3,last_row,last_axes[last_axis])):
        if i == 1 and route == 28:
            factors.append(128)
        else:
            value = interpolate(keys[i],grid,rows[off])
            calls.append((B+off,value))
            factors.append(value)

    scalar = {0x434:73, 0x436:151, 0x438:273, 0x43a:553, 0x3fc:65505, 0x306:65335}
    for off,val in scalar.items():
        put(bank_b,off,'H',val)
    put(bank_a,0,'3H',3,55,60000)
    put(bank_b,0x168,'3H',53,122,276)
    put(bank_b,0x404,'2H',3,60000)
    put(bank_b,0x408,'2H',455,87)
    primary, secondary, third, enabled, fourth, fifth = fields
    product_value = prod(factors)
    gain = ((product_value + 2**20) >> 21) & MASK
    stores = [gain]
    if primary in (1,4,5):
        stores.append(max(0,gain - scalar[{1:0x434,4:0x436,5:0x438}[primary]]))
    elif primary == 9:
        result = interpolate(keys[3],(3,55,60000),(53,122,276))
        calls.append((B+0x168,result))
        stores.append(result)
    elif secondary in (9,12):
        stores.append((gain+scalar[0x3fc]) & MASK)
    elif secondary == 8 or (third not in (2,4,9) and enabled and fourth == 1):
        dec = interpolate(keys[3],(3,60000),(455,87))
        calls.append((B+0x408,dec))
        stores.append(max(0,gain-dec))
    elif third in (4,9):
        stores.append((gain+scalar[0x3fc]) & MASK)
    elif third == 2:
        stores.append(max(0,gain-scalar[0x43a]))
    elif enabled and fifth == 5:
        stores.append((gain+scalar[0x3fc]) & MASK)
    if route == 9:
        stores.append((stores[-1]+scalar[0x306]) & MASK)
    return source,bank_a,bank_b,calls,stores,product_value


def run(raw, observed):
    engine = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    engine.mem_map(BASE,(len(raw)+4095)&~4095,u.UC_PROT_READ)
    engine.mem_write(BASE,raw)
    spans = ((CALL,RETURN),(ENTRY,0x6399ed28),(0x6399ed54,END),
             (0x6399eb84,0x6399ec8c),(0x63d40d10,0x63d40daa),
             (0x63948988,0x63948a2c),(0x635d9da0,0x635da034))
    pages = {page for lo,hi in spans for page in range(lo&~4095,hi,4096)}
    for page in pages:
        engine.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    engine.mem_map(SRC,4096,u.UC_PROT_READ)
    engine.mem_map(OUT & ~4095,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    engine.mem_map(SP-4096,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    assert all(struct.unpack_from('<I',raw,off-BASE)[0] == val for off,val in
               ((0x645aa864,A),(0x645a3298,B)))
    registers = [getattr(arm,f'UC_ARM_REG_R{i}') for i in range(4,12)]
    saved = [0x11220000+i for i in range(8)]
    decoder = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    owned = set()
    for lo,hi in spans[1:3]:
        owned.update(i.address for i in decoder.disasm(raw[lo-BASE:hi-BASE],lo))
    assert len(owned)==247
    seen, stores, operands = set(), [], []
    counts = dict(carry=0,narrowed=0,half_tie=0,addition_wrap=0,saturated=0)
    return_site = pointer = None

    def code(vm,pc,width,user):
        nonlocal return_site,pointer
        assert any(lo <= pc and pc+width <= hi for lo,hi in spans), hex(pc)
        if pc in owned:
            seen.add(pc)
        if pc == return_site:
            operands.append((pointer,vm.reg_read(arm.UC_ARM_REG_R0)))
            return_site = None
        if pc == 0x63948988:
            assert return_site is None
            return_site = vm.reg_read(arm.UC_ARM_REG_LR) & ~1
            pointer = vm.reg_read(arm.UC_ARM_REG_R1)

    def wrote(vm,access,address,width,value,user):
        if address == OUT:
            assert width == 4
            stores.append(value & MASK)
        else:
            assert SP-512 <= address <= SP-width

    if observed:
        engine.hook_add(u.UC_HOOK_CODE,code)
        engine.hook_add(u.UC_HOOK_MEM_WRITE,wrote)
    digest = sha256()
    for n,case in enumerate(cases(),1):
        source,ba,bb,expected_operands,expected,p = stage(case)
        for loc,buf in ((A,ba),(B,bb),(SRC,source),(OUT-8,b'\xa7'*32),(SP-512,b'\xd2'*512)):
            engine.mem_write(loc,bytes(buf))
        for reg,val in zip(registers,saved):
            engine.reg_write(reg,val)
        engine.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        engine.reg_write(arm.UC_ARM_REG_SP,SP)
        engine.reg_write(arm.UC_ARM_REG_R0,OUT)
        engine.reg_write(arm.UC_ARM_REG_R1,SRC)
        operands.clear()
        stores.clear()
        engine.emu_start(CALL|1,RETURN,count=2000)
        assert engine.reg_read(arm.UC_ARM_REG_PC)==RETURN, case
        assert engine.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [engine.reg_read(r) for r in registers]==saved
        result = engine.mem_read(OUT-8,32)
        assert result == b'\xa7'*8+struct.pack('<I',expected[-1])+b'\xa7'*20, (case,expected,result.hex())
        if observed:
            assert operands == expected_operands and return_site is None, (case,operands,expected_operands)
            assert stores == expected, (case,stores,expected)
        counts['carry'] += (p & MASK) + 2**20 > MASK
        counts['narrowed'] += (p + 2**20) >> 21 > MASK
        counts['half_tie'] += p % (2**21) == 2**20
        counts['addition_wrap'] += case[0] == 9 and expected[-1] < expected[-2]
        counts['saturated'] += len(expected)>1 and expected[1] == 0
        digest.update(repr((case,expected_operands,expected)).encode())
    assert all(counts.values()), counts
    if observed:
        assert seen==owned, sorted(owned-seen)
    return dict(cases=n,counts=counts,digest=digest.hexdigest(),instructions=len(seen))


if __name__ == '__main__':
    assert __debug__ and u.__version__=='2.1.4'
    image,index = sys.argv[1:]
    raw = Path(image).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==IMAGE_SHA256
    identity = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select size from function where va=?',(ENTRY,)).fetchall()==[(808,)]
        assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(CALL,)).fetchall()==[(0x6399efc0,ENTRY,'bl')]
    profiles = {name:run(raw,name=='observed') for name in ('observed','control')}
    assert profiles['control']['digest']==profiles['observed']['digest']
    print(json.dumps(dict(index=identity,**profiles),indent=2,sort_keys=True))
```
