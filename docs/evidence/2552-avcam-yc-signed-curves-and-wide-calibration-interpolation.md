# E2552 — Signed and wide YC calibration interpolation through original numerical callers

The stock image contains distinct typed implementations of Camera::YC::CLinearInterp. The unsigned byte and unsigned halfword methods have earlier numerical credit in [E2514](2514-avcam-yc-byte-and-halfword-calibration-interpolators.md). The three rows below read signed bytes, signed halfwords and unsigned words respectively. Each fixed prologue follows the genuine first instruction, which loads the selector from the interpolation descriptor.

| Table type | Fixed S9R key | Native entry | Index bytes | Original bracket / coefficient calls | Direct / caller fixtures per profile |
| --- | --- | --- | ---: | --- | ---: |
| Signed byte | `0x6396cd62` | `0x6396cd60` | 166 | `0x6398f0aa` / `0x6398f352` | 3,258 / 384 |
| Signed halfword | `0x639497a6` | `0x639497a4` | 166 | `0x63d4410c` / `0x63d44114` | 3,258 / 504 |
| Unsigned word, ExCalc | `0x63976046` | `0x63976044` | 210 | `0x639763fa` / `0x63976404` | 2,106 / 384 |

The staged tables have 1–255 ordinates. Selector zero returns the first value when the descriptor index is zero and the last when it is nonzero. The replay verifies the exact table loads. For an interior interval the two adjacent ordinates are A and B in increasing knot-coordinate order, including for descending input tables. With positive span S and distance T from the lower knot, the mathematical biased numerator is `T*(B-A) + floor(S/2)` for a nondecreasing ordinate pair and `T*(B-A) − floor(S/2)` for a decreasing one. Each routine divides toward zero, adds the quotient to A, and returns at its own result width. Without multiply-add wrap this rounds a half-step away from the anchor ordinate.

Both signed readers perform the multiply-add in a 32-bit word, interpret it as signed for division, then sign-extend the low byte or halfword of the sum. There are 48 direct and 16 original-caller halfword cases in which the biased numerator differs from its signed low word. For an original five-knot caller fixture with T=49,053, S=65,435, A=32,767 and B=−32,768, the returned coefficient is −16,261. An unbounded multiply-add would give −16,361. The caller publishes the absolute value. In contrast the word reader forms the signed difference of two zero-extended 32-bit ordinates, multiplies and biases in 64 bits, and returns the low 32 bits of the sum. Across the verified u16 knot span, its intermediate fits in signed 64 bits. The 688 direct and 36 caller fixtures with products larger than 32 bits distinguish this rule. The packaged division routines execute throughout.

The byte caller prepares a three-knot descriptor at SP+0x7c and reads its input halfword at source +0x14. The verifier runs this producer at `0x6398f092` through the bracket return and then resumes the same VM at the calculation window at `0x6398f336` with the selected table group zero. The native result is stored as a halfword at output +0x24. The intervening caller instructions are outside this replay. For the halfword case, the last part of the [E2345](2345-avcam-yc-cnr-zero-knot-calibration-curve.md) calibration caller runs continuously from `0x63d44106` with five prepared knots through its own return. It takes the absolute value of the signed coefficient and returns the low halfword. The unsigned-word caller starts at `0x639763f2` with three knots, reads the query from request +0x5e, calculates the descriptor, loads the ordinary calibration row and writes the result at output +0x24.

Each observed profile visits all 56, 56 and 70 ordinary instruction starts respectively, excluding the explicit invalid-selector diagnostic paths. Independent fresh hook-free machines reproduce the same results. Direct fixtures check selectors 0, 1 and 2, endpoint flags, distances through 65,535 and both signed extrema or unsigned word limits. Caller fixtures use ascending, descending, repeated and constant knots. All inputs are aligned, the tables and output are disjoint, and the count and selected index describe readable entries. The execution bounds cover the original numerical division children. The first development run stopped in a genuine unsigned division dependency; disassembly identifies its direct BL from the signed wide divider. The final replay includes that dependency and verifies native returns.

At upstream `3f861ca7` and photographic topic `5163c7d8`, the corrected function index contains one row per method and no separate row at its native entry or Thumb aliases. [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) had already credited the signed-byte and unsigned-word functions at DECOMPILED. The signed-halfword routine appears as a nested callee in E2345, [E2356](2356-avcam-yc-two-bank-coefficient-curve-builder.md) and [E2360](2360-avcam-yc-calc-nr-lfnr-coefficient-selection.md). The grades in those records belong to the enclosing owners. A search across the fixed and native addresses, odd aliases, decimal spellings and native and indexed byte hashes found no prior ledger or manual grade for the signed-halfword key. Runtime calibration production and physical optical behavior remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in typed_curves; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `typed_curves.py` | `0fb32a41b1fdb9dbbfdcb53d46bdda0343d3457951df472381c4f528730925f7` |

## typed_curves.py

```python
"""Verify the signed and extended-word YC curve readers on original bracket and output paths."""
from bisect import bisect_right
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
MEM, OUT, REQUEST, BANK = 0x13000000,0x13002000,0x13003000,0x13004000
STACK, SP = 0x13007000,0x13007700
RETURN = 0x13009000
REG = [getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]
BRACKET = 0x63d40d20
INITIALIZE = 0x63d40d10
# Field format, native start, exclusive return end, diagnostic branch and log prelude, resume,
# index length, caller owner and two stock BLs (bracket descriptor, typed coefficient).
ROWS = (
    ('b',0x6396cd60,0x6396cdfa,0x6396cd72,0x6396cde6,0x6396cdf2,166,
     0x6398f040,0x6398f0aa,0x6398f352),
    ('h',0x639497a4,0x63949842,0x639497b6,0x6394982e,0x6394983a,166,
     0x63d43ffc,0x63d4410c,0x63d44114),
    ('I',0x63976044,0x63976110,0x63976058,0x639760fa,0x63976106,210,
     0x63976118,0x639763fa,0x63976404),
)
DIV32 = (0x635d9da0,0x635da034)
DIV64 = ((0x635d9b28,0x635d9da0),(0x63ac40e8,0x63ac40fe),(0x63ac412c,0x63ac4160),(0x63ac4194,0x63ac4510))
FORMATS = {'b':(1,-128,127),'h':(2,-32768,32767),'I':(4,0,0xffffffff)}


def signed(value, bits):
    return (value+(1<<(bits-1)))%(1<<bits)-(1<<(bits-1))


def evaluate(fmt, ordinates, selector, index, distance, span):
    width,lower,upper = FORMATS[fmt]
    if selector == 0:
        return ordinates[-1 if index else 0], False
    anchor, other = ordinates[index-1:index+1]
    if selector == 2:
        anchor, other = other, anchor
    delta = other-anchor
    biased = distance*delta + (span//2 if delta>=0 else -(span//2))
    numerator = biased if fmt=='I' else signed(biased,32)
    quotient = abs(numerator)//span
    actual = anchor + (quotient if numerator >=0 else -quotient)
    return (actual&upper if fmt=='I' else signed(actual,8*width)), numerator!=biased


def bracket(knots, query):
    if knots[0] <= knots[-1]:
        count = bisect_right(knots,query)
        mode = 1
    else:
        count = sum(x>query for x in knots)
        mode = 2
    if count in (0,len(knots)):
        return 0,count,1,1
    low,high=sorted(knots[count-1:count+1])
    return mode,count,query-low,high-low


def samples(fmt, caller):
    _,lo,hi=FORMATS[fmt]
    if caller:
        count = 5 if fmt=='h' else 3
        axes = [(0,13,31,100,65535),(3,3,200,200,65535)] if count==5 else [(0,31,65535),(0,0,32769)]
        for axis in axes+[(173,)*count]:
            for knots in (axis,tuple(reversed(axis))):
                probes={0,1,16,32767,32768,49153,65534,65535}
                for knot in knots:
                    probes.update(max(0,min(65535,knot+d)) for d in (-1,0,1))
                for q in sorted(probes):
                    for low,high in ((lo,hi),(hi,lo),(lo,lo),(hi,hi),(1,5),(5,1)):
                        values=[low if i%2==0 else high for i in range(count)]
                        yield values,*bracket(knots,q),knots,q
        return
    levels=(lo,lo+1,(lo+hi)//2,0,hi)
    for count in (1,2,3,5,11,128,255):
        table=[lo+((i*73+17)%(hi-lo+1)) for i in range(count)]
        for flag in (0,1,count,255):
            yield table,0,flag,1,1,(),0
        if count>1:
            for i,mode in product(sorted({1,count//2,count-1}),(1,2)):
                yield table,mode,i,111,255,(),0
    for mode,i,low,high,span in product((1,2),(1,2),sorted(set(levels)),sorted(set(levels)),(1,2,3,16,255,32769,65535)):
        table=[0,0,0]
        table[i-1:i+1]=(low,high)
        for dist in sorted({0,1,span//2,(span+1)//2,span-1,span}):
            yield table,mode,i,dist,span,(),0


def run(image, row, caller, observed):
    fmt,entry,end,bad,log,resume,size,owner,bracket_site,calc_site=row
    width=FORMATS[fmt][0]
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    local={i.address for i in decoder.disasm(image[entry-BASE:end-BASE],entry)
           if i.address!=bad and not log<=i.address<resume}
    allowed=[(entry,end),DIV32,(INITIALIZE,0x63d40daa),(0x63ac40c8,0x63ac40cc),*DIV64]
    if fmt=='b':
        pieces=[(0x6398f092,0x6398f0ae),(0x6398f336,0x6398f364)]
        descaddr,knotsaddr,valuesaddr=SP+0x7c,BANK+0x106,BANK+0x4e6
    elif fmt=='h':
        pieces=[(0x63d44106,0x63d44124)]
        descaddr,knotsaddr,valuesaddr=SP+4,SP+0x24,SP+0x18
    else:
        pieces=[(0x639763f2,0x63976410)]
        descaddr,knotsaddr,valuesaddr=SP+0x3c,BANK,BANK+0x980
    if caller:
        allowed+=pieces
    else:
        descaddr,valuesaddr=MEM,MEM+0x200
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages=set()
    for a,b in allowed:
        pages.update(range(a&~4095,(b+4095)&~4095,4096))
    for page in pages:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(MEM,0x9000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    seen, crossings, table_reads=set(),[],[]
    if observed:
        def code(machine,pc,n,_):
            if entry<=pc<end:
                assert pc in local,hex(pc)
                seen.add(pc)
            else:
                assert any(a<=pc<b for a,b in allowed),hex(pc)
            if pc==entry:
                crossings.append((machine.reg_read(REG[0]),machine.reg_read(REG[1]),machine.reg_read(arm.UC_ARM_REG_LR)))
        def read(_,access,addr,n,value,unused):
            if valuesaddr<=addr<valuesaddr+len(table_bytes):
                assert n==width and (addr-valuesaddr)%width==0
                table_reads.append((addr-valuesaddr)//width)
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_READ,read)
    marker=bytes([0xa7])*0x60
    result=sha256()
    cases=wraps=wide=0
    for ordinates,mode,i,dist,span,axis,q in samples(fmt,caller):
        oracle,wrapped=evaluate(fmt,ordinates,mode,i,dist,span)
        wraps+=wrapped
        if mode and fmt=='I' and abs(dist*(ordinates[i]-ordinates[i-1]))>0xffffffff:
            wide+=1
        table_bytes=pack('<'+fmt*len(ordinates),*ordinates)
        regs=[0x71710000+n for n in range(13)]
        vm.mem_write(OUT,marker)
        vm.mem_write(SP-128,b'\x89'*0x200)
        # Fields retained by the SetIndex endpoint branch begin in the native initializer's state.
        descriptor=pack('<B3xIIIB3x',len(ordinates),0 if caller else mode,1 if caller else dist,1 if caller else span,0 if caller else i)
        vm.mem_write(descaddr,descriptor)
        vm.mem_write(valuesaddr,table_bytes)
        stop=RETURN
        if not caller:
            regs[0:2]=(descaddr,valuesaddr)
            steps=[(entry,stop)]
        else:
            vm.mem_write(knotsaddr,pack('<'+'H'*len(axis),*axis))
            steps=pieces.copy()
            if fmt=='b':
                regs[4:7]=[0,BANK,REQUEST]
                regs[8]=0
                vm.mem_write(REQUEST+0x14,pack('<H',q))
                vm.mem_write(REQUEST+0x18,pack('<I',OUT))
                stop=steps[-1][1]
            elif fmt=='h':
                regs[7]=q
                vm.mem_write(SP+0x34,pack('<5I',*regs[4:8],RETURN|1))
                steps=[(steps[0][0],stop)]
            else:
                regs[4],regs[6],regs[7]=OUT,BANK,REQUEST
                vm.mem_write(REQUEST+0x5e,pack('<H',q))
                vm.mem_write(SP+0xc,pack('<I',BANK))
                stop=steps[-1][1]
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        for reg,val in zip(REG,regs):
            vm.reg_write(reg,val)
        crossings.clear()
        table_reads.clear()
        for start,bound in steps:
            vm.emu_start(start|1,bound,count=1100)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==bound,(hex(start),hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        final_sp=SP+0x48 if caller and fmt=='h' else SP
        assert vm.reg_read(arm.UC_ARM_REG_SP)==final_sp
        if not caller:
            assert [vm.reg_read(r) for r in REG[4:12]]==regs[4:12]
        if observed:
            assert crossings==[(descaddr,valuesaddr,(calc_site+4 if caller else RETURN)|1)]
            expected_reads=[i-1,i] if mode else [len(ordinates)-1 if i else 0]
            assert sorted(table_reads)==expected_reads, (fmt,caller,i,table_reads)
        assert bytes(vm.mem_read(valuesaddr,len(table_bytes)))==table_bytes
        if caller:
            assert bytes(vm.mem_read(knotsaddr,2*len(axis)))==pack('<'+'H'*len(axis),*axis)
            assert bytes(vm.mem_read(descaddr,20))==pack('<B3xIIIB3x',len(axis),mode,dist,span,i)
        else:
            assert bytes(vm.mem_read(descaddr,20))==descriptor
        actual=vm.reg_read(REG[0])
        expected=(abs(oracle) if caller and fmt=='h' else oracle) & 0xffffffff
        assert actual==expected,(fmt,caller,mode,dist,span,actual,expected)
        output=bytearray(marker)
        if caller and fmt in ('b','I'):
            pack_into('<h' if fmt=='b' else '<I',output,0x24,oracle)
        assert bytes(vm.mem_read(OUT,len(marker)))==output
        result.update(pack('<I',actual)+output)
        cases+=1
    if observed:
        assert seen==local, (fmt,caller,[hex(x) for x in sorted(local-seen)])
    return dict(cases=cases,digest=result.hexdigest(),wrapped_mla=wraps,wide_products=wide,
                instructions=len(local))


def main():
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(sys.argv[2])
    report={}
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True) as db:
        for row in ROWS:
            fmt,entry,end,bad,log,resume,size,owner,bracket_site,calc_site=row
            assert db.execute('select size,region from function where va=?',(entry+2,)).fetchall()==[(size,'code')]
            assert not db.execute('select va from function where va in (?,?,?)',(entry,entry+1,entry+3)).fetchall()
            for site,target in ((bracket_site,BRACKET),(calc_site,entry)):
                assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(site,)).fetchall()==[(owner,target,'bl')]
            rows={}
            for domain,caller in (('direct',False),('caller',True)):
                observed=run(image,row,caller,True)
                assert observed==run(image,row,caller,False)
                rows[domain]=observed
            report[hex(entry+2)]=rows
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,rows=report),indent=2,sort_keys=True))


if __name__=='__main__':
    main()
```
