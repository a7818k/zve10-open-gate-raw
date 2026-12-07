# E2601 — Exposure correction selection and publication through the original caller

The exact 546-byte S9R row `0x63baaf3c` consumes photographic record fields and stages the selected exposure correction in the caller's record and the stock-resolved publication record. The replay starts at the original stack argument preparation, calls the owner at `0x63b62c64` from the measured `0x63b6236c` photometric owner, and returns to the caller, which independently writes a literal zero at record +0x242. This verifies the ordinary local arithmetic and stores for a **DECOMPILED → SPEC_READY** upgrade. [E2471](2471-avcam-rounded-interpolation-in-three-photographic-callers.md) · [E7036](7036-avcam-linked-scale-engine-v5-and-s9r-sync.md)

## Local numerical contract

The native code projects six typed input fields into stock-resolved work cells. It uses record +0x5e as the unsigned interpolation axis. The low two bits of calibration byte +0x9f enable interpolation and correction calculation. With those bits clear, the local intermediate coefficients and final correction are zero, and the two optional raw correction output fields keep their initial bytes.

When either enable bit is set, the two original short getters read signed halfword coefficients `L` and `H` from their stock-resolved work cells. The routine applies stock [E1887](1887-avcam-gamma-table-interpolation-helpers.md) clipped interpolation to axis `x` over valid ascending u16 knots `a,b`. The output is `p` at or below `a`, `q` at or above `b`, or `p + trunc0((x-a)*(q-p)/(b-a))` in the open interval. Write `w` for the low halfword of that output. The admitted fixture domain uses nonnegative calibration levels `p,q` in the signed-halfword representable range and staged signed coefficients with all intermediate products and sums representable as signed 32-bit integers. [E1887](1887-avcam-gamma-table-interpolation-helpers.md)

The owner selects the mode using only the low byte of the stacked word. For byte mode one, both optional outputs are the low halfword of `L`. For byte mode two, both copy the prepared fallback halfword. For the other tested byte modes, equal or descending output levels choose `L`. Ascending output levels produce raw `trunc0((L*(q-w)+H*w)/(q-p))` narrowed to u16. The selected correction is the smaller of the signed interpretation of that narrowed raw result and `L`, published as a halfword. The oracle verifies these as separate fields at publication record +0x69c and +0x69e.

The selected halfword reaches the caller record at +0x240 when calibration bit zero is set, or when bit one is set with context +0x2b0 equal to 1, 0x1a, 0x21 or 0x13. An exact photometric argument of one paired with calibration bit two, context word +0x2d8 in 1–3, the halfword sentinel 0xffff, and a nonzero stock-resolved guard byte each suppress the final caller result. Publication +0x662 receives the final caller result. Publication +0x664 retains the selected correction even when a guard clears the caller result. The verifier checks the ordered stores and full expected bytes at all destinations, including the two optional raw/selected halfwords, the intermediate coefficient projections, the other published numeric fields, and the caller's immediately following halfword zero store.

The original code, direct call, calibration pointer slots and addressed locations come from the hash-checked static image. The input record, fields, coefficients, fallback and guard values are private staged photographic calibration fixtures. Replay covers the local correction and its output consumption through the original return. Physical units and live capture reachability remain open.

## Evidence and credit

Both independently unpacked stock images reproduce 3,178 observed and 3,178 zero-hook original caller windows apiece, with complete expected output, source/code preservation and stack guards. The observed profile visits all 169 native owner instruction starts, verifies all ordered non-stack stores and checks saved registers and SP at the original child return. It exercises both interpolation clamps and an open interval, ascending/equal/descending calibration levels, byte modes 0/1/2/255, both signs of intermediate corrections, the selected cap, and each suppression condition. The hook-free profile independently checks the guarded final bytes and caller boundary for each fixture.

Ten directed fixtures also check literal expected fields independently of the general model. For ascending levels 100 and 101, a positive quotient of 101,000 narrows to 0x8a88, which the signed minimum selects. A negative quotient of −33,733 narrows to positive 0x7c3b and the minimum instead selects −100 (0xff9c). Axis 0x9000 verifies unsigned measurement and division of a negative numerator toward zero. Mode words 0x101 and 0x102 select modes one and two. The 0x101 photometric argument preserves a value that the exact word one suppresses. With the same nonzero selection, guard byte zero preserves the caller result and guard 0x80 clears it. These witnesses also check the ordered writes to record +0x240.

At `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `3a295297b1e25db37cad5a5d1b67983db59e9ed8`, the structured exact/native/odd/decimal/digest audit finds one DECOMPILED owner in `linked-v5-decompiled-functions-1.jsonl` line 720, booked by `9cab417dc58f923388e87d62687f8f3c8ff0ec91` in [E7036](7036-avcam-linked-scale-engine-v5-and-s9r-sync.md). The prior stock clipped helper already has separate credit in E1887. The two short getters have no separate exact corrected index rows. The proposed S9R move is D−1/S+1 for the owner alone. [E7036](7036-avcam-linked-scale-engine-v5-and-s9r-sync.md) · [E1887](1887-avcam-gamma-table-interpolation-helpers.md)

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in exposure_publication; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `exposure_publication.py` | `c2b7d6995a38a70436d4683041d823921c9e731e3e9822cdd9bc50b44a1638dc` |

## exposure_publication.py

```python
"""Reproduce the stock exposure-correction publisher through its photographic BL."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE, ENTRY, END = 0x635c6000, 0x63baaf3c, 0x63bab15e
START, BL, STOP = 0x63b62c5c, 0x63b62c64, 0x63b62c6e
GOT = {0x645a676c:0x64425ca8,0x645ac434:0x6416e348,0x645a7588:0x6433c070}
CAL, PUB, GUARD = GOT.values()
LOW, HIGH = 0x64440732,0x6444074c
ANGLE, TARGET, EXPOSURE = 0x64443fba,0x64441296,0x6444129a
STATUS, INPUT1, INPUT2, CHOSEN = 0x6449e75d,0x64441298,0x6449e75c,0x64443fb8
REC, CFG, CTX, ARG1, STACK = 0x10000000,0x10001000,0x10002000,0x10003000,0x10004000
SP = STACK+0x800
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
PRESERVED = (*REG[4:12],arm.UC_ARM_REG_SP)
CODE=((START,STOP),(ENTRY,0x63bab118),(0x63ba9bc8,0x63ba9bd2),
      (0x63baa3cc,0x63baa3d6),(0x63db5302,0x63db533a),(0x635d9da0,0x635da034))
STOCK_DATA=(*GOT,CAL,PUB,GUARD,LOW,HIGH,ANGLE,TARGET,EXPOSURE,STATUS,INPUT1,INPUT2,CHOSEN)

def trunc(n,d):
    assert d>0
    return (abs(n)//d)*(-1 if n<0 else 1)

def s16(n):
    return ((n+32768)&65535)-32768

def model(flags,mode,kind,photometric,gate,disable,table,coeff,fallback,capture):
    mode &= 255
    a,b,p,q=table
    lo,hi=coeff
    angle,target,exp,st,in1,in2=capture
    stores=[(ANGLE,2,angle),(TARGET,2,target),(EXPOSURE,2,exp),
            (STATUS,1,st),(INPUT1,2,in1),(INPUT2,1,in2)]
    blend=first=second=chosen=raw=0
    if flags&3:
        first,second=lo,hi
        val=p if angle<=a else q if angle>=b else p+trunc((angle-a)*(q-p),b-a)
        blend=val&65535
        if mode==1:
            raw=chosen=lo
        elif mode==2:
            raw=chosen=fallback
        elif q<=p:
            raw=chosen=lo
        else:
            raw=trunc(lo*(q-blend)+hi*blend,q-p)
            chosen=min(s16(raw),lo)
        stores.extend(((PUB+0x69c,2,raw),(PUB+0x69e,2,chosen)))
    result=chosen if flags&1 or (flags&2 and kind in (1,0x1a,0x21,0x13)) else 0
    stores.extend(((REC+0x240,2,result),(CHOSEN,2,chosen)))
    if (photometric==1 and flags&4) or gate in (1,2,3):
        result=0
        stores.append((REC+0x240,2,0))
    if (result&65535)==65535:
        result=0
        stores.append((REC+0x240,2,0))
    if disable:
        result=0
        stores.append((REC+0x240,2,0))
    stores.extend(((PUB+0x680,2,first),(PUB+0x694,2,second),(PUB+0x662,2,result),
        (PUB+0x664,2,chosen),(PUB+0x6a0,2,in1),(PUB+0x698,2,blend),
        (PUB+0x690,2,angle),(PUB+0x660,2,exp),(PUB+0x66a,1,in2),(REC+0x242,2,0)))
    return [(addr,n,value&((1<<(8*n))-1)) for addr,n,value in stores]

def replay(image, flags, mode, kind, photometric, gate, disable, case, observe, witness=None):
    point,table,coeff,fallback=case
    capture=(point,0xc3b2,0x791d,0x91,0x83a6,0xa7)
    a,b,p,q=table
    angle,target,exp,st,in1,in2=capture
    expected=model(flags,mode,kind,photometric,gate,disable,table,coeff,fallback,capture)
    if witness is not None:
        assert expected==witness,(expected,witness)
        expected=witness
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    exe={page for lo,hi in CODE for page in range(lo&-4096,(hi+4095)&-4096,4096)}
    output={addr&-4096 for addr,_,_ in expected}
    private={REC,CFG,CTX,ARG1,STACK}
    pages={}
    for page in sorted(exe|private|output|{addr&-4096 for addr in STOCK_DATA}):
        write=page in output or page in (REC,STACK)
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if write else 0)|(u.UC_PROT_EXEC if page in exe else 0))
        pages[page]=bytearray(image[page-BASE:page-BASE+4096].ljust(4096,b"\x00") if page not in private else b"\xa5"*4096)
    def stage(address,fmt,*values):
        pack_into(fmt,pages[address&-4096],address&4095,*values)
    for address,fmt,values in (
            (REC+0x5e,"<H",(angle,)), (REC+0x236,"<H",(target,)), (REC+0x12e,"<H",(exp,)),
            (CFG+0xaf7,"<B",(st,)), (ARG1,"<H",(in1,)), (CTX+0x823,"<B",(in2,)),
            (CTX+0x2b0,"<I",(kind,)), (CTX+0x2d8,"<I",(gate,)),
            (CAL+0x42,"<4H",(a,b,p&65535,q&65535)), (CAL+0x9f,"<B",(flags,)),
            (LOW,"<h",(coeff[0],)), (HIGH,"<h",(coeff[1],)), (CHOSEN,"<H",(fallback,)),
            (GUARD+0xf5,"<B",(disable,)), (SP+0x2c,"<I",(ARG1,))):
        stage(address,fmt,*values)
    for page,raw in pages.items():
        vm.mem_write(page,bytes(raw))
    vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,{0:mode,2:CFG,3:photometric,4:REC,6:CTX}.get(i,0x26010000+i))
    visited,writes,states=[],[],[]
    def trace(c,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if ENTRY<=pc<0x63bab118:
            visited.append(pc)
        if pc==ENTRY:
            assert tuple(c.reg_read(r) for r in REG[:4])==(CTX,ARG1,CFG,photometric)
            assert c.mem_read(SP,8)==pack("<II",mode,REC)
            states.append(tuple(c.reg_read(r) for r in PRESERVED))
        if pc==BL+4:
            assert states.pop()==tuple(c.reg_read(r) for r in PRESERVED)
    def write(c,access,addr,size,value,_):
        if SP-0x100<=addr<addr+size<=SP or addr in (SP,SP+4):
            return
        writes.append((addr,size,value&((1<<(8*size))-1)))
    if observe:
        vm.hook_add(u.UC_HOOK_CODE,trace)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    vm.emu_start(START|1,STOP,count=600)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    if observe:
        assert not states and writes==expected,(flags,mode,kind,photometric,gate,disable,case,writes,expected)
    for address,n,value in expected:
        stage(address,{1:"<B",2:"<H"}[n],value)
    stage(SP,"<II",mode,REC)
    for page,raw in pages.items():
        got=vm.mem_read(page,4096)
        if page==STACK:
            assert got[:0x700]==raw[:0x700] and got[0x800:]==raw[0x800:]
        else:
            assert got==raw,(hex(page),flags,mode,kind,photometric,gate,disable,case,
                             [(hex(page+i),a,b) for i,(a,b) in enumerate(zip(got,raw)) if a!=b][:16])
    return set(visited),expected

def directed_fixtures():
    # Literal halfwords and ordered caller stores were calculated separately from model().
    cases=(
        # A positive 101000 narrows to 0x8a88, which wins the signed minimum.
        ("positive-wrap",1,0,0,0,0,(100,(100,200,100,101),(1000,1000),0x9abc),
         100,0x8a88,0x8a88,()),
        # A negative -33733 narrows to 0x7c3b, leaving signed L (-100) selected.
        ("negative-wrap",1,0,0,0,0,(150,(100,200,100,103),(-100,-1000),0x9abc),
         101,0x7c3b,0xff9c,()),
        # The unsigned axis is above 0x8000, and a negative quotient truncates toward zero.
        ("wide-axis-negative-truncation",1,0,0,0,0,
         (0x9000,(0x8000,0xa000,100,103),(300,-13),0x9abc),
         101,0xff13,0xff13,()),
        ("mode-one-low-byte",1,0x101,0,0,0,(100,(100,200,100,101),(1000,1000),0x9abc),
         100,1000,1000,()),
        ("mode-two-low-byte",1,0x102,0,0,0,(100,(100,200,100,101),(1000,1000),0x9abc),
         100,0x9abc,0x9abc,()),
        ("guard-zero",1,2,0,0,0,(100,(100,200,100,101),(1000,1000),0x9abc),
         100,0x9abc,0x9abc,()),
        ("guard-high-bit",1,2,0,0,0x80,(100,(100,200,100,101),(1000,1000),0x9abc),
         100,0x9abc,0x9abc,(0,)),
        ("photometric-full-word",5,2,0x101,0,0,(100,(100,200,100,101),(1000,1000),0x9abc),
         100,0x9abc,0x9abc,()),
        ("photometric-exact-one",5,2,1,2,0,(100,(100,200,100,101),(1000,1000),0x9abc),
         100,0x9abc,0x9abc,(0,)),
        ("gate-full-word",1,2,0,0x10001,0,(100,(100,200,100,101),(1000,1000),0x9abc),
         100,0x9abc,0x9abc,()),
    )
    for label,flags,mode,photometric,gate,guard,case,blend,raw,selected,clears in cases:
        axis,_,(low,high),_=case
        witness=[
            (ANGLE,2,axis),(TARGET,2,0xc3b2),(EXPOSURE,2,0x791d),(STATUS,1,0x91),
            (INPUT1,2,0x83a6),(INPUT2,1,0xa7),
            (PUB+0x69c,2,raw),(PUB+0x69e,2,selected),
            (REC+0x240,2,selected),(CHOSEN,2,selected),
            *((REC+0x240,2,value) for value in clears),
            (PUB+0x680,2,low&65535),(PUB+0x694,2,high&65535),
            (PUB+0x662,2,clears[-1] if clears else selected),(PUB+0x664,2,selected),
            (PUB+0x6a0,2,0x83a6),(PUB+0x698,2,blend),(PUB+0x690,2,axis),
            (PUB+0x660,2,0x791d),(PUB+0x66a,1,0xa7),(REC+0x242,2,0),
        ]
        yield label,(flags,mode,1,photometric,gate,guard,case),witness

def main():
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    for slot,address in GOT.items():
        assert image[slot-BASE:slot-BASE+4]==pack("<I",address)
    identity=verify_index(sys.argv[2])
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    instruction,=decoder.disasm(image[BL-BASE:BL-BASE+4],BL)
    assert (instruction.mnemonic,instruction.op_str)==("bl",f"#{ENTRY:#x}")
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchone()==(546,"code","prologue")
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()==[(BL,0x63b6236c,"bl")]
    curve_cases=tuple((angle,(100,200,0,100),(lo,hi),333)
        for angle,lo,hi in ((99,800,400),(100,400,800),(101,1000,201),
                            (150,300,800),(199,800,400),(200,300,1100),(201,1100,300)))
    curve_cases+=((150,(100,200,12,12),(300,800),65535),
                  (150,(100,200,20,10),(220,330),333),
                  (150,(100,200,0,100),(-1,310),333),
                  (150,(100,200,0,100),(300,-900),333))
    control=tuple(product((0,1,2,3,4,5,6,7),(0,1,2,255)))
    modes=((0,0,0,0),(1,1,0,0),(0x1a,0,1,0),(0x21,0,2,0),
           (0x13,0,3,0),(0x10001,0,0,0),(0x10001,1,4,1),(1,0,4,0),(1,1,0,1))
    fixtures=((f,m,*rest,case) for (f,m),rest,case in product(control,modes,curve_cases))
    seen,digest,count=set(),sha256(),0
    for args in fixtures:
        visited,expected=replay(image,*args,True)
        _,same=replay(image,*args,False)
        assert expected==same
        seen |= visited
        digest.update((json.dumps([args,expected],separators=(",",":"))+"\n").encode())
        count+=1
    directed={}
    for label,args,witness in directed_fixtures():
        visited,_=replay(image,*args,True,witness)
        replay(image,*args,False,witness)
        seen |= visited
        digest.update((json.dumps([args,witness],separators=(",",":"))+"\n").encode())
        directed[label]={
            f"{addr:#x}":[value for dest,_,value in witness if dest==addr]
            for addr in (REC+0x240,PUB+0x69c,PUB+0x69e,PUB+0x662,PUB+0x664,PUB+0x698)
        }
        count+=1
    ordinary={i.address for i in decoder.disasm(image[ENTRY-BASE:0x63bab118-BASE],ENTRY)}
    assert seen==ordinary, [hex(x) for x in sorted(ordinary-seen)]
    print(json.dumps({"image_sha256":IMAGE_SHA256,"logical_index_sha256":identity,
        "row":{"va":hex(ENTRY),"entry":hex(ENTRY),"index_size":END-ENTRY,
        "row_sha256":sha256(image[ENTRY-BASE:END-BASE]).hexdigest(),
        "body_sha256":sha256(image[ENTRY-BASE:0x63bab118-BASE]).hexdigest()},
        "fixtures_per_profile":count,"native_instruction_starts":len(seen),"directed_fixtures":directed,
        "ordered_oracle_sha256":digest.hexdigest()},sort_keys=True,indent=2))

if __name__=="__main__":
    main()
```
