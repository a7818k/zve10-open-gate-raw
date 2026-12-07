# E2560 — Chroma noise-reduction calibration through both banks and the original return

The stock owner at fixed and native entry `0x6397aef8` completes both coefficient-bank routes, restores its original frame and returns through the enclosing BL at `0x6397bc16` to `0x6397bc1a`. [E2557](2557-avcam-chroma-noise-reduction-coefficient-producers.md) had stopped immediately after the first signed-word publication in each bank. This packet verifies the downstream table readers, local gates, ordered byte/halfword/word publication and ordinary return for mode words 1 through 5.

The original caller `0x6397bb40` initializes its staged request with `0x63979ed4` before the numerical path. It prepares the two destination offsets from its original stack frame, with the second starting 0x44 bytes after the first. The replay enters at the native argument moves at `0x6397bc0a`, stages the corresponding disjoint destinations at their original relative offsets, initializes the request and follows the original BL. Upstream request production and the caller's subsequent work are outside the replay.

## Both ordinary banks

The original TBH dispatch admits five cases. Request word +0x44 equal to 1 or 2 selects the packaged pointer `0x645a6b04 → 0x64338b70` and the four-knot axis at bank +0xaf0. Cases 3 through 5 select `0x645a8eb8 → 0x64336658`, four-knot axis at +0xd10, and eleven-knot axis at `0x64332340+0x3a` through stock pointer `0x645aa864`. Both brackets use request unsigned halfword +0x56. The prepared band selectors 0, 1 and 3 use the byte at +0x54 for cases 1/2 and the word at +0x5c for cases 3–5.

- **Cases 1/2.** After the first signed word, the original publishes an additional byte, duplicated halfwords and two groups of computed halfwords. It compares the lookup query strictly against each of two selected zero knots, writing one byte per comparison. Calibration byte +0xf81 selects the inserted-zero curve from [E2345](2345-avcam-yc-cnr-zero-knot-calibration-curve.md), ordinary signed-halfword interpolation, or zero. The inserted-zero result is a magnitude. The ordinary signed-halfword route preserves its sign when stored. The final direct tail copies packed bytes and literals, including 255 and zeros at their measured widths.
- **Cases 3–5.** The original four-knot reader publishes additional byte/halfword coefficients after the first signed word. The eleven-knot reader publishes an unsigned factor word and dependent byte and halfword lanes. Two groups read their own four-knot coefficients and bucket-selected bytes. The local bucket direction comes from the first two knot values. A strictly ascending first pair selects the first knot greater than the query, capped at three. Otherwise the bucket chooses the first knot at most the query and uses index zero when none qualifies. The final request halfword comparison +0x58 versus +0x5a selects a byte at first destination +0x22. The remaining tail publishes its fixed bank fields and zeros.
- **Both banks.** The ratio gate selects the scaled bounded ratio, the directly interpolated coefficient or zero. With ratio gate zero, the helper returns zero if `P ≥ Q` or `R ≥ T`; otherwise it computes `min(2047,(4*(T-R)+(Q-P)//2)//(Q-P))`. The float-scale gate either clears the outgoing word and halfword, or calls the original shared square-root helper with request halfwords +4/+6, the previously published factor word and halfword, and the two real destination pointers. The helper uses the shared small-bank calibration gain byte at +0x10bd even when the owner takes cases 1/2. The independent [E2558](2558-avcam-chroma-noise-reduction-coefficient-production-to-native-return.md) binary32/binary64 model verifies both capped and uncapped output lanes. The last native store of the owner copies a bank-specific byte into second destination +0x3c before the original epilogue.

The complete ordinary scope uses readable disjoint caller records, unsigned lookup axes monotonic in either direction, valid typed tables, staged bands 0, 1 and 3, and finite square-root inputs. Equal axes and endpoint/equality fixtures are included. Unsupported mode values reach the distinct diagnostic path starting at `0x6397b7a8`; the native out-of-range logging path is outside the ordinary numerical scope.

## Fixed-row status

The corrected index gives `0x6397aef8` an exact 2,260-byte code row. The verifier authenticates the original caller and indexed span. The historical ledger audit found no previous automatic grade for the exact entry or its Thumb alias. Upstream `3f861ca7dd9e269a45c7a616f0c1197beb9af318` leaves the row UNMAPPED. Integration pin `a9f0909a8a9556898a0c55148f256aa432d49d99` books the row at DECOMPILED in the E2557 three-row movement. [E2341](2341-avcam-yc-cnr-square-root-coefficient-scaling.md), E2345 and [E2555](2555-avcam-yc-signed-word-calibration-interpolation-and-publication.md) reference the owner as a caller while granting credit to other keys. The evidence supports SPEC_READY on the defined ordinary numerical domain. That is one DECOMPILED → SPEC_READY movement at the integration pin, or one UNMAPPED → SPEC_READY movement if applied directly on the upstream pin without first applying E2557. The caller, helpers and tags receive zero new credit.

## Observations

Each extraction executes 3,402 original caller returns with tracing and 3,402 matching controls from a fresh emulator with no callbacks. The traces cover all 719 ordinary owner instruction starts, both outcomes of 18 explicit conditional branches, the ordinary outcome of the out-of-range diagnostic gate, and 261,954 ordered destination stores. Gate-zero ratio fixtures return 324 zeros, 162 interior values and 648 capped values. Each float output lane reaches its cap in 243 of the 1,701 original scale calls. Both profiles check destination canaries, untouched private request and calibration memory, the original caller continuation and restored SP, r4–r11 and d8/d9. No camera access or external operation occurred. An initial harness run rejected duplicate page mapping in the fixture, and a later comparison corrected the first oracle's signed-halfword route. The final replay uses no replacement subroutines, firmware patches or synthesized successes.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in cnr_two_banks; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `cnr_two_banks.py` | `7b06b5617a8c1fdbed5e488d3c05ada3608c54defcbfd534c13baab28bdba781` |

## cnr_two_banks.py

```python
"""Verify the third stock YC CNR owner over supported photographic modes."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3, sys
from struct import pack,pack_into,unpack_from

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256,verify_index
from cnr_bank_model import bracket,predict,scale,HELPERS

BASE=0x635c6000
A=0x64336658
B=0x64338b70
K=0x64332340
OWNER=0x6397aef8
START,STOP=0x6397bc0a,0x6397bc1a
STACK,DEST,REQ=0x21100000,0x21103000,0x21105000
SP,SIDE,OUT,INPUT=STACK+2048,DEST+0x100,DEST+0x144,REQ+0x100
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MARKER=bytes([0xd2])*4096
EXTRA=((0x639497a4,0x63949842),(0x63d43ffc,0x63d4412c))
CODE=((START,STOP),(OWNER,0x6397af28),(0x6397af32,0x6397b7a8),(0x6397b7b2,0x6397b7b8))+HELPERS+EXTRA
W=(None,0x639488e8,0x63948988,None,0x63976044)
SIGNED=0x6397724c

def plain(value,width,signed=False):
    return int.from_bytes(value[:width],"little",signed=signed)

def s16(value):
    return (value+32768)%65536-32768

def zero_curve(axis,row,zero,key):
    pairs=list(zip(axis,row,strict=True))
    asc=axis[0]<axis[1]
    index=next((i for i,k in enumerate(axis) if (k>zero if asc else k<zero)),None)
    if index is None:
        pairs.append(pairs[-1])
    else:
        pairs.insert(index,(zero,0))
    knots,values=zip(*pairs,strict=True)
    return abs(s16(predict(values,bracket(knots,key),2)))

def model(cal,axis,knots,key,band,large,corner,x,y,gain):
    d4,d11=bracket(axis,key),bracket(knots,key)
    events,typed=[],[]
    def write(dest,off,width,val):
        events.append((dest+off,width,val%(1<<(8*width))))
    def read(off,width,signed=False):
        return plain(cal[off:],width,signed)
    def row(off,width,n,signed=False):
        return [read(off+i*width,width,signed) for i in range(n)]
    def interp(off,width,dest,locs,eleven=False,signed=False):
        where=SIGNED if signed else W[width]
        typed.append((where,(B if large else A)+off,0x24 if eleven else 0x10))
        result=predict(row(off,width,11 if eleven else 4,signed),d11 if eleven else d4,width)
        for loc in locs:
            write(dest,loc,width,result)
        return result
    def copy(dest,mapping):
        for loc,offset,width in mapping:
            write(dest,loc,width,read(offset,width))
    if large:
        for i,off in enumerate((0x1ef0,0x1f10,0x1f30)):
            interp(off+4*band,1,SIDE,[3+i])
        f=interp(0x1f50+16*band,4,SIDE,[0x10])
        for off,locs in zip((0x1fa0,0x1fd0,0x2000,0x2028,0x2050,0x2078),([0x16],[0x18],[0x1a,0x1e],[0x1c,0x20],[0x36],[0x38]),strict=True):
            result=interp(off+8*band,2,SIDE,locs)
            if off==0x1fa0: h=result
        interp(0x20a0+16*band,4,OUT,[0],signed=True)
        for off,w,locs in ((0x20f0,1,[6]),(0x2110,2,[8]),(0x2140,2,[0xa]),(0x2170,2,[0xe,0x10]),(0x21a0,2,[0x1e])):
            interp(off+w*4*band,w,OUT,locs)
        for i in range(2):
            interp(0x21d0+8*(band+10*i),2,OUT,[0x26+4*i])
            interp(0x21f8+8*(band+10*i),2,OUT,[0x28+4*i])
            interp(0x2310+8*(band+5*i),2,OUT,[0x36+2*i])
            zero=read(0xad2+2*i,2)
            write(OUT,0x3a+i,1,key>zero)
            for lane in range(2):
                off=0x2270+8*(band+10*i+5*lane)
                values=row(off,2,4,True)
                gate=read(0xf81,1)
                if gate==0:
                    val=zero_curve(axis,values,zero,key)
                elif gate==1:
                    val=s16(predict(values,d4,2))
                else:
                    val=0
                write(OUT,0x2e+4*i+2*lane,2,val)
        ratio_base=(0x2de0,0x2e08,0x2e30,0x2e58)
        ratio_gate,scale_gate=0x16bc,0x16ba
    else:
        for off,loc in zip((0xef6,0xefa,0xefe,0xf02,0xf06,0xf0a),(0,2,3,4,5,0x34),strict=True):
            interp(off,1,SIDE,[loc])
        interp(0xf10,4,OUT,[0],signed=True)
        for off,w,loc in ((0xf20,1,6),(0xf24,2,8),(0xf2c,2,0xa)):
            interp(off,w,OUT,[loc])
        f=interp(0xf34,4,SIDE,[0x10],True)
        h=interp(0xf6a,2,SIDE,[0x16],True)
        for off,w,dest,loc in ((0xa20+22*band,2,SIDE,[0x1a,0x1e]),(0xa78+22*band,2,SIDE,[0x1c,0x20]),
                               (0xf80,2,SIDE,[0x28]),(0xf96+11*band,1,SIDE,[0x33]),(0xfc2+22*band,2,OUT,[0xe,0x10]),
                               (0x101a,1,OUT,[0x13]),(0x1025,1,OUT,[0x14]),(0x1030,2,OUT,[0x1e]),(0x1046,2,OUT,[0x22])):
            interp(off,w,dest,loc,True)
        idx=next((i for i,v in enumerate(axis) if v>key),3) if axis[0]<axis[1] else next((i for i,v in enumerate(axis) if v<=key),0)
        for i in range(2):
            for src,dst in ((0x105c,0x26),(0x1064,0x28),(0x107c,0x2e),(0x1084,0x30)):
                interp(src+16*i,2,OUT,[dst+4*i])
            interp(0x109c+8*i,2,OUT,[0x36+2*i])
            write(OUT,0x3a+i,1,read(0x10ac+4*i+idx,1))
        ratio_base=(0x10c0,0x10c8,0x10d0,0x10d8)
        ratio_gate,scale_gate=0x10be,0x10bc
    a,b,c=(interp(off+(8*band if large else 0),2,SIDE,[p]) for off,p in zip(ratio_base,(6,8,0xa)))
    gate=read(ratio_gate,1)
    if gate in (0,1):
        d=interp(ratio_base[-1]+(8*band if large else 0),2,SIDE,[])
        coeff=d if gate==1 else (min(2047,(4*(d-c)+(b-a)//2)//(b-a)) if a<b and c<d else 0)
    else:
        coeff=0
    write(SIDE,0xc,2,coeff)
    sv=(0,0) if read(scale_gate,1) else scale(gain,x,y,f,h)
    write(OUT,0x18,4,sv[0])
    write(OUT,0x1c,2,sv[1])
    if large:
        copy(SIDE,((loc,0xf73+i,1) for i,loc in enumerate(range(0x3d,0x42)) if loc!=0x41))
        write(SIDE,0x28,2,255)
        copy(SIDE,((0x41,0xf77,1),))
        for off,width in ((0x2a,2),(0x2e,1),(0x2c,2),(0x2f,1),(0x22,1),(0x24,2),(0x26,1)):
            write(SIDE,off,width,0)
        for off,w,val in ((0x20,2,0),(0x22,2,255),(0x25,1,0)):
            write(OUT,off,w,val)
        copy(SIDE,((0,0xa78,1),(1,0xa79,1),(2,0xa7a,1),(0x14,0x2360+band,1),(0x15,0x2370+band,1),
                   (0x30,0xa7b,1),(0x31,0xa7c,1),(0x32,0xa7d,1),(0x33,0x2380+band,1),(0x34,0xa7e,1),(0x35,0xa7f,1),
                   (0x3a,0xa80,1),(0x3b,0xa81,1),(0x3c,0xa82,1)))
        copy(OUT,((4,0x2390+band,1),(5,0xa83,1),(0xc,0xa84,1),(0x12,0xa85,1),(0x13,0xa86,1),(0x14,0xa87,1),
                  (0x15,0x23a0+band,1),(0x16,0x23b0+band,1),(0x24,0xa88,1),(0x3c,0x185b,1)))
    else:
        write(SIDE,0x22,1,read(0xcba,1) if corner else 0)
        copy(SIDE,((0x36,0x10e0,2),(0x38,0x10e2,2),*((0x3d+i,0x10e4+i,1) for i in range(5))))
        for off,w in ((0x2e,1),(0x2f,1),(0x2a,2),(0x2c,2)):
            write(SIDE,off,w,0)
        copy(SIDE,((1,0xcb4,1),(0x14,0xcb6,1),(0x15,0xcb7,1),(0x18,0xcb8,2),(0x24,0xcbc,2),(0x26,0xcbb,1),
                   (0x30,0xcbe,1),(0x31,0xcbf,1),(0x32,0xcc0,1),(0x35,0xcc1,1),(0x3a,0xcc2,1),(0x3b,0xcc3,1),(0x3c,0xcc4,1)))
        copy(OUT,((4,0xcc5,1),(5,0xcc6,1),(0xc,0xcc7,1),(0x12,0xcc8,1),(0x15,0xcc9,1),(0x16,0xcca,1),
                  (0x20,0xccc,2),(0x24,0xcce,1),(0x25,0xccf,1),(0x3c,0x143b,1)))
    return events,typed,coeff,sv

def run(image,traced):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={pc&~4095 for lo,hi in CODE for pc in range(lo,hi,2)}
    for page in pages|{0x645a6000,0x645a8000,0x645aa000}:
        vm.mem_map(page,4096,5 if page in pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,prot in ((STACK,3),(DEST,3),(REQ,1),(K&~4095,1)):
        vm.mem_map(page,4096,prot)
    calpages={page for bank in (A,B) for page in range(bank&~4095,(bank+0x3100+4095)&~4095,4096)}
    for page in calpages:
        vm.mem_map(page,4096,1)
    events,calls,visited=[],[],set()
    owner_edges=set()
    previous=None
    if traced:
        def code(cpu,pc,width,_):
            nonlocal previous
            if not any(lo<=pc<pc+width<=hi for lo,hi in CODE):
                raise RuntimeError(f"Outside the ordinary scope at {pc:#x}")
            if OWNER<=pc<0x6397b7b8:
                visited.add(pc)
                if previous is not None:
                    owner_edges.add((previous,pc))
                previous=pc
            if pc in (W[1],W[2],W[4],SIGNED) and OWNER<cpu.reg_read(arm.UC_ARM_REG_LR)<0x6397b7a8:
                r0,r1=(cpu.reg_read(r) for r in REG[:2])
                calls.append((pc,r1,r0-(SP-96)))
        def write(cpu,kind,addr,size,val,_):
            if DEST<=addr<addr+size<=DEST+4096:
                events.append((addr,size,val%(1<<(8*size))))
            elif not SP-512<=addr<addr+size<=SP+0x28:
                raise RuntimeError(f"Unexpected write {addr:#x}")
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    counts=Counter()
    digest=sha256()
    for mode,band,order,gate,switch,curve in product(range(1,6),(0,1,3),range(3),range(3),(0,1),range(3)):
        large=mode<=2
        if not large and curve:
            continue
        axis=((4,45,190,420),(420,190,45,4),(20,20,20,20))[order]
        knots=tuple(25*i for i in range(11))
        if order==1:
            knots=knots[::-1]
        for key in (0,20,45,80,190,300,65535):
            bank=B if large else A
            cal=bytearray((17*i+11*band+3*mode)%256 for i in range(0x3100))
            pack_into("<4H",cal,0xaf0 if large else 0xd10,*axis)
            cal[0x16bc if large else 0x10be]=gate
            cal[0x16ba if large else 0x10bc]=switch
            gain=(7+mode)%9
            if large:
                cal[0xf81]=curve
                pack_into("<2H",cal,0xad2,45,190)
                vm.mem_write(A+0x10bd,bytes((gain,)))
            else:
                cal[0x10bd]=gain
            profiles=((32,33,100,900),(32,64,100,130),(32,32,100,900),(32,64,900,100))
            ratio_rows=(0x2de0,0x2e08,0x2e30,0x2e58) if large else (0x10c0,0x10c8,0x10d0,0x10d8)
            for off,value in zip(ratio_rows,profiles[key%4],strict=True):
                pack_into("<4H",cal,off+(8*band if large else 0),*(value,)*4)
            factor=(2048,0x200000,8192)[key%3]
            half=(288,65535,512)[key%3]
            if large:
                pack_into("<4I",cal,0x1f50+16*band,*(factor,)*4)
                pack_into("<4H",cal,0x1fa0+8*band,*(half,)*4)
            else:
                pack_into("<11I",cal,0xf34,*(factor,)*11)
                pack_into("<11H",cal,0xf6a,*(half,)*11)
            vm.mem_write(bank,bytes(cal))
            vm.mem_write(K+0x3a,pack("<11H",*knots))
            x,y=1000+key%1400,3000+(key*7)%4000
            corner=key%3-1
            request=bytearray(4096)
            pack_into("<2H",request,0x104,x,y)
            pack_into("<I",request,0x144,mode)
            pack_into("<B",request,0x154,band)
            pack_into("<3H",request,0x156,key,100+corner,100)
            pack_into("<I",request,0x15c,band)
            vm.mem_write(REQ,bytes(request))
            vm.mem_write(DEST,MARKER)
            vm.mem_write(STACK,MARKER)
            regs=[0x71861400+i for i in range(13)]
            regs[3],regs[4]=OUT,INPUT
            for reg,val in zip(REG,regs,strict=True):
                vm.reg_write(reg,val)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,SIDE)
            vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
            vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
            vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
            fp_saved=(0x123456789abc0001,0x123456789abc0002)
            for reg,value in zip((arm.UC_ARM_REG_D8,arm.UC_ARM_REG_D9),fp_saved,strict=True):
                vm.reg_write(reg,value)
            events.clear(); calls.clear(); previous=None
            expected,typed,ratio,caps=model(cal,axis,knots,key,band,large,corner>0,x,y,gain)
            vm.emu_start(START|1,STOP,count=16000)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert [vm.reg_read(r) for r in REG[4:12]]==regs[4:12]
            assert tuple(vm.reg_read(r) for r in (arm.UC_ARM_REG_D8,arm.UC_ARM_REG_D9))==fp_saved
            output=bytearray(MARKER)
            for addr,w,value in expected:
                output[addr-DEST:addr-DEST+w]=value.to_bytes(w,"little")
            actual=bytes(vm.mem_read(DEST,4096))
            case=(mode,band,order,gate,switch,curve,key)
            if actual!=output:
                mismatch=[(hex(i),a,b) for i,(a,b) in enumerate(zip(actual,output)) if a!=b]
                raise RuntimeError(f"{case}: output mismatch {mismatch}")
            assert vm.mem_read(REQ,4096)==request and vm.mem_read(bank,len(cal))==cal
            assert vm.mem_read(SP+0x20,8)==pack("<II",SIDE,OUT)
            if traced:
                if events!=expected:
                    diff=next(((i,a,b) for i,(a,b) in enumerate(zip(events,expected)) if a!=b),(len(events),len(expected)))
                    raise RuntimeError(f"{case}: ordered store mismatch {diff}")
                assert calls==typed,(case,calls,typed)
            digest.update(actual[0x100:0x184])
            counts[f"mode_{mode}"]+=1
            counts[f"ratio_gate_{gate}"]+=1
            counts["scale_calls"]+=not switch
            if gate==0:
                counts["ratio_zero" if ratio==0 else "ratio_capped" if ratio==2047 else "ratio_interior"]+=1
            if not switch:
                counts["scale_word_cap"]+=caps[0]==131071
                counts["scale_half_cap"]+=caps[1]==4095
            counts[f"relation_{corner}"]+=1
            counts["stores"]+=len(expected)
    return {"sha256":digest.hexdigest(),"counts":counts},sorted(visited),owner_edges

def main():
    image=Path(sys.argv[1]).read_bytes()
    assert sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(sys.argv[2])
    db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
    assert db.execute("select size,region from function where va=?",(OWNER,)).fetchall()==[(2260,"code")]
    assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=0x6397bc16").fetchall()==[(0x6397bb40,OWNER,"bl")]
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    expected={i.address for lo,hi in CODE[1:4] for i in md.disasm(image[lo-BASE:hi-BASE],lo)}
    result,vis,edges=run(image,True)
    control,_,_=run(image,False)
    assert result==control
    branches={}
    md.detail=True
    for lo,hi in CODE[1:4]:
        for ins in md.disasm(image[lo-BASE:hi-BASE],lo):
            if ins.mnemonic.startswith("b") and ins.mnemonic not in {"b","b.w","bl","blx","bx","bic","bic.w","bics","bfc","bfi"} or ins.mnemonic in {"cbz","cbnz"}:
                if ins.operands and ins.operands[-1].type==2:
                    target=ins.operands[-1].imm
                    nxt=ins.address+ins.size
                    branches[hex(ins.address)]=[int((ins.address,dest) in edges) for dest in (target,nxt)]
    assert expected==set(vis)
    assert len(branches)==19 and {ip:cases for ip,cases in branches.items() if cases!=[1,1]}=={"0x6397af20":[0,1]}
    for key in ("ratio_zero","ratio_interior","ratio_capped","scale_word_cap","scale_half_cap"):
        assert result["counts"][key]>0
    assert max(result["counts"][key] for key in ("scale_word_cap","scale_half_cap"))<result["counts"]["scale_calls"]
    print(json.dumps({"branch_taken_and_fallthrough":branches,"image":IMAGE_SHA256,"logical_index":logical,"traced":result,"hook_free":control,
                      "owner_starts":len(vis),"ordinary_decoded_starts":len(expected),"ordinary_unvisited":[hex(v) for v in sorted(expected-set(vis))]},indent=2))
if __name__=="__main__":
    main()
```

## cnr_bank_model.py

```python
"""Bracket, typed interpolation, scale and stock helper bounds from E2558."""
from bisect import bisect_left, bisect_right
from math import sqrt
from struct import pack, unpack

INIT,BRACKET,U8,U16,U32,S32=0x63d40d10,0x63d40d20,0x639488e8,0x63948988,0x63976044,0x6397724c
RATIO,SQRT=0x63d43f3a,0x6397c444
HELPERS=((INIT,0x63d40daa),(U8,0x639488fa),(0x639488fc,0x6394896e),
 (0x6394897a,0x63948980),(U16,0x6394899a),(0x6394899c,0x63948a12),(0x63948a1e,0x63948a24),
 (U32,0x63976058),(0x6397605a,0x639760fa),(0x63976106,0x63976110),
 (S32,0x63977260),(0x63977262,0x63977302),(0x6397730e,0x63977318),
 (0x635d9b28,0x635da034),(0x63ac40c8,0x63ac40cc),(0x63ac40e8,0x63ac40fe),
 (0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510),(RATIO,0x63d43f68),
 (SQRT,0x6397c4c2),(0x6397c4ce,0x6397c510),(0x6397c51c,0x6397c572))


def bracket(axis,key):
    ascending=axis[0]<=axis[-1]
    index=bisect_right(axis,key) if ascending else bisect_left([-k for k in axis],-key)
    if index in (0,len(axis)):
        return 0,index,1,1
    lo,hi=sorted(axis[index-1:index+1])
    return (1 if ascending else 2),index,key-lo,hi-lo


def predict(values,selection,width):
    mode,index,distance,span=selection
    if mode==0:
        value=values[-1 if index else 0]
    else:
        a,b=values[index-1:index+1]
        if mode==2:
            a,b=b,a
        delta=b-a
        numerator=delta*distance+(span//2 if delta>=0 else -(span//2))
        if width<4:
            numerator=(numerator+2**31)%2**32-2**31
        value=a+((-1 if numerator<0 else 1)*(abs(numerator)//span))
    return value%2**(8*width)


def f32(n):
    return unpack('<f',pack('<f',n))[0]


def scale(g,x,y,a,b):
    radicand_0=f32(f32(f32(112896+f32(8*g*x))+f32(9*y))/(786432+8192*g))
    radicand_1=f32(f32(f32(0.107666)+f32(f32(x*x)*2**-20))
                  + f32(f32(y*y)*f32(3.352760913344355e-08)))
    return min(131071,int(f32(sqrt(radicand_0)*f32(a)))),min(4095,int(f32(sqrt(radicand_1)*f32(b))))
```
