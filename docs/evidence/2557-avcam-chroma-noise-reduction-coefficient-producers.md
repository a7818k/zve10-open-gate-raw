# E2557 — Chroma noise-reduction coefficient production in three stock callers

Three stock YC owners enter through original outer BL instructions, initialize a native four-knot descriptor, select a bracket and publish calibration coefficients. Four bounded windows finish immediately after an original signed 32-bit store. Their enclosing owner frames remain live at the stop. This packet establishes the measured numerical paths and supports partial DECOMPILED credit for three distinct rows.

| Owner key | Indexed bytes | Outer BL | Original bracket / signed reader BL | Signed store | Owner starts in window | Completed windows |
| --- | ---: | --- | --- | --- | ---: | ---: |
| `0x63977320` | 1,072 | `0x63977c08` | `0x63977354` / `0x639773b4` | `0x639773bc` | 54 | 192 |
| `0x63977750` | 1,308 | `0x63977fc2` | `0x6397779e` / `0x63977892` | `0x63977896` | 101 | 1,152 |
| `0x6397aef8` | 2,260 | `0x6397bc16` | `0x6397af4c` / `0x6397b040` | `0x6397b044` | 104 | 1,152 |
| `0x6397aef8` | 2,260 | `0x6397bc16` | `0x6397b3be` / `0x6397b41e` | `0x6397b426` | 59 | 576 |

The corrected index gives each owner its own exact-code prologue row. [E1988](1988-avcam-chroma-gain-and-capture-interpolation.md) identifies `0x63977750` as YC CalcCnr using its original format reference. [E2341](2341-avcam-yc-cnr-square-root-coefficient-scaling.md) links all three owners to their photographic CNR scaling calls. [E2345](2345-avcam-yc-cnr-zero-knot-calibration-curve.md) identifies the later calibration route in `0x63977750` and `0x6397aef8`. The current evidence measures coefficient publication before those later calls.

## Bracket and table selection

Each window begins in the stock caller, passes three staged record pointers, executes the measured owner's native prologue and follows the original initialization and bracket path. The original code reads the unsigned key from request +0x5e in `0x63977320` and `0x63977750`, or +0x56 in `0x6397aef8`. It initializes the descriptor count to four. A binary-search oracle predicts the complete descriptor. On a nondecreasing axis, equal keys advance past all ties. On a nonincreasing axis with distinct endpoints, equality stops at the first tie. An all-equal axis chooses the last ordinate for equality. The fixture corpus includes both orders, both repeated-knot orderings, all-equal axes and endpoint selections.

| Owner path | Packaged bank slot → address | Axis row | Signed-word row |
| --- | --- | ---: | ---: |
| `0x63977320` measured path | `0x645a8eb8 → 0x64336658` | +0xd10 | +0xf10 |
| `0x63977750` cases 1 and 2 | `0x645a6b04 → 0x64338b70` | +0xaf0 | +0x20a0 plus 16 times the byte selector at request +0x5c |
| `0x6397aef8` cases 1 and 2 | `0x645a6b04 → 0x64338b70` | +0xaf0 | +0x20a0 plus 16 times the byte selector at request +0x54 |
| `0x6397aef8` cases 3, 4 and 5 | `0x645a8eb8 → 0x64336658` | +0xd10 | +0xf10 |

The +0xd10 paths each publish six bytes from distinct tables starting at bank +0xef6, +0xefa, +0xefe, +0xf02, +0xf06 and +0xf0a before publishing the signed word. The +0xaf0 paths each publish three byte lanes, an unsigned word, six halfword interpolation calls whose results reach eight stores, and the signed word. They use selector fixtures 0, 1 and 3. The verifier records each table base, each call's type and descriptor address, and every destination store. The halfword outputs use the narrow wrapped multiply-add of [E2514](2514-avcam-yc-byte-and-halfword-calibration-interpolators.md), including in the full-range staged fixtures. The 32-bit outputs use the extended signed product of [E2552](2552-avcam-yc-signed-curves-and-wide-calibration-interpolation.md) and [E2555](2555-avcam-yc-signed-word-calibration-interpolation-and-publication.md). The oracle chooses the endpoint or interpolates with a half-span bias determined by slope sign and truncation toward zero. It checks all four ordinate types and the complete published bytes.

Each extraction gives 3,072 completed observed windows and 3,072 matching hook-free windows. The observations check the original outer LR, original bracket and signed-reader calls, complete typed call sequences, all local instruction starts in the measured spans, and 38,784 ordered stores. This includes 3,456 outer stack argument stores in the `0x6397aef8` windows. Both profiles check the output canaries, untouched request and calibration bytes, guarded caller stack, saved owner entry registers, expected live SP and the native post-publication PC. The prepared lookup tables are valid within the four-knot unsigned axis and typed ordinate domains. Other cases of the enclosing owners, later dependents, whole-owner returns, runtime calibration production and physical image response are outside scope.

## Fixed-row accounting

The corrected index and both revision ledgers separate the six typed readers from their owners. [E2514](2514-avcam-yc-byte-and-halfword-calibration-interpolators.md) grants the unsigned-byte and unsigned-halfword rows SPEC_READY. In particular, all six companion byte calls in [E2555](2555-avcam-yc-signed-word-calibration-interpolation-and-publication.md) target the same already graded fixed key `0x639488ea` via native entry `0x639488e8`. [E2552](2552-avcam-yc-signed-curves-and-wide-calibration-interpolation.md) and [E2555](2555-avcam-yc-signed-word-calibration-interpolation-and-publication.md) account for the other four typed rows on the topic. [E2554](2554-avcam-signed-division-result-words-in-yc-calibration.md) credits the signed adapter. The bracket and its initializer are shared prerequisites. Separate screened owners `0x63976118` and `0x6398f040` already hold DECOMPILED, and `0x63d43ffc` already holds SPEC_READY through [E2345](2345-avcam-yc-cnr-zero-knot-calibration-curve.md). These entries and all prerequisites receive zero additional credit.

An exact-key, native entry, odd Thumb and decimal alias search on upstream `3f861ca7` and PR `ae81316d` finds constituent calls and other-row dependency references for the three proposed keys. [E1988](1988-avcam-chroma-gain-and-capture-interpolation.md), [E2341](2341-avcam-yc-cnr-square-root-coefficient-scaling.md) and E2345 book the distinct children they investigate. [E2339](2339-avcam-yc-gain-scaling-and-narrowed-coefficient-publication.md) likewise books only its scaling routine. Neither revision books any of the three exact owners in its keyed ledgers or manual counts. Each owner is therefore UNMAPPED at both pins. This record proposes three UNMAPPED → DECOMPILED changes. It grants no complete-owner SPEC_READY credit.

| Pinned S9R baseline | Unmapped | Located | Decompiled | Spec ready |
| --- | ---: | ---: | ---: | ---: |
| `3f861ca7` | 1,144 | 386 | 12,711 | 42,541 |
| `ae81316d` | 1,130 | 385 | 12,672 | 42,595 |
| Proposed delta | −3 | 0 | +3 | 0 |

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in cnr_coefficient_windows; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `cnr_coefficient_windows.py` | `fd1c62bfe5d0a64f67f341a02417a5d58f8728f2109e29f9be2838345e6d2fd1` |

## cnr_coefficient_windows.py

```python
"""Verify four CNR coefficient paths in three distinct stock YC owners."""
from bisect import bisect_left,bisect_right
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack,pack_into,unpack
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
INIT,BRACKET,U8,U16,U32,S32=0x63d40d10,0x63d40d20,0x639488e8,0x63948988,0x63976044,0x6397724c
STACK,DEST,REQ=0x21100000,0x21103000,0x21105000
SP,SIDE,OUT,INPUT=STACK+2048,DEST+0x100,DEST+0x140,REQ+0x100
BANK_A,BANK_B=0x64336658,0x64338b70
MASK=2**32-1
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MARKER=b'\xd2'*4096
HELPERS=((INIT,0x63d40daa),(U8,0x639488fa),(0x639488fc,0x6394896e),
 (0x6394897a,0x63948980),(U16,0x6394899a),(0x6394899c,0x63948a12),(0x63948a1e,0x63948a24),
 (U32,0x63976058),(0x6397605a,0x639760fa),(0x63976106,0x63976110),
 (S32,0x63977260),(0x63977262,0x63977302),(0x6397730e,0x63977318),
 (0x635d9b28,0x635da034),(0x63ac40c8,0x63ac40cc),(0x63ac40e8,0x63ac40fe),
 (0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510))
# owner, size, outer owner, outer start/BL, bracket BL, signed reader BL, stop,
# request modes, frame size, descriptor offset, key offset, band offset, bank, axis row.
ROUTES=(
 (0x63977320,1072,0x63977750,0x63977c02,0x63977c08,0x63977354,0x639773b4,0x639773be,
  (0,),96,0x10,0x5e,None,BANK_A,0xd10),
 (0x63977750,1308,0x63977e7c,0x63977fb8,0x63977fc2,0x6397779e,0x63977892,0x63977898,
  (1,2),80,0x14,0x5e,0x5c,BANK_B,0xaf0),
 (0x6397aef8,2260,0x6397bb40,0x6397bc0a,0x6397bc16,0x6397af4c,0x6397b040,0x6397b046,
  (1,2),96,0x10,0x56,0x54,BANK_B,0xaf0),
 (0x6397aef8,2260,0x6397bb40,0x6397bc0a,0x6397bc16,0x6397b3be,0x6397b41e,0x6397b428,
  (3,4,5),96,0x10,0x56,None,BANK_A,0xd10),
)


def bracket(axis,key):
    ascending=axis[0]<=axis[-1]
    index=bisect_right(axis,key) if ascending else bisect_left([-k for k in axis],-key)
    if index in (0,4):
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


def layout(route,band):
    if route in (0,3):
        slots=(2,0,5,4,3,0x32) if route==0 else (0,2,3,4,5,0x34)
        rows=[(offset,1,(loc,)) for offset,loc in
              zip((0xef6,0xefa,0xefe,0xf02,0xf06,0xf0a),slots,strict=True)]
        return rows+[(0xf10,4,())]
    slots=(5,4,3) if route==1 else (3,4,5)
    half=((0x16,),(0x14,),(0x1c,0x18),(0x1e,0x1a),(0x34,),(0x36,)) if route==1 else (
           (0x16,),(0x18,),(0x1a,0x1e),(0x1c,0x20),(0x36,),(0x38,))
    rows=[(offset+4*band,1,(loc,)) for offset,loc in zip((0x1ef0,0x1f10,0x1f30),slots,strict=True)]
    rows.append((0x1f50+16*band,4,(0x10,)))
    rows.extend((offset+8*band,2,loc) for offset,loc in
                zip((0x1fa0,0x1fd0,0x2000,0x2028,0x2050,0x2078),half,strict=True))
    return rows+[(0x20a0+16*band,4,())]


def ranges_for(i,r):
    owner,_,_,start,site,_,_,stop,*_=r
    caller=((start,site+4),)
    if i==0:
        return caller+((owner,stop),)
    if i==1:
        return caller+((owner,0x63977778),(0x63977786,stop))
    return caller+((owner,0x6397af28),(0x6397af32 if i==2 else 0x6397b3ac,stop))


def execute(image,i,observe):
    route=ROUTES[i]
    owner,size,outer,start,site,bsite,csite,stop,modes,frame,desc_off,key_off,band_off,bank,axis_off=route
    descriptor=SP-frame+desc_off
    owner_ranges=ranges_for(i,route)
    ranges=owner_ranges+HELPERS
    stock_pages={0x645a6b04&~4095,0x645a8eb8&~4095,0x63977744&~4095,
                 0x63977c5c&~4095,0x6397b7b8&~4095}
    exec_pages={pc&~4095 for lo,hi in ranges for pc in range(lo,hi,2)}
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in stock_pages|exec_pages:
        vm.mem_map(page,4096,5 if page in exec_pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,prot in ((STACK,3),(DEST,3),(REQ,1)):
        vm.mem_map(page,4096,prot)
    for page in range(bank&~4095,(bank+0x2100+4095)&~4095,4096):
        vm.mem_map(page,4096,1)
    visited,events=set(),[]
    calls=[]
    data_regs=lambda cpu,regs: tuple(cpu.reg_read(REG[n]) for n in regs)
    if observe:
        def code(cpu,pc,width,_):
            assert any(a<=pc<pc+width<=b for a,b in ranges),hex(pc)
            if owner<=pc<owner+size:
                visited.add(pc)
            if pc==owner:
                assert data_regs(cpu,(0,1,2))==(SIDE,OUT,INPUT)
                assert cpu.reg_read(arm.UC_ARM_REG_LR)==site+5
            if pc==BRACKET:
                assert data_regs(cpu,(0,1,2))==(descriptor,bank+axis_off,key), (i,mode,band,axis,pattern,key,tuple(map(hex,data_regs(cpu,(0,1,2)))),hex(bank+axis_off))
                assert cpu.reg_read(arm.UC_ARM_REG_LR)==bsite+5
            if pc in (U8,U16,U32,S32):
                assert cpu.reg_read(REG[0])==descriptor
                calls.append((pc,cpu.reg_read(REG[1])))
                if pc==S32:
                    assert cpu.reg_read(arm.UC_ARM_REG_LR)==csite+5

        def write(_,kind,addr,width,value,__):
            if SP-256<=addr<addr+width<=SP:
                return
            assert DEST<=addr<addr+width<=DEST+4096 or (
                i in (2,3) and addr in (SP+0x20,SP+0x24))
            events.append((addr,width,value%(2**(8*width))))
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)

    digest,counts=sha256(),Counter()
    axes=((0,11,190,65535),(65535,190,11,0),(0,195,195,65535),
          (65535,195,195,0),(128,128,128,128),(40,60,90,120))
    for mode,band,axis,pattern in product(modes,(0,1,3) if band_off else (0,),axes,range(3)):
        for key in sorted({0,1,127,128,129,32768,49153,65534,65535,*axis}):
            selection=bracket(axis,key)
            expected_calls=[]
            stores=[]
            cal=bytearray(b'\x93'*0x2100)
            pack_into('<4H',cal,axis_off,*axis)
            spec=layout(i,band)
            for k,(offset,width,places) in enumerate(spec):
                sign=not places
                value_type=S32 if sign else (U8,U16,U32)[(1,2,4).index(width)]
                ceiling=2**(8*width-1)-1 if sign else 2**(8*width)-1
                floor=-2**31 if sign else 0
                values=((floor,ceiling,floor,ceiling),(ceiling,floor,ceiling,floor),
                        (k+19,k+37,k+82,k+17))[pattern]
                for n,value in enumerate(values):
                    where=offset+n*width
                    cal[where:where+width]=(value % 2**(8*width)).to_bytes(width,'little')
                expected_calls.append((value_type,bank+offset))
                value=predict(values,selection,width)
                stores.extend((SIDE+loc,width,value) for loc in places)
                if sign:
                    stores.append((OUT,4,value))
                    result=value
            source=bytearray(b'\x71'*4096)
            pack_into('<I',source,0x144,mode)
            pack_into('<H',source,0x100+key_off,key)
            if band_off:
                source[0x100+band_off]=band
            stack=bytearray(MARKER)
            output=bytearray(b'\xad'*4096)
            vm.mem_write(STACK,MARKER)
            vm.mem_write(DEST,bytes(output))
            vm.mem_write(REQ,bytes(source))
            vm.mem_write(bank,bytes(cal))
            regs=[0x71861400+n for n in range(13)]
            if i==0:
                regs[4],regs[6],regs[7]=SIDE,INPUT,OUT
            elif i==1:
                regs[4],regs[5]=SIDE-0x7c,INPUT
            else:
                regs[3],regs[4]=OUT,INPUT
                pack_into('<II',stack,SP-STACK+0x20,SIDE,OUT)
            for j,r in enumerate(REG):
                vm.reg_write(r,regs[j])
            vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,SIDE if i in (2,3) else 0x21500001)
            calls.clear()
            events.clear()
            vm.emu_start(start|1,stop,count=5000)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP-frame, (i,mode,band,axis,pattern,key,hex(vm.reg_read(arm.UC_ARM_REG_PC)),hex(vm.reg_read(arm.UC_ARM_REG_SP)))
            assert vm.reg_read(REG[0])==result
            assert vm.mem_read(SP-36,36)==pack('<9I',*regs[4:12],site+5)
            if i in (2,3):
                stores=[(SP+0x24,4,OUT),(SP+0x20,4,SIDE)]+stores
            for addr,width,val in stores:
                if DEST<=addr<DEST+4096:
                    output[addr-DEST:addr-DEST+width]=val.to_bytes(width,'little')
            m,n,d,s=selection
            expected_descriptor=b'\x04\xd2\xd2\xd2'+pack('<IIIB',m,d,s,n)+b'\xd2'*3
            assert vm.mem_read(descriptor,20)==expected_descriptor
            assert vm.mem_read(DEST,4096)==output
            assert vm.mem_read(STACK,SP-STACK-256)==stack[:SP-STACK-256]
            assert vm.mem_read(SP,2048)==stack[2048:]
            assert vm.mem_read(REQ,4096)==source and vm.mem_read(bank,len(cal))==cal
            if observe:
                assert calls==expected_calls,(i,mode,band,calls,expected_calls)
                assert events==stores,(i,mode,band,selection,events,stores)
            counts['windows']+=1
            counts['ordered_stores']+=len(stores)
            counts[f'bracket_{m}']+=1
            counts[f'mode_{mode}']+=1
            digest.update(repr((mode,band,axis,key,pattern,bytes(output[0x100:0x144]))).encode())
    return dict(counts=counts,sha256=digest.hexdigest()),visited


def setup(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    word=lambda a: unpack('<I',image[a-BASE:a-BASE+4])[0]
    for literal,offset,pc,slot,bank in (
        (0x63977744,0x63977748,0x63977340,0x645a8eb8,BANK_A),
        (0x63977c5c,0x63977c60,0x6397776e,0x645a6b04,BANK_B),
        (0x6397b7b8,0x6397b7bc,0x6397af18,0x645a6b04,BANK_B),
        (0x6397b7b8,0x6397b7c0,0x6397af18,0x645a8eb8,BANK_A)):
        assert word(literal)+pc+word(offset)==slot and word(slot)==bank
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    uri=Path(index).resolve().as_uri()+'?mode=ro'
    expected=[]
    with sqlite3.connect(uri,uri=True) as db:
        for i,r in enumerate(ROUTES):
            owner,size,outer,_,site,bsite,csite,stop,*_=r
            assert db.execute('select size,region,origins from function where va=?',(owner,)).fetchall()==[(size,'code','prologue')]
            for parent,pc,target in ((outer,site,owner),(owner,bsite,BRACKET),(owner,csite,S32)):
                op,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc)
                assert (op.mnemonic,op.op_str)==('bl',f'#{target:#x}')
                assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',
                                  (pc,)).fetchall()==[(parent,target,'bl')]
            pieces=ranges_for(i,r)[1:]
            decoded=set()
            for lo,hi in pieces:
                instructions=tuple(decoder.disasm(image[lo-BASE:hi-BASE],lo))
                assert sum(op.size for op in instructions)==hi-lo
                decoded.update(op.address for op in instructions)
            expected.append(decoded)
    return logical,expected


def main(image_path,index_path):
    image=Path(image_path).read_bytes()
    logical,expected=setup(image,index_path)
    rows={}
    for i,r in enumerate(ROUTES):
        observed,visited=execute(image,i,True)
        control,no_visits=execute(image,i,False)
        assert observed==control and not no_visits
        assert visited==expected[i],([hex(a) for a in sorted(expected[i]-visited)],
                                    [hex(a) for a in sorted(visited-expected[i])])
        rows[f'{r[6]:#x}']=dict(observed,owner=hex(r[0]),owner_instruction_starts=len(visited),
                                hook_free_windows=control['counts']['windows'])
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,rows=rows),indent=2,sort_keys=True))


if __name__=='__main__':
    main(*sys.argv[1:])
```
