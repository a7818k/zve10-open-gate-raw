# E2555 — Signed-word YC calibration interpolation from bracket selection to publication

The stock signed-word reader enters at `0x6397724c`, two bytes before its unique 210-byte indexed row at `0x6397724e`. It reads signed 32-bit ordinates from the table in r1. The input descriptor in r0 holds the table count, selector, distance, span and bracket index. For selector 0, index zero selects the first ordinate and every other index selects the last. For selectors 1 and 2, the bracket index identifies two adjacent ordinates. Selector 1 uses the earlier ordinate as the anchor. Selector 2 uses the later ordinate as the anchor.

Let `delta` be the other ordinate minus the anchor. For positive span `s` and distance `d` from the lower coordinate, the native value is

```text
n = delta*d + (floor(s/2) if delta >= 0 else -floor(s/2))
result = anchor + trunc(n/s)
```

The division truncates toward zero. The result is a signed nearest interpolation, with ties away from zero in the signed adjustment. Both ordinate words are sign-extended before subtraction. The difference and product are represented in 64 bits. The reader calls the stock signed adapter at `0x63ac40c8` from BL `0x639772c2` and adds its two-word quotient to the signed anchor. It returns the low 32 bits of that sum. The interval fixtures use signed word endpoints, spans up to 65,535 and `0 ≤ d ≤ s`, so the numerator fits signed 64 bits and the result fits signed 32 bits. Direct endpoint fixtures also exercise the first and last ordinate for table counts 1, 2, 5, 11, 128 and 255. Unknown selectors branch to a diagnostic, which is outside the replay.

## Original caller and numerical publication

The continuous window starts at the owner prologue `0x63977320` with prepared source and two destination pointers. It initializes a four-knot descriptor at its frame +0x10. The caller follows the stock pointer at `0x645a8eb8` to bank `0x64336658`, loads the unsigned key from request +0x5e and calls the stock bracket finder at BL `0x63977354` with unsigned halfword knots at bank +0xd10. The original lookup accepts both monotonic orders, repeated knots and an all-equal axis. In nondecreasing order the bracket advances past knots equal to the key. For nonincreasing order with distinct endpoints, it stops at the first tie. An all-equal axis selects the last endpoint for equality. The independent binary-search oracle predicts the complete descriptor. Any selected interior interval has positive span.

The same descriptor feeds six original companion byte calls, with separate four-entry ordinate tables starting at bank offsets +0xef6, +0xefa, +0xefe, +0xf02, +0xf06 and +0xf0a. The stock caller publishes the six bytes at companion destination offsets +2, +0, +5, +4, +3 and +0x32 in that order. The joined replay checks these writes against the independent numerical model. The subsequent BL at `0x639773b4` uses the signed-word table at bank +0xf10. The original `str r0, [r6]` at `0x639773bc` publishes that four-byte result to the second destination. The replay stops at `0x639773be` with the original caller frame still allocated. It checks the original saved-register area, the two complete guarded output regions, the final descriptor and the unchanged request and coefficient bank.

The corrected index has three additional incoming BLs to the same reader at `0x63977892`, `0x6397b040` and `0x6397b41e`. The membership check records all four incoming edges. The continuous replay above verifies the first site. The other three sites are outside the execution receipt.

## Coverage and limits

Each extraction reproduces 1,215 joined and 1,443 direct returns per observation mode. Each observed joined run sees the original adapter operands when interpolation is active, exact signed-word ordinate read widths, and the complete seven-store transcript. Joined cases include 637 negative results, 540 positive results and 38 zeroes. They contain 200 biased numerators whose magnitude exceeds 32 unsigned bits. A fresh emulator with no hooks checks the same guarded results. Direct entries also verify the helper's native return, restored SP and r4–r11. The caller and direct corpora each exercise all 70 ordinary instruction starts and eleven outcomes of six explicit conditional branches. After selectors 1 and 2 have branched away, the comparison at `0x6397725e` always takes the selector-zero branch for the admitted selector domain. The unobserved fall-through enters the excluded diagnostic path.

The inputs use private guarded records and monotonic unsigned 16-bit knots for the joined caller. The signed ordinates and all other calibration bytes are constructed fixtures. Runtime calibration production, the three unexecuted incoming sites, caller behavior after the signed word publication and physical image response are outside scope.

## Fixed-row accounting

The corrected index assigns one prologue-origin code row of 210 bytes at `0x6397724e`. It has no separate row at `0x6397724c`. Both pinned revisions identify the key as [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED in `linked-decompiled-functions-1.jsonl`. In `s3-band-upgrades-3.jsonl`, the same address only appears as the end of the earlier `0x639770bc` row's decoded interval, which is booked independently. Exact key, native entry, odd Thumb and decimal alias searches of the manuals, evidence and ledgers at `3f861ca7` and `5163c7d8` found no later promotion. [E2552](2552-avcam-yc-signed-curves-and-wide-calibration-interpolation.md) covers the signed-byte, signed-halfword and unsigned-word siblings. [E2554](2554-avcam-signed-division-result-words-in-yc-calibration.md) covers the signed adapter and uses this reader as a caller. The proposed change is one DECOMPILED → SPEC_READY promotion for `0x6397724e`. The alias, bracket, division adapter, earlier row, sibling readers and caller receive zero extra credit.

| Pinned S9R baseline | Unmapped | Located | Decompiled | Spec ready |
| --- | ---: | ---: | ---: | ---: |
| `3f861ca7` | 1,144 | 386 | 12,711 | 42,541 |
| `5163c7d8` | 1,134 | 385 | 12,685 | 42,578 |
| Proposed delta | 0 | 0 | −1 | +1 |

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in signed_word_curve; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `signed_word_curve.py` | `cc7acf695e2b8935e3a5a3de94b8b0fadd85fc88ba440f829386e6f8a99c6187` |

## signed_word_curve.py

```python
"""Verify the stock signed-word YC interpolator and an original publishing caller."""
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
ENTRY,KEY,REPORT,END=0x6397724c,0x6397724e,0x63977302,0x63977318
CALLER,BRACKET_SITE,SITE,STOP=0x63977320,0x63977354,0x639773b4,0x639773be
INIT,BRACKET,ADAPTER=0x63d40d10,0x63d40d20,0x63ac40c8
BANK,SLOT=0x64336658,0x645a8eb8
STACK,DEST,REQ,DATA=0x21100000,0x21103000,0x21105000,0x21107000
SP,RETURN=STACK+2048,0x21109000
FRAME=SP-96
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=2**32-1
TARGETS=((ENTRY,0x63977260),(0x63977262,REPORT),(0x6397730e,END))
AUX=((INIT,0x63d40daa),(0x639488e8,0x639488fa),(0x639488fc,0x6394896e),
     (0x6394897a,0x63948980),(0x635d9da0,0x635da034))
DIV=((ADAPTER,ADAPTER+4),(0x63ac40e8,0x63ac40fe),(0x63ac412c,0x63ac415e),
     (0x63ac4194,0x63ac4510),(0x635d9b28,0x635d9da0))
SIDE_ROWS=(0xef6,0xefa,0xefe,0xf02,0xf06,0xf0a)
SIDE_OFFSETS=(2,0,5,4,3,0x32)
SITES=((0x63977320,0x639773b4),(0x63977750,0x63977892),
       (0x6397aef8,0x6397b040),(0x6397aef8,0x6397b41e))
PAD=b'\xd2'*4096


def bracket(axis,key):
    ascending=axis[0]<=axis[-1]
    index=bisect_right(axis,key) if ascending else bisect_left(tuple(-x for x in axis),-key)
    if index in (0,len(axis)):
        return 0,index,1,1
    lower,upper=sorted(axis[index-1:index+1])
    assert upper>lower
    return (1 if ascending else 2),index,key-lower,upper-lower


def curve(values,desc):
    mode,index,distance,span=desc
    if mode==0:
        return values[-1 if index else 0],None
    assert 0<index<len(values) and 0<=distance<=span<=65535 and span
    anchor,other=values[index-1:index+1]
    if mode==2:
        anchor,other=other,anchor
    delta=other-anchor
    n=delta*distance+(span//2 if delta>=0 else -(span//2))
    q=abs(n)//span*(-1 if n<0 else 1)
    return anchor+q,(n,span)


def descriptor(count,desc,padding):
    mode,index,distance,span=desc
    return bytes((count,))+padding*3+pack('<IIIB',mode,distance,span,index)+padding*3


def fixtures(joined):
    low,high=-(2**31),2**31-1
    schedules=((0,11,190,65535),(17,17,100,65535),(0,195,195,65535),
               (3,100,65535,65535),(128,128,128,128),(0,1,32769,65535))
    rows=((low,high,low,high),(high,low,high,low),(low,low,high,high),
          (high,high,low,low),(low,low,low,low),(high,high,high,high),
          (0,1,2,-1),(113,-17,60,-200),(-9,-7,-13,-5))
    for initial in schedules:
        for axis in sorted({initial,initial[::-1]}):
            keys={0,1,2,32767,32768,49153,65534,65535}
            keys.update(min(65535,max(0,k+z)) for k,z in product(axis,(-1,0,1)))
            for key,values in product(sorted(keys),rows):
                yield axis,key,values,bracket(axis,key)
    if not joined:
        for count in (1,2,5,11,128,255):
            values=tuple(-1000003*i+31 for i in range(count))
            for marker in (0,count,255):
                yield (),0,values,(0,marker,1,1)
        for span in (1,2,3,13,32769,65535):
            for mode,pair in product((1,2),((low,high),(high,low),(-8,7),(7,-8),(-1,-1))):
                for distance in sorted({0,span//2,span-1,span}):
                    yield (),0,pair,(mode,1,distance,span)


def execute(image,joined,observed):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=TARGETS+DIV
    if joined:
        ranges+=AUX+((CALLER,STOP),)
    exec_pages={pc&~4095 for lo,hi in ranges for pc in range(lo,hi,2)}
    for page in exec_pages|{0x63977744&~4095,SLOT&~4095}:
        vm.mem_map(page,4096,5 if page in exec_pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,prot in ((STACK,3),(DEST,3),(REQ,1),(DATA,1),(BANK&~4095,1),((BANK&~4095)+4096,1)):
        vm.mem_map(page,4096,prot)
    covered,events,branches=set(),[],set()
    divisor_calls,reads=[],[]
    prior=None
    dest=DEST+0x100
    side=DEST+0x200
    request=REQ+0x100
    desc_addr=FRAME+0x10 if joined else DATA
    value_addr=BANK+0xf10 if joined else DATA+0x400

    def observe_code(cpu,pc,width,_):
        nonlocal prior
        assert any(lo<=pc<pc+width<=hi for lo,hi in ranges),hex(pc)
        if ENTRY<=pc<END:
            covered.add(pc)
            if prior is not None:
                branches.add((prior,pc))
            prior=pc
        if pc==BRACKET:
            assert tuple(cpu.reg_read(r) for r in R[:3])==(desc_addr,BANK+0xd10,key)
            assert cpu.reg_read(arm.UC_ARM_REG_LR)==BRACKET_SITE+5
        if pc==ENTRY:
            assert tuple(cpu.reg_read(r) for r in R[:2])==(desc_addr,value_addr)
            assert cpu.reg_read(arm.UC_ARM_REG_LR)==(SITE+5 if joined else RETURN|1)
        if pc==ADAPTER:
            divisor_calls.append(tuple(cpu.reg_read(r) for r in R[:4]))
        if pc==SITE+4:
            assert cpu.reg_read(R[0])==(expected&MASK)

    def access(cpu,kind,address,width,value,_):
        if kind==u.UC_MEM_WRITE:
            if SP-256<=address<address+width<=SP:
                return
            assert DEST<=address<address+width<=DEST+4096
            events.append((address,width,value & ((1<<(8*width))-1)))
        elif value_addr<=address<value_addr+4*len(values):
            assert width==4 and (address-value_addr)%4==0
            reads.append((address-value_addr)//4)

    if observed:
        vm.hook_add(u.UC_HOOK_CODE,observe_code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    counts,digest=Counter(),sha256()
    for axis,key,values,desc in fixtures(joined):
        mode,index,distance,span=desc
        expected,division=curve(values,desc)
        descriptor_bytes=descriptor(len(values),desc,b'\xd2' if joined else b'\x13')
        table=pack('<'+'i'*len(values),*values)
        bank=bytearray(b'\x97'*0xf20)
        read_only=bytearray(b'\x13'*4096)
        source=bytearray(b'\xc7'*4096)
        output=bytearray(b'\xa7'*4096)
        ordered=[]
        if joined:
            pack_into('<4H',bank,0xd10,*axis)
            bank[0xf10:0xf20]=table
            for i,(off,dest_off) in enumerate(zip(SIDE_ROWS,SIDE_OFFSETS,strict=True)):
                lanes=(13+i,48+i,211-i,97+2*i)
                bank[off:off+4]=bytes(lanes)
                result,_=curve(lanes,desc)
                ordered.append((side+dest_off,1,result))
            ordered.append((dest,4,expected&MASK))
            pack_into('<H',source,0x100+0x5e,key)
        else:
            read_only[:20]=descriptor_bytes
            read_only[0x400:0x400+len(table)]=table
        for address,contents in ((REQ,source),(BANK,bank),(DATA,read_only),(STACK,PAD),(DEST,output)):
            vm.mem_write(address,bytes(contents))
        regs=[0x41153200+i for i in range(13)]
        regs[:3]=[side,dest,request] if joined else [desc_addr,value_addr,regs[2]]
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        for r,v in zip(R,regs,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        prior=None
        events.clear()
        reads.clear()
        divisor_calls.clear()
        start,stop=(CALLER,STOP) if joined else (ENTRY,RETURN)
        vm.emu_start(start|1,stop,count=1500)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
        assert vm.reg_read(arm.UC_ARM_REG_SP)==(FRAME if joined else SP)
        assert vm.reg_read(R[0])==(expected&MASK)
        if joined:
            assert [vm.reg_read(r) for r in R[4:8]]==[side,BANK,dest,request]
            assert vm.mem_read(SP-36,36)==pack('<9I',*regs[4:12],RETURN|1)
        else:
            assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        for address,width,value in ordered:
            off=address-DEST
            output[off:off+width]=value.to_bytes(width,'little')
        assert vm.mem_read(DEST,4096)==output
        assert vm.mem_read(STACK,SP-STACK-256)==PAD[:SP-STACK-256]
        assert vm.mem_read(SP,2048)==PAD[2048:]
        assert vm.mem_read(desc_addr,20)==descriptor_bytes
        assert vm.mem_read(BANK,len(bank))==bank and vm.mem_read(DATA,4096)==read_only
        assert vm.mem_read(REQ,4096)==source
        if observed:
            idx=[index-1,index] if mode else [len(values)-1 if index else 0]
            assert sorted(reads)==idx,(desc,reads,idx)
            args=[]
            if division:
                n,d=division
                args=[(n&MASK,(n>>32)&MASK,d,0)]
            assert divisor_calls==args,(values,desc,division,divisor_calls)
            assert events==ordered
        counts['returns']+=1
        counts[f'mode_{mode}']+=1
        counts['wide_numerators']+=bool(division and abs(division[0])>MASK)
        counts[f'result_{"negative" if expected<0 else "positive" if expected else "zero"}']+=1
        counts['words_published']+=joined
        counts['companion_stores']+=len(ordered)-int(joined)
        digest.update(repr((axis,key,values,desc,bytes(vm.mem_read(dest,4)),vm.reg_read(R[0]))).encode())
    return dict(counts=counts,sha256=digest.hexdigest()),covered,branches


def setup(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    stock=lambda a: unpack('<I',image[a-BASE:a-BASE+4])[0]
    assert 0x63977340+stock(0x63977744)+stock(0x63977748)==SLOT and stock(SLOT)==BANK
    instructions={}
    for lo,hi in TARGETS:
        decoded=tuple(decoder.disasm(image[lo-BASE:hi-BASE],lo))
        assert sum(op.size for op in decoded)==hi-lo
        instructions.update((op.address,op) for op in decoded)
    uri=Path(index).resolve().as_uri()+'?mode=ro'
    with sqlite3.connect(uri,uri=True) as db:
        assert db.execute('select va,size,region,origins from function where va in (?,?)',
                          (ENTRY,KEY)).fetchall()==[(KEY,210,'code','prologue')]
        assert db.execute('select caller_va,site_va,kind from call_edge where callee_va in (?,?) order by site_va',
                          (ENTRY,KEY)).fetchall()==[(p,s,'bl') for p,s in SITES]
        witness=((CALLER,BRACKET_SITE,BRACKET),(CALLER,SITE,ENTRY),(KEY,0x639772c2,ADAPTER))
        for owner,site,target in witness:
            op,=decoder.disasm(image[site-BASE:site-BASE+4],site)
            assert (op.mnemonic,op.op_str)==('bl',f'#{target:#x}')
            assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',
                              (site,)).fetchall()==[(owner,target,'bl')]
    store,=decoder.disasm(image[STOP-2-BASE:STOP-BASE],STOP-2)
    assert (store.address,store.mnemonic,store.op_str)==(0x639773bc,'str','r0, [r6]')
    return logical,instructions


def main(image_path,index_path):
    image=Path(image_path).read_bytes()
    logical,instructions=setup(image,index_path)
    rows={}
    for joined in (False,True):
        observed,visited,edges=execute(image,joined,True)
        control,no_visits,no_edges=execute(image,joined,False)
        assert observed==control and not no_visits and not no_edges
        assert visited==set(instructions),[hex(x) for x in sorted(set(instructions)-visited)]
        cases=[]
        for pc,op in instructions.items():
            if op.mnemonic in {'beq','bgt','blt','cbz'}:
                target=int(op.op_str.split('#')[-1],16)
                fallthrough=pc+op.size
                actual=[dest for dest in (target,fallthrough) if (pc,dest) in edges]
                assert actual==([target] if pc==0x6397725e else [target,fallthrough]),(hex(pc),actual)
                cases.append([hex(pc),*map(hex,actual)])
        rows['original_caller' if joined else 'direct']=dict(observed,
            ordinary_instruction_starts=len(visited),branch_edges=cases,
            hook_free_returns=control['counts']['returns'])
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,rows=rows),indent=2,sort_keys=True))


if __name__=='__main__':
    main(*sys.argv[1:])
```
