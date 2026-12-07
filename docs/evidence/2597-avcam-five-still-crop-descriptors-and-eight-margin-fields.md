# E2597 — Five still-image crop descriptors and eight margin fields

Two disjoint original ILCE-6400 v2.00 crop writers advance **UNMAPPED → SPEC_READY** for ordinary positive photographic geometry. The replay exercises every indexed native caller of each writer and compares complete output records with an independent byte model.

| Fixed key | Indexed bytes | Native execution span | Stock caller returns per extract and profile |
| --- | ---: | --- | ---: |
| `0x63d366c0` | 98 | `[0x63d366c0,0x63d36710)`, 80 bytes | 75 |
| `0x63d357a2` | 232 | `[0x63d3579e,0x63d357de)`, 64 bytes | 63 |

## Five stock-table descriptors

The caller supplies a common column in r0 and five distinct descriptor addresses through r1–r3 and two incoming stack words. The method invokes the original [E1817](1817-avcam-dual-cell-crop-and-aspect-height.md) builder five times using consecutive rows 3 through 7 and modes 0, 0, 4, 4 and 4. Every child reads column 1 for the source and the shared incoming column for the target. For stock table size pairs `(w,h)` and `(tw,th)`, the output is six little-endian halfwords `(W,h,tw,th,0,0)` where W is w for mode 0 and `64×ceil(w/64)` for mode 4. The final branch at `0x63d3670c` tail-enters the original child, which returns one to the original caller continuation with the outer frame already restored.

The five original BLs are `0x638ceb14`, `0x638cf160`, `0x638cf21a`, `0x638cf798` and `0x638dfdfe`. Each replay begins at the original preparation of the five pointers, uses the original stock size table unchanged, checks all 60 output bytes, and retains the distinct destinations from the caller instructions. Four caller windows place the descriptors in their stack frame. The fifth uses its original actor fields at offsets `+0x6b82`, `+0x6b8e`, `+0x6b9a`, `+0x6ba6` and `+0x6bb2`, which exercise halfword alignment with a two-byte word residue. All five column indices with positive dimensions, 0, 1, 2, 3 and 5 are tested. Column 4 is the original zero-by-zero placeholder in all five rows and is outside this positive contract.

The observer checks the five native ordered calls and modes, ten table lookups with exact row and column, five destination pointer arguments, three alignments with divisor 64, the tail branch and original continuation links. The original builders and leaves remain separate previously credited owners.

## Eight halfword margins

The three direct BLs at `0x638cbc26`, `0x638d54f2` and `0x638d567a` form source `actor+0x208` and destination `actor+0x6c14`. They enter native `0x63d3579e`, four bytes before the fixed row. The original prefix loads two unsigned halfwords before PUSH.

Let `w,h,L,T,R,B` be the source halfwords at offsets `+4,+8,+0xc,+0x10,+0x14,+0x18`. Let `a,b,t_x,t_y` be source words at `+0x1c,+0x20,+0x24,+0x28`. Set `x=a−L` and `y=b−T`. In the admitted positive domain, `w>L+R`, `h>T+B`, `x,y,t_x,t_y` are nonnegative, and `x+t_x≤R`, `y+t_y≤B`. The output is eight little-endian halfwords in this order.

```text
R−x−t_x, x, y, B−y−t_y, L, w−L−R, T, h−T−B
```

The function returns the destination pointer. The observer checks store offsets in original order `+0xa,+8,+0xe,+0xc,+2,+0,+4,+6` and their halfword values. Fixtures exercise one-pixel available extents, exact zero remaining slack, independently asymmetric dimensions and margins, the 32767/32768 boundary and positive maximum u16 values. Input fields, caller links, SP, saved registers and surrounding output are checked. Widths or absolute coordinates outside the contained, representable geometry domain are outside the claim.

## Identity and reproduction

Both original extracts produce byte-identical combined receipts with SHA-256 `772e5ce7133ef416c31f7b8cd7c693297e5ab8499f926413d2f50319a39dd70b`. Each extraction yields 75 observed and 75 hook-free five-descriptor returns, plus 63 observed and 63 hook-free eight-halfword returns. Each owner reaches all 32 native instruction starts. The two fixed rows extend beyond their native bodies. The verifier asserts their unique, separate index and executable digests.

At `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `3a295297b1e25db37cad5a5d1b67983db59e9ed8`, exact alias searches reveal references in other owners' caller data, [E1899](1899-avcam-still-extent-selector-routes.md)'s use of the five-descriptor key as the preceding helper's exclusive bound, and E0600/[E1810](1810-avcam-still-raw-size-pairs-and-alignment.md) references to the margin routine's native call. E1810 expressly excludes that native entry from the prior grading receipt. No exact key or native/body alias books either candidate. The independent stock Thumb transfer scan finds the same eight direct BLs and no additional aligned pointer aliases for either entry or the separately indexed prologue. No [E2594](2594-avcam-still-image-size-parameter-requests-and-three-consumers.md), [E2595](2595-avcam-still-raw-reference-dimensions-in-five-callers.md) or [E2596](2596-avcam-still-image-dimension-descriptor-in-three-callers.md) row receives additional credit.

The full patch history across both pins yields seven matching commits. Four historical JSON ledger changes attribute their matches to other owners' caller data, and the remaining three contain the E1899, E1810 and E0600 references. The complete alias search receipt is in historical-patches-complete.txt.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in still_crop_records; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `still_crop_records.py` | `772e5ce7133ef416c31f7b8cd7c693297e5ab8499f926413d2f50319a39dd70b` |

## still_crop_records.py

```python
"""Reproduce the original five-output photographic crop descriptor builder."""
from hashlib import sha256
from pathlib import Path
from struct import pack,pack_into,unpack_from
import json
import sqlite3
import sys
import unicorn as u
from unicorn import arm_const as a
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from index_identity import IMAGE_SHA256,verify_index
from crop_margins import proof as margin_proof

BASE=0x635c6000
TARGET,END,TAIL=0x63d366c0,0x63d36710,0x63d3670c
DUAL,LOOKUP,BUILD,COPY,ROUND=0x638df8dc,0x638def54,0x638df704,0x63ab8098,0x63d3258e
TABLE=0x63e6188a
OBJ,STACK=(0x23000000+i*0x10000 for i in range(2))
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
SITES=((0x638ceaf8,0x638ceb14,0x638ceab8),
       (0x638cf148,0x638cf160,0x638cf0f8),
       (0x638cf202,0x638cf21a,0x638cf1b8),
       (0x638cf77a,0x638cf798,0x638cf748),
       (0x638dfde4,0x638dfdfe,0x638dfc84))
FENCES=((TARGET,END),(DUAL,0x638df91a),(LOOKUP,0x638def6e),(BUILD,0x638df778),
        (COPY,0x63ab829c),(ROUND,0x63d3259a),(0x63d36616,0x63d36628),
        *((start,call+4) for start,call,_ in SITES))
ROW_MODES=(0,0,4,4,4)
VALID=(0,1,2,3,5)

def fixture(site,col,salt):
    start,call,_=site
    obj=OBJ+4*salt
    sp=STACK+0xc00+4*salt
    actor=bytearray([0xa3+salt])*0x8000
    stack=bytearray([0xd7-salt])*4096
    regs=[0x64200000+j for j in range(13)]
    regs[4]=obj
    if call in (0x638ceb14,0x638cf798):
        pos=5 if call==0x638ceb14 else 6
        regs[pos]=obj
        pack_into("<I",actor,obj-OBJ+(4 if pos==5 else 8),col)
        outputs=[sp+0xac+off for off in (0x4c,0x58,0x64,0x70,0x7c)]
    elif call!=0x638dfdfe:
        pack_into("<I",stack,sp-STACK+0x48,col)
        outputs=[sp+off for off in (8,0x14,0x20,0x2c,0x38)]
    else:
        regs[5]=obj+0x6b00
        pack_into("<I",actor,obj-OBJ+0x34,col)
        outputs=[regs[5]+off for off in (0x82,0x8e,0x9a,0xa6,0xb2)]
    return sp,obj,regs,actor,stack,outputs

def replay(image,traced,site,col,salt):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in FENCES for p in range(lo&-4096,(hi+4095)&-4096,4096)}
    for page in pages|{TABLE&-4096}:
        perms=u.UC_PROT_READ|(u.UC_PROT_EXEC if page in pages else 0)
        vm.mem_map(page,4096,perms)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    start,call,owner=site
    sp,obj,regs,actor,stack,outputs=fixture(site,col,salt)
    events=[]
    seen=set()
    if traced:
        def observe(vm,pc,width,_):
            assert any(lo<=pc and pc+width<=hi for lo,hi in FENCES),hex(pc)
            if TARGET<=pc<END:
                seen.add(pc)
            if pc in (TARGET,TAIL,DUAL,LOOKUP,BUILD,ROUND):
                events.append((pc,*(vm.reg_read(x) for x in REG[:4]),
                               vm.reg_read(a.UC_ARM_REG_LR)&~1))
        vm.hook_add(u.UC_HOOK_CODE,observe)
    for base,data in ((OBJ,actor),(STACK,stack)):
        vm.mem_map(base,len(data),u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_write(base,bytes(data))
    vm.reg_write(a.UC_ARM_REG_SP,sp)
    vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
    vm.reg_write(a.UC_ARM_REG_LR,0x13000001)
    for reg,value in zip(REG,regs):
        vm.reg_write(reg,value)
    resume=call+4
    vm.emu_start(start|1,resume,count=1800)
    assert vm.reg_read(a.UC_ARM_REG_PC)==resume
    assert vm.reg_read(a.UC_ARM_REG_SP)==sp
    assert vm.reg_read(REG[0])==1
    if call==0x638ceb14:
        regs[7]=sp+0xac
    elif call==0x638cf160:
        regs[8]=obj+0x6a00
        regs[9]=obj+0x6afe
    elif call==0x638cf21a:
        regs[8]=obj+0x6b06
        regs[9]=obj+0x6b00
    assert [vm.reg_read(x) for x in REG[4:12]]==regs[4:12]
    pack_into("<II",stack,sp-STACK,outputs[3],outputs[4])
    result=bytearray()
    for row,mode,out in zip(range(3,8),ROW_MODES,outputs):
        w,h=unpack_from("<HH",image,TABLE-BASE+4*(row*6+1))
        tw,th=unpack_from("<HH",image,TABLE-BASE+4*(row*6+col))
        assert 0<tw<=w and 0<th<=h
        size=pack("<6H",(w+63)//64*64 if mode else w,h,tw,th,0,0)
        if OBJ<=out<OBJ+0x8000:
            actor[out-OBJ:out-OBJ+12]=size
        else:
            stack[out-STACK:out-STACK+12]=size
        result.extend(size)
    assert vm.mem_read(OBJ,len(actor))==actor
    assert vm.mem_read(sp,STACK+4096-sp)==stack[sp-STACK:]
    assert vm.mem_read(STACK,sp-STACK-0xf0)==stack[:sp-STACK-0xf0]
    assert vm.mem_read(TABLE-2,268)==image[TABLE-BASE-2:TABLE-BASE+266]
    if traced:
        expect=[(DUAL,out,row,col,mode,link)
                for out,row,mode,link in zip(outputs,range(3,8),ROW_MODES,
                    (0x63d366dc,0x63d366e8,0x63d366f4,0x63d36700,resume))]
        assert [x for x in events if x[0]==DUAL]==expect
        assert [x[2:4] for x in events if x[0]==LOOKUP]==[(row,index) for row in range(3,8) for index in (1,col)]
        assert [x[1] for x in events if x[0]==BUILD]==outputs
        assert [x[2] for x in events if x[0]==ROUND]==[64]*3
        assert [x[1:5] for x in events if x[0]==TARGET]==[(col,*outputs[:3])]
        assert [x[1:3] for x in events if x[0]==TAIL]==[(outputs[-1],7)]
    return bytes(result),seen

def main():
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(sys.argv[2])
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select * from function where va=?',(TARGET,)).fetchall()==[(TARGET,98,"code","prologue")]
        assert db.execute('select site_va,caller_va from call_edge where callee_va=? order by site_va',(TARGET,)).fetchall()==[(call,caller) for _,call,caller in SITES]
        margin=margin_proof(image,db)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for _,call,_ in SITES:
        bl,=md.disasm(image[call-BASE:call-BASE+4],call)
        assert (bl.mnemonic,bl.op_str)==("bl",f"#{TARGET:#x}")
    b,=md.disasm(image[TAIL-BASE:TAIL-BASE+4],TAIL)
    assert (b.mnemonic,b.op_str)==("b.w",f"#{DUAL:#x}")
    raw=image[TARGET-BASE:TARGET-BASE+98]
    body=image[TARGET-BASE:END-BASE]
    assert image.count(raw)==image.count(body)==1
    assert sha256(raw).hexdigest()=="e99f0cf55b5f3c50c0dad5975ee82b669e6ddb07492fbd542dda4a9d74398806"
    assert sha256(body).hexdigest()=="3d0753a259b084cc8ee85e7528d47c72ce817a77fd85960633154341caf2667e"
    expected={i.address for i in md.disasm(body,TARGET)}
    profiles={}
    for traced in (True,False):
        results={}
        for site in SITES:
            digest=sha256()
            seen=set()
            for col in VALID:
                for salt in (0,1,2):
                    fields,pcs=replay(image,traced,site,col,salt)
                    digest.update(bytes((col,salt))+fields)
                    seen.update(pcs)
            if traced:
                assert seen==expected
            results[hex(site[1])]={"cases":len(VALID)*3,"digest":digest.hexdigest()}
        profiles["traced" if traced else "hook_free"]=results
    assert profiles["traced"]==profiles["hook_free"]
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,row_sha256=sha256(raw).hexdigest(),
                          native_sha256=sha256(body).hexdigest(),instruction_starts=len(expected),
                          margin=margin, **profiles),indent=2,sort_keys=True))

if __name__=="__main__":
    main()
```

## crop_margins.py

```python
"""Replay the eight-halfword crop margins through three native still-image callers."""
from hashlib import sha256
from struct import pack,pack_into

import unicorn as u
from unicorn import arm_const as a
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB

BASE=0x635c6000
NATIVE, KEY, END=0x63d3579e,0x63d357a2,0x63d357de
ACTOR, STACK=0x24000000,0x24010000
SP=STACK+0xc00
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
SITES=((0x638cbc1c,0x638cbc26,0x638cae38),
       (0x638d54e4,0x638d54f2,0x638d54b8),
       (0x638d566e,0x638d567a,0x638d54b8))
STORES={0x63d357ac:(10,3),0x63d357b4:(8,2),0x63d357b8:(14,6),0x63d357bc:(12,3),
        0x63d357c4:(2,2),0x63d357ca:(0,2),0x63d357d4:(4,3),0x63d357da:(6,3)}
SHAPES=((1,1,0,0,0,0,0,0,0,0),
        (641,481,13,9,27,19,7,3,11,13),
        (1921,1081,1,7,31,53,31,0,0,53),
        (32768,32767,101,331,600,89,101,25,499,52),
        (65535,65535,32768,2,32765,32770,901,32770,22,0),
        (65535,4097,2,3,39999,31,32768,21,7231,9),
        (4097,65535,14,1,29,40001,0,32768,29,5))

def case(image,traced,site,shape,salt):
    start,call,_=site
    actor=ACTOR+4*salt
    source=actor+0x208
    dest=actor+0x6c14
    w,h,left,top,right,bottom,x,y,tx,ty=shape
    assert w>left+right and h>top+bottom and x+tx<=right and y+ty<=bottom
    fields=(right-x-tx,x,y,bottom-y-ty,left,w-left-right,top,h-top-bottom)
    data=bytearray([0xaf+salt])*0x8000
    for off,value in ((4,w),(8,h),(0xc,left),(0x10,top),(0x14,right),(0x18,bottom)):
        pack_into("<H",data,source-ACTOR+off,value)
    for off,value in ((0x1c,left+x),(0x20,top+y),(0x24,tx),(0x28,ty)):
        pack_into("<I",data,source-ACTOR+off,value)
    c=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {start&-4096,NATIVE&-4096}:
        c.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        c.mem_write(page,image[page-BASE:page-BASE+4096])
    c.mem_map(ACTOR,len(data),u.UC_PROT_READ|u.UC_PROT_WRITE)
    c.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    c.mem_write(ACTOR,bytes(data))
    c.mem_write(STACK,b"\x62"*4096)
    saved=[0x83a00000+i for i in range(4,12)]
    saved[0]=actor
    for r,value in zip(REG[4:12],saved):
        c.reg_write(r,value)
    c.reg_write(a.UC_ARM_REG_SP,SP)
    c.reg_write(a.UC_ARM_REG_CPSR,0x33)
    resume=call+4
    stores=[]
    seen=set()
    if traced:
        def observe(c,pc,width,_):
            assert NATIVE<=pc and pc+width<=END or start<=pc and pc+width<=resume,hex(pc)
            if NATIVE<=pc<END:
                seen.add(pc)
            if pc==NATIVE:
                assert c.reg_read(REG[0])==dest and c.reg_read(REG[1])==source
                assert c.reg_read(a.UC_ARM_REG_LR)==resume|1
            if pc in STORES:
                off,reg=STORES[pc]
                stores.append((c.reg_read(REG[0])+off,c.reg_read(REG[reg])&65535))
        c.hook_add(u.UC_HOOK_CODE,observe)
    c.emu_start(start|1,resume,count=180)
    assert c.reg_read(a.UC_ARM_REG_PC)==resume
    assert c.reg_read(a.UC_ARM_REG_SP)==SP and c.reg_read(REG[0])==dest
    if call in (0x638d54f2,0x638d567a):
        saved[1]=actor+0x6c00
    if call==0x638d54f2:
        saved[2]=source
    assert [c.reg_read(r) for r in REG[4:12]]==saved
    encoded=pack("<8H",*fields)
    data[dest-ACTOR:dest-ACTOR+16]=encoded
    assert c.mem_read(ACTOR,len(data))==data
    assert c.mem_read(STACK,SP-STACK-16)==b"\x62"*(SP-STACK-16)
    assert c.mem_read(SP,STACK+4096-SP)==b"\x62"*(STACK+4096-SP)
    if traced:
        assert stores==[(dest+off,fields[off//2]) for off,_ in STORES.values()]
    return encoded,seen

def proof(image,db):
    assert db.execute('select * from function where va=?',(KEY,)).fetchall()==[(KEY,232,"code","prologue")]
    assert db.execute('select * from function where va=?',(NATIVE,)).fetchall()==[]
    assert db.execute('select site_va,caller_va from call_edge where callee_va=? order by site_va',(NATIVE,)).fetchall()==[(call,owner) for _,call,owner in SITES]
    raw=image[KEY-BASE:KEY-BASE+232]
    body=image[NATIVE-BASE:END-BASE]
    assert image.count(raw)==image.count(body)==1
    assert sha256(raw).hexdigest()=="3f73ab58128bc19a280a0e67fe8094c221203bf99562326627cf27f46490b24f"
    assert sha256(body).hexdigest()=="05b92e0f5e7ae0fbcc663094c953004ae081c3de90abbd7704429be546880b46"
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for _,call,_ in SITES:
        bl,=md.disasm(image[call-BASE:call-BASE+4],call)
        assert (bl.mnemonic,bl.op_str)==("bl",f"#{NATIVE:#x}")
    expected={i.address for i in md.disasm(body,NATIVE)}
    profiles={}
    for traced in (True,False):
        results={}
        for site in SITES:
            digest=sha256()
            seen=set()
            for shape in SHAPES:
                for salt in (0,1,2):
                    output,pcs=case(image,traced,site,shape,salt)
                    digest.update(pack("<10HB",*shape,salt)+output)
                    seen.update(pcs)
            if traced:
                assert seen==expected
            results[hex(site[1])]={"cases":len(SHAPES)*3,"digest":digest.hexdigest()}
        profiles["traced" if traced else "hook_free"]=results
    assert profiles["traced"]==profiles["hook_free"]
    return dict(row_sha256=sha256(raw).hexdigest(),
                native_sha256=sha256(body).hexdigest(),instruction_starts=len(expected),**profiles)
```
