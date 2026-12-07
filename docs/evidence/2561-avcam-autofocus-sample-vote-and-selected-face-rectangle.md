# E2561 — Autofocus sample voting and selected-face rectangle publication

Two fixed S9R rows advance **DECOMPILED → SPEC_READY** for the measured normal AF geometry contracts in stock ILCE-6400 v2.00. The replay starts in the actual caller in each case and runs through the original BL, helper calls and return to the original post-BL instruction.

| Fixed key | Indexed size | Caller key | Replay window start → BL → stop | Cases per extract and mode |
| --- | ---: | --- | --- | ---: |
| `0x63da7424` | 224 bytes | `0x63da7504` | `0x63da7540 → 0x63da7546 → 0x63da754a` | 1,200 |
| `0x63da5998` | 164 bytes | `0x63b255dc` | `0x63b255f2 → 0x63b255f4 → 0x63b255f8` | 80 |

## Rectangle sample vote

The original [E2208](2208-avcam-rectangle-extent-comparison-band.md) parent supplies four pointers. The call window loads the receiver, sample bank and rectangle from the established saved registers. r3 holds the prepared sample-point descriptor from the preceding provider. The rectangle contains u16 x, y, width and height at +4, +6, +8 and +0x0a. The bank contains 703 slots, each 20 bytes, with a u16 status at +8 and signed score word at +0x0c. The descriptor's first word points to 703 pairs of u16 sample positions. The original constructor and selection of these inputs remain outside the replay.

The stock configuration importer reads bytes at offsets +0x2c, +0xc8 and +0xc9 through the original literal indirection at slot `0x645a5c6c`, target `0x643b64d8`. The verifier stages only those three bytes in the offline image. The importer writes them at receiver +0x1680 through +0x1682. Original code then uses each nonzero option or the corresponding default (3, 7, 64) and stores the effective values at +0x1683 through +0x1685. These six bytes are the only receiver writes. The first is preserved for the enclosing caller's later arithmetic. The vote itself uses the second and third effective bytes.

The following rule independently predicts the original result.

1. If bank +0x36f8 equals `0xffffffff`, return 2 after configuration import without evaluating samples.
2. The inclusive x bounds are the low halves of `2 × x` and `2 × (x+width)`. The y bounds use the corresponding height expression. Count as active each sample inside both bounds with status bit 15 clear. The active count gives return 2 when it is zero.
3. Among inside samples, a status qualifies when `status & 0x30` is nonzero and `status & 0x90cf` is zero. Count these qualified samples as Q. The score window is the closed signed-word interval `center − margin .. center + margin`, with center from bank +0x36f0, margin from the second effective byte times bank +0x3760 and original word wrap at both endpoints. Count qualified samples in that score band as B.
4. With an active sample, return 1 when Q is zero or `third_effective_byte × Q > 256 × B`. Otherwise return 0. Equality returns 0.

The cases vary actual sample positions at rectangle corners, outside edges and indices through 702. They test width zero, endpoint narrowing, inclusive band endpoints, lower/upper rejected scores, status high bits and masked low bits, custom/default configuration, wrapped score bounds, and the vote threshold equality. The observed paths cover all 89 instructions in the fixed body. They count 144 returns of 0, 288 of 1 and 768 of 2. On every loop route the original geometric predicate executes exactly 703 times. The observer separately checks how many samples reach the original status helper.

## Selected-face rectangle publication

The prepared parent state at r5 enters the native selector call. The candidate accesses the receiver bank at +0x240 and queries ordinal zero. The tested empty bank and occupied bank with node state zero clear the publication fields. An occupied node with nonzero state supplies its selected object through the original backing-pointer path. The verifier represents the same prepared frame with both packaged RTTI classes `Camera::FC::DataMonFace::FaceData` and `Camera::FC::FaceBase`. Their +0x18 table words at `0x64502398` and `0x645023c0` both resolve to original Thumb getter `0x63d9c316`, which returns the address of the embedded unsigned frame at object +0x10. The normal publication route executes all four original virtual calls. The list insertion and selected-object production precede this window.

| Receiver field | Selected object | Empty or rejected |
| --- | --- | --- |
| +0x490 byte | 1 | 0 |
| +0x491 byte | 0 | 0 |
| +0x4a4, +0x4a6, +0x4a8, +0x4aa halfwords | x, y, width, height | All zero |
| +0x4ac word | 0 | 0 |
| +0x4b0, +0x4b1 bytes | Selected object +5, +4 | Both zero |

All other receiver bytes, source bytes and canaries remain intact, including on zero-height geometry and full-width halfword patterns. The residual r0 is the copied height on publication, zero for an empty selection and one for a present node with state zero. The verifier checks 40 publications and 40 cleared returns and visits all 60 instructions in the fixed row.

## Verification, exact identity and prior credit

Each extract and mode passes 1,280 full native caller-window returns. The code observer confirms the actual BL argument registers and LR, the coverage of all 149 local instruction sites, native loop call counts and the selected-face getter counts. Both modes assert computed r0, continuation PC, SP and r4–r11, exact source and receiver memory images, and guards around the active stack. The longest observed vote and publication paths are 19,931 and 80 instructions against a 50,000-instruction bound. Only stock code and original callees execute. A fresh VM per row supplies a control with zero hooks. The twin extracts and observed/control payload digests match.

The [E2450](2450-avcam-makernote-parent-field-windows.md) corrected index identifies one fixed prologue per row, assigned to S9R, with one original direct incoming BL each. The two fixed spans contain their complete local bodies and occur once in the stock bytes. The exact grade audit checks hexadecimal even/odd aliases, decimal equivalents and row/body hashes at `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `a9f0909a8a9556898a0c55148f256aa432d49d99`, including structured ledgers, prose evidence and archived manuals. Each target has exactly one existing DECOMPILED record. The vote belongs to the [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) Linked ledger and the publication to the [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) Linked v4 ledger. E2208 grades the enclosing `0x63da7504` extent-band route separately. The vote's containment helper `0x63da73ce`, its configuration importer `0x63da73f8` and the publication gate `0x63da5988` already hold SPEC_READY. The neighboring unsigned square method `0x63cd1d28` also holds SPEC_READY through its linked-v8 upgrade. Adjacent PositionBase distance slots have no independent fixed row.

The two promotions concern only the normal fixture-backed callers described here. Input producers, the enclosing AF policies and physical operation remain open.

During development the first vote oracle admitted a masked status of one. Native subtraction returned zero there. The corrected oracle requires zero masked status. The first face fixture omitted the pointer at backing +8. The final replay populates it and reaches both packaged class tables.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in af_vote_and_face; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `af_vote_and_face.py` | `e00319d28e8a28446fb5588b3b04ed5fca505f36157a0d8df7a85133602066d4` |

## af_vote_and_face.py

```python
"""Verify AF geometric voting and selected-face publication in stock caller windows."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index
from tools.research import avcam_shards as shards

BASE=0x635c6000
DATA=0x11000000
BANK=DATA+0x2000
POINTS=DATA+0x6000
STACK=0x12000000
SP=STACK+0x800
CFG=0x643b64d8
CFG_SLOT=0x645a5c6c
FACE_TABLES=(0x64502380,0x645023a8)
FACE_GETTER=0x63d9c316
FRAME_TABLE=0x644fa520
VOTE=0x63da7424
PUBLISH=0x63da5998
REG=[getattr(a,f"UC_ARM_REG_R{i}") for i in range(13)]
# Indexed body bytes, caller start, BL, real continuation, and fixed caller key.
ROWS={
    VOTE:(224,0x63da7540,0x63da7546,0x63da754a,0x63da7504),
    PUBLISH:(164,0x63b255f2,0x63b255f4,0x63b255f8,0x63b255dc),
}
DEPS={
    VOTE:((0x63da73cc,0x63da7424),(0x63b1c224,0x63b1c240),(0x63d9b7a0,0x63d9b7bc)),
    PUBLISH:((0x63da569a,0x63da56ba),(0x63da597e,0x63da5998),(FACE_GETTER,FACE_GETTER+4)),
}
VOTE_COUNT=703
# Corner and outside positions, written at first, interior, and last native indices.
SAMPLE_POSITIONS=(0,1,7,111,312,511,702)
RECTANGLES=((12,20,19,13),(0,0,0,0),(32768,32768,1,1),(32760,16,30,7),(0,0,32767,32767))
SAMPLE_MODES=(
    ((0x8000,0),), ((0,0),), ((0x10,0),), ((0x20,14),), ((0x30,15),),
    ((0x10,-14),(0x10,15)), ((0x10,-15),(0x20,14)),
    ((0x8010,0),(0,0)), ((0x11,1),(0x12,2),(0x90,0),(0x20,0)),
    ((0x10,-1),(0x20,1),(0x30,0),(0,3),(0x10,0),(0x10,0),(0x10,0)),
)
PUB_FRAMES=((0,0,0,0),(19,31,7,3),(639,479,1,1),(32767,32768,65535,0),
            (65535,0,32768,65535))


def stock(image,address,size):
    assert BASE<=address and address+size<=BASE+len(image)
    return image[address-BASE:address-BASE+size]


def signed(x):
    return ((x+2**31)&0xffffffff)-2**31


def endpoints(rect):
    x,y,w,h=rect
    return tuple((2*v)&65535 for v in (x,y,x+w,y+h))


def fixture_vote(rect,profile,mode,sentinel,seed):
    cfg_bytes,center,step=profile
    pages={DATA:bytearray([seed])*4096,BANK:bytearray([seed^0xff])*0x4000,
           POINTS:bytearray([0xff])*4096,STACK:bytearray([seed^0x33])*4096}
    regs=[0x70190100+i for i in range(13)]
    args=(DATA,BANK,DATA+0x100,DATA+0x200)
    regs[4],regs[5],regs[8],regs[3]=args
    pack_into("<I4H",pages[DATA],0x100,FRAME_TABLE,*rect)
    pack_into("<I",pages[DATA],0x200,POINTS)
    cfg_data=bytes(cfg_bytes)
    defaults=(3,7,64)
    effective=tuple(value or fallback for value,fallback in zip(cfg_bytes,defaults))
    for off,value in ((0x36f8,sentinel),(0x36f0,center),(0x3760,step)):
        pack_into("<I",pages[BANK],off,value&0xffffffff)
    left,top,right,bottom=endpoints(rect)
    points=[(left,top),(right,bottom),(max(0,left-1),top),(left,min(65535,bottom+1)),
            (left,top),(right,top),(left,bottom)]
    for i in range(VOTE_COUNT):
        pack_into("<H",pages[BANK],i*20+8,0x8000)
        pack_into("<i",pages[BANK],i*20+12,0)
    for position,(px,py),(flag,z) in zip(SAMPLE_POSITIONS,points,mode):
        pack_into("<HH",pages[POINTS],position*4,px,py)
        pack_into("<H",pages[BANK],position*20+8,flag)
        pack_into("<i",pages[BANK],position*20+12,z)
    inside=[]
    for i in range(VOTE_COUNT):
        px,py=unpack_from("<HH",pages[POINTS],4*i)
        if left<=px<=right and top<=py<=bottom:
            inside.append(unpack_from("<H2xi",pages[BANK],20*i+8))
    if sentinel==-1 or not any(flags&0x8000==0 for flags,_ in inside):
        outcome=2
    else:
        qualified=[z for flags,z in inside if flags&0x30 and (flags&0x90cf)==0]
        radius=effective[1]*step
        lower,upper=signed(center-radius),signed(center+radius)
        in_band=sum(lower<=z<=upper for z in qualified)
        outcome=1 if not qualified or len(qualified)*effective[2]>256*in_band else 0
    expected={page:content.copy() for page,content in pages.items()}
    # The mutable configuration receiver occupies the second object page.
    pages[DATA].extend(bytes([seed^0x91])*4096)
    expected[DATA].extend(bytes([seed^0x91])*4096)
    expected[DATA][0x1680:0x1686]=cfg_data+bytes(effective)
    return regs,args,pages,expected,outcome,cfg_data,tuple(effective),len(inside)


def fixture_publish(frame,table,mode,seed):
    pages={DATA:bytearray([seed])*4096,STACK:bytearray([seed^0x33])*4096}
    regs=[0x70190100+i for i in range(13)]
    regs[5]=DATA
    count,untouched_flag=mode
    node,backing=DATA+0x600,DATA+0x800
    actor=DATA+0x900
    pack_into("<I",pages[DATA],backing+8-DATA,actor)
    pack_into("<III",pages[DATA],0x240,node,0,count)
    pack_into("<III",pages[DATA],0x600,backing,0,untouched_flag)
    pack_into("<IBB",pages[DATA],actor-DATA,table,0x81,0xfe)
    pack_into("<I4H",pages[DATA],actor-DATA+0x10,FRAME_TABLE,*frame)
    expected={page:content.copy() for page,content in pages.items()}
    ready=count!=0 and untouched_flag!=0
    x,y,w,h=frame if ready else (0,0,0,0)
    for off,size,value in ((0x490,1,int(ready)),(0x491,1,0),(0x4a4,2,x),(0x4a6,2,y),
                           (0x4a8,2,w),(0x4aa,2,h),(0x4ac,4,0),(0x4b0,1,0xfe if ready else 0),
                           (0x4b1,1,0x81 if ready else 0)):
        expected[DATA][off:off+size]=value.to_bytes(size,"little")
    return regs,(DATA,),pages,expected,(h if ready else int(count!=0)),None,ready,0


def vote_cases():
    profiles=(((0,0,0),0,2),((9,7,32),0,2),((1,7,128),0,2),((1,1,255),0,14),
              ((255,255,255),1,0),((0,1,128),2**31-1,2))
    yield from product(RECTANGLES,profiles,SAMPLE_MODES,(-1,0),(0x17,0xe3))


def publish_cases():
    modes=((0,0),(1,0),(1,1),(1,0x80000000))
    yield from product(PUB_FRAMES,FACE_TABLES,modes,(0x17,0xe3))


def replay(image,key,observe):
    size,start,call,stop,_=ROWS[key]
    spans=[(start,stop),(key,key+size),*DEPS[key]]
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    im_size=(len(image)+4095)&~4095
    vm.mem_map(BASE,im_size,u.UC_PROT_READ)
    vm.mem_write(BASE,image)
    code_pages={p for lo,hi in spans for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for page in code_pages:
        vm.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page,n in ((DATA,0x2000 if key==VOTE else 0x1000),(STACK,0x1000)):
        vm.mem_map(page,n,u.UC_PROT_READ|u.UC_PROT_WRITE)
    if key==VOTE:
        for page,n in ((BANK,0x4000),(POINTS,0x1000)):
            vm.mem_map(page,n,u.UC_PROT_READ)
    pcs,arrival=[],[]
    if observe:
        def code(vm,pc,width,_):
            assert any(lo<=pc and pc+width<=hi for lo,hi in spans),hex(pc)
            pcs.append(pc)
            if pc==key:
                n=4 if key==VOTE else 1
                arrival.append((tuple(vm.reg_read(register) for register in REG[:n]),vm.reg_read(a.UC_ARM_REG_LR)))
        vm.hook_add(u.UC_HOOK_CODE,code)
    digest=sha256()
    histogram=Counter()
    visited=set()
    longest=0
    cases=vote_cases() if key==VOTE else publish_cases()
    for fixture in cases:
        pcs.clear()
        arrival.clear()
        values=(fixture_vote if key==VOTE else fixture_publish)(*fixture)
        regs,args,pages,expected,outcome,config,route,inside=values
        for page,contents in pages.items():
            vm.mem_write(page,bytes(contents))
        if config is not None:
            for offset,byte in zip((0x2c,0xc8,0xc9),config):
                vm.mem_write(CFG+offset,bytes([byte]))
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,0x13000001)
        for reg,value in zip(REG,regs):
            vm.reg_write(reg,value)
        vm.emu_start(start|1,stop,count=50000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REG[0])==outcome,(hex(key),fixture,vm.reg_read(REG[0]),outcome)
        assert [vm.reg_read(reg) for reg in REG[4:12]]==regs[4:12]
        for page,model in expected.items():
            if page==STACK:
                assert vm.mem_read(page,0x740)==model[:0x740] and vm.mem_read(SP,0x800)==model[0x800:]
            else:
                got=vm.mem_read(page,len(model))
                assert got==model,(hex(key),fixture,hex(page),[(hex(i),b,c) for i,(b,c) in enumerate(zip(got,model)) if b!=c][:20])
                if page==DATA:
                    digest.update(got)
        if observe:
            assert arrival==[(args,stop|1)]
            if key==VOTE:
                sentinel = fixture[-2]
                assert pcs.count(0x63da73cc)==(0 if sentinel==-1 else VOTE_COUNT)
                assert pcs.count(0x63d9b7a0)==(0 if sentinel==-1 else inside)
            else:
                assert pcs.count(FACE_GETTER)==4*route
            longest=max(longest,len(pcs))
            visited.update(pcs)
        histogram[outcome if key==VOTE else str(int(route))]+=1
        digest.update(outcome.to_bytes(4,"little"))
    return {"cases":sum(histogram.values()),"histogram":dict(histogram),"digest":digest.hexdigest(),
            "observed_max":longest,"observed_pcs":list(map(hex,sorted(visited)))}


def audit(image,index):
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    word=lambda addr:unpack_from("<I",stock(image,addr,4))[0]
    assert word(CFG_SLOT)==CFG
    types={}
    for table in FACE_TABLES:
        assert word(table+0x18)==FACE_GETTER|1 and word(table-8)==0
        name=word(word(table-4)+4)
        types[hex(table)]=stock(image,name,80).split(b"\0")[0].decode("ascii")
    assert set(types.values())=={"N6Camera2FC11DataMonFace8FaceDataE","N6Camera2FC8FaceBaseE"}
    rows={}
    with shards._connect(Path(index)) as connection:
        signals=shards._signals(connection)
    domains=shards._propagate(shards._own_domains(signals),signals)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,(size,start,site,stop,owner) in ROWS.items():
            assert db.execute("select * from function where va between ? and ?",(key,key|1)).fetchall()==[(key,size,"code","prologue")]
            assert domains.get(key,"9R")=="9R"
            assert db.execute("select * from call_edge where callee_va in (?,?)",(key,key|1)).fetchall()==[(site,owner,key,"bl")]
            bl,=md.disasm(stock(image,site,4),site)
            assert (bl.mnemonic,bl.op_str)==("bl",f"#{key:#x}")
            row=stock(image,key,size)
            assert image.count(row)==1
            rows[hex(key)]={"entry":hex(key),"index_size":size,"shard":"9R","caller":hex(owner),
                            "window":[hex(start),hex(site),hex(stop)],"row_sha256":sha256(row).hexdigest(),
                            "body_sha256":sha256(row).hexdigest(),
                            "body_pcs":[hex(i.address) for i in md.disasm(row,key)]}
    return rows,types


def main(image_arg,index):
    image=Path(image_arg).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    rows,types=audit(image,index)
    report={"image":IMAGE_SHA256,"index":logical,"rows":rows,"types":types,"windows":{}}
    for key in ROWS:
        obs,ctl=(replay(image,key,hooks) for hooks in (True,False))
        assert all(obs[field]==ctl[field] for field in ("cases","histogram","digest"))
        row=rows[hex(key)]
        row["unvisited_pcs"]=sorted(set(row["body_pcs"])-set(obs["observed_pcs"]))
        assert not row["unvisited_pcs"], row["unvisited_pcs"]
        report["windows"][hex(key)]={"observed":obs,"hook_free":ctl}
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    main(*sys.argv[1:])
```
