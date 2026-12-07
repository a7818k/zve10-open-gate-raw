# E2562 — Signed product width in the two optical shading-center routines

The two 396-byte shading-center functions implement the same signed calculation using different ratio records. [E2300](2300-avcam-yc-shading-center-record-layouts.md) established their ordinary center choices, rounding and output order. This record supplies all four original caller windows and distinguishes the word width of the final multiply. Both rows advance from DECOMPILED to SPEC_READY for staged photographic inputs in modes 0, 1 and 2.

| Fixed key | Ratio fields for X and Y (numerator / denominator) | Calling instructions | Caller observations after return |
| --- | --- | --- | --- |
| `0x63989ce4` (CamHead) | Byte `+0xde/+0xdd`, `+0xe0/+0xdf` | `0x63989efe`, `0x6398a02e` | The first reloads X. The second reloads Y and X. |
| `0x6398bdac` (Leo) | Halfword `+0x48/+0x4a`, `+0x4c/+0x4e` | `0x6398bfc8`, `0x6398c142` | The first reloads X. The second reloads X and Y. |

Mode zero or either zero denominator publishes two zero words and returns the first output address in r0. On the active route the stock gate checks calibration bit 4 and the full context word at input +0x64. A set bit with context other than 2 or 3 selects [E2226](2226-avcam-complete-calibration-grid-interpolation.md) signed interpolated centers 36 and 37. The alternate route reads two signed calibration halfwords. For each axis the routine multiplies its signed center by the unsigned numerator and divides toward zero by the positive denominator. This product fits a signed 32-bit word for both record types. When override bit 3 is set and the full input word at +0x7c equals 1, two unsigned override halfwords replace those quotients. The replay distinguishes 1 from 257 at this gate and 2 from 258 at the preceding gate.

The final signed scales come from +0x11c/+0x11a in mode 1 and +0x11e/+0x120 in mode 2, in X/Y order. Multiply each selected quotient by its scale, retain the signed low 32 bits and divide toward zero by 1,024. The original stores X then Y and leaves Y in r0. With center −32,768, numerator 255 or 65,535, denominator 1 and scale −32,768, both routines return an X output of **−1,048,576**. Unbounded multiplication at the two widths would produce 267,386,880 and 68,718,428,160 respectively. In direct-entry fixtures with an aliased output pair, the final word contains Y.

The corrected index has one fixed row at each entry and two incoming BLs per row. Each caller window begins at the original argument setup with the source live in its saved register. The callee writes both words into that caller's actual stack slots, returns, and the window runs through its next one or two coordinate loads. The direct cases compare a full guarded destination page. The caller cases compare the two results, untouched neighboring stack bytes and the values loaded by the caller. Both profiles check SP, relevant preserved registers, source bytes and a lower stack guard. An instruction observer additionally checks exact gate, interpolation and divider arguments, along with the two ordered output stores. The hook-free runs compare the final bytes independently.

For each extraction and observation mode, 378 fixtures at each of the six entry windows produce 2,268 returns. Every window observes all 132 ordinary executable starts and all 21 admitted outcomes of explicit conditional branches. In each window 72 axis products cross the signed-word limit. Four instructions in each invalid-mode report lie outside the domain. The gate fixtures include interpolated centers from a two-cell signed bank with phase 128. E2300 supplies the earlier eight-cell, two-depth calibration fixtures and both interpolation rounding branches.

The original fixed keys, Thumb aliases and indexed byte hashes were checked at `3f861ca7` and `a9f0909a`. E2300 booked the two DECOMPILED grades. [E2304](2304-avcam-camhead-and-leo-shading-center-publication.md), [E2305](2305-avcam-yc-shading-center-bank-layouts.md) and [E2306](2306-avcam-yc-shading-center-three-and-four-output-paths.md) record separate enclosing callers. The grades here cover valid staged calibration tables and aligned result slots in the ordinary modes. Production of those inputs, later caller processing and physical lens calibration remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in center_words; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `center_words.py` | `a94989ad24fbcebdd1b4c43c0f6b1230ad1532e120c752ecbb45d395b97c512f` |

## center_words.py

```python
"""Verify both stock shading-center transforms at all four optical caller sites."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
import sys
import unicorn as u
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE=0x635c6000
A,B=0x63989ce4,0x6398bdac
GATE,MIX,DIV=0x63987b90,0x6398970c,0x635d9da0
S,GRID,MAP,X,Y,OUT,STACK,RET=(0x25100000+4096*i for i in range(8))
SP,CAL,OVR=STACK+0x800,0x64335c58,0x6441d848
CODE=((A,0x63989e5e),(B,0x6398bf26),(GATE,0x63987c18),
      (MIX,0x63989ba2),(0x63983914,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),
      (0x635d9b28,0x635da022))
FORBIDDEN={0x63989e4a,0x6398bf12,0x63987bfc,0x63987c00}
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
# Parent, first argument instruction, BL, stop after caller reads, source register, stack offsets.
SITES = {
    A: ((0x63989e70,0x63989ef8,0x63989efe,0x63989f04,7,4,0),
        (0x63989f8c,0x6398a028,0x6398a02e,0x6398a038,7,12,8)),
    B: ((0x6398bf38,0x6398bfc2,0x6398bfc8,0x6398bfce,6,12,8),
        (0x6398c09c,0x6398c13c,0x6398c142,0x6398c14a,9,4,0))}
# All ordinary local instruction ranges. The out-of-domain mode diagnostic is four instructions.
LOCAL = {A: ((A,0x63989e4a),(0x63989e54,0x63989e5e)),
         B: ((B,0x6398bf12),(0x6398bf1c,0x6398bf26))}
MASK = 2**32-1
PAD = bytes([0xcd])*4096


def signed(word):
    return (word+2**31)%2**32-2**31


def div(x,y):
    return -(abs(x)//y) if x<0 else x//y


def fixtures(limit):
    ratios=((0,0,0,0),(limit,1,1,0),(1,0,limit,1),
            (0,1,limit,1),(limit,1,limit-1,1),(limit-1,limit,limit,limit-1),
            (129,7,253,13))
    scales=((32767,-32768,-32768,32767),(-1,1024,-1024,1),(1023,-1025,1025,-1023))
    # Gate bit, blocked-context word, override bit and override-context word.
    controls=((0,1,0,1),(16,2,8,1),(16,3,8,257),(16,258,8,257),(16,1,0,0),(16,1,8,1))
    return product((0,1,2),ratios,scales,controls)


def membership(image,index):
    identity=verify_index(index)
    expected={}
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        for entry,sites in SITES.items():
            assert db.execute('select va,size,region from function where va in (?,?,?)',
                              (entry-1,entry,entry+1)).fetchall()==[(entry,396,'code')]
            assert list(db.execute('select caller_va,site_va from call_edge where callee_va=? order by site_va',
                                   (entry,)))==sorted(((parent,site) for parent,_,site,*_ in sites),key=lambda p:p[1])
            for _,_,site,*_ in sites:
                op,=decoder.disasm(image[site-BASE:site-BASE+4],site)
                assert (op.mnemonic,op.op_str)==('bl',f'#{entry:#x}')
            pcs=set()
            for a,b in LOCAL[entry]:
                ins=tuple(decoder.disasm(image[a-BASE:b-BASE],a))
                assert sum(x.size for x in ins)==b-a
                pcs.update(x.address for x in ins)
            edges=set()
            for a,b in LOCAL[entry]:
                for op in decoder.disasm(image[a-BASE:b-BASE],a):
                    if op.mnemonic in ('beq','beq.w','bne','bne.w','cbnz'):
                        target=int(op.op_str.split('#')[-1],16)
                        edges.add((op.address,op.address+op.size))
                        if target in pcs: edges.add((op.address,target))
            expected[entry]=(pcs,edges)
    return identity,expected


def execute(image,entry,site_data,observe):
    direct=site_data is None
    if direct:
        start,site,stop=entry,None,RET
        p,q=OUT+16,OUT+24
    else:
        _,start,site,stop,src_reg,off_x,off_y=site_data
        p,q=SP+off_x,SP+off_y
    code=tuple(CODE)+(() if direct else ((start,stop),))
    pages={pc&~4095 for lo,hi in code for pc in range(lo,hi,2)}
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in pages|{0x645a9000,0x645ac000}:
        vm.mem_map(page,4096,5 if page in pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (S,GRID,MAP,X,Y,CAL&~4095,OVR&~4095,OUT,STACK):
        vm.mem_map(page,4096,3 if page in (OUT,STACK) else 1)
    # A two-cell table with a half-phase. The row spacing is one signed halfword.
    grid=bytearray(4096);grid[:4]=bytes((2,1,1,1));pack_into('<II',grid,12,MAP,0)
    vm.mem_write(GRID,bytes(grid));vm.mem_write(MAP+128,pack('<II',X,Y))
    vm.mem_write(X,pack('<2h',-32768,-32766));vm.mem_write(Y,pack('<2h',32767,32765))
    visit=set();edges=set();last=None;calls=[];stores=[];digest=sha256();counts=Counter()
    def step(v,pc,size,_):
        nonlocal last
        if last is not None: edges.add((last,pc))
        last=pc
        assert pc not in FORBIDDEN and any(a<=pc<pc+size<=b for a,b in code),hex(pc)
        if any(a<=pc<b for a,b in LOCAL[entry]): visit.add(pc)
        if pc==entry:
            assert tuple(v.reg_read(r) for r in REG[:3])==(p,q,S)
            if not direct: assert v.reg_read(arm.UC_ARM_REG_LR)==site+5
        if pc in (GATE,MIX,DIV):
            calls.append((pc,v.reg_read(REG[0]),v.reg_read(REG[1])))
    def write(_,kind,addr,size,value,__):
        if SP-400<=addr<addr+size<=SP: return
        assert addr in (p,q) and size==4,(hex(addr),size)
        stores.append((addr,value&MASK))
    if observe:
        vm.hook_add(u.UC_HOOK_CODE,step);vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    wide=entry==B
    for mode,ratio,scales,control in fixtures(65535 if wide else 255):
        nx,dx,ny,dy=ratio;gate,block,override,ctx=control
        src=bytearray(4096)
        pack_into('<I',src,0x130,GRID);pack_into('<H',src,0x90,128)
        pack_into('<I',src,0x64,block);pack_into('<I',src,0x70,mode);pack_into('<I',src,0x7c,ctx)
        pack_into('<4h',src,0x11a,*scales)
        if wide: pack_into('<4H',src,0x48,*ratio)
        else: src[0xdd:0xe1]=bytes((dx,nx,dy,ny))
        vm.mem_write(S,bytes(src))
        vm.mem_write(CAL+0x268,pack('<3B',gate,0,0))
        vm.mem_write(CAL+0x22a,pack('<2h',-32768,32767))
        vm.mem_write(OVR+4,pack('<BB2H',override,0,0xffff,0x8001))
        vm.mem_write(OUT,PAD);vm.mem_write(STACK,PAD)
        args=[]; values=(0,0); active=bool(mode and dx and dy)
        if active:
            args.append((GATE,S,16))
            if gate and block not in (2,3):
                centers=(-32767,32766)
                args.extend(((MIX,S,36),(MIX,S,37)))
            else: centers=(-32768,32767)
            projected=[]
            for n,d,center in zip((nx,ny),(dx,dy),centers,strict=True):
                product_word=center*n
                assert -2**31<=product_word<2**31
                args.append((DIV,product_word&MASK,d));projected.append(div(product_word,d))
            if override and ctx==1: projected=[65535,32769]
            factors=(scales[1],scales[0]) if mode==1 else scales[2:]
            products=[x*y for x,y in zip(projected,factors,strict=True)]
            values=tuple(div(signed(z),1024)&MASK for z in products)
            counts['multiply_wraps']+=sum(signed(z)!=z for z in products)
        regs=[0x77202000+i for i in range(13)]
        if direct:
            q=OUT+(16 if gate==0 else 24)
            regs[:3]=[p,q,S]
        else: regs[src_reg]=S
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        for reg,val in zip(REG,regs,strict=True): vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        last=None;calls.clear();stores.clear()
        vm.emu_start(start|1,stop,count=4500)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REG[0])==(values[1] if active else p)
        expected_stores=list(zip((p,q),values,strict=True))
        if observe:
            assert calls==args,(calls,args)
            assert stores==expected_stores,(stores,expected_stores)
        expected=bytearray(PAD if direct else PAD[2048:])
        for addr,v in expected_stores: pack_into('<I',expected,addr-(OUT if direct else SP),v)
        assert vm.mem_read(OUT if direct else SP,len(expected))==expected
        assert vm.mem_read(STACK,2048-400)==PAD[:2048-400] and vm.mem_read(S,4096)==src
        saved=list(regs[4:12])
        if not direct:
            if site==0x6398a02e:
                saved[6]=values[0]
                assert vm.reg_read(REG[3])==values[1]
            elif site==0x6398c142:
                assert (vm.reg_read(REG[1]),vm.reg_read(REG[3]))==values
            else:
                assert vm.reg_read(REG[3])==values[0]
        assert [vm.reg_read(r) for r in REG[4:12]]==saved
        counts['returns']+=1
        digest.update(repr((ratio,scales,mode,control,values)).encode())
    return dict(counts=counts,sha256=digest.hexdigest()),visit,edges


def main(image_path,index_path):
    image=Path(image_path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical,expected=membership(image,index_path)
    rows={}
    for entry,sites in SITES.items():
        rows[hex(entry)]={}
        for site in (None,*sites):
            traced,visited,edges=execute(image,entry,site,True)
            clean,empty,no_edges=execute(image,entry,site,False)
            assert traced==clean and not empty and not no_edges
            pcs,admitted_edges=expected[entry]
            assert visited==pcs,sorted(hex(v) for v in pcs-visited)
            assert admitted_edges<=edges,admitted_edges-edges
            assert traced['counts']['multiply_wraps']>0
            name=hex(site[2]) if site else 'direct'
            rows[hex(entry)][name]=dict(**traced,ordinary_pcs=len(visited),conditional_edges=len(admitted_edges))
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,rows=rows),indent=2,sort_keys=True))


if __name__=='__main__':
    main(*sys.argv[1:])
```
