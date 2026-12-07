# E2642 — Mode-zero shading coordination from scale selection to final records

For ordinary mode-zero records the stock parent at `0x6398c468` loads two word-sized dimensions and writes a descriptor containing the local buffer pointer, the logical width shifted right by two, and the original height. Source widths 24 through 27 all produce 6. A separate cleared-path ABI fixture supplies width `0x80010003` and height `0x10001` and obtains `0x20004000` and `0x10001`. This last fixture measures the field widths only.

The unity route requires `u32(src+8) == 0x01010101`, `(u32(src+0xdc) & 0xffffff00) == 0x01010100`, and `u8(src+0xe0) == 1`. Independent byte changes distinguish each condition and the ignored neighbors at +0xdc and +0xe1. After an admission failure a calibration clear byte equal to 1 clears the two outer groups and skips the writers. Clear bytes 0 and 2 allow the writers to run. Every route clears the two middle groups before returning.

The native entry returns through default, two-knot and four-knot scale selection. In the directed fixtures these give 255, 51 and 124 respectively. On the writing route the parent sends the computed scale and the same five-word workspace first to group 0, then to group 3. Override bit 0 selects replacement inputs for the producer. Override bit 1 replaces the packed halfwords before publication. Selectors 1, 2, 3 and 16 exercise the four distinct bank layouts, with 17 outside the published range. Gate 5 permits publication, and the clear route skips it even with gate 5. The verifier checks the complete ordered sequence of object and bank stores with distinct group values. Among the directed cases the last clipping flags for groups 0 and 3 are respectively 0 and 1, so the shared flag location records group 3 last.

Each extraction ran 394 cases per profile, split into 100 default, 193 two-knot and 101 four-knot cases. There were 20 clears and 116 publications. A separate hook-free machine matched the full 4 KiB destination, both bank pages, the source, descriptor, stack guards and native return. [E2637](2637-avcam-yc-companion-shading-coefficient-writers.md) covers default-mode handoffs across ratios and geometries, [E2640](2640-avcam-yc-four-knot-shading-scale-through-companion-return.md) covers the parent instruction and branch union, [E2636](2636-avcam-yc-shading-halfword-ratios-and-bank-publication.md) checks the distinct halfword rescaler, and [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) establishes the packer across all sixteen routed selectors.

This record advances the existing E2637 DECOMPILED grade to SPEC_READY for the same 288-byte parent and its ordinary mode-zero coordination, with populated disjoint records, admitted numerical inputs and staged calibration. The underlying helpers have their own credits. Production of live calibration, later bank use, other modes and physical image response remain open.

## Reproduction

Save `four_knot_parent.py` from [E2640](2640-avcam-yc-four-knot-shading-scale-through-companion-return.md) in the same directory. Save `shading_packer.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in parent_controls; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `parent_controls.py` | `fa2f2b789690239c9b294c2781b94a6267d377baae59fbc07bb6c90fd085e6d1` |

## parent_controls.py

```python
"""Directed parent-entry controls for ordinary YC shading records."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

import four_knot_parent as base
import shading_packer as packer
from index_identity import IMAGE_SHA256, verify_index

MASK = 0xffffffff
SCALE2 = 0x63948988
BANK0 = base.BANK & -4096
OUT = base.OUT
CANARY = 0x9696
# Each five-halfword replacement is stored in producer order.
RAW = (23,-49,71,-89,-13, 103,-109,113,-127,131,
       -137,139,-149,151,-157, -19,37,-61,79,8191)


def cases():
    for selector,gate,override,kind in product((1,2,3,16,17),(0,4,5,6,255),
                                              range(4),("default","two","four")):
        yield selector,gate,override,kind,27,32,0,0
    for width, change, clear in product((24,25,26,27),range(7),(0,1,2)):
        yield 1,5,1,"two",width,32,change,clear
    for gate,clear in product((4,6,0x85),(0,1,2)):
        yield 3,gate,2,"two",25,32,1,clear
    yield 1,5,1,"four",0x80010003,0x10001,1,1


def replay(image, trace):
    vm=base.u.Uc(base.u.UC_ARCH_ARM,base.u.UC_MODE_THUMB)
    ranges = (*base.CODE,(0x6398b4e8,0x6398b51e),(0x6398b576,0x6398b578),
              (SCALE2,0x6394899a),(0x6394899c,0x63948a12),(0x63948a1e,0x63948a24))
    pages={p:5 for lo,hi in ranges for p in range(lo & -4096,((hi-1)&-4096)+1,4096)}
    for page in (0x645a6000,0x645a8000,0x645a9000,0x645ac000,0x645aa000,
                 base.KNOT&-4096,base.CAL&-4096,base.OVERRIDE&-4096,
                 base.GATE&-4096,0x63e63000):
        pages[page]=1
    pages[BANK0]=pages[BANK0+4096]=3
    for page,perm in pages.items():
        vm.mem_map(page,4096,perm)
        vm.mem_write(page,image[page-base.BASE:page-base.BASE+4096])
    for page,perm in ((base.STACK,3),(base.SRC,1),(OUT,3),(base.RET,5),
                      (base.GRID,1),(base.MAP1,1),(base.MAP2,1),(base.SAMPLES,1)):
        vm.mem_map(page,4096,perm)
    vm.mem_write(base.GRID,bytes((1,1,1,1))+bytes(8)+pack("<2I",base.MAP1,base.MAP2))
    for j,key in enumerate((29,28,31,30,33,32,35,34)):
        addr=base.SAMPLES+2*j
        vm.mem_write(addr,pack("<h",101+19*j))
        vm.mem_write(base.MAP2+4*(key-27 if key<32 else key-16),pack("<I",addr))
    vm.mem_write(base.KNOT+0x88,pack("<4H",*base.AXIS))
    vm.mem_write(base.CAL+0x1f3,bytes(base.ROW))
    vm.mem_write(base.CAL+0x202,pack("<2H",400,80))
    vm.mem_write(base.OVERRIDE+0x110,pack("<20h",*RAW))
    original_row = image[0x63e63152-base.BASE:0x63e63156-base.BASE]
    assert original_row==pack("<2H",0,255)
    writes, entries, helpers = [],[],[]
    def observe(cpu,pc,size,_):
        assert any(lo<=pc and pc+size<=hi for lo,hi in ranges),hex(pc)
        if pc in base.EDGES.values():
            args=tuple(cpu.reg_read(reg) for reg in base.R[:4])
            buffer=unpack_from("<5i",cpu.mem_read(base.LOCAL,20))
            entries.append((pc,args,buffer))
        if pc in (base.INIT,base.BRACKET,base.U8,SCALE2):
            helpers.append((pc,cpu.reg_read(base.arm.UC_ARM_REG_LR)&~1))
    def record(cpu,kind,addr,size,value,_):
        if not base.STACK<=addr<base.STACK+4096:
            writes.append((addr,size,value% (1<<(size*8))))
    if trace:
        vm.hook_add(base.u.UC_HOOK_CODE,observe)
        vm.hook_add(base.u.UC_HOOK_MEM_WRITE,record)
    counts=Counter()
    flag_pairs=set()
    digest=sha256()
    for selector,gate,override,kind,width,height,change,clear in cases():
        src=bytearray(4096)
        pack_into("<I",src,0,selector)
        src[8:12]=bytes((1,1,1,1))
        src[0xdc:0xe4]=bytes((0,1,1,1,1,0,0,0))
        # Change one byte at a time in each admission input, including ignored neighbors.
        if change:
            index=(0,9,0xde,0xe0,0xdc,0xe1,0xdf)[change]
            src[index]=3
        admitted=change in (0,4,5)
        skip=not admitted and clear==1
        pack_into("<4H",src,0x48,1,1,1,1)
        pack_into("<I",src,0x50,width)
        pack_into("<I",src,0x5c,height)
        pack_into("<2H",src,0x9e,160,20)
        pack_into("<I",src,0x130,base.GRID)
        vm.mem_write(base.SRC,bytes(src))
        vm.mem_write(base.CAL+0x1c7,bytes((255,0)))
        vm.mem_write(base.CAL+0x1fd,bytes([kind!="default"]))
        vm.mem_write(base.CAL+0x200,bytes((kind=="two",clear)))
        vm.mem_write(base.OVERRIDE+0x140,bytes([override]))
        vm.mem_write(base.GATE,bytes([gate]))
        vm.mem_write(BANK0,b"\xa5"*8192)
        vm.mem_write(OUT,b"\x96"*4096)
        vm.mem_write(base.STACK,b"\x96"*4096)
        saved=tuple(0xc3410000+i for i in range(8))
        for reg,value in zip(base.R[4:12],saved,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(base.R[0],OUT)
        vm.reg_write(base.R[1],base.SRC)
        vm.reg_write(base.arm.UC_ARM_REG_SP,base.SP)
        vm.reg_write(base.arm.UC_ARM_REG_LR,base.RET|1)
        writes.clear()
        entries.clear()
        helpers.clear()
        vm.emu_start(base.PARENT|1,base.RET,count=15000)
        assert vm.reg_read(base.arm.UC_ARM_REG_PC)==base.RET
        assert vm.reg_read(base.arm.UC_ARM_REG_SP)==base.SP
        assert tuple(vm.reg_read(reg) for reg in base.R[4:12])==saved

        # The two-knot ordinates 0 and 255 are evaluated at 60/300.
        # The first four-knot segment runs from 40 to 180, evaluated at 60/100.
        scale={"default":255,"two":51,"four":124}[kind]
        expected=[(OUT+0x6a,2,scale)]
        expected.extend((OUT+i,2,0) for i in range(0x6c,0x74,2))
        expected.append((OUT+0x68,1,0))
        bank=bytearray(b"\xa5"*8192)
        obj=bytearray(b"\x96"*4096)
        flags=[]
        buffers=[]
        gate_enabled=gate if 1<=selector<=16 else 0
        if not skip:
            record=[CANARY]*20
            for lane,grid in ((0,(101,120,139,158,0)),(3,(177,196,215,234,0))):
                inputs=RAW[lane*5:lane*5+5] if override&1 else grid
                coeff=[base.tz(x*scale,255) for x in inputs[:4]]+[inputs[4]]
                buffers.append(tuple(coeff))
                if lane==0 and gate_enabled==5:
                    offset = {1:0x738,2:0xb74,3:0xfb0,16:0x2fc}[selector]
                    expected.extend((base.BANK+offset+4*j,4,v&MASK) for j,v in enumerate(coeff))
                raw,values,stores=packer.predict(coeff,width>>2,height,lane,selector,gate_enabled,
                                                 override,OUT+0x40,record,[v&65535 for v in RAW])
                expected.extend(stores)
                flags.append(int(values[0]!=raw[0]))
                for addr,size,value in stores:
                    if OUT+0x40<=addr<OUT+0x68:
                        record[(addr-OUT-0x40)//2]=value
            if gate_enabled==5:
                flag_pairs.add(tuple(flags))
        else:
            expected.extend((OUT+i,2,0) for i in (*range(0x48,0x3e,-2),*range(0x66,0x5c,-2)))
        expected.extend((OUT+i,2,0) for i in (*range(0x52,0x48,-2),*range(0x5c,0x52,-2)))
        for addr,size,value in expected:
            if OUT<=addr<OUT+4096:
                target,idx=obj,addr-OUT
            else:
                target,idx=bank,addr-BANK0
            assert 0<=idx<=len(target)-size
            target[idx:idx+size]=value.to_bytes(size,"little")
        assert vm.mem_read(OUT,4096)==obj
        assert vm.mem_read(BANK0,8192)==bank
        assert vm.mem_read(base.SRC,4096)==src
        assert vm.mem_read(base.STACK,1536)==b"\x96"*1536
        assert vm.mem_read(base.SP,2048)==b"\x96"*2048
        desc=pack("<3I",base.LOCAL,width>>2,height)
        assert vm.mem_read(base.LOCAL+20,12)==desc
        if trace:
            assert writes==expected,((selector,gate,override,kind,change,clear),writes,expected)
            assert [pc for pc,_,_ in entries]==list(base.EDGES.values())[:3 if skip else 9]
            for idx,lane,vals in zip((3,6),(0,3),buffers):
                assert entries[idx][1]==(base.LOCAL,base.SRC,scale,lane)
                assert entries[idx+1][1:]==((base.LOCAL,base.SRC,0,lane),vals)
                assert entries[idx+2][1:]==((OUT+0x40,base.SRC,base.LOCAL+20,lane),vals)
            htypes={"default":[], "two":[(base.INIT,0x6398b4f0),(base.BRACKET,0x6398b512),(SCALE2,0x6398b51c)],
                    "four":[(base.INIT,0x6398b526),(base.BRACKET,0x6398b536),(base.U8,0x6398b56a)]}
            assert helpers==htypes[kind]
        counts[kind]+=1
        counts["cleared"]+=skip
        counts["publications"]+=(gate_enabled==5 and not skip)
        digest.update(desc+obj+bank)
    assert (0,1) in flag_pairs
    return dict(counts,digest=digest.hexdigest(),flag_pairs=sorted(flag_pairs))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert base.u.__version__=="2.1.4"
    index=Path(sys.argv[2]).resolve()
    identity=verify_index(index)
    with sqlite3.connect(index.as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select size from function where va=?",(base.PARENT,)).fetchall()==[(288,)]
        for site,target in base.EDGES.items():
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[(base.PARENT,target,"bl")]
    observed=replay(image,True)
    clean=replay(image,False)
    assert observed==clean
    print(json.dumps(dict(image=IMAGE_SHA256,index=identity,unicorn=base.u.__version__,profiles=observed),indent=2))
```
