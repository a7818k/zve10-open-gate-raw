# E2647 — Panorama crop coordinates and descriptor publication through the original return

The caller builds the argument frame at `0x638bd7ce`. Its BL at `0x638bd7ee` enters the 554-byte S9R function `0x63d2aca6` and returns to `0x638bd7f2`. [E2622](2622-avcam-panorama-block-alignment-containment-and-geometry-publication.md) established the entry and descriptor stores from a prepared suffix. This replay runs continuously from the original argument setup through row-margin calculation, coordinate rounding, descriptor publication, containment and native return. It starts with staged image records, row endpoints and calibration.

The caller supplies the requested width in the upper half of a word and the requested height in the lower half. The parent swaps the halfwords for the margin calculation in [E2646](2646-avcam-panorama-endpoint-widths-and-residual-extent.md). The requested height becomes its reserve. With nonnegative finite origins and the staged row recipes, the horizontal start is the ceiling of the source X origin plus half of any excess source width, rounded down to whole pixels for the latter term. The crop width is the smaller width rounded down to a multiple of four. The vertical start adds one of the two margins to the ceiling of the Y origin and rounds up to an even pixel. Directions 0 and 3 select the first margin. Directions 1 and 2 select the second. The remaining height accounts for both margins and this alignment, then rounds down to an even number.

The right and bottom guards add the corresponding source origin and source extent in binary32. With the immediately preceding binary32 value below 1 as the X origin and width 640, the source edge rounds to 641. The integer crop edge of 641 passes that comparison. Separate fixtures vary the source and requested heights near the available vertical margin and change the endpoint and calibration fields. Successful direction decoding produces only 0 or 1 for the internal selector, excluding the two instructions in the status-32 fallback on these inputs.

| Result at return | Cases per extraction and profile |
| --- | ---: |
| Success | 2,312 |
| Row-margin rejection | 384 |
| Invalid direction | 4 |
| Source-coordinate rejection | 164 |
| Nested rectangle rejection after publication | 21 |

The observed profile checks the actual margin arguments and results, the crop passed for publication and the ordered descriptor and bound Q15 stores. The hook-free profile checks the complete resulting records. The verifier checks the seven success halfwords, preserved integer registers, D8, stack pointer and guards at the original continuation. Across the 2,885 cases, 1,565 publish to a populated Q15 record. A late containment rejection can leave the Q15 record and descriptor populated while leaving the seven caller output halfwords untouched. Both profiles produce the same digest, and the observed profile reaches 175 of 177 decoded parent instructions.

This advances the E2622 LOCATED row to SPEC_READY for the tested staged photographic geometry contract. The exercise covers the specified row recipes, representable nonnegative origins and the recorded narrowing and rejection boundaries. Arbitrary width or margin wrap, live acquisition and downstream panorama pixel production remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in panorama_crop; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `panorama_crop.py` | `4a4513f8906db0da982c7a231e705087c0dc0320f8259f11aef93d10c57fbdcd` |

## panorama_crop.py

```python
"""Reproduce the panorama crop rectangle from the stock call to native return."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from math import ceil
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
CALL, BL, STOP = 0x638bd7ce, 0x638bd7ee, 0x638bd7f2
PARENT, MARGIN, PUBLISH = 0x63d2aca6, 0x638ba478, 0x63d2b708
ADAPTER, COPY = 0x63d2a720, 0x63d2a41c
GOT_M, CAL, GOT_P, STATE = 0x645a4fa0, 0x6448f9c0, 0x645a3620, 0x6432d684
STACK,SOURCE,ROWS,DESC,SINK = [0x22500000 + i*4096 for i in range(5)]
SP = STACK + 2048
R = [getattr(arm, 'UC_ARM_REG_R'+str(i)) for i in range(13)]
SPANS = ((CALL,STOP),(PARENT,0x63d2aecc),(0x63d2ac06,PARENT),
         (MARGIN-116,0x638ba692),(0x63ab41cc,0x63ab4254),
         (0x63ac3b00,0x63ac3d00),(0x63ac3fc0,0x63ac409a),
         (0x63d2af9e,0x63d2afb0),(0x63d2afc0,0x63d2afce),(0x635d9b28,0x635d9d84),
         (PUBLISH,PUBLISH+4),(0x638b9ba8,0x638b9bcc),(ADAPTER,0x63d2a760),
         (COPY,0x63d2a448),(0x638b9d70,0x638b9d92),(0x63d2aeec,0x63d2af28))


def original_cases():
    # Keep the row layout fixed while changing its extents, crop request and orientation.
    examples = ((640,480,512,256,2.25,4.75),(648,500,304,180,4.5,2.25),
                (6000,4000,4000,3000,0.0,0.0),(201,250,232,288,3.0,11.0),
                (317,511,306,330,1.75,3.5),(129,255,124,80,0.0,0.0))
    for mode,group,direction,index,spec,bound in product(range(5),(1,3,6,8),range(4),
                                                         range(2),examples,(False,True)):
        yield (mode,group,direction,index,*spec,bound,0,0)
    # A nested rectangle displaced by one can fail after partial descriptor publication.
    for ox,oy,dx,dy in product((0.0,0.25,1.75),(0.0,0.75,2.5),(0,1,2),(0,1,2)):
        yield (0,1,0,0,640,480,640,480,ox,oy,True,dx,dy)


    for mode,direction in product((0,4),(4,255)):
        yield (mode,1,direction,0,640,480,512,256,2.25,4.75,True,0,0)


def cases():
    standard=(100,120,13,7,11)
    for case in original_cases():
        yield case,standard
    below=unpack('<f',pack('<I',0x3f7fffff))[0]
    above=unpack('<f',pack('<I',0x3f800001))[0]
    for ox,oy in product((0.5,below,1.0,above),repeat=2):
        yield (0,1,0,0,640,480,640,480,ox,oy,True,0,0),standard
    for mode,cfg,extent,requested,axis in product((1,2),
             ((15,19,3,7,2),(27,31,9,3,2),(29,21,5,4,0)),
             (24,31,32,33,40,47,48,49,64),(1,2,3,15),(0,1,2,3)):
        yield (mode,1,axis,0,128,extent,124,requested,1.25,2.75,True,0,0),cfg


def f32(value):
    return unpack('<f',pack('<f',value))[0]


def model(case,config):
    mode,group,direction,index,sw,sh,rw,rh,ox,oy,bound,dx,dy = case
    first,last,p,q,step=config
    if mode==3:
        return 1, None, None, None
    if mode in (0,4):
        top=bottom=0
    elif mode==1:
        top,bottom=max(0,first-2*p),max(0,last-2*p)
        reverse=(group==6 and direction>=2) ^ (direction in (1,2))
        if reverse ^ bool(index):
            top+=p+q
        else:
            bottom+=p+q
    else:
        # Row indices 0/1 and the two boundary indices 2/4, with scale 11.
        top=first+(index-2)*step
        bottom=last+(4-index)*step
    if min(top,bottom)<0:
        return 1,None,None,None
    room=(sh-((top+bottom)&65535))&0xffffffff
    extra=((room-rh)&65535) if room>rh else 0
    bottom=(bottom+extra)&65535
    margins=(top,bottom,extra)
    if direction>3:
        return 1,margins,None,None
    x=(ceil(ox)+max(0,(sw-rw)//2))&65535
    y0=(ceil(oy)+(bottom if direction in (1,2) else top))&65535
    y=((y0+1)//2*2)&65535
    width=min(sw,rw)//4*4
    height=((y0+sh-top-bottom-y)&65535)//2*2
    if x<ox or y<oy or x+width>f32(ox+sw) or y+height>f32(oy+sh):
        return 1,margins,None,None
    crop=(x,y,width,height)
    descriptor=(64*((width+63)//64),64*((height+63)//64),width,height)
    status=int((dx==1 or dy==1) or
               (dx==2 and width==descriptor[0]) or (dy==2 and height==descriptor[1]))
    return status,margins,crop,descriptor


def replay(blob, observed):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A9)
    pages={p:5 for lo,hi in SPANS for p in range(lo&-4096,((hi-1)&-4096)+1,4096)}
    for addr in (GOT_M,CAL,GOT_P,STATE):
        pages[addr&-4096]=1
    for p,prot in pages.items():
        vm.mem_map(p,4096,prot)
        vm.mem_write(p,blob[p-BASE:p-BASE+4096])
    assert bytes(vm.mem_read(GOT_M,4))==pack('<I',CAL)
    assert bytes(vm.mem_read(GOT_P,4))==pack('<I',STATE)
    assert bytes(vm.mem_read(STATE+0x5c,4))==bytes(4)
    for p in (STACK,SOURCE,ROWS,DESC,SINK):
        vm.mem_map(p,4096,1 if p in (SOURCE,ROWS) else 3)
    vm.reg_write(arm.UC_ARM_REG_C1_C0_2,0xf00000)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,1<<30)
    vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
    trace,stores=set(),[]
    made=[]
    def step(cpu,pc,size,_):
        assert any(lo<=pc and pc+size<=hi for lo,hi in SPANS),hex(pc)
        if PARENT<=pc<0x63d2aecc:
            trace.add(pc)
        if pc==MARGIN:
            made.append(('input',cpu.reg_read(R[3])))
        if pc==PUBLISH:
            made.append(tuple(cpu.reg_read(reg) for reg in R[:4]))
        if pc==0x63d2ad06 and cpu.reg_read(R[0])==0:
            addr=cpu.reg_read(arm.UC_ARM_REG_SP)
            z,b,a=unpack_from('<3H',cpu.mem_read(addr+0x30,6))
            made.append((a,b,z))
    def write(cpu,access,addr,size,value,_):
        if not STACK<=addr<STACK+4096:
            stores.append((addr,size,value% (1<<(8*size))))
    if observed:
        vm.hook_add(u.UC_HOOK_CODE,step)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    counts=Counter()
    digest=sha256()
    for case,config in cases():
        first,last,p,q,padding=config
        vm.mem_write(CAL+0x18,bytes((p,q,padding)))
        vm.mem_write(ROWS,pack('<9H',0,10,9+first,0,3,200,0,20,19+last))
        mode,group,direction,index,sw,sh,rw,rh,ox,oy,bound,dx,dy=case
        status,margins,crop,descriptor=model(case,config)
        src=bytearray(4096)
        pack_into('<H2xIffHH',src,0,3,ROWS,ox,oy,sw,sh)
        vm.mem_write(SOURCE,bytes(src))
        desc=bytearray(b'\x96'*4096)
        pack_into('<10H',desc,0x14,0,0,dx==2,dy==2,0,0,dx==1,dy==1,0,0)
        vm.mem_write(DESC,bytes(desc))
        vm.mem_write(SINK,b'\xa7'*4096)
        vm.mem_write(STATE+0x5c,pack('<I',SINK if bound else 0))
        frame=bytearray(b'\x98'*4096)
        pack_into('<5I',frame,2048+0x68,8,index,3,4,group)
        pack_into('<I',frame,2048+0x84,(rw<<16)|rh)
        vm.mem_write(STACK,bytes(frame))
        saved=[0x14710000+i for i in range(8)]
        saved[1:3]=[DESC,SOURCE]
        saved[6:8]=[mode,direction]
        for reg,val in zip(R[4:12],saved,strict=True):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_D8,0xc025000012345678)
        made.clear()
        stores.clear()
        try:
            vm.emu_start(CALL|1,STOP,count=10000)
        except u.UcError as ex:
            raise RuntimeError(f'{case} at {vm.reg_read(arm.UC_ARM_REG_PC):#x}') from ex
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(arm.UC_ARM_REG_D8)==0xc025000012345678
        assert [vm.reg_read(reg) for reg in R[4:12]]==saved
        assert vm.reg_read(R[0])==status,(case,'status',vm.reg_read(R[0]),status)
        sink=bytearray(b'\xa7'*4096)
        expected=[]
        if crop:
            x,y,width,height=crop
            if bound:
                expected.extend([(SINK+0x14,4,x*32768),(SINK+0x1c,4,width),
                                 (SINK+0x20,4,height),(SINK+0x18,4,y*32768)])
            pw,ph,_,_=descriptor
            expected.extend((DESC+i,2,val) for i,val in ((0x14,pw),(0x1c,width),(0x1e,height),
                                                         (0x24,width),(0x26,height),(0x16,ph)))
        for addr,size,val in expected:
            target,offset=(sink,addr-SINK) if SINK<=addr<SINK+4096 else (desc,addr-DESC)
            target[offset:offset+size]=val.to_bytes(size,'little')
        if not status:
            frame[2048+0x88:2048+0x96]=pack('<7H',*margins,sw,sh,crop[2],crop[3])
        assert vm.mem_read(STACK,1536)==frame[:1536]
        assert vm.mem_read(SP+28,2048-28)==frame[2048+28:],(case,'caller output')
        assert vm.mem_read(SOURCE,4096)==src
        assert vm.mem_read(SINK,4096)==sink and vm.mem_read(DESC,4096)==desc,(case,'publication')
        if observed:
            assert made==[('input',(rh<<16)|rw)]+([margins] if margins else [])+([crop] if crop else []),(case,made,margins,crop)
            assert stores==expected,(case,stores,expected)
        counts['calls']+=1
        counts['success' if status==0 else 'margin_exit' if margins is None else 'direction_exit' if direction>3 else 'containment_exit' if crop is not None else 'coordinate_exit']+=1
        counts['bound_publication']+=bool(crop and bound)
        digest.update(pack('<I',status)+desc+sink+frame[2048+0x88:2048+0x96])
    return dict(counts,digest=digest.hexdigest()),sorted(trace)


def main():
    if not __debug__:
        raise RuntimeError('Enable Python assertions')
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert u.__version__=='2.1.4'
    index=Path(sys.argv[2]).resolve()
    identity=verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select va,size from function where va in (?,?) order by va',(PARENT,ADAPTER+4)).fetchall()==[(ADAPTER+4,70),(PARENT,554)]
        for site,entry in ((BL,PARENT),(0x63d2ad02,MARGIN),(0x63d2ae6c,PUBLISH),
                           (0x638b9bc0,ADAPTER),(0x63d2a756,COPY)):
            assert db.execute('select callee_va,kind from call_edge where site_va=?',(site,)).fetchall()==[(entry,'bl')]
    traced,starts=replay(image,True)
    clean,_=replay(image,False)
    assert traced==clean
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    decoded={i.address for i in thumb.disasm(image[PARENT-BASE:0x63d2aecc-BASE],PARENT)}
    assert len(decoded)==177 and decoded-set(starts)=={0x63d2aebc,0x63d2aebe}
    print(json.dumps(dict(image=IMAGE_SHA256,index=identity,unicorn=u.__version__,profiles=clean,
                          parent_starts=list(map(hex,starts))),indent=2))


if __name__=='__main__':
    main()
```
