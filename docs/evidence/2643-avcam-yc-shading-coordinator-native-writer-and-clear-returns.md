# E2643 — YC shading coordinator writer and clear returns

The stock parent at `0x6398b5a0` writes its scale, clears four state halfwords and loads the calibration shift before branching on subtype. The subtype-zero writer uses a stack descriptor with a shared five-word workspace, one quarter of the source width, and the original height. It shapes, rescales and packs lanes 0 and 3 in that order. The parent clears lanes 1 and 2 after the packer bank copy, so these lanes can differ between the bank and the returned object. On the non-unity clear route, the parent skips packing and zeros 20 halfwords for subtype zero or 32 for subtype one. Both clear routes preserve bank canaries even at gate 5.

Each stock extraction completes 5,120 writer and 3,840 clear cases in each of two profiles. The observed profile verifies exact call sites, handoffs, intermediate vectors and ordered stores and reaches 180 distinct parent instruction starts. The hook-free profile checks the same return state, descriptors, whole object and bank pages. Both profiles use staged geometry, grids and calibration and a 15,000-instruction cap per case.

[E2635](2635-avcam-yc-shading-coefficient-producer-to-bank-publication.md) owns the 568-byte parent row, which remains DECOMPILED with zero dashboard delta. The stock packer follows the independently checked [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) model. [E2649](2649-avcam-yc-shading-dual-width-unequal-positive-caller-returns.md) and [E2650](2650-avcam-yc-shading-dual-width-override-and-bank-publication.md) follow the nonzero-subtype writer with two positive widths. Invalid geometry, live calibration provenance and downstream consumption remain open.

## Reproduction

Save `shading_packer.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory. Save `shape.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_shading_coordinator; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_shading_coordinator.py` | `74ec76204fd80c5ebb73e48f866082ef7aaa845a79adc495117012cc065298b4` |

## yc_shading_coordinator.py

```python
"""Verify stock YC shading coordinator writer and clear returns."""
import sys

if not __debug__:
    raise SystemExit("Run with assertions enabled (without -O or PYTHONOPTIMIZE).")
sys.dont_write_bytecode = True

from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack

import unicorn as u
from unicorn import arm_const as arm
from index_identity import verify_index
from shading_packer import predict, RAW, CANARY, ENTRY, CLIP
from shape import BASE, CODE, RO, SRC, GRID, MAP1, MAP2, BANK, STACK, SP, CAL
from shape import OVERRIDE, R, bank_index, stock, trunc

PARENT, RESCALE = 0x6398b5a0, 0x63983784
GATE, PUBLICATION, KNOT = 0x6433bc8f, 0x6435cc38, 0x64332340
OUT, RET, FRAME = STACK+4096, STACK+8192, SP-88
LOCAL = FRAME+12
OFFSETS = {1:0x738, 3:0xfb0, 7:0xb74, 16:0x2fc}
PREFIX = {0x6398b5aa:0x6398b4bc, 0x6398b5b6:0x63d44df4, 0x6398b5c2:0x6398a418}
UNITY = (0x6398b608,0x6398b614,0x6398b620,0x6398b62c,0x6398b692,0x6398b69e)
OTHER = (0x6398b662,0x6398b66e,0x6398b67a,0x6398b686,0x6398b692,0x6398b69e)
TARGETS = (0x6398a2bc,RESCALE,ENTRY)*2
ROUTES = ((0,(1,1,1,1),1),(0,(3,2,7,5),0),(0,(0,2,7,5),0),
          (0,(3,2,0,5),0),(0,(1,1,1,2),1),(0,(3,2,7,5),1),(1,(3,2,7,5),1))
RANGES = (*CODE,(PARENT,0x6398b6ba),(0x6398b6ba,0x6398b6e0),
          (0x6398b6f4,0x6398b748+2),(0x6398b79a,0x6398b7c2),
          (RESCALE,0x639838fc),(ENTRY,0x6398b0a8),(CLIP,0x6398a4a4),
          (0x6398b4bc,0x6398b58c),(0x63d44df4,0x63d44e08),(0x6398a418,0x6398a428),
          (0x63d40d10,0x63d40daa),(0x639488e8,0x63948980),
          (0x63948988,0x63948a24))

def replay(image, trace):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {p:5 for lo,hi in RANGES for p in range(lo & -4096,hi,4096)}
    bank_pages = {(PUBLICATION+off)&-4096 for off in OFFSETS.values()}
    pages.update({p:1 for p in (0x645a6000,0x645a8000,0x645aa000,KNOT&-4096,
                                CAL&-4096,OVERRIDE&-4096,GATE&-4096,0x63e63000,*(p for p,_ in RO))})
    pages.update(dict.fromkeys(bank_pages,3))
    for p,perm in pages.items():
        vm.mem_map(p,4096,perm)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,perm in ((SRC,1),(GRID,1),(MAP1,1),(MAP2,1),(BANK,1),(STACK,3),(OUT,3),(RET,5)):
        vm.mem_map(p,4096,perm)
    vm.mem_write(GRID, bytes((1,1,1,1))+bytes(8)+pack('<2I',MAP1,MAP2))
    samples = (-317,205,91,-129,177,-196,215,-234)
    for j,key in enumerate((29,28,31,30,33,32,35,34)):
        vm.mem_write(BANK+2*j,pack('<h',samples[j]))
        vm.mem_write(MAP2+4*bank_index(key),pack('<I',BANK+2*j))
    for off in (0x32,0x88):
        vm.mem_write(KNOT+off,pack('<4H',100,200,300,400))
    vm.mem_write(CAL+0x1f3,bytes((40,180,90,240,240,90,180,40)))
    vm.mem_write(CAL+0x202,pack('<2H',300,100))
    vm.mem_write(CAL+0x26a,b'\0')
    calls, writes, coverage = [], [], set()
    targets = set((*PREFIX.values(),*TARGETS))

    def observe(cpu,pc,width,_):
        assert any(lo<=pc and pc+width<=hi for lo,hi in RANGES),hex(pc)
        if PARENT<=pc<0x6398b7c2:
            coverage.add(pc)
        if pc in targets:
            args = tuple(cpu.reg_read(reg) for reg in R[:4])
            payload = unpack('<5i',cpu.mem_read(LOCAL,20)) if pc in (RESCALE,ENTRY) else None
            calls.append((cpu.reg_read(arm.UC_ARM_REG_LR)-5,pc,args,payload))

    def write(cpu,kind,addr,size,value,_):
        if not STACK<=addr<addr+size<=SP:
            writes.append((addr,size,value & ((1<<(8*size))-1)))

    if trace:
        vm.hook_add(u.UC_HOOK_CODE,observe)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
        vm.hook_add(u.UC_HOOK_MEM_INVALID, lambda cpu,k,a,n,v,d:
                    print(hex(cpu.reg_read(arm.UC_ARM_REG_PC)),hex(a),file=sys.stderr) or False)

    results = []
    for (subtype,ratio,clear), selector, (mode,enabled,pair,ordinate), gain, shift, gate, geometry, flags in product(
            ROUTES,OFFSETS,((0,0,0,255),(1,0,0,255),(0,1,0,110),(1,1,0,165),(0,1,1,64)),(113,255),(0,3),
            (0,5),((24,32),(6000,4000)),(0,1,2,3)):
        width,height = geometry
        scale = ordinate*gain//255
        unity = ratio == (1,1,1,1)
        bypass = clear and not unity
        source = bytearray(4096)
        pack_into('<I',source,0,selector)
        source[4] = subtype
        source[8:12] = bytes([7]*4)
        pack_into('<2I',source,0x1c,width,height)
        pack_into('<I',source,0x24,width+32)
        pack_into('<2I',source,0x2c,width,height)
        pack_into('<I',source,0x40,width+16)
        pack_into('<I',source,0x80,mode)
        pack_into('<H',source,0x9e,150)
        pack_into('<H',source,0xa2,150)
        source[0xdd:0xe1] = bytes(ratio)
        pack_into('<I',source,0x130,GRID)
        vm.mem_write(SRC,bytes(source))
        vm.mem_write(CAL+0x1c7,bytes((gain,shift)))
        vm.mem_write(CAL+0x1fd,bytes((enabled,enabled)))
        vm.mem_write(CAL+0x200,bytes((pair,clear)))
        vm.mem_write(CAL+0x1d4,b'\0')
        vm.mem_write(GATE,bytes([gate]))
        vm.mem_write(OVERRIDE+0x140,bytes([flags]))
        raw = list(RAW)
        for lane,coeff in ((0,(113,-201,307,-415,-53)),(3,(-701,503,-389,277,129))):
            if flags&1:
                raw[5*lane:5*lane+5] = [x&65535 for x in coeff]
        vm.mem_write(OVERRIDE+0x110,pack('<20H',*raw))

        obj = bytearray(b'\x96'*4096)
        pack_into('<20H',obj,0,*CANARY)
        for p in bank_pages:
            vm.mem_write(p,b'\xa5'*4096)
        vm.mem_write(OUT,bytes(obj))
        vm.mem_write(STACK,b'\x96'*4096)
        saved = tuple(0x11110000+i for i in range(4,12))
        for reg,value in zip(R[4:12],saved,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(R[0],OUT)
        vm.reg_write(R[1],SRC)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        banks = {p:bytearray(b'\xa5'*4096) for p in bank_pages}
        expected = [(OUT+0x6a,2,scale),*((OUT+i,2,0) for i in range(0x6c,0x74,2)),(OUT+0x68,1,shift)]
        handoffs = []
        lane_results = []
        if not bypass:
            sites = UNITY if unity else OTHER
            initial = list(CANARY)
            for lane in (0,3):
                base = 0 if lane==0 else 4
                inputs = (unpack('<5h',pack('<5H',*raw[5*lane:5*lane+5])) if flags&1
                          else (*samples[base:base+4],0))
                shaped = [trunc(x*scale,255) for x in inputs[:4]]+[inputs[4]]
                a,b,c,d,e = shaped
                h,hd,v,vd = ratio
                if h and v:
                    a,b = trunc(a*h*h,hd*hd),trunc(b*h,hd)
                    c,d = trunc(c*v*v,vd*vd),trunc(d*v,vd)
                resized = [trunc(x,1<<shift) for x in (a,b,c,d,e)]
                if gate==5 and lane==0:
                    expected.extend((PUBLICATION+OFFSETS[selector]+4*j,4,x&0xffffffff)
                                    for j,x in enumerate(resized))
                _,values,stores = predict(resized,width//4,height,lane,selector,gate,flags,OUT,initial,raw)
                expected.extend(stores)
                for address,_,value in stores:
                    if OUT<=address<OUT+40:
                        initial[(address-OUT)//2] = value
                site = sites[0 if lane==0 else 3:]
                handoffs.extend(((site[0],TARGETS[0],(LOCAL,SRC,scale,lane),None),
                                 (site[1],RESCALE,(LOCAL,SRC,shift,lane),tuple(shaped)),
                                 (site[2],ENTRY,(OUT,SRC,FRAME+0x2c,lane),tuple(resized))))
                lane_results.append((shaped,resized,values))
        if subtype:
            offsets = (2,8,14,0,6,12,4,10,50,56,62,48,54,60,52,58,
                       18,24,30,16,22,28,20,26,34,40,46,32,38,44,36,42)
        else:
            outer_clear = (8,6,4,2,0,38,36,34,32,30) if bypass else ()
            offsets = (*outer_clear,18,16,14,12,10,28,26,24,22,20)
        expected.extend((OUT+off,2,0) for off in offsets)
        for addr,size,value in expected:
            page = addr & -4096
            dest = obj if page==OUT else banks[page]
            dest[addr-page:addr-page+size] = value.to_bytes(size,'little')
        calls.clear()
        writes.clear()
        vm.emu_start(PARENT|1,RET,count=15000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(reg) for reg in R[4:12])==saved
        assert vm.mem_read(OUT,4096)==obj,(subtype,ratio,scale,shift,flags)
        assert vm.mem_read(SRC,4096)==source
        assert vm.mem_read(STACK,1400)==b'\x96'*1400
        assert vm.mem_read(SP,2048)==b'\x96'*2048
        descriptor = pack('<3I',LOCAL,width//4,height)
        assert vm.mem_read(FRAME+0x2c,12)==descriptor
        if subtype:
            assert vm.mem_read(FRAME+0x20,12)==pack('<3I',LOCAL,4,height)
        assert vm.mem_read(LOCAL,20)==(b'\x96'*20 if bypass else pack('<5i',*resized))
        for p,data in banks.items():
            assert vm.mem_read(p,4096)==data
        if trace:
            assert [(site,pc) for site,pc,_,_ in calls[:3]]==list(PREFIX.items())
            assert calls[0][2][:2]==calls[1][2][:2]==(OUT,SRC)
            assert calls[2][2][:2]==(OUT+0x68,SRC)
            assert calls[3:]==handoffs,(calls[3:],handoffs)
            assert writes==expected,(writes,expected)
        results.append(dict(subtype=subtype,ratio=ratio,clear=clear,bypassed=bool(bypass),selector=selector,
                            mode=mode,enabled=enabled,pair=pair,gain=gain,scale=scale,shift=shift,gate=gate,
                            geometry=geometry,flags=flags,lanes=lane_results,
                            output=obj[:0x74].hex(),banks=[sha256(banks[p]).hexdigest() for p in sorted(banks)]))
    return results,sorted(coverage)

def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} IMAGE INDEX")
    path, index = map(Path, sys.argv[1:])
    identity = verify_index(index.resolve())
    with sqlite3.connect(index.resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select size from function where va=?',(PARENT,)).fetchall()==[(568,)]
        for site,target in (*PREFIX.items(),*zip(UNITY,TARGETS),*zip(OTHER,TARGETS)):
            assert db.execute("select caller_va,callee_va from call_edge where site_va=? and kind='bl'",
                              (site,)).fetchall()==[(PARENT,target)]
    image = stock(path)
    span = image[PARENT-BASE:PARENT-BASE+568]
    assert image.count(span)==1
    assert sha256(span).hexdigest()==("df53363fb740f58d7bd0b143af2afcddf"
                                       "dc688bf12ef56356b306e72bd31dd6f")
    records,coverage = replay(image,True)
    assert records==replay(image,False)[0]
    receipt = dict(span=sha256(span).hexdigest(),index=identity,image=sha256(image).hexdigest(),
                         unicorn=u.__version__,cases=len(records),profiles=["observed","hook-free"],
                         coverage=coverage,records=records)
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
```
