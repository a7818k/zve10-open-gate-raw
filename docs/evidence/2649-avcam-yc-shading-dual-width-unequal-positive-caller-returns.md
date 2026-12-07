# E2649 — YC shading packer with unequal positive widths

The two BLs at `0x6398b76e` and `0x6398b796` in the stock parent at `0x6398b5a0` call the 1,860-byte packer at `0x6398a4b0` for lanes 0 and 3. Both descriptors share the coefficient vector and height. Width A is the source word at +0x2c shifted right by two. Width B is the difference of the source words at +0x40 and +0x2c shifted right by two. The independent model evaluates each width with signed low-word products and division toward zero. It checks eight signed-clipped halfwords per lane and store order 0, 3, 6, 1, 4, 7, 2, 5. The parent then clears the two middle lanes.

Each stock extraction completes 1,920 cases per profile, with clipping in 1,484. The observed profile reaches 109 distinct parent instruction starts and checks the call arguments, both packer return snapshots and ordered stores. An uninterrupted hook-free run and a hook-free run paused at both original pack-return PCs check full state and native return. The fixture matrix covers unity and non-unity ratios, including a zero numerator, and uses staged calibration. Each emulation segment is capped at 15,000 instructions.

The [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) packer row remains DECOMPILED, and the [E2635](2635-avcam-yc-shading-coefficient-producer-to-bank-publication.md) parent grade is unchanged. The packed-halfword override and bank publication are disabled in this replay. [E2650](2650-avcam-yc-shading-dual-width-override-and-bank-publication.md) extends the bank and replacement checks and exercises all four valid lane entries. Zero-width and invalid geometry, exhaustive arithmetic boundaries, live calibration provenance and downstream consumption remain open. Dashboard delta is zero.

## Reproduction

Save `shading_packer.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory. Save `shape.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_shading_dual_width; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_shading_dual_width.py` | `cb65770430bf24d842685ab2b8b86a286dca1a6b0a13999961005db3bb49cdc9` |

## yc_shading_dual_width.py

```python
"""Verify both stock YC shading packs with unequal positive widths."""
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
from shading_packer import RAW, CANARY
from shading_dual_lane import evaluate, ORDER

ENTRY, CLIP = 0x6398a4b0, 0x6398a430
from shape import BASE, CODE, RO, SRC, GRID, MAP1, MAP2, BANK, STACK, SP, CAL
from shape import OVERRIDE, R, bank_index, stock, trunc

PARENT, RESCALE = 0x6398b5a0, 0x63983784
GATE, PUBLICATION, KNOT = 0x6433bc8f, 0x6435cc38, 0x64332340
OUT, RET, FRAME = STACK+4096, STACK+8192, SP-88
LOCAL = FRAME+12
OFFSETS = {1:0x738, 3:0xfb0, 7:0xb74, 16:0x2fc}
PREFIX = {0x6398b5aa:0x6398b4bc, 0x6398b5b6:0x63d44df4, 0x6398b5c2:0x6398a418}
SITES = (0x6398b752,0x6398b75e,0x6398b76e,0x6398b77a,0x6398b786,0x6398b796)
TARGETS = (0x6398a2bc,RESCALE,ENTRY)*2
ROUTES = ((1,(1,1,1,1),1),(1,(3,2,7,5),0),(1,(0,2,7,5),0))
RANGES = (*CODE,(PARENT,0x6398b6ba),(0x6398b6ba,0x6398b6e0),
          (0x6398b6f4,0x6398b79a),(0x6398b79a,0x6398b7c2),
          (RESCALE,0x639838fc),(ENTRY,0x6398abde),(CLIP,0x6398a4a4),
          (0x6398b4bc,0x6398b58c),(0x63d44df4,0x63d44e08),(0x6398a418,0x6398a428),
          (0x63d40d10,0x63d40daa),(0x639488e8,0x63948980),
          (0x63948988,0x63948a24))

def replay(image, trace=False, checkpoints=False):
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
    calls, writes, windows, coverage = [], [], [], set()
    targets = set((*PREFIX.values(),*TARGETS))

    def observe(cpu,pc,instruction_size,_):
        assert any(lo<=pc and pc+instruction_size<=hi for lo,hi in RANGES),hex(pc)
        if PARENT<=pc<0x6398b7c2:
            coverage.add(pc)
        if pc in targets or pc in (0x6398b772,0x6398b79a):
            args = tuple(cpu.reg_read(reg) for reg in R[:4])
            payload = unpack('<5i',cpu.mem_read(LOCAL,20)) if pc in (RESCALE,ENTRY) else None
            if pc == ENTRY:
                assert unpack('<I',cpu.mem_read(FRAME,4))[0] == (0 if not windows else 3)
                assert [unpack('<3I',cpu.mem_read(descriptor,12)) for descriptor in args[2:]] == [
                    (LOCAL,width//4,height), (LOCAL,second//4,height)]
            if pc in (0x6398b772,0x6398b79a):
                windows.append(bytes(cpu.mem_read(OUT,64)).hex())
            if pc in targets:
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
            (0,),((24,32,16),(3072,4000,2928),(4000,3000,2000),(2000,3000,4000)),(0,1)):
        width,height,second = geometry
        scale = ordinate*gain//255
        unity = ratio == (1,1,1,1)
        bypass = clear and not unity
        source = bytearray(4096)
        pack_into('<I',source,0,selector)
        source[4] = subtype
        source[8:12] = bytes([7]*4)
        pack_into('<2I',source,0x1c,width,height)
        pack_into('<I',source,0x24,width+second+16)
        pack_into('<2I',source,0x2c,width,height)
        pack_into('<I',source,0x40,width+second)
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
            sites = SITES
            partial = obj[:64]
            expected_windows = []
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
                unclipped, values = evaluate(resized,width//4,second//4,height)
                stores = [(OUT+16*lane+2*j,2,values[j]&65535) for j in ORDER]
                expected.extend(stores)
                for address, _, value in stores:
                    pack_into('<H', partial, address-OUT, value)
                expected_windows.append(partial.hex())
                site = sites[0 if lane==0 else 3:]
                handoffs.extend(((site[0],TARGETS[0],(LOCAL,SRC,scale,lane),None),
                                 (site[1],RESCALE,(LOCAL,SRC,shift,lane),tuple(shaped)),
                                 (site[2],ENTRY,(OUT,SRC,FRAME+0x2c,FRAME+0x20),tuple(resized))))
                lane_results.append((shaped,resized,unclipped,values))
        offsets = (18,24,30,16,22,28,20,26,34,40,46,32,38,44,36,42)
        expected.extend((OUT+off,2,0) for off in offsets)
        for addr,size,value in expected:
            page = addr & -4096
            dest = obj if page==OUT else banks[page]
            dest[addr-page:addr-page+size] = value.to_bytes(size,'little')
        calls.clear()
        writes.clear()
        windows.clear()
        start = PARENT
        if checkpoints:
            for stop, snapshot in zip((0x6398b772,0x6398b79a), expected_windows, strict=True):
                vm.ctl_flush_tb()
                vm.emu_start(start|1,stop,count=15000)
                assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
                assert vm.reg_read(arm.UC_ARM_REG_SP)==FRAME
                assert vm.mem_read(OUT,64).hex()==snapshot
                start = stop
        if checkpoints:
            vm.ctl_flush_tb()
        vm.emu_start(start|1,RET,count=15000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(reg) for reg in R[4:12])==saved
        assert vm.mem_read(OUT,4096)==obj,(geometry,lane_results,unpack("<32h",vm.mem_read(OUT,64)),unpack("<32h",obj[:64]),calls)
        assert vm.mem_read(SRC,4096)==source
        assert vm.mem_read(STACK,1400)==b'\x96'*1400
        assert vm.mem_read(SP,2048)==b'\x96'*2048
        descriptor = pack('<3I',LOCAL,width//4,height)
        assert vm.mem_read(FRAME+0x2c,12)==descriptor
        if subtype:
            assert vm.mem_read(FRAME+0x20,12)==pack('<3I',LOCAL,second//4,height)
        assert vm.mem_read(LOCAL,20)==(b'\x96'*20 if bypass else pack('<5i',*resized))
        for p,data in banks.items():
            assert vm.mem_read(p,4096)==data
        if trace:
            assert [(site,pc) for site,pc,_,_ in calls[:3]]==list(PREFIX.items())
            assert calls[0][2][:2]==calls[1][2][:2]==(OUT,SRC)
            assert calls[2][2][:2]==(OUT+0x68,SRC)
            assert calls[3:]==handoffs,(calls[3:],handoffs)
            assert windows==expected_windows
            assert writes==expected,(writes,expected)
        results.append(dict(subtype=subtype,ratio=ratio,clear=clear,bypassed=bool(bypass),selector=selector,
                            mode=mode,enabled=enabled,pair=pair,gain=gain,scale=scale,shift=shift,gate=gate,
                            geometry=geometry,flags=flags,lanes=lane_results,windows=expected_windows,
                            output=obj[:0x74].hex(),banks=[sha256(banks[p]).hexdigest() for p in sorted(banks)]))
    return results,sorted(coverage)

def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} IMAGE INDEX")
    path, index = map(Path, sys.argv[1:])
    identity = verify_index(index.resolve())
    with sqlite3.connect(index.resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select size from function where va=?',(PARENT,)).fetchall()==[(568,)]
        for site,target in (*PREFIX.items(),*zip(SITES,TARGETS)):
            assert db.execute("select caller_va,callee_va from call_edge where site_va=? and kind='bl'",
                              (site,)).fetchall()==[(PARENT,target)]
        assert db.execute('select * from function where va=?',(ENTRY,)).fetchall()==[(ENTRY,1860,'code','prologue')]
    image = stock(path)
    span = image[PARENT-BASE:PARENT-BASE+568]
    assert image.count(span)==1
    assert sha256(span).hexdigest()==("df53363fb740f58d7bd0b143af2afcddf"
                                       "dc688bf12ef56356b306e72bd31dd6f")
    packer_span = image[ENTRY-BASE:ENTRY-BASE+1860]
    assert image.count(packer_span)==1
    assert sha256(packer_span).hexdigest() == "cff7ce4b360ddb197603de8f6aeb7733a205d2cc3fa23d7cd36c01b661f78ee1"
    records,coverage = replay(image,True)
    assert records==replay(image)[0]==replay(image,checkpoints=True)[0]
    receipt = dict(packer_span=sha256(packer_span).hexdigest(),span=sha256(span).hexdigest(),index=identity,image=sha256(image).hexdigest(),
                         unicorn=u.__version__,cases=len(records),profiles=["observed","hook-free","hook-free call returns"],
                         coverage=coverage,records=records)
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
```

## shading_dual_lane.py

```python
"""Independent integer model of the subtype-one YC lane."""
from shading_packer import s32, divide

ORDER = (0, 3, 6, 1, 4, 7, 2, 5)
LIMITS = (256, 256, 4096, 2048, 2048, 4096, 2048, 2048)


def evaluate(coeff, first, second, height):
    a, b, c, d, e = coeff
    y = s32(c * height)
    vertical = s32(d - 2 * divide(y, 128))

    def horizontal(width):
        x = s32(a * width)
        linear = s32(b - 2 * divide(x, 128))
        constant = s32(e - divide(s32(b * width), 128)
                       - divide(s32(d * height), 128)
                       + divide(s32(x * width), 16384)
                       + divide(s32(y * height), 16384))
        return linear, constant

    b1, e1 = horizontal(first)
    b2, e2 = horizontal(second)
    raw = (a, c, e1, b1, vertical, e2, b2, vertical)
    clipped = tuple(max(-limit, min(limit - 1, v)) for v, limit in zip(raw, LIMITS, strict=True))
    return raw, clipped
```
