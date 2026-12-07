# E2650 — YC dual-width shading override and bank publication

The stock parent at `0x6398b5a0` calls the packer at `0x6398a4b0` for lanes 0 and 3 with unequal positive widths. The staging and numerical model build on [E2649](2649-avcam-yc-shading-dual-width-unequal-positive-caller-returns.md). At gate 5 the lane-0 rescaler writes five words, then each pack emits a clipping flag before each of its eight numeric stores. The final flag describes lane 3's second constant. Packed-halfword override bit 1 replaces all four lanes on each call, independent of the gate. Each routed copy publishes 32 halfwords and width A and the common height from descriptor A. The parent clears the middle lanes after the second copy. The bank retains the values that the second copy read before those clears.

For a raw override, the eight halfwords of a lane take indices `[0,2,4,1,3,4,1,3]` from that lane's five calibration halfwords. The bank offsets below are relative to `0x6435cc38`. Selectors 3, 4, 10 and 11 share the record and dimension destinations of the other intermediate selectors while using distinct rescale and clip-flag destinations.

| Selector | Five rescaled words | Clip flag | 32 packed halfwords | Dimensions |
| --- | --- | --- | --- | --- |
| 1 | +0x738 | +0x668 | +0x5ee | +0x730 |
| 3, 4, 10, 11 | +0xfb0 | +0xee0 | +0xa2a | +0xb6c |
| 2, 5–9, 12–15 | +0xb74 | +0xaa4 | +0xa2a | +0xb6c |
| 16 | +0x2fc | +0x22c | +0x1b2 | +0x2f4 |

Each stock extraction completes 6,912 parent cases in each of three profiles. Gate 5 routes 3,072 cases across selectors 1–16. Separate cases verify rejection of selectors 0 and 17. The observed run reaches 109 distinct parent instruction starts and checks ordered writes and the addresses, values and counts of copy reads. The two hook-free profiles check complete object and bank pages at final return, and the segmented profile also checks both pack-return snapshots. Each emulation segment is capped at 15,000 instructions. The separate direct control checks 48 cases at gate zero with packed override disabled, including all valid lanes, asymmetric widths and selected clip endpoints.

The packer is the 1,860-byte [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) row in `docs/avcam-map/linked-v4-decompiled-functions-2.jsonl` at topic commit `1145bc319d9894f1dd969f5602ba17eb4c67d2db`. The verifiers check both stock span hashes and both incoming BLs against the corrected [E2450](2450-avcam-makernote-parent-field-windows.md) index. The packer and [E2635](2635-avcam-yc-shading-coefficient-producer-to-bank-publication.md) parent remain DECOMPILED with zero dashboard delta. The offline replays use staged calibration and synthetic object and bank pages. Zero-width and invalid geometry, out-of-range lane diagnostics, exhaustive rounding and clipping, runtime calibration provenance, downstream consumption and physical behavior remain open.

## Reproduction

Save `shading_packer.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory. Save `shape.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory. Save `shading_dual_lane.py` from [E2649](2649-avcam-yc-shading-dual-width-unequal-positive-caller-returns.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_shading_dual_publication yc_shading_direct_lanes; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_shading_dual_publication.py` | `f3cbda12041aef32f42fd2639a73ac9c55f9a52cfeb130df7c7ad0b1b8c496f2` |
| `yc_shading_direct_lanes.py` | `7dd41fca9d704b01a67bde1967414544fe067e73c65c4d9d377b4202573a4988` |

## yc_shading_dual_publication.py

```python
"""Verify subtype-one YC shading packer publication through both stock calls."""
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
from shading_dual_copy import GROUP_B, ROUTES as PUBLIC_ROUTES, COPY_A, COPY_B, COPY_1, REPLACE, REPLACE_SOURCE

import unicorn as u
from unicorn import arm_const as arm
from index_identity import verify_index
from shading_packer import RAW, CANARY
from shading_dual_lane import evaluate, ORDER, LIMITS

ENTRY, CLIP = 0x6398a4b0, 0x6398a430
from shape import BASE, CODE, RO, SRC, GRID, MAP1, MAP2, BANK, STACK, SP, CAL
from shape import OVERRIDE, R, bank_index, stock, trunc

PARENT, RESCALE = 0x6398b5a0, 0x63983784
GATE, PUBLICATION, KNOT = 0x6433bc8f, 0x6435cc38, 0x64332340
OUT, RET, FRAME = STACK+4096, STACK+8192, SP-88
LOCAL = FRAME+12
SELECTORS = (0, *range(1, 18))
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
    bank_pages = {(PUBLICATION+off)&-4096 for off in (route[0] for route in PUBLIC_ROUTES.values())}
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
    copy_reads = []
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

    def read_copy(cpu, kind, addr, size, value, _):
        pc = cpu.reg_read(arm.UC_ARM_REG_PC)
        if 0x6398a898 <= pc < 0x6398abd8:
            if OUT <= addr < OUT+64 or addr in (FRAME+0x30, FRAME+0x34):
                copy_reads.append((addr, size, int.from_bytes(cpu.mem_read(addr,size), 'little')))

    if trace:
        vm.hook_add(u.UC_HOOK_MEM_READ,read_copy,begin=OUT,end=OUT+63)
        vm.hook_add(u.UC_HOOK_MEM_READ,read_copy,begin=FRAME+0x30,end=FRAME+0x37)
        vm.hook_add(u.UC_HOOK_CODE,observe)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
        vm.hook_add(u.UC_HOOK_MEM_INVALID, lambda cpu,k,a,n,v,d:
                    print(hex(cpu.reg_read(arm.UC_ARM_REG_PC)),hex(a),file=sys.stderr) or False)

    results = []
    for (subtype,ratio,clear), selector, (mode,enabled,pair,ordinate), gain, shift, gate, geometry, flags in product(
            ROUTES,SELECTORS,((0,0,0,255),(1,1,0,165)),(113,),(0,3),
            (0,5),((24,32,16),(3072,4000,2928),(4000,3000,2000),(2000,3000,4000)),(0,1,2,3)):
        width,height,second = geometry
        route = PUBLIC_ROUTES.get(selector if selector in (1,16) else
                                  3 if selector in GROUP_B else 2 if 2 <= selector <= 15 else 0)
        publish = gate == 5 and route is not None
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
        expected_windows = []
        bank_windows = []
        publications = []
        expected_reads = []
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
                if publish and lane==0:
                    expected.extend((PUBLICATION+route[0]+4*j,4,x&0xffffffff)
                                    for j,x in enumerate(resized))
                unclipped, values = evaluate(resized,width//4,second//4,height)
                round_start = len(expected)
                for j in ORDER:
                    if publish:
                        expected.append((PUBLICATION+route[1],4,int(unclipped[j] != values[j])))
                    address = 16*lane+2*j
                    expected.append((OUT+address,2,values[j]&65535))
                    pack_into('<H', partial, address, values[j]&65535)
                if flags & 2:
                    for j in REPLACE:
                        value = raw[5*(j//8)+REPLACE_SOURCE[j%8]]
                        expected.append((OUT+2*j,2,value))
                        pack_into('<H', partial, 2*j, value)
                if publish:
                    order = COPY_1 if selector == 1 else COPY_B if selector in GROUP_B else COPY_A
                    halfwords = unpack('<32H',partial)
                    expected_reads.extend([(FRAME+0x30,4,width//4),(FRAME+0x34,4,height)])
                    expected_reads.extend((OUT+2*j,2,halfwords[j]) for j in range(32))
                    expected.extend([
                        (PUBLICATION+route[3],4,width//4),
                        *((PUBLICATION+route[2]+2*j,2,halfwords[j]) for j in order[:2]),
                        (PUBLICATION+route[3]+4,4,height),
                        *((PUBLICATION+route[2]+2*j,2,halfwords[j]) for j in order[2:]),
                    ])
                    publications.append(expected[round_start:])
                expected_windows.append(partial.hex())
                bank_windows.append(len(expected))
                site = sites[0 if lane==0 else 3:]
                handoffs.extend(((site[0],TARGETS[0],(LOCAL,SRC,scale,lane),None),
                                 (site[1],RESCALE,(LOCAL,SRC,shift,lane),tuple(shaped)),
                                 (site[2],ENTRY,(OUT,SRC,FRAME+0x2c,FRAME+0x20),tuple(resized))))
                lane_results.append((shaped,resized,unclipped,values))
        offsets = (18,24,30,16,22,28,20,26,34,40,46,32,38,44,36,42)
        expected.extend((OUT+off,2,0) for off in offsets)
        bank_snapshots = []
        for number,(addr,size,value) in enumerate(expected,1):
            page = addr & -4096
            dest = obj if page==OUT else banks[page]
            dest[addr-page:addr-page+size] = value.to_bytes(size,'little')
            if number in bank_windows:
                bank_snapshots.append({p: bytes(data) for p,data in banks.items()})
        calls.clear()
        writes.clear()
        copy_reads.clear()
        windows.clear()
        start = PARENT
        if checkpoints:
            for stop, snapshot, bank_snapshot in zip((0x6398b772,0x6398b79a)[:len(expected_windows)], expected_windows, bank_snapshots, strict=True):
                vm.ctl_flush_tb()
                vm.emu_start(start|1,stop,count=15000)
                assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
                assert vm.reg_read(arm.UC_ARM_REG_SP)==FRAME
                assert vm.mem_read(OUT,64).hex()==snapshot
                assert all(vm.mem_read(p,4096)==data for p,data in bank_snapshot.items())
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
            assert vm.mem_read(p,4096)==data, (selector, gate, geometry, flags, [(hex(p+i), a, b) for i,(a,b) in enumerate(zip(vm.mem_read(p,4096),data)) if a!=b], writes[:15])
        if trace:
            assert [(site,pc) for site,pc,_,_ in calls[:3]]==list(PREFIX.items())
            assert calls[0][2][:2]==calls[1][2][:2]==(OUT,SRC)
            assert calls[2][2][:2]==(OUT+0x68,SRC)
            assert calls[3:]==handoffs,(calls[3:],handoffs)
            assert windows==expected_windows
            assert writes==expected,(writes,expected)
            assert sorted(copy_reads)==sorted(expected_reads),(copy_reads,expected_reads)
        results.append(dict(subtype=subtype,ratio=ratio,clear=clear,bypassed=bool(bypass),selector=selector,
                            mode=mode,enabled=enabled,pair=pair,gain=gain,scale=scale,shift=shift,gate=gate,
                            geometry=geometry,flags=flags,lanes=lane_results,windows=expected_windows,
                            publications=publications,output=obj[:0x74].hex(),banks=[sha256(banks[p]).hexdigest() for p in sorted(banks)]))
    return results,sorted(coverage)

def identify(index):
    index = index.resolve()
    identity = verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select size from function where va=?',(PARENT,)).fetchall()==[(568,)]
        for site,target in (*PREFIX.items(),*zip(SITES,TARGETS)):
            assert db.execute("select caller_va,callee_va from call_edge where site_va=? and kind='bl'",
                              (site,)).fetchall()==[(PARENT,target)]
        assert db.execute('select * from function where va=?',(ENTRY,)).fetchall()==[(ENTRY,1860,'code','prologue')]
    return identity


def checked_image(path):
    image = stock(path)
    span = image[PARENT-BASE:PARENT-BASE+568]
    assert image.count(span)==1
    assert sha256(span).hexdigest()==("df53363fb740f58d7bd0b143af2afcddf"
                                       "dc688bf12ef56356b306e72bd31dd6f")
    packer_span = image[ENTRY-BASE:ENTRY-BASE+1860]
    assert image.count(packer_span)==1
    assert sha256(packer_span).hexdigest() == "cff7ce4b360ddb197603de8f6aeb7733a205d2cc3fa23d7cd36c01b661f78ee1"
    return image, sha256(span).hexdigest(), sha256(packer_span).hexdigest()


def verify(path, identity):
    image, parent_digest, packer_digest = checked_image(path)
    records,coverage = replay(image,True)
    assert records==replay(image)[0]==replay(image,checkpoints=True)[0]
    return dict(packer_span=packer_digest,span=parent_digest,index=identity,image=sha256(image).hexdigest(),
                unicorn=u.__version__,cases=len(records),profiles=["observed","hook-free","hook-free call returns"],
                coverage=coverage,records=records)


def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} IMAGE INDEX")
    image, index = map(Path, sys.argv[1:])
    receipt = verify(image, identify(index))
    print(json.dumps(receipt, separators=(",", ":")))


if __name__ == "__main__":
    main()
```

## yc_shading_direct_lanes.py

```python
"""Hook-free direct stock checks of numerical lane dispatch at gate zero."""
import sys

if not __debug__:
    raise SystemExit("Run with assertions enabled (without -O or PYTHONOPTIMIZE).")
sys.dont_write_bytecode = True

from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into

from yc_shading_dual_publication import (
    BASE, ENTRY, GATE, OUT, OVERRIDE, R, RANGES, RET, SP, SRC, STACK,
    arm, checked_image, evaluate, identify, u,
)


def check(image):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {p: 5 for lo, hi in RANGES for p in range(lo & -4096, hi, 4096)}
    pages.update({p: 1 for p in (GATE & -4096, OVERRIDE & -4096, 0x645a6000, 0x645a8000, 0x645aa000, 0x645ac000)})
    for p, perm in pages.items():
        vm.mem_map(p, 4096, perm)
        vm.mem_write(p, image[p-BASE:p-BASE+4096])
    for p, perm in ((SRC, 1), (OUT, 3), (STACK, 3), (RET, 5)):
        vm.mem_map(p, 4096, perm)
    vm.mem_write(GATE, b'\0')
    vm.mem_write(OVERRIDE+0x140, b'\0')
    vm.mem_write(SRC, pack('<I', 1))
    count = 0
    for lane, coeff, (first, second, height) in product(
            range(4), ((-140,90,40,-57,0), (256,2048,-257,-2049,4096),
                       (255,2047,-256,-2048,-4096), (0,0,0,0,-4097)),
            ((6,4,32), (1000,500,3000), (500,1000,3000))):
        vm.mem_write(OUT, b'\x96'*4096)
        vm.mem_write(STACK, b'\x96'*4096)
        vm.mem_write(SRC+0x100, pack('<5i', *coeff))
        vm.mem_write(SRC+0x140, pack('<6I', SRC+0x100, first, height, SRC+0x100, second, height))
        vm.mem_write(SP, pack('<I', lane))
        for reg, value in zip(R[:4], (OUT, SRC, SRC+0x140, SRC+0x14c), strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RET|1)
        vm.emu_start(ENTRY|1, RET, count=15000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        expected = bytearray(b'\x96'*4096)
        pack_into('<8h', expected, 16*lane, *evaluate(coeff, first, second, height)[1])
        assert vm.mem_read(OUT,4096)==expected, (lane, coeff, first, second, height)
        count += 1
    return count


def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} IMAGE INDEX")
    path, index = map(Path, sys.argv[1:])
    identity = identify(index)
    image, parent_digest, packer_digest = checked_image(path)
    cases = check(image)
    assert cases == 48
    print(json.dumps(dict(
        image=sha256(image).hexdigest(), index=identity, span=parent_digest,
        packer_span=packer_digest, unicorn=u.__version__, cases=cases,
        profiles=["hook-free direct"], lanes=list(range(4)), gate=0,
        packed_override=0,
    ), indent=2))


if __name__ == "__main__":
    main()
```

## shading_dual_copy.py

```python
"""Model the selector routes and stores at each native pack return."""

GROUP_B = (3, 4, 10, 11)
ROUTES = {
    1: (0x738, 0x668, 0x5ee, 0x730),
    3: (0xfb0, 0xee0, 0xa2a, 0xb6c),
    2: (0xb74, 0xaa4, 0xa2a, 0xb6c),
    16: (0x2fc, 0x22c, 0x1b2, 0x2f4),
}
COPY_A = (0, 6, 3, 1, 7, 4, 2, 8, 5, 11, 9, 14, 12, 15, 10, 13,
          16, 19, 22, 17, 20, 23, 18, 21, 24, 27, 30, 25, 28, 31, 26, 29)
COPY_B = (3, 6, 0, 4, 7, 1, 5, 8, 2, 14, 9, 11, 15, 12, 10, 13,
          16, 19, 22, 17, 20, 23, 18, 21, 24, 27, 30, 25, 28, 31, 26, 29)
COPY_1 = (0, 3, 6, 1, 4, 7, 2, 5, 8, 11, 14, 9, 12, 15, 10, *COPY_A[15:])
REPLACE = (3, 6, 0, 4, 7, 1, 2, 5, 8, 9, 11, 14, 12, 15, 16, 10, 13,
           19, 22, 17, 20, 23, 18, 21, 24, 25, 27, 30, 28, 31, 26, 29)
REPLACE_SOURCE = (0, 2, 4, 1, 3, 4, 1, 3)
```
