# E2637 — Companion shading parent through both coefficient writers

The 288-byte parent `0x6398c468` runs from its entry to its native return with ordinary mode-zero records and a default scale. Three original calls prepare the scale, clear four halfwords and load the shift. The parent builds a three-word descriptor at SP+20 and passes one five-word buffer through both groups.

| Group | Coefficient production | Rescaling | Packing |
| --- | --- | --- | --- |
| 0 | `0x6398c50a` | `0x6398c51a` | `0x6398c526` |
| 3 | `0x6398c532` | `0x6398c53e` | `0x6398c54a` |

For dimensions 24 × 32, scale 113, shift 3, unity ratios and the staged coefficient override, the first group's five words change from `[50,-89,136,-183,-53]` to `[6,-11,17,-22,-6]`. The packed group at object +0x40 is `[0,-11,6,-30,17]`. The group at +0x5e contains `[11,29,-38,25,-21]`. A gate of 5 publishes the bank before the parent clears the two middle groups. The observed runs check all nine child entries, the descriptor, handoffs and order of object stores. The hook-free runs check the complete output and bank, native return, preserved registers and stack guards.

Each stock extraction passed 144 cases in each profile. The matrix includes scales 0, 113 and 255, shifts 0 and 3, two geometries, ratios including a zero denominator, selector 1, both publication gate settings, and either singleton grid interpolation or replacement coefficients. The separate enabled-scale control reaches the four-knot descriptor initializer and stops before executing it. [E2640](2640-avcam-yc-four-knot-shading-scale-through-companion-return.md) follows that path through the native return.

Across `3f861ca7`, `72a561c6` and `dc9b25c8` the [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) booking identifies the rescaler, [E2301](2301-avcam-yc-shading-shape-color-lanes.md) cites the shape calls, E2566 on the parallel topic credits the scale and shape children, and [E2635](2635-avcam-yc-shading-coefficient-producer-to-bank-publication.md) credits the other parent. This record moves the companion parent from UNMAPPED to DECOMPILED. Calibration, request and output records were constructed.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in companion_return; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `companion_return.py` | `018e2153bde7049c979b2e966d095f52c55bb8450275cb5526ab95f97f4ed6e5` |

## companion_return.py

```python
"""Replay the original companion parent with bounded photographic fixtures."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm
from index_identity import verify_index

BASE = 0x635c6000
PARENT = 0x6398c468
CAL, OVERRIDE, GATE, BANK = 0x64335c58, 0x6441d848, 0x6433bc8f, 0x6435cc38
SRC, STACK, OUT, RET = (0x22500000 + 4096*i for i in range(4))
GRID, MAP1, MAP2, SAMPLES = (RET+4096*i for i in range(1,5))
SP = STACK + 0x800
LOCAL = SP - 56
R = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]
CODE = (
    (PARENT, 0x6398c57e), (0x6398b4bc, 0x6398b58c),
    (0x63d44df4, 0x63d44e08), (0x6398a418, 0x6398a428),
    (0x6398a2bc, 0x6398a2d4), (0x6398a2d8, 0x6398a324),
    (0x6398a32e, 0x6398a35e), (0x6398a362, 0x6398a3ba),
    (0x6398a3d0, 0x6398a404), (0x6398c2cc, 0x6398c450),
    (0x6398abf4, 0x6398b0a8), (0x6398a430, 0x6398a4a4),
    (0x635d9da0, 0x635da022), (0x6398970c,0x63989ba2),
    (0x63983914,0x6398392e),(0x639839a2,0x63984334),
    (0x63984340,0x63984366),(0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),
)
LANES = ((113, -201, 307, -415, -53), (-701, 503, -389, 277, 129))
EDGES = {0x6398c472:0x6398b4bc, 0x6398c47c:0x63d44df4,
         0x6398c488:0x6398a418, 0x6398c50a:0x6398a2bc,
         0x6398c51a:0x6398c2cc, 0x6398c526:0x6398abf4,
         0x6398c532:0x6398a2bc, 0x6398c53e:0x6398c2cc,
         0x6398c54a:0x6398abf4}


def tz(value, divisor):
    return abs(value)//divisor * (-1 if value < 0 else 1)


def s32(value):
    return (value + (1<<31)) % (1<<32) - (1<<31)



def model(inputs, scale, shift, ratios, width, height):
    shaped = [tz(x*scale,255) for x in inputs[:4]] + [inputs[4]]
    a,b,c,d,e = shaped
    hd,hn,vd,vn = ratios
    if hd and vd:
        a,b = tz(a*hn*hn,hd*hd), tz(b*hn,hd)
        c,d = tz(c*vn*vn,vd*vd), tz(d*vn,vd)
    resized = [tz(x,1<<shift) for x in (a,b,c,d,e)]
    a,b,c,d,e = resized
    raw = [
        e - tz(b*width,128) - tz(d*height,128) +
        tz(s32(a*width**2),16384) + tz(s32(c*height**2),16384),
        b-2*tz(a*width,128),a,d-2*tz(c*height,128),c,
    ]
    limits = (4096,2048,256,2048,256)
    packed = [max(-m,min(m-1,x)) for x,m in zip(raw,limits,strict=True)]
    return shaped,resized,packed,int(raw[0] != packed[0])


def replay(image, trace):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {p:5 for lo,hi in CODE for p in range(lo & -4096,hi,4096)}
    pages.update({p:1 for p in (0x645a6000,0x645a8000,0x645a9000,0x645ac000,
                                 CAL & -4096,OVERRIDE & -4096,GATE & -4096)})
    bp = (BANK+0x738) & -4096
    pages[bp] = 3
    for p,perm in pages.items():
        vm.mem_map(p,4096,perm)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,perm in ((SRC,1),(STACK,3),(OUT,3),(RET,5),(GRID,1),(MAP1,1),(MAP2,1),(SAMPLES,1)):
        vm.mem_map(p,4096,perm)
    vm.mem_write(GRID,bytes((1,1,1,1))+bytes(8)+pack('<2I',MAP1,MAP2))
    for j,key in enumerate((29,28,31,30,33,32,35,34)):
        addr = SAMPLES + 2*j
        vm.mem_write(addr,pack('<h',101+19*j))
        vm.mem_write(MAP2+4*(key-27 if key<32 else key-16),pack('<I',addr))
    entries, writes = [], []

    def step(cpu, pc, width, _):
        assert any(lo <= pc and pc+width <= hi for lo,hi in CODE), hex(pc)
        if pc in set(EDGES.values()):
            args = tuple(cpu.reg_read(reg) for reg in R[:4])
            buffer = unpack('<5i',cpu.mem_read(LOCAL,20))
            entries.append((pc,args,buffer))

    def store(cpu, kind, addr, width, value, _):
        if not STACK <= addr < STACK+4096:
            writes.append((addr,width,value & ((1<<(8*width))-1)))

    if trace:
        vm.hook_add(u.UC_HOOK_CODE,step)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
        vm.hook_add(u.UC_HOOK_MEM_INVALID,lambda cpu,k,a,n,v,d:
                    print(hex(cpu.reg_read(arm.UC_ARM_REG_PC)),hex(a), file=sys.stderr) or False)

    results = []
    geometry = ((24,32),(6000,1000))
    ratios_set = ((1,1,1,1),(5,7,3,2),(0,7,3,2))
    for scale,shift,gate,(width,height),ratios,override in product(
            (0,113,255),(0,3),(0,5),geometry,ratios_set,(False,True)):
        source = bytearray(4096)
        pack_into('<I',source,0,1)
        source[8:12] = bytes([1]*4)
        source[0xdd:0xe1] = bytes([1,1,1,1] if ratios==ratios_set[0] else [2,1,2,1])
        pack_into('<4H2I',source,0x48,*ratios,width,0)
        pack_into('<I',source,0x5c,height)
        pack_into('<I',source,0x130,GRID)
        vm.mem_write(SRC,bytes(source))
        vm.mem_write(CAL+0x1c7,bytes((scale,shift)))
        vm.mem_write(OVERRIDE+0x140,bytes([override]))
        for lane,coeff in zip((0,3),LANES,strict=True):
            vm.mem_write(OVERRIDE+0x110+10*lane,pack('<5h',*coeff))
        vm.mem_write(GATE,bytes([gate]))
        vm.mem_write(bp,b'\xa5'*4096)
        vm.mem_write(OUT,b'\x96'*4096)
        vm.mem_write(STACK,b'\x96'*4096)
        saved = tuple(0x11110000+i for i in range(4,12))
        for reg,value in zip(R[4:12],saved,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(R[0],OUT)
        vm.reg_write(R[1],SRC)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        entries.clear()
        writes.clear()
        vm.emu_start(PARENT|1,RET,count=15000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(r) for r in R[4:12])==saved
        expected = [model(coeff,scale,shift,ratios,width//4,height) for coeff in (LANES if override else ((101,120,139,158,0),(177,196,215,234,0)))]
        (s0,r0,p0,_),(s3,r3,p3,flag3) = expected
        obj = bytearray(b'\x96'*4096)
        pack_into('<20h',obj,0x40,*p0,*([0]*10),*p3)
        pack_into('<BxH4H',obj,0x68,shift,scale,0,0,0,0)
        obj[0x69] = 0x96
        assert vm.mem_read(OUT,4096)==obj, (scale,shift,gate,width,height,ratios,vm.mem_read(OUT+0x40,40).hex(),obj[0x40:0x68].hex())
        assert vm.mem_read(SRC,4096)==source
        assert vm.mem_read(LOCAL,32)==pack('<5i3I',*r3,LOCAL,width//4,height)
        assert vm.mem_read(SP,2048)==b'\x96'*2048
        assert vm.mem_read(STACK,1536)==b'\x96'*1536
        bank = bytearray(b'\xa5'*4096)
        if gate == 5:
            pack_into('<5i',bank,BANK+0x738-bp,*r0)
            pack_into('<2I',bank,BANK+0x730-bp,width//4,height)
            mid = [int.from_bytes(b'\x96\x96','little',signed=True)]*10
            pack_into('<20h',bank,BANK+0x5ee-bp,*p0,*mid,*p3)
            pack_into('<I',bank,BANK+0x668-bp,flag3)
        assert vm.mem_read(bp,4096)==bank
        if trace:
            assert [pc for pc,_,_ in entries]==list(EDGES.values()),entries
            for i,lane,shaped,resized in ((3,0,s0,r0),(6,3,s3,r3)):
                assert entries[i][1]==(LOCAL,SRC,scale,lane)
                assert entries[i+1][1:]==((LOCAL,SRC,shift,lane),tuple(shaped))
                assert entries[i+2][1:]==((OUT+0x40,SRC,LOCAL+20,lane),tuple(resized))
            stores = [(OUT+0x6a,2,scale)]
            stores += [(OUT+offset,2,0) for offset in range(0x6c,0x74,2)]
            stores += [(OUT+0x68,1,shift)]
            for lane,(_,_,packed,_) in zip((0,3),expected,strict=True):
                stores += [(OUT+0x40+10*lane+2*j,2,packed[j]&65535) for j in (2,1,4,3,0)]
            stores += [(OUT+offset,2,0) for offset in (*range(0x52,0x48,-2),*range(0x5c,0x52,-2))]
            assert [w for w in writes if OUT<=w[0]<OUT+4096]==stores
        results.append(dict(scale=scale,shift=shift,gate=gate,geometry=[width,height],
                            ratios=ratios,override=override,lanes=expected,bank_sha256=sha256(bank).hexdigest(),
                            object_sha256=sha256(obj).hexdigest(),returned=True))
    # Admit mode-zero enabled four-knot setup and stop before its first helper.
    vm.mem_write(CAL+0x1fd,b'\1')
    vm.mem_write(CAL+0x200,b'\0')
    vm.mem_write(OUT,b'\x96'*4096)
    vm.reg_write(R[0],OUT)
    vm.reg_write(R[1],SRC)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    boundary = 0x63d40d10
    vm.emu_start(PARENT|1,boundary,count=1000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==boundary
    assert vm.reg_read(arm.UC_ARM_REG_LR)==0x6398b527
    args = [vm.reg_read(reg) for reg in R[:2]]
    assert args==[SP-104,4]
    assert vm.mem_read(OUT,4096)==b'\x96'*4096
    return results,dict(pc=hex(boundary),call_site='0x6398b522',args=args,
                        reason='Enabled scale setup requires a four-knot calibration record')



def main():
    if not __debug__:
        raise RuntimeError('Enable Python assertions')
    image = Path(sys.argv[1]).read_bytes()
    sha = sha256(image).hexdigest()
    assert __debug__ and len(image)==16_674_456
    assert sha=='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
    span = image[PARENT-BASE:PARENT-BASE+288]
    assert image.count(span)==1
    span_hash=sha256(span).hexdigest()
    assert span_hash=='3591b972425bdebdd02dfcbd61c326074ef63d064bea59c99c8210ee6bbd4b55'
    index = Path(sys.argv[2]).resolve()
    digest = verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select size from function where va=?',(PARENT,)).fetchall()==[(288,)]
        for site,target in EDGES.items():
            assert db.execute("select caller_va,callee_va from call_edge where site_va=? and kind='bl'",
                              (site,)).fetchall()==[(PARENT,target)]
    observed = replay(image,True)
    bare,boundary = replay(image,False)
    assert observed==(bare,boundary)
    print(json.dumps(dict(image=sha,span=span_hash,index=digest,unicorn=u.__version__,
                          cases_per_profile=len(bare),profiles=['observed','hook-free'],
                          boundary=boundary,records=bare),indent=2))


if __name__ == '__main__':
    main()
```
