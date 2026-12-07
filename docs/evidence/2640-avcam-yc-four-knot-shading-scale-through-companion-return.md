# E2640 — Four-knot shading scale through companion return

The mode-zero shading parent at `0x6398c468` reads the scale halfword written by its child at object +0x6a and passes the same value to both coefficient producers. With calibration +0x1fd set to 1 and +0x200 clear, the original scale child calls the descriptor initializer, bracket selector and unsigned byte interpolator. The observed runs verify the native call arguments for the four knots and their returned scale.

For ascending knots (100, 200, 300, 400), ordinates (40, 180, 90, 240) and inputs (75, 150, 250, 300, 400, 425), the endpoint and rounded-interpolation results are (40, 110, 135, 90, 240, 240). Gain 113 gives scales (17, 48, 59, 39, 106, 106). At input 150 the two replacement vectors after scaling are `[21,-37,57,-78,-53]` and `[-131,94,-73,52,129]`. Original code then rescales and packs both records and returns.

Each extraction produced 579 native parent returns per profile. The observed runs covered all 99 instruction starts across the 278 executable parent bytes and both successors of each of the four conditional branches. The final ten bytes in the 288-byte index row are alignment and literals. The single clear control bypasses the six writer calls, zeros all twenty halfwords and preserves the bank. Observed and hook-free machines agreed on full object and bank output. An initial run stopped on an unmapped read of the stock GOT page. The final replay supplies the identity-matched read-only page.

[E2637](2637-avcam-yc-companion-shading-coefficient-writers.md) establishes the default-scale path. E2640 extends the evidence for the same parent with zero additional grade movement. The enabled route uses constructed calibration, grid samples and override data. Runtime acquisition and optical response remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in four_knot_parent; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `four_knot_parent.py` | `cdcbefecc2ee7a022f728f7ac4ad650957ed4e7ca1f7943184412425f045e5cf` |

## four_knot_parent.py

```python
"""Replay the original companion parent with bounded photographic fixtures."""
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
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
KNOT = 0x64332340
AXIS, ROW = (100,200,300,400), (40,180,90,240)
INIT, BRACKET, U8 = 0x63d40d10, 0x63d40d20, 0x639488e8
SRC, STACK, OUT, RET = (0x22500000 + 4096*i for i in range(4))
GRID, MAP1, MAP2, SAMPLES = (RET+4096*i for i in range(1,5))
SP = STACK + 0x800
LOCAL = SP - 56
R = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]
CODE = (
    (INIT,0x63d40daa),(U8,0x639488fa),(0x639488fc,0x6394896e),
    (0x6394897a,0x63948980),
    (PARENT, 0x6398c57e), (0x6398b4bc,0x6398b4d2),(0x6398b4d8,0x6398b4e8),
    (0x6398b51e,0x6398b53e),(0x6398b564,0x6398b56c),(0x6398b578,0x6398b58c),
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
    pages.update({p:1 for p in (0x645a6000,0x645a8000,0x645a9000,0x645ac000,0x645aa000,KNOT & -4096,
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
    vm.mem_write(KNOT+0x88,pack("<4H",*AXIS))
    vm.mem_write(CAL+0x1fd,b"\1")
    vm.mem_write(CAL+0x200,b"\0")
    vm.mem_write(CAL+0x1f3,bytes(ROW))
    entries, writes, helpers = [], [], []
    coverage, edges = {}, set()
    previous = None

    def step(cpu, pc, width, _):
        assert any(lo <= pc and pc+width <= hi for lo,hi in CODE), hex(pc)
        nonlocal previous
        if PARENT <= pc < PARENT+288:
            coverage[pc] = width
            if previous is not None:
                edges.add((previous,pc))
            previous = pc
        if pc in (INIT,BRACKET,U8):
            helpers.append((pc,tuple(cpu.reg_read(reg) for reg in R[:4]),cpu.reg_read(arm.UC_ARM_REG_LR)))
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
    cases = product(
            ((75,40),(150,110),(250,135),(300,90),(400,240),(425,240)),(113,255),(0,3),(0,5),geometry,ratios_set,(False,True))
    matrix = [(*case,False,0) for case in cases]
    matrix.append(((150,110),113,3,5,geometry[0],ratios_set[1],True,True,0))
    for unity_check in (1,3):
        matrix.append(((150,110),113,3,5,geometry[0],ratios_set[0],True,False,unity_check))
    for (key,coefficient),gain,shift,gate,(width,height),ratios,override,clear,unity_check in matrix:
        if key <= AXIS[0]:
            interpolated = ROW[0]
        elif key >= AXIS[-1]:
            interpolated = ROW[-1]
        else:
            hi = next(i for i,knot in enumerate(AXIS) if knot > key)
            width_of_interval = AXIS[hi]-AXIS[hi-1]
            delta = ROW[hi]-ROW[hi-1]
            movement = (abs(delta)*(key-AXIS[hi-1])+width_of_interval//2)//width_of_interval
            interpolated = ROW[hi-1] + (-movement if delta < 0 else movement)
        assert interpolated == coefficient
        scale = interpolated*gain//255
        source = bytearray(4096)
        pack_into('<I',source,0,1)
        source[8:12] = bytes([1]*4)
        source[0xdd:0xe1] = bytes([1,1,1,1] if ratios==ratios_set[0] else [2,1,2,1])
        if unity_check == 1:
            source[8] = 2
        if unity_check == 3:
            source[0xe0] = 2
        pack_into('<4H2I',source,0x48,*ratios,width,0)
        pack_into('<I',source,0x5c,height)
        pack_into('<I',source,0x130,GRID)
        pack_into("<H",source,0x9e,key)
        vm.mem_write(SRC,bytes(source))
        vm.mem_write(CAL+0x201,bytes([clear]))
        vm.mem_write(CAL+0x1c7,bytes((gain,shift)))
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
        helpers.clear()
        previous = None
        vm.emu_start(PARENT|1,RET,count=15000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(r) for r in R[4:12])==saved
        expected = [model(coeff,scale,shift,ratios,width//4,height) for coeff in (LANES if override else ((101,120,139,158,0),(177,196,215,234,0)))]
        (s0,r0,p0,_),(s3,r3,p3,flag3) = expected
        obj = bytearray(b'\x96'*4096)
        pack_into('<20h',obj,0x40,*([0]*20 if clear else [*p0,*([0]*10),*p3]))
        pack_into('<BxH4H',obj,0x68,shift,scale,0,0,0,0)
        obj[0x69] = 0x96
        assert vm.mem_read(OUT,4096)==obj, (scale,shift,gate,width,height,ratios,vm.mem_read(OUT+0x40,40).hex(),obj[0x40:0x68].hex())
        assert vm.mem_read(SRC,4096)==source
        assert vm.mem_read(LOCAL,32)==pack('<5i3I',*r3,LOCAL,width//4,height) if not clear else vm.mem_read(LOCAL,32)==b"\x96"*20+pack("<3I",LOCAL,width//4,height)
        assert vm.mem_read(SP,2048)==b'\x96'*2048
        assert vm.mem_read(STACK,1536)==b'\x96'*1536
        bank = bytearray(b'\xa5'*4096)
        if gate == 5 and not clear:
            pack_into('<5i',bank,BANK+0x738-bp,*r0)
            pack_into('<2I',bank,BANK+0x730-bp,width//4,height)
            mid = [int.from_bytes(b'\x96\x96','little',signed=True)]*10
            pack_into('<20h',bank,BANK+0x5ee-bp,*p0,*mid,*p3)
            pack_into('<I',bank,BANK+0x668-bp,flag3)
        assert vm.mem_read(bp,4096)==bank
        if trace:
            assert [pc for pc,_,_ in helpers] == [INIT,BRACKET,U8], helpers
            assert helpers[0][1][:2] == (SP-104,4), helpers
            assert helpers[0][2] == 0x6398b527
            assert helpers[1][1][:3] == (SP-104,KNOT+0x88,key), helpers
            assert helpers[1][2] == 0x6398b537
            assert helpers[2][1][:2] == (SP-104,CAL+0x1f3), helpers
            assert helpers[2][2] == 0x6398b56b
            assert [pc for pc,_,_ in entries]==list(EDGES.values())[:3 if clear else 9],entries
            for i,lane,shaped,resized in (() if clear else ((3,0,s0,r0),(6,3,s3,r3))):
                assert entries[i][1]==(LOCAL,SRC,scale,lane)
                assert entries[i+1][1:]==((LOCAL,SRC,shift,lane),tuple(shaped))
                assert entries[i+2][1:]==((OUT+0x40,SRC,LOCAL+20,lane),tuple(resized))
            stores = [(OUT+0x6a,2,scale)]
            stores += [(OUT+offset,2,0) for offset in range(0x6c,0x74,2)]
            stores += [(OUT+0x68,1,shift)]
            for lane,(_,_,packed,_) in zip((0,3),expected,strict=True) if not clear else () :
                stores += [(OUT+0x40+10*lane+2*j,2,packed[j]&65535) for j in (2,1,4,3,0)]
            if clear:
                stores += [(OUT+offset,2,0) for offset in (*range(0x48,0x3e,-2),*range(0x66,0x5c,-2))]
            stores += [(OUT+offset,2,0) for offset in (*range(0x52,0x48,-2),*range(0x5c,0x52,-2))]
            assert [w for w in writes if OUT<=w[0]<OUT+4096]==stores
        results.append(dict(unity_check=unity_check,clear=clear,query=key,ordinate=coefficient,gain=gain,scale=scale,shift=shift,gate=gate,geometry=[width,height],
                            ratios=ratios,override=override,lanes=[] if clear else expected,bank_sha256=sha256(bank).hexdigest(),
                            object_sha256=sha256(obj).hexdigest(),returned=True))
    return results,dict(starts=sorted(coverage.items()),edges=sorted(edges))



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
    assert observed[0]==bare
    coverage=observed[1]
    decoder = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    decoded = [(i.address,i.size) for i in decoder.disasm(span[:0x116],PARENT)]
    assert coverage['starts'] == decoded
    assert sum(size for _,size in decoded)==0x116
    coverage['literal_tail_bytes']=288-0x116
    # Verify both directions at each parent conditional branch.
    for edge in ((0x6398c4a8,0x6398c4aa),(0x6398c4a8,0x6398c4ca),(0x6398c4b6,0x6398c4b8),
                 (0x6398c4b6,0x6398c4ca),(0x6398c4be,0x6398c4c0),(0x6398c4be,0x6398c4ca),
                 (0x6398c4d4,0x6398c4d6),(0x6398c4d4,0x6398c502)):
        assert edge in coverage['edges'],edge
    print(json.dumps(dict(image=sha,span=span_hash,index=digest,unicorn=u.__version__,
                          cases_per_profile=len(bare),profiles=['observed','hook-free'],
                          coverage=coverage,records=bare),indent=2))


if __name__ == '__main__':
    main()
```
