# E2306 — Three- and four-output shading-center calculations

The stock CamHead and Leo paths use distinct coordinate bases and output layouts. The corrected S9R index gives CamHead `0x63989f8c` a 594-byte row. Its measured body returns at the POP starting at `0x6398a112`. The Leo row at `0x6398bf38` spans 356 bytes and returns at the POP starting at `0x6398c07e`. Both call their corresponding E2300 center correction and the previously mapped E2226 interpolator. The new credit covers the two callers.

| Path | Horizontal bases | Vertical base | Normal publication |
| --- | --- | --- | --- |
| CamHead | Source word +0x2c and the distance from that value to source word +0x40 | Source +0x30 | First horizontal, second horizontal, then vertical. Upper bound 8,191. |
| Leo | Source +0x54 and +0x58 on the fallback path. On the active path with nonzero denominators, both use the projected center plus source +0x50. | Source +0x5c | First horizontal, vertical, second horizontal, then excess. Upper bound 16,383 for coordinates. |

The active path takes one horizontal and one vertical column for each of four colors. Each signed projection subtracts its calibration reference from the interpolated sample, multiplies by the axis numerator and divides toward zero by its denominator. CamHead uses references at calibration +0x23c/+0x23e and byte ratios. Leo uses +0x238/+0x23a and halfword ratios. An active path with either denominator zero starts all three bases at that variant’s upper bound. On a normal return, the E2300 child supplies an additive horizontal correction to both horizontal coordinates and an additive vertical correction to the vertical coordinate.

In Leo, a negative secondary horizontal value `s` produces zero for that coordinate and `floor((-s)/4)` for the excess, up to 4,095. The fixtures distinguish −1, −3, −16,380, −16,383 and −16,384. The first two produce zero excess. The next two produce 4,095. At −16,384 the verifier stops at the original diagnostic call after the first three stores. A nonnegative secondary coordinate produces zero excess.

Per stock extraction, 1,008 trials produced 422 CamHead and 440 Leo native returns, 704 interpolation calls and 1,424 signed divisions. Half of the successful returns use overlapping output destinations. Runs with disjoint destinations and aliased ones both match the exact store order and the complete guarded output page. Another 146 trials stop at the first report call. The verifier checks all preceding stores at the boundary. The stop cases cover mismatched flags, unsupported horizontal geometry and excess overflow. The CamHead fixtures keep the input horizontal origin and right endpoint nonnegative. The original compares these two raw words as unsigned, then tests its computed distance as signed. The reporting continuation and physical calibration values remain unverified. Both caller entries advance to DECOMPILED.

## Reproduction

Use Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the 58,144-row SQLite index for the ILCE-6400 v2.00 image. Both independent original extractions are 16,674,456 bytes, base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both code blocks in PACKET and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf
```

Both receipts have SHA-256 `73d1e216d9f03134b18661f666d5fe161611480881382f6a872832be26758834`. The index and stock instructions identify four incoming calls to each entry. E2300 mentions both as callers and the Leo address as the exclusive end of a different index span. Its earlier credit belongs to the two child calculations.

### verify.py

```python
"""Check the three- and four-output shading-center calculations on private calibration records."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CAM,LEO=0x63989f8c,0x6398bf38
CENTER=(0x63989ce4,0x6398bdac)
GATE,MIX,CELL,DIV=0x63987b90,0x6398970c,0x63983914,0x635d9da0
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,GRID,MAP,BANK,OUT,STACK,END=(0x27100000+4096*i for i in range(7))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((CAM,0x6398a116),(LEO,0x6398c082),(CENTER[0],0x63989e5e),(CENTER[1],0x6398bf26),
      (GATE,0x63987bb6),(0x63987bc6,0x63987bde),(0x63987c04,0x63987c18),
      (MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),(0x63984340,0x63984366),
      (0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),(0x635d9b28,0x635da022))
REPORTS={0x6398a054,0x6398a06c,0x6398a076,0x6398a080,0x6398a08a,0x6398a094,
         0x6398a09e,0x6398a0be,0x6398bfee,0x6398c008,0x6398c068,0x63989e4a,0x6398bf12}


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def trunc(num,den):
    return (-1 if num<0 else 1)*(abs(num)//den)


def verify(raw):
    vm=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
    pages={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in sorted(pages|{0x645a9000,0x645ac000,CAL&~4095,OVERRIDE&~4095}):
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,raw[p-BASE:p-BASE+4096])
    for p in (SRC,GRID,MAP,BANK,OUT,STACK,END):
        vm.mem_map(p,4096,4 if p==END else 3 if p in (OUT,STACK) else 1)
    calls,divisions,writes,stops=[],[],[],[]
    def on_code(cpu,pc,n,_):
        if pc==END or pc in REPORTS:
            stops.append(pc)
            cpu.emu_stop()
            return
        assert any(a<=pc<pc+n<=b for a,b in CODE),hex(pc)
        if pc in (*CENTER,GATE,MIX):
            calls.append((pc,cpu.reg_read(R[1])))
        if pc==DIV:
            word=cpu.reg_read(R[0])
            divisions.append(((word^0x80000000)-0x80000000,cpu.reg_read(R[1])))
    def on_memory(_,kind,p,n,v,__):
        if SP-480<=p<p+n<=SP+12:
            return
        if kind==uc.UC_MEM_WRITE:
            assert OUT<=p<p+n<=OUT+64 and n==2
            writes.append((p-OUT,v&65535))
            return
        assert any(a<=p<p+n<=b for a,b in ((SRC,SRC+0x134),(GRID,GRID+20),(MAP,MAP+136),
                   (BANK,BANK+40),(CAL+0x22a,CAL+0x22e),(CAL+0x238,CAL+0x240),
                   (CAL+0x268,CAL+0x26b),(OVERRIDE+4,OVERRIDE+10),(OVERRIDE+0x13a,OVERRIDE+0x13b),
                   (0x645a99a8,0x645a99ac),(0x645acd50,0x645acd54))) or (p&~4095) in pages,hex(p)
    vm.hook_add(uc.UC_HOOK_CODE,on_code)
    vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,on_memory)
    grid=bytearray(20)
    grid[:4]=bytes((2,1,1,1))
    pack_into("<I",grid,12,MAP)
    vm.mem_write(GRID,bytes(grid))
    sample_pairs=[(101,118),(105,98),(129,150),(115,93),(240,252),(239,211),(257,205),(218,243),(-21,37),(19,-27)]
    for i,bank in enumerate(sample_pairs):
        selector=i if i<8 else i+28
        vm.mem_write(MAP+4*(selector if selector<8 else selector-4),pack("<I",BANK+4*i))
        vm.mem_write(BANK+4*i,pack("<2h",*bank))
    counts=Counter()
    digest=sha256()
    for wide,lane,spec,mode,alias in product((False,True),range(4),range(21),range(3),(False,True)):
        # Explicitly authored local geometry profiles include each clamp and report boundary.
        x,span,y=([(701,220,403),(8211,8255,8237),(19,44,-80),(300,-13,77),
                   (500,102,-11),(16455,16650,16833),(500,-5,17),(500,0,14)][spec%8])
        if spec>=16:
            x,span,y=600,(-1,-3,-16380,-16383,-16384)[spec-16],612
        if not wide and span<0:
            span=-17 if spec in (3,11) else 310
        mask=(0,1,16,17)[(spec+lane)%4]
        if spec>=16:mask=0
        nx,dx,ny,dy=7,3,5,4
        if spec in (4,12):dx=0
        if spec in (5,13):dy=0
        if spec in (1,9):nx,ny=3,2
        sx,sy=(1024,1024) if mode==1 else (-711,517)
        if spec>=16:sx=sy=0
        in_flags=(1,1) if spec%2 else (0,0)
        if spec==15:in_flags=(1,0)
        flag=1 if spec%3 else 2
        frac=(0,73,128,256)[(spec+mode)%4]
        rounded=spec%2
        def sample(i):
            a,b=sample_pairs[i]
            return a+trunc((b-a)*frac+(0 if not rounded or a==b else 128 if b>a else -128),256)
        rec=bytearray(0x134)
        pack_into("<I",rec,0x130,GRID)
        pack_into("<H",rec,0x90,frac)
        pack_into("<I",rec,0x64,flag)
        pack_into("<I",rec,0x70,mode)
        pack_into("<I",rec,0x7c,1)
        rec[0xe1:0xe3]=bytes(in_flags)
        if wide:
            pack_into("<4H4i",rec,0x48,nx,dx,ny,dy,x,x,span,y)
            reference_x,reference_y=113,230
        else:
            rec[0xdd:0xe1]=bytes((dx,nx,dy,ny))
            pack_into("<ii",rec,0x2c,x,y)
            pack_into("<i",rec,0x40,x+span)
            reference_x,reference_y=106,242
        pack_into("<4h",rec,0x11a,sy,sx,sx,sy)
        vm.mem_write(SRC,bytes(rec))
        vm.mem_write(CAL+0x238,pack("<4H",113,230,106,242))
        vm.mem_write(CAL+0x22a,pack("<2h",-19,23))
        vm.mem_write(CAL+0x268,bytes((mask,)))
        vm.mem_write(CAL+0x26a,bytes((rounded,)))
        vm.mem_write(OVERRIDE+4,b"\x00")
        vm.mem_write(OVERRIDE+0x13a,b"\x00")
        out=bytearray([0xa5])*4096
        frame=bytearray([0x67])*4096
        dest=[4,8,12,16] if not alias else [6,6,12,6]
        args=[OUT+v for v in dest]
        if wide:
            pack_into("<3I",frame,SP-STACK,lane,lane+4,SRC)
        else:
            args[3]=lane
            pack_into("<2I",frame,SP-STACK,lane+4,SRC)
        vm.mem_write(OUT,bytes(out))
        vm.mem_write(STACK,bytes(frame))
        seed=args+[0x44670000+i for i in range(4,13)]
        for r,v in zip(R,seed):vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        for seq in (calls,divisions,writes,stops):seq.clear()
        entry=LEO if wide else CAM
        vm.emu_start(entry|1,0,count=8500)
        upper=16383 if wide else 8191
        expected_div=[]
        expected_mix=[]
        if mask&1 and flag!=2:
            expected_mix.extend([lane,lane+4])
            if dx and dy:
                ax=(sample(lane)-reference_x)*nx
                ay=(sample(lane+4)-reference_y)*ny
                expected_div.extend([(ax,dx),(ay,dy)])
                correction_x=trunc(ax,dx)
                first=x+correction_x
                second=first if wide else span+correction_x
                vertical=y+trunc(ay,dy)
            else:
                first=second=vertical=upper
        else:
            first,second,vertical=x,span,y
        if mode and dx and dy:
            if mask&16 and flag!=2:
                expected_mix.extend([36,37])
                cx,cy=sample(8),sample(9)
            else:cx,cy=-19,23
            expected_div.extend([(cx*nx,dx),(cy*ny,dy)])
            off_x=trunc(trunc(cx*nx,dx)*sx,1024)
            off_y=trunc(trunc(cy*ny,dy)*sy,1024)
        else:off_x=off_y=0
        assert divisions==expected_div and [v for a,v in calls if a==MIX]==expected_mix,(entry,spec,lane,divisions,expected_div)
        assert len([1 for pc,v in calls if pc==CENTER[int(wide)]])==1
        first+=off_x
        second+=off_x
        vertical+=off_y
        want=[]
        stop=END
        clip=lambda v:max(0,min(v,upper))
        if in_flags[0]!=in_flags[1]:stop=0x6398bfee if wide else 0x6398a054
        elif not wide and (x+span<x or second<0):stop=0x6398a06c
        elif wide and first<0:stop=0x6398c008
        elif wide:
            want=[(dest[0],clip(first)),(dest[2],clip(vertical)),(dest[1],clip(second))]
            excess=max(0,(-second)//4)
            if excess>4095:stop=0x6398c068
            else:want.append((dest[3],excess))
        else:
            want=[(dest[0],clip(first)),(dest[1],clip(second)),(dest[2],clip(vertical))]
        assert stops==[stop] and writes==want,(hex(entry),spec,lane,mode,stops,stop,writes,want)
        for p,val in want:pack_into("<H",out,p,val)
        assert vm.mem_read(OUT,4096)==out
        if stop==END:
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert [vm.reg_read(reg) for reg in R[4:12]]==seed[4:12]
            counts["leo_returns" if wide else "camhead_returns"]+=1
            if wide and excess:counts["positive_excess"]+=1
            if wide and second<0 and excess==0:counts["subquarter_zero"]+=1
            if wide and excess==4095:counts["max_excess"]+=1
            counts["aliased_returns"]+=int(alias)
            counts["upper_clamps"]+=sum(v>upper for v in (first,second,vertical))
            counts["negative_vertical"]+=int(vertical<0)
        else:
            counts[f"stop_{stop:08x}"]+=1
        counts["interpolation_calls"]+=len(expected_mix)
        counts["signed_divisions"]+=len(expected_div)
        digest.update(repr((entry,lane,spec,mode,alias,expected_mix,divisions,stop,writes)).encode())
    assert all(counts[k]>0 for k in ("positive_excess","negative_vertical","upper_clamps",
                                     "subquarter_zero","max_excess","stop_6398c068"))
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check two original shading-center entries and the exact extent of their earlier mentions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CAM,LEO,CENTER,GATE,MIX,DIV,SHA,stock

ROWS={CAM:594,LEO:356}
SITES={CAM:(0x63989fa4,0x63989fb0,0x63989fba,0x63989fe4,0x6398a008,0x6398a02e),
       LEO:(0x6398bf50,0x6398bf5a,0x6398bf64,0x6398bf8c,0x6398bfa6,0x6398bfc8)}
INCOMING={CAM:(0x6398b17c,(0x6398b1d4,0x6398b1ea,0x6398b200,0x6398b216)),
          LEO:(0x6398c1a0,(0x6398c1cc,0x6398c1ea,0x6398c208,0x6398c226))}
OLD="docs/evidence/2300-avcam-yc-shading-center-record-layouts.md"


def check(data,index,refs):
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instruction(pc):
        op,=dec.disasm(data[pc-BASE:pc-BASE+4],pc,1)
        return op.mnemonic,op.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for i,(va,n) in enumerate(ROWS.items()):
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[(n,"code","prologue")]
            owner,sites=INCOMING[va]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(va,)).fetchall()==[(s,owner,"bl") for s in sites]
            for s in sites:
                assert instruction(s)==("bl",f"#{va:#x}")
            for s,t in zip(SITES[va],(GATE,MIX,MIX,DIV,DIV,CENTER[i]),strict=True):
                assert instruction(s)==("bl",f"#{t:#x}")
                assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(s,)).fetchall()==[(va,t,"bl")]
    for ref in refs:
        for ledger in ("setting-functions","leaf-functions"):
            lines=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(x)["va"]),0) not in ROWS for x in lines.splitlines())
        eligible=subprocess.check_output(["git","ls-tree","--name-only",ref,OLD],text=True).strip()
        found=subprocess.run(["git","grep","-inE","63989f8c|6398bf38",ref,"--","docs/avcam-map","docs/map/sources","docs/evidence"],capture_output=True,text=True)
        if eligible:
            assert found.returncode==0 and not found.stderr
            hits=found.stdout.splitlines()
            assert len(hits)==3 and all(h.startswith(f"{ref}:{OLD}:") for h in hits)
            assert "corrected spans end at 0x63989e70 and 0x6398bf38" in hits[0]
            assert "(0x6398a02e,0x63989f8c)" in hits[1] and "(0x6398bfc8,0x6398bf38)" in hits[2]
        else:
            assert found.returncode==1 and not found.stdout and not found.stderr
    return dict(image=SHA,rows={hex(k):v for k,v in ROWS.items()},incoming=8,numerical_call_sites=12,refs=refs)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["b0716cbf","cd7733cc"]),sort_keys=True))
```
