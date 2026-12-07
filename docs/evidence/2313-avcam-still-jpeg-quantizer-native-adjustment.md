# E2313 — Still-JPEG quantizer from original dimensions to native return

E1855 verified the quantizer adjustment with staged factors, stopping before the final report setup. E2181 verified the factor producer and a separate interior window through target division. This replay joins both computations from the true 308-byte S2D start `0x63a834a8` through its original return. Both original BLs at `0x63a8361a` and `0x63a83634` target the same start. The private state pointer and measured image size are supplied in r0 and r1.

The original width helper derives the aligned width from state +0x2c. The E2181 child either uses the supplied height at +0x2e, a stock preset height for widths 320, 640 and 1024, or a height from the stock aspect ratios selected by byte +0xf0. The quantizer divides twice the aligned width times the selected height by the positive u8 compression rate at state +0x2b. Fixtures include supplied heights at the three wider dimensions and zero-height inputs only for the already verified preset and aspect branches. Zero height at aligned widths 1,280, 1,440 and 1,920 remains outside the replay.

The original computes each threshold as floor(target × factor / 128) and caps the first upper threshold at the word at state +0x30 shifted left by ten. It checks the three upper thresholds in order with strict greater-than comparisons, then the three lower thresholds in order with strict less-than comparisons. A hit applies its signed byte delta, increments the applicable 32-bit counter and clears the other. Without a hit it preserves the current quantizer before bounding and clears both counters. The instructions then bound that adjusted value by the signed halfwords at +0x244 and +0x246. The corpus uses nonwrapping factors and target products, positive compression, ordered bounds and counter values that discriminate word wrap.

The two unconditional BLs at `0x63a834ba` and `0x63a835ca` reach the same genuine four-instruction stock leaf at `0x63c154f4`. It saves the four incoming argument registers on the private stack, sets r0 to zero, releases that stack space and returns. It makes no output. The verifier checks the original format pointer and compression operand at the first call. At the second call it checks the original format pointer, measured size, target, two counters, and integer and decimal parts of the stored half-step quantizer. Both leaf calls run unchanged, and the enclosing quantizer returns with r0 zero, SP restored and callee-saved registers preserved. This receipt verifies numerical argument preparation and the packaged stub's return. It gives no grade to any tag, formatted output, downstream encoder, or physical effect.

Each stock extraction reproduces 18,240 complete calls. The fixtures include 6,840 supplied-height, 6,840 preset and 4,560 aspect-ratio cases. All six threshold routes and the neutral path occur. The verifier measures both original clamp decisions, checks exact native divider arguments and the three ordered state writes, and compares the whole private record and stack guards. Only `0x63a834a8` advances from LOCATED to DECOMPILED. E1855's original grade is confirmed by its one-row source commit. The E2181 dimension selector and width helper receive no new credit.

## Reproduction

Use Python assertions, Unicorn, Capstone and the corrected 58,144-row SQLite index. Save both scripts under PACKET. Both original ILCE-6400 v2.00 stock ORIL files are 16,674,456 bytes, base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 34fad715
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 34fad715
```

The optional stacked baseline is `6eab2264`.

Both receipts match SHA-256 `b992f73322d04f278ae5ce2cce9aba90abf6ce9e3e9664516a15e9a952d8fa55`.

### verify.py

```python
"""Replay the complete original still JPEG numerical quantizer."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,SIZE,WIDTH,DIV,STUB=0x63a834a8,0x63a83080,0x63d831c6,0x635d9da0,0x63c154f4
DEN,NUM=0x63f652e1,0x63f65329
RATIOS=((3,4),(2,3),(9,16),(1,1),(1,1))
PRESETS={320:(240,216,184,320,192),640:(480,424,360,640,384),1024:(768,680,576,1024,600)}
STACK,RECORD,RET=0x26a00000,0x26a01000,0x26a02000
SP=STACK+0x800
R=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
MASK=0xffffffff
CODE=((SIZE,0x63a830c6),(0x63a8316c,0x63a83232),(WIDTH,WIDTH+14),
      (0x635d9b28,0x635da022),(ENTRY,0x63a835d4),(STUB,STUB+8))
FACTORS=(64,80,96,160,144,128)
DELTAS=(-11,-7,-3,9,5,1)
FORMATS=(0x63f60f7c,0x63f60fa0)


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert image[STUB-BASE:STUB-BASE+8]==bytes.fromhex("0fb4002004b07047")
    for start,values in ((NUM,(3,2,9,1)),(DEN,(4,3,16,1))):
        assert image[start-BASE:start-BASE+4]==bytes(values)
    return image


def dimensions(w,h,mode):
    width=(w+8)&0xfff0
    if h:
        return width,h,[]
    assert width not in (1280,1440,1920)
    if width in PRESETS:
        return width,PRESETS[width][mode],[]
    n,d=RATIOS[mode]
    quotient=(2*width*n)//d
    return width,(((quotient+1)//2)+4)&0xfff8,[(2*width*n,d)]


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+4096,4096)}
    for p in pages|{NUM&~4095}:
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (STACK,RECORD):
        vm.mem_map(p,4096,3)
    calls,observed,writes=[],[],[]
    digest=sha256()
    counts=Counter()

    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (WIDTH,SIZE,DIV):
            calls.append((pc,*[cpu.reg_read(r) for r in R[:2]]))
        if pc==STUB:
            frame=cpu.reg_read(a.UC_ARM_REG_SP)
            observed.append((cpu.reg_read(a.UC_ARM_REG_LR),frame,
                tuple(cpu.reg_read(r) for r in R[:4]),unpack_from("<3I",cpu.mem_read(frame,12))))

    def write(cpu,kind,p,n,v,_):
        if SP-192<=p<p+n<=SP:
            return
        assert p in (RECORD+0x1d4,RECORD+0x1d8,RECORD+0x1dc)
        writes.append((p-RECORD,n,v&((1<<(8*n))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    for (w,h),mode,rate,q,seed in product(
            ((317,0),(642,0),(1024,0),(719,0),(152,0),(1281,777),(1435,1080),(1920,1091)),
            range(5),(17,63),(4,24,59),((3,7),(MASK,MASK))):
        width,height,dim_div=dimensions(w,h,mode)
        target=2*width*height//rate
        targets=[target*f//128 for f in FACTORS]
        for cap in (max(1,(targets[3]-1)//1024), 64):
            low=targets[:3]
            upper=[min(targets[3],cap<<10),*targets[4:]]
            for size in sorted({0,*[edge+d for edge in low+upper for d in (-1,0,1) if edge+d>=0]}):
                idx=next((i for i,t in enumerate(upper,3) if size>t),None)
                if idx is None:
                    idx=next((i for i,t in enumerate(low) if size<t),None)
                adjusted=q+(0 if idx is None else DELTAS[idx])
                answer=min(60,max(2,adjusted))
                up=((seed[0]+1)&MASK) if idx is not None and idx>=3 else 0
                down=((seed[1]+1)&MASK) if idx is not None and idx<3 else 0
                before=bytearray([0xa5])*4096
                pack_into("<BHH",before,0x2b,rate,w,h)
                pack_into("<I",before,0x30,cap)
                before[0xf0]=mode
                before[0x1d4]=q
                pack_into("<2I",before,0x1d8,*seed)
                pack_into("<2h",before,0x244,60,2)
                for off,n in zip((0x248,0x249,0x24a,0x24c,0x24d,0x24e),FACTORS,strict=True):
                    before[off]=n
                for off,n in zip((0x250,0x251,0x252,0x254,0x255,0x256),DELTAS,strict=True):
                    before[off]=n&255
                vm.mem_write(RECORD,bytes(before))
                vm.mem_write(STACK,b"\x59"*4096)
                regs=[RECORD,size]+[0x55660100+i for i in range(2,13)]
                for r,n in zip(R,regs,strict=True):
                    vm.reg_write(r,n)
                vm.reg_write(a.UC_ARM_REG_SP,SP)
                vm.reg_write(a.UC_ARM_REG_LR,RET|1)
                for seq in (calls,observed,writes):
                    seq.clear()
                vm.emu_start(ENTRY|1,RET,count=1800)
                assert vm.reg_read(a.UC_ARM_REG_PC)==RET and vm.reg_read(a.UC_ARM_REG_SP)==SP
                assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12] and vm.reg_read(R[0])==0
                assert [(pc,r0) for pc,r0,_ in calls if pc in (WIDTH,SIZE)]==[
                    (WIDTH,RECORD),(SIZE,RECORD),(WIDTH,RECORD)]
                assert [(r0,r1) for pc,r0,r1 in calls if pc==DIV]==dim_div+[(2*width*height,rate)]
                expected=[(0x1d8,4,up),(0x1dc,4,down),(0x1d4,1,answer)]
                assert writes==expected,(size,idx,writes,expected)
                for off,n,v in expected:
                    before[off:off+n]=v.to_bytes(n,"little")
                assert vm.mem_read(RECORD,4096)==before
                assert len(observed)==2
                assert observed[0][:3]==(0x63a834bf,SP-48,(FORMATS[0],rate,*regs[2:4]))
                assert observed[1]==(0x63a835cf,SP-48,(FORMATS[1],size,target,down),(up,answer//2,5*(answer&1)))
                assert vm.mem_read(STACK,0x740)==b"\x59"*0x740 and vm.mem_read(SP,0x800)==b"\x59"*0x800
                counts["returns"]+=1
                counts[f"route_{idx}" if idx is not None else "neutral"]+=1
                counts["supplied" if h else "preset" if width in PRESETS else "aspect"]+=1
                counts["lower_clamps"]+=adjusted<2
                counts["upper_clamps"]+=adjusted>60
                digest.update(repr((w,h,mode,rate,q,seed,cap,size,idx,expected,calls,observed)).encode())
    assert all(counts[k]>0 for k in ("lower_clamps","upper_clamps","neutral",*(f"route_{i}" for i in range(6))))
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify the still-JPEG quantizer's exact row, direct edges and prior LOCATED credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,DIV,ENTRY,FORMATS,SHA,SIZE,STUB,WIDTH,stock

REFS=("34fad715","6eab2264")
ORIGIN="dcd24762"
SHARD="docs/avcam-map/shards/S2D_codecs_raw_aif.json"
EARLIER="docs/evidence/1855-avcam-still-jpeg-quantizer-adjustment.md"
SPOTS={SHARD,"docs/evidence/0787-avcam-2d-ratecontrol-rc-rch-rcv-located.md",
       EARLIER,"docs/evidence/2181-avcam-still-jpeg-target-dimension-selection.md","docs/evidence/README.md"}
SITES=((0x63a834ba,STUB),(0x63a834c0,WIDTH),(0x63a834ce,SIZE),
       (0x63a834dc,DIV),(0x63a835ca,STUB))
INCOMING=(0x63a8361a,0x63a83634)


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(image,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=dc.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    for site,dest in (*SITES,*((pc,ENTRY) for pc in INCOMING)):
        assert op(site)==("bl",f"#{dest:#x}")
    for pc,want in ((STUB,("push","{r0, r1, r2, r3}")),
                    (STUB+2,("movs","r0, #0")),(STUB+4,("add","sp, #0x10")),(STUB+6,("bx","lr"))):
        assert op(pc)==want
    for (pool,add),fmt in zip(((0x63a835d4,0x63a834b8),(0x63a835d8,0x63a835bc)),FORMATS,strict=True):
        assert op(add)==("add","r0, pc")
        assert (unpack_from("<I",image,pool-BASE)[0]+add+4)&0xffffffff==fmt
        assert image[fmt-BASE:fmt-BASE+19].startswith(b"[SFRA][RATECONTROL]")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        assert owners.get(ENTRY,"9R")=="2D"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (308,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==[(pc,0x63a835dc,"bl") for pc in INCOMING]
        assert db.execute("select site_va,callee_va from call_edge where caller_va=? order by site_va",
                          (ENTRY,)).fetchall()==list(SITES)
    previous=git("show",f"{ORIGIN}:{EARLIER}")
    assert "supports LOCATED for the indexed parent" in previous
    before,after=(json.loads(git("show",f"{ref}:{SHARD}"))["functions"] for ref in (ORIGIN+"^",ORIGIN))
    assert tuple(after[k]-before[k] for k in ("unmapped","located","decompiled","spec_ready"))==(-1,1,0,0)
    for ref in refs:
        assert git("show",f"{ref}:{EARLIER}")==previous
        for ledger in ("leaf-functions","setting-functions"):
            rows=git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]),0)!=ENTRY for row in rows)
        hits=git("grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources")
        assert {line.split(":",1)[1] for line in hits.splitlines()}==SPOTS
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),shard="S2D",indexed_size=308,
                          prior_credit=ORIGIN,refs=refs),sort_keys=True))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS)
```
