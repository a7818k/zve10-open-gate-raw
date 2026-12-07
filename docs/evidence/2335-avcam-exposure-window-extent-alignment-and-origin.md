# E2335 — Exposure-window extent alignment and origin

E0564 identified the original single-window YDET preparation call at `0x63bed98a`. The earlier BL at `0x63bed976` prepares the same private four-halfword geometry record. The stock index assigns its exact entry and both numerical children to S9R.

| Original entry | Indexed bytes | Verified local result |
| --- | ---: | --- |
| `0x63bed4b4` | 60 | Choose an alignment shift from the extent product. |
| `0x63bed47c` | 56 | Round a positive extent down to the selected power-of-two grid. |
| `0x63bed4f0` | 84 | Align the horizontal extent and adjust or preserve the origin. |

For positive unsigned halfword extents `w` and `h` with a product below 2³¹, the first routine chooses the smallest shift `s` from 0 through 7 for which `floor(w × h / 2^s) < 65536`. It returns 7 if no shift satisfies that condition. The original signed arithmetic right shift agrees with this formula in the stated nonnegative, nonwrapping domain. It publishes the two input halfwords and the selected shift byte. The second routine calls the native signed divider with positive divisor `2^s` and returns `u = floor(w / 2^s) × 2^s`. It publishes the old width, shift and aligned width. The direct alignment fixtures include widths 1 and 127. A positive width below the selected grid size aligns to zero.

The enclosing routine accepts an aligned record in `(x,w,y,h)` halfword order. It runs both original helpers and stores `u` at record +2. In mode 0 the new horizontal origin is `x + floor((w − u)/2)`; mode 1 preserves the original origin; mode 2 stores `x + w − u`. The vertical fields remain unchanged. Native r0 returns the aligned extent in modes 0 and 1 and the new origin in mode 2. Private fixtures keep the rectangle's extents and endpoints representable. A separate original caller window runs from `0x63bed972` to `0x63bed97a`. It passes the four staged halfwords at live SP+0x68 and the original mode-zero constant, then stops immediately after the numerical return. It does not perform the descriptor lookup or any subsequent access.

All software trace fields resolve through the unchanged stock slot at `0x645ac434` to the RAM record rooted at `0x6416e348`. The verifier checks the seven typed trace stores between offsets +0x1330 and +0x133d, the separate record stores, exact native divider arguments, restored SP and preserved registers. Each extraction reproduces 88 alignment returns, 61 shift returns, 1,404 rectangle returns and 61 original caller windows. Among these are all eight selected shifts, five products that cannot meet the limit even at shift 7, and 184 mode-zero cases with odd width deltas. Eight direct alignments and twelve rectangle returns publish zero width. Eight of those twelve rectangles change origin. The zero-width case also completes through the mode-zero caller window. A private replay reproduces the numerical tuple `(14,1600,2,570)` as a stable case. That matching example does not identify the live producer of those values or the device's coordinate units.

The three exact entries advance from UNMAPPED to SPEC_READY in the stated software domain. The earlier S9R mention of `0x63bed47c` concerns a false literal-pool attribution and provides no function grade. The S2C PQD YDET page stays DECOMPILED. This evidence establishes no result-readback contract, hardware behavior or physical exposure response.

## Reproduction

Save both Python fences in `PACKET`. Run from the repository root with Python assertions, Unicorn 2.1.4, Capstone 5.0.7, and the corrected 58,144-function SQLite index. The verifier uses the SHA-pinned published E1858 replay harness. Both independent ILCE-6400 v2.00 stock extractions contain a 16,674,456-byte ORIL at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 157f151f 329967255bb43fa67be6c18f38a3fa576e3f0eb3
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 157f151f 329967255bb43fa67be6c18f38a3fa576e3f0eb3
```

The matching 563-byte receipts have SHA-256 `28ae59c8c8e965f55923110014f4f9eafe29c9eca3385d3f1dbe466b5eff7343`.

### verify.py

```python
"""Verify the stock YDET software extent alignment without entering descriptor lookup."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, pack_into, unpack_from

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,CHOOSE,ALIGN=0x63bed4f0,0x63bed4b4,0x63bed47c
START,STOP=0x63bed972,0x63bed97a
ROOT,SLOT=0x6416e348,0x645ac434
TRACE=ROOT+0x1330


def stock(path):
    assert __debug__
    raw=Path(path).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def authenticate(raw):
    def word(p):
        return unpack_from("<I",raw,p-BASE)[0]
    for pc,pool in ((0x63bed48c,0x63bed4ac),(0x63bed4c4,0x63bed4e8),(0x63bed506,0x63bed53c)):
        assert pc+word(pool)==0x645a21e4
        assert 0x645a21e4+word(pool+4)==SLOT
    assert word(SLOT)==ROOT


def harness():
    path=Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    source,=re.findall(r"^### replay.py\n\n```python\n(.*?)^```",path.read_text(),re.M|re.S)
    assert sha256(source.encode()).hexdigest()=="0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    env={"__name__":"e1858_replay"}
    exec(compile(source,str(path),"exec"),env)
    return env


def choose(w,h):
    return next((shift for shift in range(8) if w*h < 65536*(1<<shift)),7)


def verify(h):
    authenticate(h["DATA"])
    box,sp=h["A"],h["SP"]
    division=h["SDIV"][0]
    align_code=((ALIGN,0x63bed4aa),h["SDIV"],h["UDIV"])
    bounds=((0x63bed4ac,0x63bed4b4),(0x63bed4e8,0x63bed4f0),
            (0x63bed53c,0x63bed544),(SLOT,SLOT+4))
    trace_span=(TRACE-2,TRACE+16)
    counts=Counter()
    digest=sha256()

    def run(entry,regs,code,stores,events,ret,rect=None,stop=None):
        private_box=sp+0x68 if entry==START else box
        scratch=(trace_span,) if rect is None else (trace_span,(private_box-2,private_box+10))
        memory=[bytearray(b"\xa5"*(hi-lo)) for lo,hi in scratch]
        if rect is not None:
            pack_into("<4H",memory[1],2,*rect)
        staged=tuple((addr,bytes(data)) for (addr,_),data in zip(scratch,memory,strict=True))
        saved={i:0x25801400+i for i in range(4,12)}
        result,writes,observed,_,pages,after=h["replay"](
            entry,{**saved,**regs},code,original=bounds,scratch=scratch,staged=staged,
            calls=(ALIGN,CHOOSE,ENTRY,division),limit=600,stack_bytes=96,
            **({"stop":stop} if stop is not None else {}))
        assert result==ret and after[4:12]==tuple(saved.values())
        assert len(observed)==len(events)
        for (p,args),(q,want) in zip(observed,events,strict=True):
            assert (p,args[:len(want)])==(q,want)
        assert writes==stores,(hex(entry),writes,stores)
        for addr,size,value in stores:
            for i,(a,b) in enumerate(scratch):
                if a<=addr<addr+size<=b:
                    memory[i][addr-a:addr-a+size]=value.to_bytes(size,"little")
                    break
            else:
                raise AssertionError(hex(addr))
        assert pages==memory
        digest.update(repr((entry,regs,rect,stores,events,result)).encode())

    for w,shift in product((1,127,128,129,255,256,257,641,1603,32759,65535),range(8)):
        size=w//(1<<shift)*(1<<shift)
        run(ALIGN,{0:w,1:shift},align_code,
            [(TRACE,2,w),(TRACE+2,1,shift),(TRACE+4,2,size)],
            [(ALIGN,(w,shift)),(division,(w,1<<shift))],size)
        counts["alignment_returns"]+=1
        counts["zero_width_alignments"] += size == 0

    geometries={(1,65530),(127,65530),(223,171),(1600,570),(1603,570),(65535,128),(513,8191),(65535,32767)}
    for shift in range(8):
        for distance in (-1,0,1):
            geometries.add((32768,2*(1<<shift)+distance))
            geometries.add((512+distance,128*(1<<shift)))
    geometries.update(((257,255),(257,256),(257,257),(1025,511),(1025,512),(2003,2049)))
    for w,hgt in sorted(geometries):
        assert 0<w<=65535 and 0<hgt<=65535 and w*hgt<2**31
        shift=choose(w,hgt)
        counts["shift_cap_products"]+=w*hgt>=65536*128
        run(CHOOSE,{0:w,1:hgt},((CHOOSE,0x63bed4e8),),
            [(TRACE+6,2,w),(TRACE+8,2,hgt),(TRACE+10,1,shift)],[(CHOOSE,(w,hgt))],shift)
        counts["shift_returns"]+=1
        counts[f"shift_{shift}"]+=1
        for origin,y,mode in product((0,5,97,260),(2,9),(0,1,2)):
            if origin+w>65535 or y+hgt>65535:
                continue
            size=w//(1<<shift)*(1<<shift)
            delta=w-size
            counts["centered_odd_delta"]+=mode==0 and bool(delta&1)
            new_origin=origin+(0 if mode==1 else delta if mode==2 else delta//2)
            rect=(origin,w,y,hgt)
            run(ENTRY,{0:box,1:mode},((ENTRY,0x63bed53c),(CHOOSE,0x63bed4e8),*align_code),
                [(TRACE+6,2,w),(TRACE+8,2,hgt),(TRACE+10,1,shift),
                 (TRACE,2,w),(TRACE+2,1,shift),(TRACE+4,2,size),(box+2,2,size),
                 *(([(box,2,new_origin)] if mode!=1 else [])),(TRACE+12,2,new_origin)],
                [(ENTRY,(box,mode)),(CHOOSE,(w,hgt)),(ALIGN,(w,shift)),(division,(w,1<<shift))],
                new_origin if mode==2 else size,rect)
            counts["extent_returns"]+=1
            counts["zero_width_rectangles"] += size == 0
            counts["zero_width_adjusted_origins"] += size == 0 and new_origin != origin
        local=sp+0x68
        origin,y=min(14,65535-w),2
        size=w//(1<<shift)*(1<<shift)
        new_origin=origin+(w-size)//2
        run(START,{},((START,STOP),(ENTRY,0x63bed53c),(CHOOSE,0x63bed4e8),*align_code),
            [(TRACE+6,2,w),(TRACE+8,2,hgt),(TRACE+10,1,shift),
             (TRACE,2,w),(TRACE+2,1,shift),(TRACE+4,2,size),(local+2,2,size),
             (local,2,new_origin),(TRACE+12,2,new_origin)],
            [(ENTRY,(local,0)),(CHOOSE,(w,hgt)),(ALIGN,(w,shift)),(division,(w,1<<shift))],
            size,(origin,w,y,hgt),stop=STOP)
        counts["original_caller_windows"]+=1
        counts["zero_width_caller_windows"] += size == 0
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(harness()),sort_keys=True))
```

### membership.py

```python
"""Verify all three original YDET software extent rows and prior grades."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, ALIGN, CHOOSE, ENTRY, START, STOP, authenticate, stock

REFS=("edd7be1f","157f151f","329967255bb43fa67be6c18f38a3fa576e3f0eb3")
ROWS={ALIGN:56,CHOOSE:60,ENTRY:84}
EDGES={
 ALIGN: ((0x63bed508,ENTRY),(0x63bedc30,0x63bedac8)),
 CHOOSE: ((0x63bed4fe,ENTRY),(0x63bedc26,0x63bedac8),(0x63bee2d2,0x63bee01c),
          (0x63bee2e0,0x63bee01c),(0x63bee2ec,0x63bee01c)),
 ENTRY: ((0x63bed6b8,0x63bed544),(0x63bed894,0x63bed758),(0x63bed8bc,0x63bed758),(0x63bed976,0x63bed758)),
}
RESIDUE="docs/avcam-map/shards/S9R_residue.json"
ISP="docs/avcam-map/shards/S2C_isp_imaging.json"
E0564="docs/evidence/0564-qemu-ydet-window-configuration-reaches-camcore.md"


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    authenticate(raw)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    assert op(START)==("add","r0, sp, #0x68") and op(START+2)==("movs","r1, #0")
    assert op(STOP)==("ldr","r0, [sp, #0x14]")
    assert op(0x63bed97e)==("bl","#0x63dc77ea")
    assert op(0x63bed984)==("add","r1, sp, #0x68")
    assert op(0x63bed98a)==("bl","#0x63cc8054")
    assert op(0x63bed490)==("bl","#0x635d9da0")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for address,size in ROWS.items():
            assert owners.get(address,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            edges=[(pc,caller,"bl") for pc,caller in EDGES[address]]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (address,)).fetchall()==edges
            assert all(op(pc)==("bl",f"#{address:#x}") for pc,_,_ in edges)
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for kind in ("leaf-functions","setting-functions"):
            rows=git("show",f"{commit}:docs/avcam-map/{kind}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in rows)
        for va in ROWS:
            found=subprocess.run(["git","grep","-il",f"{va:x}",commit,"--","docs/evidence",
                                  "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
            expected=[f"{commit}:{RESIDUE}"] if va==ALIGN else []
            assert not found.stderr and found.stdout.splitlines()==expected
            assert found.returncode==(0 if expected else 1)
        notes=[row["notes"] for row in json.loads(git("show",f"{commit}:{RESIDUE}"))["items"]["mmio"]
               if "0x63bed47c" in row["notes"]]
        assert len(notes)==1 and all(x in notes[0] for x in (
            "Not an MMIO page","candidate 0x63bed47c","low halfword of literal-pool word"))
        assert "0x63BED98A" in git("show",f"{commit}:{E0564}")
        page,=[row for row in json.loads(git("show",f"{commit}:{ISP}"))["items"]["mmio"]
               if row["page"]=="0xf3015000"]
        assert page["state"]=="DECOMPILED" and "(E0564)" in page["notes"]
        audited.append(commit)
    return dict(image=SHA,indexed_sizes={hex(k):v for k,v in ROWS.items()},refs=audited)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
