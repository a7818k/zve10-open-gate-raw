# E2338 — YDET aligned area and dual-window shift publication

E2335 verified the original YDET extent shift and width alignment. Its corrected-index caller records identify two additional exact S9R owners. This evidence isolates new original numerical intervals in those owners. Both intervals use an already prepared private frame or private record and stop before later setup.

| Indexed S9R entry | Size | Original input to the window | Exclusive stop |
| --- | ---: | --- | --- |
| `0x63bedac8` | 572 bytes | `0x63bedbfa` or `0x63bedc0a`, selection already resolved | `0x63bedc3e` |
| `0x63bee01c` | 1,624 bytes | `0x63bee2c6`, earlier result already in r0, or `0x63bee2e8`, dimensions already in r10/r9 | `0x63bee322` |

In the first owner, the two original branches copy four words from SP+0x54 or SP+0x7c to SP+0x2c. The stock instructions then use the low halfwords of the last two words as width and height, retaining the full copied words in the frame. The original calls at `0x63bedc26` and `0x63bedc30` choose E2335's shift and align the width. If the shift is s and the aligned width is u, the code stores `floor(u × height / 2^s)` as one word through the pointer at SP+0xc. Native r0 still holds u at the stop. The tested widths and heights are positive halfwords, their product fits a positive signed word, and an aligned width of zero is admitted.

In the second owner, the original condition tests the full r0 word for equality to one. A match selects two zero shifts and makes no calls to the shift calculator. Otherwise the original reads width and height from two successive pairs at SP+0xde/+0xe2 and SP+0xd6/+0xda and calls the native shift calculator for each pair. A separate original entrance at `0x63bee2e8` calls it once using r10 and r9 and publishes the same shift twice. In all three cases, the four input halfwords at r7+4…+0xa reach the output record at r5+0x2068…+0x206e. The two shift bytes go to +0x2048 and +0x2049. The original six publication writes occur in the order halfword, halfword, halfword, byte, halfword, byte.

Each stock image reproduces 56 area windows, 112 independent-shift windows, 56 shared-shift windows and 56 forced-zero windows. Two area windows publish zero because the native alignment returns zero. The geometry cases include distinct source words with high halfword sentinels, strict product-threshold neighbors for all eight shifts, and differing changes in the two private input records. The verifier checks the original helper arguments, actual divisor operands and ordered destination writes including the helper trace fields. It checks the touched private extents including adjacent bytes, the exact stop PC and restored SP for every window.

Both owners advance from UNMAPPED to LOCATED. E2335 mentions their original child edges only. The suffix proofs neither complete those owners' native returns nor establish any later consumer behavior. The first owner has no indexed incoming direct call. The second has one at `0x63beadbe`. No separately credited children or tags change grade.

## Reproduction

Save the two Python fences under `PACKET`. Run from the repository root so the verifier can load the SHA-pinned E1858 replay harness. Enable Python assertions and use Capstone, Unicorn 2.1.4, and the corrected 58,144-function SQLite index. Both independently extracted stock ILCE-6400 v2.00 ORIL images are 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 4b502d9e
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 4b502d9e
```

The identical receipt SHA-256 is `5729a97483c3d53ae20e2dc760775f4d409cf263b778f80121c1e90bfa9c7503`.

### verify.py

```python
"""Replay the original YDET area and shift-publication arithmetic windows."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, pack_into
import sys

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ONE,TWO=0x63bedac8,0x63bee01c
CHOOSE,ALIGN=0x63bed4b4,0x63bed47c
FIRST,SECOND,AREA_STOP=0x63bedbfa,0x63bedc0a,0x63bedc3e
PAIR,SHARED,PAIR_STOP=0x63bee2c6,0x63bee2e8,0x63bee322
SLOT,TRACE=0x645ac434,0x6416f678


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def harness():
    path=Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    code,=re.findall(r"^### replay.py\n\n```python\n(.*?)^```",path.read_text(),re.M|re.S)
    assert sha256(code.encode()).hexdigest()=="0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    env={"__name__":"e1858_replay"}
    exec(compile(code,str(path),"exec"),env)
    return env


def shift(w,h):
    assert 0<w<=65535 and 0<h<=65535 and w*h<2**31
    return next((s for s in range(8) if w*h<65536*2**s),7)


def trace(w,h,s):
    return [(TRACE+6,2,w),(TRACE+8,2,h),(TRACE+10,1,s)]


def verify(env):
    a,b,sp=env["A"],env["B"],env["SP"]
    div=env["SDIV"][0]
    align=((ALIGN,0x63bed4aa),env["SDIV"],env["UDIV"])
    choose=(CHOOSE,0x63bed4e8)
    original=((0x63bed4ac,0x63bed4b4),(0x63bed4e8,0x63bed4f0),(SLOT,SLOT+4))
    assert env["orig"](SLOT,4)==pack("<I",0x6416e348)
    counts=Counter()
    digest=sha256()

    def run(start,stop,regs,code,scratch,readonly,staged,stores,calls):
        buffers=[bytearray([0xcb])*(hi-lo) for lo,hi in scratch]
        complete=list(staged)+[(lo,raw) for (lo,_),raw in zip(scratch,buffers,strict=True)]
        result,actual,events,pcs,pages,last=env["replay"](
            start,regs,code,readonly=readonly,scratch=scratch,original=original,
            staged=complete,stop=stop,calls=(CHOOSE,ALIGN,div),stack_bytes=96,limit=600)
        assert actual==stores,(hex(start),actual,stores)
        assert [(pc,*args[:2]) for pc,args in events]==calls
        for address,width,value in stores:
            for (low,high),raw in zip(scratch,buffers,strict=True):
                if low<=address<address+width<=high:
                    raw[address-low:address-low+width]=value.to_bytes(width,"little")
                    break
            else:
                raise AssertionError(hex(address))
        assert pages==buffers and pcs[0]==start
        digest.update(repr((start,stop,regs,stores,calls,result)).encode())
        return result,last

    dimensions=[(1,65535),(127,65530),(513,8191),(65535,32767)]
    dimensions.extend((32768,2*(2**s)+d) for s,d in product(range(8),(-1,0,1)))
    for start,(w,h) in product((FIRST,SECOND),dimensions):
        s=shift(w,h)
        width=w//2**s*2**s
        area=width*h//2**s
        src=sp+(0x54 if start==FIRST else 0x7c)
        raw=bytearray([0x99])*16
        pack_into("<2I",raw,8,w|0x43ad0000,h|0xa1450000)
        stores=[(sp+0x2c+4*i,4,int.from_bytes(raw[4*i:4*i+4],"little")) for i in range(4)]
        stores+=trace(w,h,s)+[(TRACE,2,w),(TRACE+2,1,s),(TRACE+4,2,width),(a+4,4,area)]
        events=[(CHOOSE,w,h),(ALIGN,w,s),(div,w,2**s)]
        result,last=run(start,AREA_STOP,{},((FIRST,AREA_STOP),choose,*align),
            ((sp+0x2c,sp+0x3c),(TRACE-2,TRACE+14),(a,a+12)),
            ((src,src+16),(sp+0xc,sp+0x10)),((src,raw),(sp+0xc,pack("<I",a+4))),stores,events)
        assert result==width and last[5:8]==(s,area,w)
        counts["selected_area_windows"]+=1
        counts["zero_aligned_width"]+=width==0

    triples=(("pair",PAIR,0),("zero",PAIR,1),("pair",PAIR,0x10001),
             ("shared",SHARED,0))
    for (route,start,status), (w,h), layout in product(triples,dimensions,(0,1)):
        x,y,v,z=(13,217,637,412) if layout==0 else (300,201,29,151)
        second=(513,2030) if layout==0 else (317,111)
        geometry=pack("<4H",x,y,v,z)
        regs={0:status,5:a-0x2000,7:b,9:h,10:w}
        scratch=((TRACE-2,TRACE+14),(a+0x40,a+0x72))
        staged=[(b+4,geometry)]
        readonly=[(b+4,b+12)]
        stores,events=[],[]
        if route=="pair":
            q,r=shift(w,h),shift(*second)
            for offset,value in ((0xde,w),(0xe2,h),(0xd6,second[0]),(0xda,second[1])):
                readonly.append((sp+offset,sp+offset+2))
                staged.append((sp+offset,pack("<H",value)))
            stores=trace(w,h,q)+trace(*second,r)
            events=[(CHOOSE,w,h),(CHOOSE,*second)]
        elif route=="shared":
            q=r=shift(w,h)
            stores=trace(w,h,q)
            events=[(CHOOSE,w,h)]
        else:
            q=r=0
        stores += [(a+0x68,2,x),(a+0x6a,2,y),(a+0x6c,2,v),(a+0x48,1,q),
                   (a+0x6e,2,z),(a+0x49,1,r)]
        result,last=run(start,PAIR_STOP,regs,((PAIR,PAIR_STOP),choose),scratch,readonly,staged,stores,events)
        assert result==0 and last[6]==r and last[9]==q
        counts[route+"_publication_windows"]+=1
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    stock(sys.argv[1])
    print(json.dumps(verify(harness()),sort_keys=True))
```

### membership.py

```python
"""Authenticate the YDET window owners, original arithmetic calls and prior coverage."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ALIGN, BASE, CHOOSE, ONE, SHA, TWO, stock

REFS=("edd7be1f","4b502d9e")
MENTION="docs/evidence/2335-avcam-exposure-window-extent-alignment-and-origin.md"
OWNERS={ONE:572,TWO:1624}
EDGES=((0x63bedc26,ONE,CHOOSE),(0x63bedc30,ONE,ALIGN),
       (0x63bee2d2,TWO,CHOOSE),(0x63bee2e0,TWO,CHOOSE),(0x63bee2ec,TWO,CHOOSE),
       (0x63beadbe,0x63bead58,TWO))


def git(*args):
    return subprocess.check_output(("git",*args),text=True).strip()


def verify(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str
    assert op(0x63bedbdc)==("cbz","r3, #0x63bedbfa")
    assert op(0x63bedbde)==("b","#0x63bedc0a")
    assert op(0x63bee2ae)==("cbz","r0, #0x63bee2e8")
    assert op(0x63bee2c8)==("beq","#0x63bee2f6")
    for pc,_,target in EDGES:
        assert op(pc)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size in OWNERS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchone()==(size,"code","prologue")
        for pc,caller,callee in EDGES:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(pc,)).fetchone()==(caller,callee,"bl")
        assert db.execute("select count(*) from call_edge where callee_va=?",(ONE,)).fetchone()==(0,)
        assert db.execute("select site_va from call_edge where callee_va=?",(TWO,)).fetchall()==[(0x63beadbe,)]
    commits=[]
    for ref in refs:
        rev=git("rev-parse",ref)
        for ledger in ("leaf-functions","setting-functions"):
            lines=git("show",f"{rev}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0) not in OWNERS for line in lines)
        for va in OWNERS:
            found=subprocess.run(("git","grep","-il",f"{va:x}",rev,"--","docs/avcam-map","docs/evidence","docs/map/sources"),capture_output=True,text=True)
            expected=[] if rev==git("rev-parse",REFS[0]) else [f"{rev}:{MENTION}"]
            assert not found.stderr and found.returncode==bool(not expected) and found.stdout.splitlines()==expected
        commits.append(rev)
    return dict(image=SHA,indexed_rows={hex(va):n for va,n in OWNERS.items()},refs=commits)


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
