# E2346 — Still-image extent table and record selection

The corrected stock ILCE-6400 index assigns the exact 318-byte Thumb prologue `0x638df0e6` to S9R. It has no indexed incoming direct BL. Two packaged branch tables distinguish the original four orientation values in r3 and six numerical extent modes in r0. E2343 identifies this owner as a caller of the distinct lookup at `0x638df004`; it gave this owner no grade. The cross-build evidence identifies the corresponding size-selection routine. This replay directly enters the exact stock function and verifies its four locally complete modes.

| r0 | Source of the width and height | Observed r0 at native return |
|---:|---|---|
| 1 | Original four-pair table at `0x63e6186a`, indexed by orientation | Output pair address |
| 2 | Original four-pair table at `0x63e6187a`, indexed by orientation | Output pair address |
| 3 | Original packed pair from E1810's reference selector `0x638def74` | The high halfword of the packed result |
| 4 | Input halfwords at +4 and +6 of the supplied record in r2 | 4 |

The original stores a two-halfword pair at r2+0x10 and +0x12. Mode 1 copies `960×540`, `960×720`, `960×640` or `960×960`. Mode 2 copies `3840×2160`, `3840×2880`, `3840×2560` or `3840×3840`. Both copies execute the packaged ARM routine. In mode 3, the original passes context bytes +0x200 and +0x90 as the two scalar arguments to the E1810 child. The second byte selects one of the two pair positions. The child itself reads the full-word selector from the stock pointer-selected record. Equality to one selects `800×3056` or `3056×512`. The other tested values select `960×1080` or `1920×808`. The verifier checks both original stack copies in the child and the exact packed return consumed by the enclosing geometry method.

Each stock extraction reproduces 2,560 complete native returns, 640 per mode. The cases independently vary the four orientations, the child's four admitted byte selectors, distinct full-word child configuration values, two private placements and positive halfword dimensions through the unsigned high-bit boundary. The verifier checks the native calls and their operands, ordered output bytes, the entire admitted output span, restored SP and preserved registers. It excludes the lookup-dependent modes 0 and 5, zero output pairs, other selectors and diagnostic continuations.

Only the 318-byte S9R owner advances from UNMAPPED to DECOMPILED. Existing E1810 and E2343 rows retain their grades. This evidence applies to the original geometry output fields and observes the native return registers without assigning the stock tables to a particular live capture mode.

## Reproduction

Save both Python fences in `PACKET`. Run from the repository root with Python assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. The verifier loads the SHA-pinned E1858 Python replay fence. Each original ILCE-6400 v2.00 ORIL extraction has 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f c324a9fe
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f c324a9fe
```

Both receipts have SHA-256 `f1124d7c0fb321717d52c425cf669a570b6922d0abf8bce45f28a7e50fae9138`.

### verify.py

```python
"""Replay original stock size-table, packed-pair and private-record geometry modes."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, unpack_from
import sys

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,LOOKUP,SWITCH,COPY=0x638df0e6,0x638df004,0x638def74,0x63ab8098
GOT,MODE=0x645a3998,0x64330ac4
STOCK_TABLES={1:0x63e6186a,2:0x63e6187a}
PRESETS={
    1:((960,540),(960,720),(960,640),(960,960)),
    2:((3840,2160),(3840,2880),(3840,2560),(3840,3840))}
PACKED=((960,1080),(1920,808),(800,3056),(3056,512))
CODE=((ENTRY,0x638df104),(0x638df114,0x638df13e),(0x638df178,0x638df1c8),
      (0x638df1e6,0x638df1ee),(0x638df1f6,0x638df1fa),
      (SWITCH,0x638defa2),(0x638defb2,0x638defea),(COPY,0x63ab829c))
ORIGINAL=((0x638defec,0x638df004),(0x638df0f8,0x638df0fc),(0x638df122,0x638df128),
          (0x638df1fc,0x638df220),(0x63e61868,0x63e6188c),
          (0x63e61990,0x63e619a4),(GOT,GOT+4))


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    assert unpack_from("<I",raw,GOT-BASE)==(MODE-0x30,)
    for mode,table in STOCK_TABLES.items():
        assert unpack_from("<8H",raw,table-BASE)==tuple(v for pair in PRESETS[mode] for v in pair)
    assert unpack_from("<8H",raw,0x63e61992-BASE)==tuple(v for pair in PACKED for v in pair)
    return raw


def harness():
    path=Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    code,=re.findall(r"^### replay.py\n\n```python\n(.*?)^```",path.read_text(),re.M|re.S)
    assert sha256(code.encode()).hexdigest()=="0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    env={"__name__":"e1858_replay"}
    exec(compile(code,str(path),"exec"),env)
    return env


def verify(e):
    obj,ctx,sp=e["A"],e["B"],e["SP"]
    preserved={i:0x2b710000+13*i for i in range(4,12)}
    counts=Counter()
    digest=sha256()
    span=((obj,obj+0x24),)
    readonly=((ctx,ctx+0x204),(MODE,MODE+4))
    cases=((1,1),(1920,1080),(32767,32768),(65535,65534),(571,377))
    for mode,orientation,layout,(w,h),raw_aux,kind in product(
            (1,2,3,4),range(4),(0,4),cases,range(4),(0,1,2,257)):
        target=obj+layout
        body=bytearray((i*13+17)&255 for i in range(0x24))
        body[layout+4:layout+8]=pack("<2H",w,h)
        context=bytearray([0xab])*0x204
        context[0x200]=155
        context[0x90]=raw_aux
        regs={**preserved,0:mode,1:ctx,2:target,3:orientation}
        result,writes,calls,pcs,final,after=e["replay"](ENTRY,regs,CODE,original=ORIGINAL,
                readonly=readonly,scratch=span,staged=((obj,body),(ctx,context),(MODE,pack("<I",kind))),
                calls=(SWITCH,COPY),limit=240,stack_bytes=96)
        observed=[(pc,*args[:3 if pc==COPY else 2]) for pc,args in calls]
        expected=PRESETS[mode][orientation] if mode in PRESETS else (
            PACKED[(2 if kind==1 else 0)+int(raw_aux>=2)] if mode==3 else (w,h))
        if mode in PRESETS:
            expected_calls=[(COPY,target+0x10,STOCK_TABLES[mode]+4*orientation,4)]
            expected_r0=target+0x10
            expected_bytes=[(target+0x10+i,x) for i,x in enumerate(pack("<2H",*expected))]
        else:
            expected_r0=expected[1] if mode==3 else 4
            expected_calls=[] if mode==4 else [
                (SWITCH,155,raw_aux),(COPY,sp-68,0x63e61992,8),(COPY,sp-76,0x63e6199a,8)]
            expected_bytes=[(target+0x10+i,x) for i,x in enumerate(pack("<2H",*expected))]
        actual_bytes=[(addr+i,(value>>(8*i))&255) for addr,width,value in writes for i in range(width)]
        assert observed==expected_calls,(mode,observed,expected_calls)
        assert actual_bytes==expected_bytes and result==expected_r0,(mode,writes,result,expected_r0)
        assert after[4:12]==tuple(preserved.values())
        body[layout+0x10:layout+0x14]=pack("<2H",*expected)
        assert final==[body]
        counts[f"full_mode_{mode}"]+=1
        digest.update(repr((mode,orientation,layout,w,h,raw_aux,kind,observed,actual_bytes,result)).encode())
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    stock(sys.argv[1])
    print(json.dumps(verify(harness()),sort_keys=True))
```

### membership.py

```python
"""Check the original geometry selector and its existing evidence boundaries."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, COPY, ENTRY, LOOKUP, SHA, SWITCH, stock

REFS=("edd7be1f","c324a9fe")
PRIOR="docs/evidence/1802-avcam-view-angle-lookup.md"
LOOKUP_EVIDENCE="docs/evidence/2343-avcam-still-extent-lookup-output-and-margin-rounding.md"
CROSS="docs/avcam-map/camera-build-xrefs.jsonl"
EDGES=((0x638df13a,LOOKUP,"bl"),(0x638df18c,COPY,"blx"),
       (0x638df19a,SWITCH,"bl"),(0x638df1c4,LOOKUP,"bl"))


def git(*args):
    return subprocess.check_output(("git",*args),text=True).strip()


def check(raw,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for pc,target,kind in EDGES:
        i,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,count=1)
        assert (i.mnemonic,i.op_str)==(kind,f"#{target:#x}")
    for table,cell,targets in (
        (0x638df0f8,(14,16,2,4),(0x638df114,0x638df118,0x638df0fc,0x638df100)),
        (0x638df122,(3,43,46,56,67,72),(0x638df128,0x638df178,0x638df17e,0x638df192,0x638df1a8,0x638df1b2))):
        assert raw[table-BASE:table-BASE+len(cell)]==bytes(cell)
        assert tuple(table+2*n for n in cell)==targets
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        g=avcam_shards._signals(db)
        assert len(g["functions"])==58144 and g["meta"]["image_sha256"]==SHA
        assert avcam_shards._propagate(avcam_shards._own_domains(g),g).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone()==(318,"code","prologue")
        assert not db.execute("select site_va from call_edge where callee_va=?",(ENTRY,)).fetchall()
        for pc,dst,kind in EDGES:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(pc,)).fetchone()==(ENTRY,dst,kind)
    revisions=[]
    for ref in refs:
        revision=git("rev-parse",ref)
        for ledger in ("leaf-functions","setting-functions"):
            values=git("show",f"{revision}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in values)
        result=git("grep","-il","638df0e6",revision,"--","docs/evidence","docs/avcam-map","docs/map/sources")
        paths={line.split(":",1)[1] for line in result.splitlines()}
        assert paths=={PRIOR,CROSS,*({LOOKUP_EVIDENCE} if revision!=git("rev-parse",REFS[0]) else set())}
        assert "(0x638df0c4, 0x638df0e6)" in git("show",f"{revision}:{PRIOR}")
        if LOOKUP_EVIDENCE in paths:
            assert "0x638df0e6: (0x638df13a, 0x638df1c4)" in git("show",f"{revision}:{LOOKUP_EVIDENCE}")
        cross=[json.loads(line) for line in git("show",f"{revision}:{CROSS}").splitlines() if "638df0e6" in line]
        assert cross and all(x["detail"].endswith("->0x638df0e6") for x in cross)
        revisions.append(revision)
    return dict(image=SHA,entry=hex(ENTRY),size=318,previous="UNMAPPED",refs=revisions)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
