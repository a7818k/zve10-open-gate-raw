# E2204 — YDET shifted luminance and native window-score publication

The 564-byte S9R entry at `0x63bc5fcc` is called by the original
YDET owner `0x63bc6200` at `0x63bc6392`. The original source label
`YDET/EC_YDET.cpp` is indexed to that owner. E1848 proved the
internal shift and cumulative-bin construction and credited this
entry as LOCATED. E1852 verified its separate window-score helper
`0x63dbf4f8`. This study connects those operations and verifies
both the prologue and the later numerical publications through the
native return at `0x63bc61b8`. Neither the caller nor the score
helper receives additional credit.

## Local numerical contract

Input r0 points to a writable aligned record. Its first 32 words
hold counts between 0 and 65,535. Incoming r1 holds a shift between
0 and 2,047. The prologue uses two native clears to initialize
40-word private arrays. The first 32 adjusted counts follow the
E1848 formula. For zero shift the original copies the inputs.
For a positive shift, let q and f be the quotient and remainder
on division by 64. Adjusted bin zero sums input bins 0 through q
and adds floor(input[q+1] × f / 64) when q < 31, with a final cap
of 65,535. For 0 < i < 31−q, bin i is the ceiling of
`((64−f) × input[i+q] + f × input[i+q+1]) / 64`.
All other adjusted bins are zero. The private cumulative array
contains the inclusive prefix sums of the first 32 adjusted bins.
The final eight words of each private array remain zero.

Let T be the final cumulative count. Let j be the first bin whose
cumulative count reaches floor(208×T/256), with j raised to 16
when necessary. Let k be the first largest adjusted bin. The
original executes the E1852 score calculation three times on the
cumulative array with these arguments:

| Call site | Low and high Q8 threshold factors | Inclusive bin window |
| --- | --- | --- |
| `0x63bc6116` | 0, 64 | 0 through 6 |
| `0x63bc61e2` | 32, 144 | j−5 through 31 |
| `0x63bc6172` | 176, 224 | max(0,k−3) through min(31,k+2) |

For mass M within a window, thresholds L and H are floor of T
times each factor divided by 256. The score is zero when M < L
or H = L. Otherwise it is floor(256×(min(M,H)−L)/(H−L)).
The three scores, in call order, are stored as halfwords at
receiver `+0x2c4,+0x2c2,+0x2c0`. The last score remains in r0 at
the native return. SP and r4–r11 are restored.

The stock pointer slot at `0x645ac434` resolves `0x6416e348`,
which the replay backs with a private page. At that base the
original also publishes the scores at `+0x1da4,+0x1da6,+0x1da8`,
indices j and k as bytes at `+0x1daa,+0x1dab`, and both full
40-word arrays at `+0x1ef8` (cumulative) and `+0x1f98` (adjusted).
The verifier compares those complete arrays and the untouched
surrounding bytes.

Each extraction reproduces 104 complete native returns, with
all 312 score-call arguments and both full arrays checked.
Cases include empty, ramp, single high-bin, equal adjacent peaks
and clipping controls, with shifts on and adjacent to whole-bin
boundaries. The selected peak reaches the last bin in two cases,
and the cumulative-selected bin exceeds 16 in 39 cases. This
supports SPEC_READY for the stated local numerical contract.
The enclosing count provider, wider field values, physical
luminance calibration and downstream behavior remain open.

## Reproduction

Use Unicorn 2.1.4, Capstone distribution 5.0.9 (module 5.0.7),
and the corrected 58,144-row SQLite index. The two independent
stock ILCE-6400 v2.00 packaged ORIL images are 16,674,456 bytes
at base `0x635c6000`, with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save both scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both receipts have SHA-256
`efb039cbc89c9d0ec0b6760a6e1d6cb3ed4dd540466746daaded221da73bba5a`.
Membership defaults to `75337506` and `2b3d922a`.

### verify.py

```python
"""Replay the original shifted-luminance histogram and score producer."""
from hashlib import sha256
from itertools import accumulate, product
import json
from pathlib import Path
from struct import pack,pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, SCORE, RET=0x63bc5fcc,0x63dbf4f8,0x26002000
STACK,OBJ=0x26000000,0x26001000
SP=STACK+0x800
FRAME=SP-0x168
BANK=0x6416e348
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRY,0x63bc61bc),(0x63bc61bc,0x63bc61f4),(SCORE,0x63dbf540),
      (0x63db832e,0x63db833e),(0x635d9b28,0x635d9da0),(0x63ab877c,0x63ab88a0))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def adjusted(bins,shift):
    if not shift:
        return list(bins)
    q,f=divmod(shift,64)
    first=sum(bins[:q+1])+(bins[q+1]*f//64 if q<31 else 0)
    middle=[((64-f)*bins[i+q]+f*bins[i+q+1]+63)//64
            for i in range(1,31-q)]
    return [min(first,65535),*middle,*([0]*(31-len(middle)))]


def model(bins,shift):
    a=adjusted(bins,shift)
    c=list(accumulate(a))
    total=c[-1]
    index=max(16,next(i for i,count in enumerate(c) if count>=208*total//256))
    peak=a.index(max(a))
    calls=((0,64,0,6),(32,144,index-5,31),(176,224,max(0,peak-3),min(31,peak+2)))
    values=[]
    for lo,hi,start,end in calls:
        mass=c[end]-(c[start-1] if start else 0)
        lower,upper=total*lo//256,total*hi//256
        values.append(0 if mass<lower or upper==lower else
                      256*(min(mass,upper)-lower)//(upper-lower))
    return a,c,index,peak,calls,values


def replay(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    execs={v for a,b in CODE for v in range(a&~4095,((b-1)&~4095)+1,4096)}
    for p in sorted(execs|{0x645a6000,0x645ac000,0x63e82000,0x63bc6000}):
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in execs else 0))
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    lo=(BANK+0x1da4)&~4095
    for p in range(lo,((BANK+0x2037)&~4095)+4096,4096):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for p in (STACK,OBJ):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_EXEC)
    calls,stops=[],[]

    def instruction(cpu,pc,n,_):
        assert pc==RET or any(a<=pc and pc+n<=b for a,b in CODE),hex(pc)
        if pc==RET:
            stops.append(pc)
            cpu.emu_stop()
        elif pc==SCORE:
            p,l,h,s=[cpu.reg_read(reg) for reg in REG[:4]]
            assert p==FRAME+8
            end=int.from_bytes(cpu.mem_read(FRAME,4),"little")
            calls.append((l,h,s,end))
        elif pc in (0x63bc61b8,0x63ab877c):
            stops.append(pc)

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    digest=sha256()
    observed=dict(cases=0,peak_zero=0,peak_end=0,tail_advanced=0)
    profiles=([0]*32,[1+i*7 for i in range(32)],[1001-i*9 for i in range(32)],
              [658]*32,[65535,65534]+[0]*30,[0]*31+[65000],
              [1]*7+[1700,1700]+[1]*23,[1]*27+[30000]+[1]*4)
    for bins,shift in product(profiles,(0,1,31,63,64,65,127,511,1024,1920,1983,1984,2047)):
        a,c,index,peak,arguments,values=model(bins,shift)
        obj=bytearray(b"\xa5"*4096)
        pack_into("<32I",obj,0,*bins)
        vm.mem_write(OBJ,bytes(obj))
        wanted=bytearray(b"\x6f"*0x1000)
        vm.mem_write(lo,bytes(wanted))
        vm.mem_write(STACK,b"\x71"*4096)
        vals=[OBJ,shift]+[0x74210000+i for i in range(2,13)]
        for reg,n in zip(REG,vals):
            vm.reg_write(reg,n)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear()
        stops.clear()
        vm.emu_start(ENTRY|1,0,count=12000)
        assert tuple(calls)==arguments,(bins,shift,calls,arguments)
        assert stops==[0x63ab877c,0x63ab877c,0x63bc61b8,RET]
        assert vm.reg_read(REG[0])==values[2]
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in REG[4:12]]==vals[4:12]
        pack_into("<3H",obj,0x2c0,values[2],values[1],values[0])
        assert vm.mem_read(OBJ,4096)==obj
        pack_into("<3HBB",wanted,BANK+0x1da4-lo,*values,index,peak)
        pack_into("<40I",wanted,BANK+0x1ef8-lo,*c,*([0]*8))
        pack_into("<40I",wanted,BANK+0x1f98-lo,*a,*([0]*8))
        actual=vm.mem_read(lo,0x1000)
        assert actual==wanted,[(hex(lo+i),v,w) for i,(v,w) in enumerate(zip(actual,wanted)) if v!=w]
        assert vm.mem_read(FRAME+8,160)==pack("<40I",*c,*([0]*8))
        assert vm.mem_read(FRAME+0xa8,160)==pack("<40I",*a,*([0]*8))
        observed["cases"]+=1
        observed["peak_zero"]+=peak==0
        observed["peak_end"]+=peak==31
        observed["tail_advanced"]+=index>16
        digest.update(repr((bins,shift,index,peak,arguments,values)).encode()+obj+wanted)
    return dict(image_sha256=SHA,**observed,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Authenticate exact YDET owner, prior grade, numerical caller and literals."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,BANK,ENTRY,SCORE,SHA,stock

REFS=("75337506","2b3d922a")
RECORDS={
    "1838-avcam-luminance-histogram-normalization-and-rebinning.md",
    "1848-avcam-ydet-shifted-luminance-and-cumulative-bins.md",
    "1852-avcam-ydet-cumulative-window-score.md",
    "2070-avcam-histogram-count-source-and-zero-tests.md",
}


def verify(path,index,refs):
    image=stock(path)
    word=lambda p: unpack_from("<I",image,p-BASE)[0]
    pic=0x63bc5ff2+word(0x63bc61f4)
    assert pic+word(0x63bc61f8)==0x645a6290 and word(0x645a6290)==0x63e828f4
    assert unpack_from("<H",image,0x63e828f4-BASE)[0]==65535
    assert pic+word(0x63bc61fc)==0x645ac434 and word(0x645ac434)==BANK
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    sites=(0x63bc6116,0x63bc6172,0x63bc61e2)
    for site,target in (*((pc,SCORE) for pc in sites),(0x63bc6392,ENTRY)):
        insn,=cs.disasm(image[site-BASE:site-BASE+4],site,count=1)
        assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        ds=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert ds.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[(564,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (0x63bc6392,0x63bc6200,"bl")]
        assert db.execute("select site_va from call_edge where caller_va=? and callee_va=? order by site_va",
                          (ENTRY,SCORE)).fetchall()==[(pc,) for pc in sites]
        assert db.execute("select 1 from string_ref where function_va=? and string_va=?",
                          (0x63bc6200,0x63f7a9a2)).fetchone()
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            data=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,data.splitlines()))
        hit=subprocess.run(["git","grep","-il","63bc5fcc",ref,"--","docs/evidence","docs/map/sources","docs/avcam-map"],
                           capture_output=True,text=True)
        assert hit.returncode==0 and not hit.stderr
        assert {Path(line.split(":",1)[1]).name for line in hit.stdout.splitlines()}==RECORDS
        e1848=subprocess.check_output(["git","show",f"{ref}:docs/evidence/1848-avcam-ydet-shifted-luminance-and-cumulative-bins.md"],text=True)
        assert "Only LOCATED is proposed for the indexed `0x63bc5fcc`" in e1848
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),index_size=564,shard="S9R",previous="LOCATED",refs=refs)))


if __name__=="__main__":
    verify(sys.argv[1],sys.argv[2],sys.argv[3:] or REFS)
```
