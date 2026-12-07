# E2307 — Calibrated high-resolution exposure selection

The exact S9R entry at `0x63bb8484` (424 indexed bytes) has two original call sites, `0x63bb8e9a` and `0x63bbb1c6`. The latter resides in the original `job_SB_HiResMapDvCalc` owner at `0x63bb94a4`, identified by its indexed stock source label and E2295. Both callers pass its result to the separately verified reference exposure code `0x63dbe0ea`. One original BL at `0x63bb84e4` reaches the E1887 unsigned interpolator. The replay starts at the exact owner and completes local numeric returns on aligned private exposure and calibration records.

The unsigned input halfwords at +0x20c, +0x20e and +0x210 supply low, middle and high values. The native span is high minus low when high ≥ low ≥ middle. Otherwise it substitutes 65,535. The packaged pointer slot at `0x645a71c0` supplies the four calibration halfwords at +0x72…+0x78. The fixtures give the last two valid ordered positive knots L and H.

- Span ≤ L selects weight 256, and span > H selects zero without interpolation.
- Otherwise the original calls E1887 with values (span, L, H, 0, 256), subtracts its unsigned interpolated result from 256, and retains that weight.
- The first two calibration halfwords are multiplied by the weight and shifted right eight. Let U be the scale from +0x72 and D the scale from +0x74. The upper bound is request + U when the request is below `0x27e0 − U`, or `0x27e0` otherwise. The lower bound is the greater of 256 and request − D in the admitted narrow domain.

A nonzero incoming r2 suppresses publication and returns the request, even when the interpolation runs. With r2 clear, mode byte +0x204 selects among the measured original request, comparison and bound routes. Mode above one returns the request and publishes status zero. Mode one returns the request when it reaches the middle value. Otherwise it takes the middle value or the upper bound, whichever is smaller. In mode zero a request above `0x27df` selects the original high halfword with status seven. The other admitted mode-zero branches compare the request, middle and high against the scaled bounds. The verifier's independent model checks the exact selected value and status, along with every original read and store.

The original publishes six typed fields in the caller's private record at +0x212/+0x214/+0x21a/+0x205/+0x216/+0x218: request, result, status, low byte of weight, U and D. It then mirrors the fields in order at +0x12e/+0x130/+0x136/+0x123/+0x132/+0x134 through packaged slot `0x645a62ac`. A weight of 256 consequently stores zero in the byte field. The paired scaled fields still distinguish that case from true zero weight. Both pointer words remain original. Replay supplies only the local calculation records behind them.

Each stock extraction verifies 6,048 full native returns, including 2,736 actual interpolations and 4,032 suppression cases. Fixtures include both threshold equalities and their neighbors for two stock-shaped private knot pairs, independent scale fields, modes 0, 1, 2 and 255, and nonzero suppression values that differ in their low byte. Published status values 0, 1, 2, 3, 4, 5 and 7 occur. The corpus establishes no dynamic result for status 6. The test also checks original divider inputs, restored SP and preserved registers, ordered writes and unchanged surrounding bytes. All positive divisors and scale products stay within the admitted numerical domain. Upstream record production and physical exposure policy remain outside this evidence.

Only `0x63bb8484` advances from UNMAPPED to DECOMPILED. The originally scouted 118-byte row `0x63b612b2` is an interior index split. Original BL `0x63b63a58` enters at `0x63b612ac`, where two literal loads and a PC addition prepare both registers for the indexed interior's first record load. The true entry has no separate index row. No grade applies to that split, the original callers, or the already credited E1887 and E2295 callees.

## Reproduction

Save the two Python blocks together in `PACKET`. Run from the repository root with assertions, Unicorn 2.1.4, Capstone 5.0.7, and the corrected 58,144-function SQLite index. Both independent stock ILCE-6400 v2.00 extractions contain the same 16,674,456-byte ORIL image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 34fad715
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 34fad715
```

The identical receipts hash to `86c41e7474e9c789e215ec0d65c7e63cfc27a7034ac39d08e1ac38a68313a7cb`. Membership checks `b0716cbf`, `73364e77`, `d63d1cb3` and `34fad715` by default. Optional revision arguments select other available pre-credit snapshots.

### verify.py

```python
"""Replay the original EC high-resolution interpolation and exposure selection."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack,pack_into
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,INTERP,DIV=0x63bb8484,0x63db52e8,0x635d9b28
CAL,RESULT=0x64423e08,0x643e2d98
RECORD,STACK,RET=(0x22700000+i*4096 for i in range(3))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
RANGES=((ENTRY,0x63bb8620),(0x63db52da,0x63db5302),(DIV,0x635d9da0))


def stock(path):
    b=Path(path).read_bytes()
    assert __debug__ and len(b)==16_674_456 and sha256(b).hexdigest()==SHA
    for addr,w in ((0x645a71c0,CAL),(0x645a62ac,RESULT)):
        assert b[addr-BASE:addr-BASE+4]==pack("<I",w)
    return b


def model(req,low,mid,high,mode,suppress,lo,hi,cap_a,cap_b):
    span=high-low if high>=low>=mid else 65535
    if span<=lo:
        q=256
    elif span>hi:
        q=0
    else:
        q=256-(256*(span-lo))//(hi-lo)
    k0=(cap_a*q)//256
    k1=(cap_b*q)//256
    bottom=max(req-k1,256)
    top=0x27e0 if req>=0x27e0-k0 else req+k0
    if suppress:
        return req,None,q,k0,k1,span
    if mode>1:
        value,status=req,0
    elif mode==1:
        if req>=mid:
            value,status=req,1
        elif mid<=top:
            value,status=mid,2
        else:
            value,status=top,3
    elif req>0x27df:
        value,status=high,7
    elif mid<=req<=high:
        value,status=req,1
    elif mid>=req:
        value,status=(mid,2) if mid<=top else (top,3)
    elif mid>=top:
        value,status=top,3
    elif high<bottom:
        value,status=bottom,5
    elif high<=req:
        value,status=high,4
    elif high>bottom:
        value,status=req,6
    else:
        value,status=bottom,5
    return value,status,q,k0,k1,span


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={p for a,b in RANGES for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in code|{0x645a6000,0x645a7000,CAL&~4095,RESULT&~4095}:
        vm.mem_map(p,4096,5 if p in code else 3 if p==RESULT&~4095 else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (RECORD,STACK):
        vm.mem_map(p,4096)
    vm.mem_map(RET,4096,u.UC_PROT_EXEC)
    writes,reads,calls,divides=[],[],[],[]
    seen=Counter()
    digest=sha256()

    def instruction(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in RANGES),hex(pc)
        if pc==INTERP:
            frame=cpu.reg_read(arm.UC_ARM_REG_SP)
            call=tuple(cpu.reg_read(r) for r in R[:4])
            calls.append((*call,int.from_bytes(cpu.mem_read(frame,4),"little")))
        elif pc==DIV:
            divides.append(tuple(cpu.reg_read(r) for r in R[:2]))

    def memory(_,kind,addr,w,value,__):
        if SP-0x180<=addr<addr+w<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert ((RECORD+0x205<=addr<addr+w<=RECORD+0x21b)
                    or (RESULT+0x123<=addr<addr+w<=RESULT+0x137))
            writes.append((addr,w,value&((1<<(8*w))-1)))
        else:
            reads.append((addr,w))
            assert (addr,w) in ALLOWED,(hex(addr),w)

    CORE_READS=[(0x63bb8620,4),(0x63bb8624,4),(RECORD+0x20c,2),(RECORD+0x210,2),
                (0x645a71c0,4),(RECORD+0x20e,2)]+[(CAL+x,2) for x in (0x74,0x72,0x76,0x78)]
    ALLOWED=set(CORE_READS+[(RECORD+0x204,1),(0x63bb8628,4),(0x645a62ac,4)])
    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    for (lo,hi,cap_a,cap_b),(low,mid,high),req,mode,suppress in product(
        ((90,220,773,411),(130,420,731,289)),
        ((210,120,310),(300,200,500),(400,320,820),(500,450,600),(310,90,440),
         (500,899,801),(600,320,450),(200,100,130),(120,100,510),
         *((300,200,300+n) for n in (89,90,91,129,130,131,219,220,221,419,420,421))),
        (120,255,256,257,401,529,640,781,900,10207,10208,10209),
        (0,1,2,255),(0,1,0x10000)):
        record=bytearray(b"\xa5"*4096)
        old=bytearray(b"\xb7"*4096)
        record[0x204]=mode
        pack_into("<3H",record,0x20c,low,mid,high)
        vm.mem_write(RECORD,bytes(record))
        vm.mem_write(RESULT&~4095,bytes(old))
        vm.mem_write(CAL+0x72,pack("<4H",cap_a,cap_b,lo,hi))
        vm.mem_write(STACK,b"\x94"*4096)
        seeds=[RECORD,req,suppress]+[0x45681100+i for i in range(3,13)]
        for reg,val in zip(R,seeds,strict=True):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        writes.clear()
        reads.clear()
        calls.clear()
        divides.clear()
        vm.emu_start(ENTRY|1,RET,count=1200)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==seeds[4:12]
        value,status,q,k0,k1,span=model(req,low,mid,high,mode,suppress,lo,hi,cap_a,cap_b)
        assert vm.reg_read(R[0])==value,(req,low,mid,high,mode,suppress,value,vm.reg_read(R[0]))
        middle=lo<span<=hi
        assert calls==([(span,lo,hi,0,256)] if middle else [])
        assert divides==([(256*(span-lo),hi-lo)] if middle else [])
        expected=[]
        read_trace=CORE_READS+[(RECORD+0x204,1)]
        if status is not None:
            read_trace += [(0x63bb8628,4),(0x645a62ac,4)]
            for dest,offsets in ((RECORD,(0x212,0x214,0x21a,0x205,0x216,0x218)),
                                 (RESULT,(0x12e,0x130,0x136,0x123,0x132,0x134))):
                expected.extend((dest+off,width,v) for off,width,v in zip(
                    offsets,(2,2,1,1,2,2),(req,value,status,q&255,k0,k1),strict=True))
        assert reads==read_trace,(reads,read_trace)
        assert writes==expected,(writes,expected)
        for addr,w,v in expected:
            target,base=(record,RECORD) if RECORD<=addr<RECORD+4096 else (old,RESULT&~4095)
            target[addr-base:addr-base+w]=v.to_bytes(w,"little")
        assert vm.mem_read(RECORD,4096)==record and vm.mem_read(RESULT&~4095,4096)==old
        assert vm.mem_read(STACK,0x680)==b"\x94"*0x680 and vm.mem_read(SP,0x800)==b"\x94"*0x800
        seen["returns"]+=1
        seen["interpolation" if middle else "low" if span<=lo else "above"]+=1
        seen["suppressed" if status is None else f"status_{status}"]+=1
        digest.update(repr((req,mode,suppress,span,q,value,status,reads,writes)).encode())
    assert {n for n in range(8) if seen[f"status_{n}"]}=={0,1,2,3,4,5,7},seen
    return dict(image=SHA,counts=dict(seen),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check the exposure adjustment's exact owner and the discarded index interior."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,ENTRY,INTERP,stock

REFS=("b0716cbf","73364e77","d63d1cb3","34fad715")
TRUE,INTERIOR=0x63b612ac,0x63b612b2
INCOMING=((0x63bb8e9a,0x63bb8dc4,"bl"),(0x63bbb1c6,0x63bb94a4,"bl"))


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        ins,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return ins.mnemonic,ins.op_str

    def word(pc):
        return unpack_from("<I",raw,pc-BASE)[0]

    for site,_,kind in INCOMING:
        assert op(site)==(kind,f"#{ENTRY:#x}")
    assert op(0x63bb84e4)==("bl",f"#{INTERP:#x}")
    assert op(0x63b63a58)==("bl",f"#{TRUE:#x}")
    assert [op(pc) for pc in (TRUE,TRUE+2,TRUE+4,INTERIOR+2)]==[
        ("ldr","r3, [pc, #0x1c]"),("ldr","r2, [pc, #0x20]"),("add","r3, pc"),
        ("ldr","r4, [r3, r2]")]
    base=(word(0x63bb8620)+0x63bb8498)&0xffffffff
    assert base==0x645a21e4
    assert (base+word(0x63bb8624),base+word(0x63bb8628))==(0x645a71c0,0x645a62ac)
    witness=b"EC: job_SB_HiResMapDvCalc IsoCont error!!!  IsoCont:%h, ss_AgcStdgOfs:%h\0"
    assert raw[0x63f7a5bd-BASE:0x63f7a5bd-BASE+len(witness)]==witness
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (424,"code","prologue")]
        assert db.execute("select va,size from function where va in (?,?)",(TRUE,INTERIOR)).fetchall()==[
            (INTERIOR,118)]
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=0x63bb84e4").fetchall()==[
            (ENTRY,INTERP,"bl")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==list(INCOMING)
        assert db.execute("select site_va from string_ref where function_va=0x63bb94a4 and string_va=0x63f7a5bd"
                          ).fetchall()==[(0x63bba938,)]
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for kind in ("leaf-functions","setting-functions"):
            data=git("show",f"{commit}:docs/avcam-map/{kind}.jsonl")
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in data.splitlines())
        probe=subprocess.run(["git","grep","-in","63bb8484",commit,"--","docs/evidence",
                              "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert probe.returncode==1 and not probe.stderr and not probe.stdout
        audited.append(commit)
    return dict(image=SHA,entry=hex(ENTRY),index_size=424,held_interior=hex(INTERIOR),refs=audited)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
