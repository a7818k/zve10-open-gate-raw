# E2297 — Recorded-audio sample byte spans and cursor advance

E2285 identifies the original recorded-audio owner `0x63642fdc` through `bgm/sfmc_bgm_output_audio.cpp` at `0x63ea671c`. That owner calls the sample-span routine at `0x636430a0`. A separate original audio owner, `0x63642e18`, calls the cursor advance at `0x63642f04`. Its earlier normal path calls the source-labelled `0x63642394` at `0x63642ef6`. Membership authenticates those original BLs, both source pointer constructions and the exact S9R starts. Neither E2285's report evidence nor E2289's timestamp conversion assigns credit to these three entries.

| Exact S9R entry | Indexed bytes | Local numerical result |
| --- | ---: | --- |
| `0x63c2238c` | 16 | Return the byte count for a positive sample count, using the original stride selected by the supported mode and variant. |
| `0x63c2239c` | 76 | Publish up to two extents as four words at the output address, update the cursor, and return the output address. |
| `0x63c223e8` | 38 | Update the cursor with one word store. The observed r0 is the byte count before the end or the adjusted cursor when reaching or crossing the end. |

The common stride is four for mode 1, twelve for mode 3, and for mode 2 it is twelve when the variant word equals one and eight otherwise. These three mode paths return through the original stride helper `0x6364d024`. Its other modes are outside the admitted record domain and outside execution. In `0x63c2238c`, r0 is the local record, r1 is the positive count, r2 is the mode, and r3 is the variant. The original multiplication produces the native byte count. The split takes output/record/count/mode in r0–r3 and the variant at entry SP. The advance uses the same register order as the count helper.

The private record has base at +0xc, byte capacity at +0x14 and current cursor at +0x1c. For an initialized cursor in the half-open range from base to end, let remaining be end minus cursor. The independent oracle uses a positive byte count no larger than capacity, and all addresses and sums fit in a word. The split starts by clearing four output words through the original ARM zero-fill helper. When the count is smaller than remaining, it publishes the current cursor and full count as its first extent, leaves the second pair zero, and increments the cursor. On reaching or crossing the end, it publishes the tail extent and any remainder at base. Equality leaves the second pair zero and publishes base as the new cursor. The advance alone produces the same cursor without writing an extent record. The reported address words point into an initialized private ring. The replay asserts that native code accesses none of its sample bytes.

One original span caller window starts at `0x63643094`, stages the variant at SP and passes the local extent area at SP+0x60 to the original BL. It stops at `0x636430a4` after the native return. The original cursor caller window starts at `0x63642efa`, supplies count 4800, mode 1 and variant 0, and stops after the original BL at `0x63642f08`. Earlier state preparation, later consumption and audio transport stay outside these windows. All executed callees are original arithmetic or local zero-fill instructions, with no copy, logger or service entered.

Each stock extraction reproduces **735 native direct returns for each entry** and **768 original caller windows** (735 split and 33 advance). The cursor cases include 1,266 before-end, 261 exact-end and 711 crossing observations across the direct and caller windows. The verifier checks expected register values at the original boundaries, ordered metadata reads and writes, all output words and the complete private ring and outer stack guards. Inputs cover ordinary positive sample counts, all three supported modes, both mode-2 stride choices, aligned storage at three offsets, and at most one wrap.

Only the three exact S9R entries advance from UNMAPPED to SPEC_READY for the verified local numerical contracts. Membership excludes prior ledger and evidence coverage at `b0716cbf`, `baf529da`, `f378be83` and `a61915c5`. The original stride and zero-fill helpers, audio owners and all tags retain their prior grades.

## Reproduction

Save both Python listings under PACKET and run from the repository root with assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row SQLite index. Both independent ILCE-6400 2.00 stock ORIL files are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_A" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_A" "$AVCAM_INDEX" b0716cbf baf529da
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_B" "$AVCAM_INDEX" b0716cbf baf529da
```

The byte-identical receipt SHA-256 is `0cb783491864f6b61e6ddf1800a689841ee939f8e6791a65b37763e79636237c`. The ordered trace digest is `207b246ed3e0b2b5b1bdb834497ede0450182bfe88eab477cbae339293ce15df`. Optional membership revision arguments allow the two locally available correction/peer objects to be checked with the pinned baseline pair.

### verify.py

```python
"""Verify original BGM sample-byte arithmetic and two private cursor operations."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
COUNT,SPLIT,ADVANCE,STRIDE=0x63c2238c,0x63c2239c,0x63c223e8,0x6364d024
JOIN_SPLIT,STOP_SPLIT=0x63643094,0x636430a4
JOIN_ADVANCE,STOP_ADVANCE=0x63642efa,0x63642f08
CODE=((COUNT,0x63c2240c),(STRIDE,0x6364d04a),(0x6364d088,0x6364d08e),
      (0x63ab877c,0x63ab87b4),(0x63ab8804,0x63ab8830),
      (JOIN_SPLIT,STOP_SPLIT),(JOIN_ADVANCE,STOP_ADVANCE))
RECORD,OUTPUT,STACK,RETURN=0x23000000,0x23001000,0x23002000,0x23003000
RING=0x23004000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
S,LR,PC=arm.UC_ARM_REG_SP,arm.UC_ARM_REG_LR,arm.UC_ARM_REG_PC


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    m=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({pc&~4095 for lo,hi in CODE for pc in range(lo,hi,2)}):
        m.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        m.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (RECORD,OUTPUT,STACK):
        m.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    m.mem_map(RING,0x6000,u.UC_PROT_READ)
    m.mem_write(RING,bytes([0x18])*0x6000)
    reads,writes,calls=[],[],[]
    digest=sha256()
    totals=dict(count_returns=0,split_returns=0,advance_returns=0,
                split_caller_windows=0,advance_caller_windows=0)
    routes=dict(before_end=0,exact_end=0,crosses_end=0)

    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (COUNT,SPLIT,ADVANCE,STRIDE):
            calls.append((pc,tuple(cpu.reg_read(r) for r in R[:4])))

    def memory(cpu,kind,addr,size,value,_):
        if SP-128<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert RECORD<=addr<addr+size<=RECORD+4096 or SP<=addr<addr+size<=SP+4 or addr==0x6364d090,(hex(addr),size,hex(cpu.reg_read(PC)))
            reads.append((addr,size))
            return
        assert any(lo<=addr<addr+size<=hi for lo,hi in (
            (RECORD,RECORD+4096),(OUTPUT,OUTPUT+4096),(SP,SP+4),(SP+0x60,SP+0x70)))
        writes.append((addr,size,value&((1<<(size*8))-1)))

    m.hook_add(u.UC_HOOK_CODE,code)
    m.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    def run(entry,count,mode,variant,base,capacity,position,offset,sample_stride):
        assert 0<count and 0<sample_stride
        amount=count*sample_stride
        assert amount<=capacity and base<=position<base+capacity
        shape,output,stack=(bytearray([v])*4096 for v in (0x71,0x63,0x9a))
        rec=RECORD+offset
        dst=SP+0x60 if entry==JOIN_SPLIT else OUTPUT+offset
        for pos,value in ((0xc,base),(0x14,capacity),(0x1c,position)):
            pack_into("<I",shape,offset+pos,value)
        pack_into("<I",stack,0x800,0x71355389 if entry==JOIN_SPLIT else variant)
        for ptr,buf in ((RECORD,shape),(OUTPUT,output),(STACK,stack)):
            m.mem_write(ptr,bytes(buf))
        expected=[]
        stop=RETURN
        if entry==COUNT:
            args={0:rec,1:count,2:mode,3:variant}
            want=amount
        else:
            if entry in (SPLIT,JOIN_SPLIT):
                if entry==JOIN_SPLIT:
                    args={0:0x82a0,5:mode,6:rec,7:variant,10:count}
                    expected.append((SP,4,variant))
                    stop=STOP_SPLIT
                else:
                    args={0:dst,1:rec,2:count,3:mode}
                expected.extend((dst+i,4,0) for i in (0,4,8,12))
                want=dst
            elif entry==JOIN_ADVANCE:
                assert (count,mode,variant)==(4800,1,0)
                args={9:rec}
                stop=STOP_ADVANCE
            else:
                args={0:rec,1:count,2:mode,3:variant}
            tail=base+capacity-position
            crossing=amount>=tail
            cursor=base+amount-tail if crossing else position+amount
            if entry in (SPLIT,JOIN_SPLIT):
                if crossing:
                    expected.extend((dst+4*i,4,v) for i,v in enumerate((position,tail,base,amount-tail)))
                    expected.append((rec+0x1c,4,cursor))
                    if amount==tail:
                        expected.append((dst+8,4,0))
                else:
                    expected.extend(((dst,4,position),(dst+4,4,amount),(rec+0x1c,4,cursor)))
            else:
                expected.append((rec+0x1c,4,cursor))
                want=cursor if crossing else amount
            routes["crosses_end" if amount>tail else "exact_end" if amount==tail else "before_end"]+=1
        incoming=[args.get(i,0x61920000+i) for i in range(13)]
        for reg,value in zip(R,incoming):
            m.reg_write(reg,value)
        m.reg_write(S,SP)
        m.reg_write(LR,RETURN|1)
        reads.clear()
        writes.clear()
        calls.clear()
        m.emu_start(entry|1,stop,count=180)
        assert m.reg_read(PC)==stop and m.reg_read(S)==SP and m.reg_read(R[0])==want
        keep=[i for i in range(4,12) if not (entry==JOIN_SPLIT and i==8)]
        assert [m.reg_read(R[i]) for i in keep]==[incoming[i] for i in keep]
        if entry==JOIN_SPLIT:
            assert m.reg_read(R[8])==incoming[0]
        assert (COUNT,(rec,count,mode,variant)) in calls
        assert any(pc==STRIDE and values[:3]==(rec,mode,variant) for pc,values in calls)
        assert writes==expected,(hex(entry),writes,expected)
        source=[(0x6364d090,4)]
        if entry in (SPLIT,JOIN_SPLIT):
            source.insert(0,(SP,4))
        if entry!=COUNT:
            source.extend((rec+lane,4) for lane in (0xc,0x14,0x1c))
        assert reads==source,(hex(entry),reads,source)
        for address,size,val in expected:
            buf,ptr=(shape,RECORD) if address<OUTPUT else (output,OUTPUT) if address<STACK else (stack,STACK)
            buf[address-ptr:address-ptr+size]=val.to_bytes(size,"little")
        assert m.mem_read(RECORD,4096)==shape and m.mem_read(OUTPUT,4096)==output
        assert m.mem_read(STACK,0x780)==stack[:0x780] and m.mem_read(SP,0x800)==stack[0x800:]
        assert m.mem_read(RING,0x6000)==bytes([0x18])*0x6000
        digest.update(repr((entry,count,mode,variant,capacity,position,want,calls,reads,writes)).encode())

    for (mode,variant,step),offset in product(((1,0,4),(1,1,4),(2,0,8),(2,1,12),
                                              (2,2,8),(3,0,12),(3,1,12)),(0,4,12)):
        base=RING+0x100
        capacity=120*step
        for count,position in product((1,2,5,59,60,119,120),(0,1,17,60,119)):
            cursor=base+position*step
            for entry,key in ((COUNT,"count_returns"),(SPLIT,"split_returns"),(ADVANCE,"advance_returns"),
                              (JOIN_SPLIT,"split_caller_windows")):
                run(entry,count,mode,variant,base,capacity,cursor,offset,step)
                totals[key]+=1
    for capacity,tail,offset in product((19200,20000,21000),(4,9600,19200,19204),(0,4,12)):
        if tail<=capacity:
            run(JOIN_ADVANCE,4800,1,0,RING,capacity,RING+capacity-tail,offset,4)
            totals["advance_caller_windows"]+=1
    return dict(image_sha256=SHA,observations=totals,cursor_routes=routes,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the fixed S9R rows and original BGM arithmetic call sites."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ADVANCE,BASE,COUNT,SHA,SPLIT,STRIDE,stock

ROWS={COUNT:16,SPLIT:76,ADVANCE:38}
REFS=("b0716cbf","baf529da","f378be83","a61915c5")
EDGES=((0x6364d0b0,0x6364d0a0,COUNT),(0x63c223b6,SPLIT,COUNT),
       (0x63c223ec,ADVANCE,COUNT),(0x636430a0,0x63642fdc,SPLIT),
       (0x6365da7c,0x6365d824,SPLIT),(0x63642f04,0x63642e18,ADVANCE),
       (0x6365d2c0,0x6365d09c,ADVANCE),(0x63c22394,COUNT,STRIDE),
       (0x63642ef6,0x63642e18,0x63642394))
SOURCE=0x63ea671c


def check(data,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=dc.disasm(data[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    for site,_,dest in EDGES:
        assert op(site)==("bl",f"#{dest:#x}")
    assert op(0x63c223aa)==("blx","#0x63ab877c")
    source=b"bgm/sfmc_bgm_output_audio.cpp\0"
    assert data[SOURCE-BASE:SOURCE-BASE+len(source)]==source
    for ldr,add,off in ((0x636430fe,0x63643102,0x8c),(0x63642438,0x6364243c,0x44)):
        assert op(ldr)==("ldr",f"r3, [pc, #{off:#x}]") and op(add)==("add","r3, pc")
        delta,=unpack_from("<I",data,((ldr+4)&~3)+off-BASE)
        assert (add+4+delta)&0xffffffff==SOURCE
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            incoming=db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(va,)).fetchall()
            assert incoming==[(s,p,"bl") for s,p,dest in EDGES if dest==va]
        for s,p,t in EDGES:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(s,)).fetchall()==[(p,t,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in raw.splitlines())
        expr="|".join(f"{va:x}" for va in ROWS)
        hit=subprocess.run(["git","grep","-ilE",expr,ref,"--","docs/evidence","docs/map/sources","docs/avcam-map"],
                           text=True,capture_output=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr,hit
    return dict(image_sha256=SHA,shard="S9R",rows={hex(va):n for va,n in ROWS.items()},
                source_path=source[:-1].decode(),verified_direct_edges=len(EDGES),refs=refs)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
