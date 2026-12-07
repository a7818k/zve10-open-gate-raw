# E2289 — Background-music timestamp construction and conversion

E2285 established the stock background-music report owner `0x63642fdc` and its sample and timestamp operands. Its replay stopped at the timing call instruction and separately supplied the later timestamp. This experiment runs both original timing operations through native returns and joins them with the original comparison and argument preparation. Both operations use the original unsigned integer divider at `0x63ac4100`.

| Exact S9R entry | Indexed / native bytes | Original call site | Verified calculation |
| --- | ---: | --- | --- |
| `0x63c2f2fc` | 98 / 80 | BL `0x63642ffe` | For an unsigned 64-bit index n, positive u32 period k and valid u32 offset table, let q and j be the unsigned quotient and remainder of n divided by k. Return the low 64 bits of `base + q × step + table[j]`. |
| `0x63c19d44` | 20 / 20 | BL `0x6364301a` | Compute the low 64 bits of `timestamp << 3`, then divide by 15 as unsigned and return the quotient. |

The first entry reads its local record through r0. Offsets +0/+4 hold the low/high base words, +8 the u32 step, +0xc the table pointer and +0x10 the positive period. The sample index arrives in r2/r3, low word first. The first division supplies the quotient, multiplied by the step with the high limb carried into the result. The second supplies the remainder for the single table read. Both additions propagate the low-word carry and keep the low 64 bits. The second entry consumes the timestamp in r2/r3. Both routines return their result low/high in r0/r1. Their direct tests verify the exact input registers of each original division, ordered reads, absence of non-stack writes, restored SP and preserved callee-saved registers.

The joined window starts at `0x63642ff6` with prepared audio and timing records. The original reads the index at audio context +0xb8 and passes timing record +0xa0 to the timestamp routine. It reads the unsigned limit at audio context +0xc0 and saves the native timestamp at SP+0x48/+0x4c before the comparison. A greater timestamp reaches the original branch target `0x63643162`, before its first instruction. Equality and a lower timestamp load the saved pair and run the second call, with the audio context still passed in r0. The accepted experiment stops at `0x6364301e` with the actual converted pair. No instruction after either stop executes. The verifier checks the exact saved timestamp words, reads, call arguments, returned pair on acceptance and untouched private records.

The fixtures use aligned, disjoint private fields and complete positive-period tables. They include nonpower-of-two periods, zero and high-bit step words, carries into the high half, 64-bit wrap in timestamp construction and conversion, limits equal to the timestamp, lower limits, and greater limits where representable. Both original extractions reproduce **1,300 direct timestamp returns**, **56 direct conversion returns**, **2,598 accepted caller windows** and **1,244 above-limit stops**. The packet covers local background-music arithmetic. The earlier context producer, later branch effects, playback and other external operations remain outside the proof.

Both exact entries advance from UNMAPPED to SPEC_READY for these numerical contracts. E2285 used the first call instruction as a boundary and granted no callee function credit. The current membership verifies both exact index rows, original call and return instructions, the original unsigned limit branch and absence of prior credit. The original audio owner, divider and tag retain their previous grades.

## Reproduction

Save both Python scripts together and run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. Both independent ILCE-6400 2.00 original extractions are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_A" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_A" "$AVCAM_INDEX" b0716cbf c4b9d72e
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_B" "$AVCAM_INDEX" b0716cbf c4b9d72e
```

The matching receipts have SHA-256 `0fb8703802d7f7b29188256d12c36ab4fc49583657c3d61db10cdc811debad4a` and ordered trace digest `9d4c4aab25e368dede88631f0ee4c4ad021e8b9632c241d8898eb0dfb7cb47f1`. The broader local review also checks the correction `f378be83` and the E2285 publication `f9cc6212` via optional revision arguments.

### verify.py

```python
"""Replay two original recorded-audio time conversions and their caller window."""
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
TIMESTAMP,CONVERT,DIV=0x63c2f2fc,0x63c19d44,0x63ac4100
WINDOW,ACCEPT,ABOVE_LIMIT=0x63642ff6,0x6364301e,0x63643162
CODE=((TIMESTAMP,0x63c2f34c),(CONVERT,0x63c19d58),(WINDOW,ACCEPT),
      (DIV,0x63ac4104),(0x63ac4116,0x63ac412c),(0x63ac4160,0x63ac4194),
      (0x63ac4510,0x63ac45cc),(0x63ac45f6,0x63ac4686),
      (0x63ac478e,0x63ac4816),(0x63ac4822,0x63ac4834),(0x635d9b28,0x635d9da0))
DATA,STACK,RETURN=0x23c00000,0x23c01000,0x23c02000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
S,LR,PC=arm.UC_ARM_REG_SP,arm.UC_ARM_REG_LR,arm.UC_ARM_REG_PC
U32=(1<<32)-1
U64=(1<<64)-1


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def pair(number):
    assert 0<=number<=U64
    return (number&U32,number>>32)


def verify(image):
    m=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({pc&~4095 for lo,hi in CODE for pc in range(lo,hi,2)}):
        m.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        m.mem_write(page,image[page-BASE:page-BASE+4096])
    m.mem_map(DATA,4096,u.UC_PROT_READ)
    m.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    calls,reads,writes=[],[],[]
    digest=sha256()
    count=dict(timestamp_returns=0,conversion_returns=0,joined_accepted=0,joined_above_limit=0)

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (TIMESTAMP,CONVERT,DIV):
            calls.append((pc,tuple(cpu.reg_read(reg) for reg in R[:4])))

    def memory(cpu,kind,addr,n,value,_):
        if SP-192<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert DATA<=addr<addr+n<=DATA+4096 or SP+0x48<=addr<addr+n<=SP+0x50
            reads.append((addr,n))
        else:
            assert SP+0x48<=addr<addr+n<=SP+0x50,(hex(addr),n,hex(cpu.reg_read(PC)))
            writes.append((addr,n,value&((1<<(8*n))-1)))

    m.hook_add(u.UC_HOOK_CODE,code)
    m.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    def run(entry,regs,stop,args_expected,reads_expected,frame_writes,context,result):
        calls.clear()
        reads.clear()
        writes.clear()
        stack=bytearray([0x73])*4096
        m.mem_write(STACK,bytes(stack))
        m.mem_write(DATA,bytes(context))
        incoming=[regs.get(i,0x51980000+i) for i in range(13)]
        for reg,value in zip(R,incoming):
            m.reg_write(reg,value)
        m.reg_write(S,SP)
        m.reg_write(LR,RETURN|1)
        m.emu_start(entry|1,stop,count=3800)
        assert m.reg_read(PC)==stop and m.reg_read(S)==SP
        assert [m.reg_read(reg) for reg in R[4:12]]==incoming[4:12]
        actual=tuple(m.reg_read(reg) for reg in R[:2])
        if result is not None:
            assert actual==result
        assert len(calls)==len(args_expected)
        for (pc,regs),(want_pc,want_regs) in zip(calls,args_expected):
            assert pc==want_pc and all(got==expected for got,expected in zip(regs,want_regs) if expected is not None)
        assert reads==reads_expected and writes==frame_writes,(hex(entry),reads,writes)
        for addr,n,value in frame_writes:
            stack[addr-STACK:addr-STACK+n]=value.to_bytes(n,"little")
        assert m.mem_read(DATA,4096)==context and m.mem_read(STACK,0x740)==stack[:0x740]
        assert m.mem_read(SP,0x800)==stack[0x800:]
        digest.update(repr((entry,stop,actual,calls,reads,writes)).encode())

    for k in (1,2,3,5,16,31,63):
        numerators=sorted({0,1,k-1,k,k+1,2*k-1,(1<<32)-1,1<<32,(1<<61)+k,U64})
        for n,base,step in product(numerators,(0,0xffffffff,0xfffffffe00000000,U64-3),
                                              (0,1,90,0x80000000,U32)):
            config,table,owner=DATA+0xa0,DATA+0x300,DATA+0x700
            context=bytearray([0x68])*4096
            values=[0]+[(0x85167200+0x1325749*i)&U32 for i in range(1,k)]
            for i,value in enumerate(values):
                pack_into("<I",context,table-DATA+4*i,value)
            pack_into("<QIII",context,config-DATA,base,step,table,k)
            q,j=divmod(n,k)
            stamp=(base+q*step+values[j])&U64
            div_calls=[(DIV,(*pair(n),k,0))]*2
            source_reads=[(config+0x10,4),(config+8,4),(config,4),(config+4,4),
                          (config+0xc,4),(table+4*j,4)]
            run(TIMESTAMP,{0:config,2:n&U32,3:n>>32},RETURN,
                [(TIMESTAMP,(config,None,*pair(n))),*div_calls],source_reads,[],context,pair(stamp))
            count["timestamp_returns"]+=1
            for limit in sorted({stamp,U64}|({stamp-1} if stamp else set())):
                pack_into("<QQ",context,owner-DATA+0xb8,n,limit)
                expected_calls=[(TIMESTAMP,(config,None,*pair(n))),*div_calls]
                expected_reads=[(owner+0xb8,4),(owner+0xbc,4),*source_reads,
                                (owner+0xc0,4),(owner+0xc4,4)]
                expected_writes=[(SP+0x48,4,stamp&U32),(SP+0x4c,4,stamp>>32)]
                if limit>=stamp:
                    shifted=(stamp<<3)&U64
                    expected_calls.extend(((CONVERT,(owner,None,*pair(stamp))),(DIV,(*pair(shifted),15,0))))
                    expected_reads.extend(((SP+0x48,4),(SP+0x4c,4)))
                    stop,result,route=ACCEPT,pair(shifted//15),"joined_accepted"
                else:
                    stop,result,route=ABOVE_LIMIT,None,"joined_above_limit"
                run(WINDOW,{0:DATA,4:owner},stop,expected_calls,expected_reads,expected_writes,context,result)
                count[route]+=1

    timestamps=set(range(32))|{(1<<bit)+delta for bit in (29,32,48,60,61,62,63) for delta in (-1,0,1)}
    timestamps|={U64-1,U64,0x123456789abcdef0}
    for stamp in sorted(timestamps):
        shifted=(stamp<<3)&U64
        regs={0:0x116355,1:0xceab0101,2:stamp&U32,3:stamp>>32}
        run(CONVERT,regs,RETURN,[(CONVERT,tuple(regs.values())),(DIV,(*pair(shifted),15,0))],
            [],[],bytearray(4096),pair(shifted//15))
        count["conversion_returns"]+=1
    return dict(image_sha256=SHA,observations=count,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check both exact timestamp entries, original audio owner and prior mentions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ABOVE_LIMIT, BASE, CONVERT, DIV, SHA, TIMESTAMP, stock

OWNER=0x63642fdc
ROWS={TIMESTAMP:98,CONVERT:20}
CALLS=((0x63642ffe,OWNER,TIMESTAMP),(0x6364301a,OWNER,CONVERT),
       (0x63c2f314,TIMESTAMP,DIV),(0x63c2f334,TIMESTAMP,DIV),(0x63c19d52,CONVERT,DIV))
REFS=("b0716cbf","c4b9d72e","f378be83","f9cc6212")
E2285="docs/evidence/2285-avcam-bgm-sample-timing-report.md"


def check(data,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=dc.disasm(data[pc-BASE:pc-BASE+4],pc,1)
        return i.mnemonic,i.op_str

    for site,_,target in CALLS:
        assert op(site)==("bl",f"#{target:#x}")
    assert op(0x63643010)==("blo.w",f"#{ABOVE_LIMIT:#x}")
    assert op(0x63c2f348)==("pop.w","{r4, r5, r6, r7, r8, sl, fp, pc}")
    assert op(0x63c19d56)==("pop","{r3, pc}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,n in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (n,"code","prologue")]
        assert db.execute("select size from function where va=?",(OWNER,)).fetchall()==[(470,)]
        for site,parent,target in CALLS:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[
                (parent,target,"bl")]
        for va in ROWS:
            incoming=db.execute("select site_va from call_edge where callee_va=? and kind='bl'",(va,)).fetchall()
            for (site,) in incoming:
                assert op(site)==("bl",f"#{va:#x}")
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(row)["va"]),0) not in ROWS for row in raw.splitlines())
        hit=subprocess.run(["git","grep","-inE","63c2f2fc|63c19d44",ref,"--",
                            "docs/evidence","docs/map/sources","docs/avcam-map"],text=True,capture_output=True)
        assert not hit.stderr and hit.returncode in (0,1)
        for line in hit.stdout.splitlines():
            _,name,_,body=line.split(":",3)
            assert name==E2285 and ("0x63642ffe" in body or "0x6364301a" in body)
        tip=subprocess.run(["git","show",f"{ref}:{E2285}"],text=True,capture_output=True)
        if tip.returncode==0:
            assert "The owner and its callees receive no function credit." in tip.stdout
    return dict(image_sha256=SHA,shard="S9R",entries={hex(va):n for va,n in ROWS.items()},refs=refs)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
