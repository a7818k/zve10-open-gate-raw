# E2286 — FRC geometry history reset and record selection

The original FRC routines at `0x63b095b8` and `0x63b09aa4` form the stock source string `FC/Alg/fc_alg_frc.cpp` at `0x63f7016c` with independently checked Thumb literal pairs. E1866 established the signed circular-history ranking in the latter owner, including the special +0x22 flag and +0x23 selector. Original BL `0x63b095e2` passes the FRC context to the reset. Five stock calls from `0x63b09aa4` search by status. After BL `0x63b09aee`, the original checks the returned pointer before re-reading its +0x21 byte. At BL `0x63b09f7a`, the caller supplies the context and selector from r4/r5. It checks the returned pointer before the later signed score comparisons. The caller instructions and source pointers establish photographic ownership. The tests enter the three callees directly.

| S9R entry | Indexed bytes | Native local result |
| --- | ---: | --- |
| `0x63da02f0` | 148 | Walk the private list, reset the attached records in order, write one to the context marker at +0x3095, and return zero. |
| `0x63da03dc` | 74 | Return the first record with byte +0x22 equal to 1 and byte +0x23 exactly equal to the full r1 word. Return zero on exhaustion. The selector byte is read only after +0x22 matches. |
| `0x63da0426` | 70 | Return the first record with a nonzero byte +0x21, or zero on exhaustion. The match branches directly to the original pop at `0x63da045e`. |

The active-list head word and the end sentinel share the address at context +0x478. Each node has a next pointer at +0 and its record pointer at +8. The last node links to the sentinel. An empty list has the sentinel's address in its own head word. The fixtures use aligned, disjoint headers and records, an intact sentinel, and lists of zero through eight entries. The native shared pointer helpers execute and return normally.

The reset writes byte 0 to record +0x22 and byte 255 to +0x23. For lane i in 0–7, it then stores halfword `0x8000` at `+0x29c + 2i` and clears the 32-bit count at `+0x2d0 + 0x28i`. It leaves the history samples themselves intact. Finally it clears the record word at +0x3ec, moves to the next node, and writes the single context marker after exhaustion. Both selector functions leave the records and list unchanged. The adjacent rectangle-clear routine at `0x63da0460` is outside the status selector.

Every trial checks original return PC, restored SP and preserved registers, exact ordered non-stack reads and writes, complete private record bytes and two stack canaries. The corpus covers every possible marker byte, every byte-sized exact selector, representative wider selectors that share the same low byte, first and later matches, ties resolved by list order, exhaustion, empty lists, and three alignments. Each stock extraction passed **3,411 native returns** (27 resets, 2,481 exact selectors and 903 status selectors) and verified **2,079 ordered writes** in all reset cases. The calls operate only on initialized local photo records. The tests leave earlier field producers, live tracking and the outer FRC caller returns outside the contract.

All three exact rows advance from UNMAPPED to SPEC_READY for the verified local records. Membership checks the corrected denominator and S9R attribution, eight incoming BLs, and absence of prior exact credit on `b0716cbf`, `c4b9d72e` and `f378be83`. The helpers, outer callers and tags receive no new credit.

## Reproduction

Save both Python fences in PACKET and run from the repository root with assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-entry SQLite index. Both original ILCE-6400 v2.00 ORIL images are 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_A" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_A" "$AVCAM_INDEX" b0716cbf c4b9d72e
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_B" "$AVCAM_INDEX" b0716cbf c4b9d72e
```

The byte-identical receipts have SHA-256 `67fb0121e04102be720f67d419cc245d9c2d868ad0efec9b6ca73295c939ae2e`. The ordered trace digest is `17889dd1cfd23739a38a003ba9560f8cb6e0f12a86c484d798c6b26f8ab5e256`.

### verify.py

```python
"""Replay native FRC history initialization and first matching record selection."""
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
RESET,EXACT,FIRST=0x63da02f0,0x63da03dc,0x63da0426
CODE=((RESET,0x63da0380),(EXACT,FIRST),(FIRST,0x63da0460),(0x63da0242,0x63da0248),
      (0x63d9cc44,0x63d9cc80),(0x63d9c040,0x63d9c04c),(0x63d9c068,0x63d9c072),(0x63d9c0e2,0x63d9c0e6))
CONTEXT,DATA,STACK,RETURN=0x23c00000,0x23c04000,0x23c0c000,0x23c0d000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
PC,LR,S=arm.UC_ARM_REG_PC,arm.UC_ARM_REG_LR,arm.UC_ARM_REG_SP


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    m=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({pc&~4095 for lo,hi in CODE for pc in range(lo,hi,2)}):
        m.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        m.mem_write(page,image[page-BASE:page-BASE+4096])
    for address,n in ((CONTEXT,0x4000),(DATA,0x8000),(STACK,0x1000)):
        m.mem_map(address,n,u.UC_PROT_READ|u.UC_PROT_WRITE)
    writes,reads=[],[]
    digest=sha256()

    def code(vm,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)

    def memory(vm,kind,addr,n,v,_):
        if SP-64<=addr<addr+n<=SP:
            return
        assert CONTEXT<=addr<addr+n<=STACK,(hex(addr),n)
        if kind==u.UC_MEM_WRITE:
            writes.append((addr,n,v&((1<<(8*n))-1)))
        else:
            reads.append((addr,n))

    m.hook_add(u.UC_HOOK_CODE,code)
    m.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    counts=dict(reset_returns=0,selector_returns=0,status_returns=0,reset_record_writes=0)

    def run(entry, offset, status_values, first_flags, selectors, query):
        n=len(status_values)
        context=bytearray([0x64])*0x4000
        data=bytearray([0x75])*0x8000
        host=CONTEXT+offset
        end=host+0x478
        nodes=[DATA+0x80*j+offset for j in range(n)]
        records=[DATA+0x2000+0x600*j+offset for j in range(n)]
        pack_into("<I",context,end-CONTEXT,nodes[0] if nodes else end)
        for j,(node,record) in enumerate(zip(nodes,records)):
            pack_into("<III",data,node-DATA,nodes[j+1] if j+1<n else end,0x98765432,record)
            for field,value in zip((0x21,0x22,0x23),(status_values[j],first_flags[j],selectors[j])):
                data[record-DATA+field]=value
            for lane in range(8):
                pack_into("<H",data,record-DATA+0x29c+2*lane,0x1000+j+lane)
                pack_into("<I",data,record-DATA+0x2d0+0x28*lane,(j+lane)%16+1)
            pack_into("<I",data,record-DATA+0x3ec,0x80736452+j)
        for ptr,buf in ((CONTEXT,context),(DATA,data),(STACK,bytes([0x56])*4096)):
            m.mem_write(ptr,bytes(buf))
        regs=[0x31800000+i for i in range(13)]
        regs[:2]=[host,query]
        for reg,value in zip(R,regs):
            m.reg_write(reg,value)
        m.reg_write(S,SP)
        m.reg_write(LR,RETURN|1)
        writes.clear()
        reads.clear()
        m.emu_start(entry|1,RETURN,count=4500)
        assert m.reg_read(PC)==RETURN and m.reg_read(S)==SP
        assert [m.reg_read(reg) for reg in R[4:12]]==regs[4:12]
        want,expect=[],0
        if entry==RESET:
            for record in records:
                want.extend(((record+0x22,1,0),(record+0x23,1,255)))
                for lane in range(8):
                    want.extend(((record+0x29c+2*lane,2,0x8000),(record+0x2d0+0x28*lane,4,0)))
                want.append((record+0x3ec,4,0))
            want.append((host+0x3095,1,1))
        elif entry==EXACT:
            expect=next((r for r,f,s in zip(records,first_flags,selectors) if f==1 and s==query),0)
        else:
            expect=next((r for r,f in zip(records,status_values) if f!=0),0)
        assert writes==want and m.reg_read(R[0])==expect,(hex(entry),writes,want,m.reg_read(R[0]),expect)
        want_reads=[(end,4)]
        for j,(node,record) in enumerate(zip(nodes,records)):
            if entry==RESET:
                want_reads.extend([(node+8,4)]*19)
            elif entry==EXACT:
                want_reads.extend(((node+8,4),(record+0x22,1)))
                if first_flags[j]==1:
                    want_reads.append((record+0x23,1))
            else:
                want_reads.extend(((node+8,4),(record+0x21,1)))
            if record==expect:
                break
            want_reads.append((node,4))
        assert reads==want_reads,(hex(entry),reads,want_reads)
        for addr,k,value in want:
            block,base=(data,DATA) if addr>=DATA else (context,CONTEXT)
            block[addr-base:addr-base+k]=value.to_bytes(k,"little")
        assert m.mem_read(CONTEXT,0x4000)==context and m.mem_read(DATA,0x8000)==data
        assert m.mem_read(STACK,0x7c0)==bytes([0x56])*0x7c0
        assert m.mem_read(SP,0x800)==bytes([0x56])*0x800
        digest.update(repr((entry,offset,status_values,first_flags,selectors,query,reads,writes,expect)).encode())
        if entry==RESET:
            counts["reset_returns"]+=1
            counts["reset_record_writes"]+=len(writes)
        elif entry==EXACT:
            counts["selector_returns"]+=1
        else:
            counts["status_returns"]+=1

    for n,offset in product(range(9),(0,4,12)):
        run(RESET,offset,[0x80]*n,[2]*n,[0x38]*n,0)
        for first in range(n+1):
            vals=[0 if i<first else (255 if i&1 else 0x80) for i in range(n)]
            run(FIRST,offset,vals,[0x7f]*n,[0]*n,0)
            for key in (0,1,127,128,255,256,0xffffffff):
                flags=[2 if i<first and i&1 else 1 for i in range(n)]
                keys=[(key+1)&255 if i<first and not i&1 else key&255 for i in range(n)]
                run(EXACT,offset,vals,flags,keys,key)
    for offset,value in product((0,4,12),range(256)):
        run(FIRST,offset,[value],[0],[0],0)
        run(EXACT,offset,[0],[value],[73],73)
        run(EXACT,offset,[0],[1],[value],value)
    return dict(image_sha256=SHA,observations=counts,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate FRC source markers, incoming BLs, and three exact prior credits."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, EXACT, FIRST, RESET, SHA, stock

ROWS={RESET:148,EXACT:74,FIRST:70}
EDGES=((0x63b095e2,0x63b095b8,RESET),(0x63b229d6,0x63b228d0,RESET),
       (0x63b09f7a,0x63b09aa4,EXACT),(0x63b09aee,0x63b09aa4,FIRST),
       (0x63b09b64,0x63b09aa4,FIRST),(0x63b09bba,0x63b09aa4,FIRST),
       (0x63b09d90,0x63b09aa4,FIRST),(0x63b09e00,0x63b09aa4,FIRST))
REFS=("b0716cbf","c4b9d72e","f378be83")
SOURCE=0x63f7016c


def check(data,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        inst,=dc.disasm(data[pc-BASE:pc-BASE+4],pc,1)
        return inst.mnemonic.removesuffix(".w"),inst.op_str

    source=b"FC/Alg/fc_alg_frc.cpp\0"
    assert data[SOURCE-BASE:SOURCE-BASE+len(source)]==source
    for ldr,add,reg,off in ((0x63b095c8,0x63b095d0,"r4",0x74),
                            (0x63b09ad4,0x63b09ad8,"r3",0x508)):
        assert op(ldr)==("ldr",f"{reg}, [pc, #{off:#x}]")
        assert op(add)==("add",f"{reg}, pc")
        pool=((ldr+4)&~3)+off
        delta,=unpack_from("<I",data,pool-BASE)
        assert (delta+add+4)&0xffffffff==SOURCE
    for site,_,target in EDGES:
        assert op(site)==("bl",f"#{target:#x}")
    assert op(0x63b095e0)==("mov","r0, r7")
    assert op(0x63b09f76)==("mov","r0, r4") and op(0x63b09f78)==("mov","r1, r5")
    assert op(0x63b09f7e)==("cmp","r0, #0")
    assert op(0x63b09aec)==("mov","r0, r4")
    assert op(0x63b09af4)==("cbz","r0, #0x63b09b24")
    assert op(0x63b09af6)==("ldrb","r3, [r0, #0x21]")
    assert op(0x63b09f8a)==("ldrsh","r3, [r4, #0xee]")
    assert op(0x63b09f92)==("cmp","r3, r8")
    assert op(0x63da0442)==("cbnz","r3, #0x63da045e")
    assert op(0x63da045e)==("pop","{r2, r3, r4, pc}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            incoming=db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(va,)).fetchall()
            assert incoming==[(s,p,"bl") for s,p,t in EDGES if t==va]
        for owner,site in ((0x63b095b8,0x63b095d0),(0x63b09aa4,0x63b09ad8)):
            assert db.execute("select site_va from string_ref where function_va=? and string_va=?",(owner,SOURCE)).fetchall()==[(site,)]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in raw.splitlines())
        expr="|".join(f"{va:x}" for va in ROWS)
        hit=subprocess.run(["git","grep","-ilE",expr,ref,"--","docs/evidence","docs/map/sources","docs/avcam-map"],
                           text=True,capture_output=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr,hit
    return dict(image_sha256=SHA,rows={hex(va):length for va,length in ROWS.items()},
                native_incoming_bl=len(EDGES),shard="S9R",refs=refs)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
