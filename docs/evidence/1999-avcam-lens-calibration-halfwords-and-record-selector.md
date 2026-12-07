# E1999 — Two lens calibration halfwords and their record selector

The packaged ILCE-6400 v2.00 ORIL image contains 16,674,456 bytes at `0x635c6000` and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns these three Thumb prologues to S9R. E1993–E1995 verify earlier fields in the same lens metadata collector. These three entries receive separate SPEC_READY credit for the stated local numeric domains.

| Exact entry | Indexed bytes | Relevant original BL sites | Local result |
| --- | ---: | --- | --- |
| `0x63839be4` | 40 | `0x6380aa0c` in collector `0x6380a8ec` | First halfword |
| `0x63839d14` | 52 | `0x6380aa18` in the same collector | Second halfword |
| `0x638444dc` | 48 | `0x63839bfa`, `0x63839d2a` in the two getters | Pointer to chosen record |

Each getter returns zero when the version word at `0x642fe7dc` is at most 1 as a signed word. That path reads neither field nor alternate mode data. For a passing version and zero r0 input, the first getter returns the unsigned halfword at lens source `0x64414bc6` +0x1e, and the second at +0x22. For any nonzero input, each calls the original record selector and returns the unsigned halfword at +0x60 or +0x4a8, respectively, from the resulting readable record.

The local selector reads a pointer from `0x642fdb9c` through the original pointer table and reads the full mode word at the pointed-to address. For mode exactly 2 it reads one unsigned byte at `0x6448b18a` and returns `0x642fc89c + 0x4e8 × byte`. Otherwise it returns the base pointer and skips the byte load. The native selector reads no fields through the resulting pointer. The direct replay covers every selector byte in mode 2 and full-word values that differ from 2 while sharing low bits. The getter inputs and mode record are prepared private memory, and their alternate field replay uses selected records 0, 1 and 3 with independently distinguished halfwords. Units and upstream construction remain open.

The collector windows start at `0x6380aa08` and `0x6380aa14`. In each, the original call through `0x63cfdb7c` tails to the zero-extending byte getter at `0x638a5afc`. That original getter reads the flag at `0x6448f9a8`. The collector passes the returned byte unchanged to the corresponding halfword getter, then stores its result at collector output +0x84 or +0x86. The replay stops immediately after that store. The separate native-entry calls return to the private incoming LR. In both phases the verifier checks permitted original code, exact nonliteral record reads and widths, native r0, restored registers and SP, and exact output writes and canaries. This covers no broader collector behavior or camera mechanism.

## Reproduction

Put `verify.py` and `membership.py` together under `PACKET`. Use Python with Unicorn 2.1.4 and Capstone 5.0.7 with assertions enabled. Supply two local original extractions and the corrected SQLite index. Run membership from the repository root. Its defaults check exact prior roster membership and address mentions in main, #405, #412 and relevant containing peer heads through #417. The remaining open peer through #418 was checked by read-only changeset comparison.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Each extraction gives 280 selector returns, 1,728 getter returns and 1,728 separate collector windows. Both receipts match SHA-256 `c921530612f01879b302a7093cbcf4008fadd04dd37b760c436429b35e25883f`.

### verify.py

```python
"""Verify three original lens calibration record selectors and getters."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FIRST,SECOND,SELECT=0x63839be4,0x63839d14,0x638444dc
VERSION,SOURCE,MFLAG=0x642fe7dc,0x64414bc6,0x6448f9a8
MODE_SLOT,PICK,RECORD=0x642fdb9c,0x6448b18a,0x642fc89c
MODE,OUT,STACK,RET=(0x1b000000+4096*i for i in range(4))
SP=STACK+0x800
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE=((FIRST,0x63839c08),(SECOND,0x63839d38),(SELECT,0x638444fe),(0x63843a24,0x63843a3c),
      (0x63856a8c,0x63856a98),(0x63cfdb7c,0x63cfdb80),(0x638a5afc,0x638a5b04),
      (0x6380aa08,0x6380aa14),(0x6380aa14,0x6380aa20))
POOLS=((0x63839c08,0x63839c0c),(0x63839d38,0x63839d3c),(0x63844500,0x6384450c),(0x63843a3c,0x63843a44),
       (0x63856a98,0x63856aa0),(0x645abdc4,0x645abdc8),(0x645a2fc8,0x645a2fcc),(0x638a5b04,0x638a5b08))


def stock(path):
    b=Path(path).read_bytes()
    assert __debug__ and len(b)==16_674_456 and sha256(b).hexdigest()==SHA
    return b


def run(image,entry,version,mode,pick,flag,caller,seed):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    text={p for a,b in CODE for p in range(a&~4095,(b+4095)&~4095,4096)}
    literal={a&~4095 for a,_ in POOLS}
    pages={x&~4095 for x in (SOURCE,VERSION,MFLAG,PICK,MODE_SLOT)}
    for i in range(4):
        pages.update((RECORD+0x4e8*i+p)&~4095 for p in (0x60,0x4a8))
    for p in sorted(text|literal|pages):
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in text else 0))
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(OUT,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(MODE,4096,u.UC_PROT_READ)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for addr,data in ((SOURCE+0x1e,pack("<H",seed)),(SOURCE+0x22,pack("<H",seed^0xc7d3)),(VERSION,pack("<I",version)),
                      (MFLAG,bytes([flag])),(PICK,bytes([pick])),(MODE_SLOT,pack("<I",MODE)),(MODE,pack("<I",mode))):
        vm.mem_write(addr,data)
    vm.mem_write(OUT,b"\xcd"*4096)
    for i in range(4):
        vm.mem_write(RECORD+0x4e8*i+0x60,pack("<H",seed^0x1122^(i*0x321)))
        vm.mem_write(RECORD+0x4e8*i+0x4a8,pack("<H",seed^0xa063^(i*0x731)))
    active=1<version<0x80000000
    chosen=pick if mode==2 else 0
    expected_reads=[]
    start,stop=entry,RET
    if caller:
        start,stop=(0x6380aa08,0x6380aa14) if entry==FIRST else (0x6380aa14,0x6380aa20)
        expected_reads.append((MFLAG,1))
    if entry!=SELECT:
        expected_reads.append((VERSION,4))
    if entry==SELECT or (active and flag):
        expected_reads += [(MODE_SLOT,4),(MODE,4)]
        if mode==2:
            expected_reads.append((PICK,1))
    if entry==SELECT:
        result=RECORD+0x4e8*chosen
    elif not active:
        result=0
    elif not flag:
        expected_reads.append((SOURCE+(0x1e if entry==FIRST else 0x22),2))
        result=seed if entry==FIRST else seed^0xc7d3
    else:
        expected_reads.append((RECORD+0x4e8*chosen+(0x60 if entry==FIRST else 0x4a8),2))
        result=seed^0x1122^(chosen*0x321) if entry==FIRST else seed^0xa063^(chosen*0x731)
    destination=OUT+(0x84 if entry==FIRST else 0x86)
    for i,r in enumerate(R):
        vm.reg_write(r,flag if i==0 else OUT if i==4 else 0x92450000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes,trace=[],[],[]

    def code(_,pc,n,__):
        assert any(a<=pc<pc+n<=b for a,b in CODE),hex(pc)
        trace.append(pc)

    def memory(_,kind,a,n,v,__):
        if SP-40<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            if not any(lo<=a<a+n<=hi for lo,hi in POOLS):
                assert (a,n) in expected_reads,(hex(a),n)
                reads.append((a,n))
        else:
            assert caller and (a,n)==(destination,2),(hex(a),n)
            writes.append((a,n,v&65535))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(start|1,stop,count=110)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(R[0])==result
    assert [vm.reg_read(r) for r in R[4:]]==[OUT,*[0x92450000+i for i in range(5,13)]]
    assert reads==expected_reads
    assert writes==([(destination,2,result)] if caller else [])
    output=bytearray(b"\xcd"*4096)
    if caller:
        p=destination-OUT
        output[p:p+2]=pack("<H",result)
    assert vm.mem_read(OUT,4096)==output
    assert trace.count(SELECT)==int(entry==SELECT or active and bool(flag))
    if caller:
        assert trace[0]==start and entry in trace
    return [entry,version,mode,pick,flag,caller,seed,result]


def main(image):
    rows=[]
    modes=(0,1,2,3,0x102,0x80000002,0xffffffff)
    for mode in modes:
        for pick in range(256) if mode==2 else range(4):
            rows.append(run(image,SELECT,2,mode,pick,0,False,0x42ab))
    for entry,version,mode,pick,flag,caller in product((FIRST,SECOND),(0,1,2,0x7fffffff,0x80000000,0xffffffff),
        (0,2,0x102),(0,1,3),(0,1,0x80,0xff),(False,True)):
        for seed in (0,1,0x8000,0xffff):
            rows.append(run(image,entry,version,mode,pick,flag,caller,seed))
    print(json.dumps({"image_sha256":SHA,"selector_returns":sum(x[0]==SELECT for x in rows),
                      "getter_returns":sum(x[0]!=SELECT and not x[5] for x in rows),
                      "collector_windows":sum(x[5] for x in rows),
                      "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify original lens getter ownership and exact collector arguments and stores."""
import json
from pathlib import Path
import sqlite3
import subprocess
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import (BASE,SHA,FIRST,SECOND,SELECT,VERSION,SOURCE,MFLAG,MODE_SLOT,PICK,RECORD,stock)

ROWS={FIRST:40,SECOND:52,SELECT:48}
COLLECTOR=0x6380a8ec
CALLS=((0x6380aa08,COLLECTOR,0x63cfdb7c),(0x6380aa0c,COLLECTOR,FIRST),
       (0x6380aa14,COLLECTOR,0x63cfdb7c),(0x6380aa18,COLLECTOR,SECOND),
       (0x63839be8,FIRST,0x63856a8c),(0x63839d18,SECOND,0x63856a8c),
       (0x63839bfa,FIRST,SELECT),(0x63839d2a,SECOND,SELECT),
       (0x638444de,SELECT,0x63843a24))
PICS=((0x63839bf2,0x63839bf4,SOURCE),(0x63839d22,0x63839d24,SOURCE),
      (0x638444e4,0x638444ec,PICK),(0x638444ea,0x638444ee,RECORD),(0x638444f8,0x638444fa,RECORD),
      (0x638a5afc,0x638a5afe,MFLAG))
# Both default refs are ancestors of the published research branch.
REFS=("dbc5b7e5","9517a14f")


def main(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        return next(d.disasm(image[pc-BASE:pc-BASE+4],pc))
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    def pic(load,add):
        i,j=op(load),op(add)
        reg,operand=i.op_str.split(", ",1)
        assert i.mnemonic=="ldr" and operand.startswith("[pc, #")
        assert (j.mnemonic,j.op_str)==("add",reg+", pc")
        literal=((load+4)&~3)+int(operand.split("#")[1][:-1],0)
        return (word(literal)+add+4)&0xffffffff

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R" and op(va).mnemonic=="push"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
        for site,owner,target in CALLS:
            assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                              (site,owner,target)).fetchall()==[("bl",)]
            i=op(site)
            assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
        for va,site in ((FIRST,0x6380aa0c),(SECOND,0x6380aa18)):
            assert db.execute("SELECT site_va FROM call_edge WHERE callee_va=?",(va,)).fetchall()==[(site,)]
    for pc,op_name,operand in ((0x6380aa10,"strh.w","r0, [r4, #0x84]"),(0x6380aa1c,"strh.w","r0, [r4, #0x86]"),
                               (0x63839bf6,"ldrh","r0, [r3, #0x1e]"),(0x63839d26,"ldrh","r0, [r3, #0x22]"),
                               (0x63839bfe,"ldrh.w","r0, [r0, #0x60]"),(0x63839d2e,"ldrh.w","r0, [r0, #0x4a8]"),
                               (0x63cfdb7c,"b.w","#0x638a5afc"),(0x638444f2,"mla","r0, r0, r2, r3")):
        i=op(pc)
        assert (i.mnemonic,i.op_str)==(op_name,operand)
    for load,add,target in PICS:
        assert pic(load,add)==target
    assert word(pic(0x63843a24,0x63843a28)+word(0x63843a40))==MODE_SLOT
    assert word(pic(0x63856a8c,0x63856a90)+word(0x63856a9c))==VERSION

    for ref in refs:
        roster=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/leaf-functions.jsonl"],text=True)
        assert not (ROWS.keys() & {int(json.loads(row)["va"],16) for row in roster.splitlines()})
        hit=subprocess.run(["git","grep","-ilE","|".join(f"{va:08x}" for va in ROWS),ref,"--","docs"],
                           text=True,capture_output=True)
        assert hit.returncode==1 and not hit.stdout,(ref,hit.stdout,hit.stderr)
    print(json.dumps({"image_sha256":SHA,"domain":"9R","index_functions":58144,
                      "rows":{hex(va):size for va,size in ROWS.items()},"original_bl_edges":len(CALLS),
                      "ledger_refs":list(refs)},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS)
```
