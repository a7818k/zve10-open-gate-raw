# E2296 — CalcCoring scalar route and bounded triples

E1851 gave the 200-byte S9R index row at `0x6399e6ac` LOCATED credit for the interior clamp. The original incoming BLs at `0x6399fb74` and `0x6399febc` target `0x6399e6a4`, eight bytes earlier. This replay starts at the actual target. The prefix loads the unsigned selection word at input +0x88 and tests it before the indexed push. The replay checks the new scalar route through its original return and the neighboring CAP and SYNC call boundaries.

For selection 1 or 2, the scalar route requires calibration byte +0 to equal 1, input word +0x2c to equal zero, and input byte +0x79 to equal 1. If any condition fails, the original reaches the SYNC call. For selection 3, 4 or 6 the scalar route requires the same two byte tests and ignores input +0x2c. Otherwise these selections reach the CAP call. Selection 5 reaches CAP directly. The replay stops before both alternative calls. Other selectors are outside the fixtures.

The scalar child starts at `0x63996f44`, which has no exact denominator row. Both original functions use pointer slot `0x645a771c`, which points to `0x6449131d`. The private fixtures stage the calibration bytes there, preserving the packaged slot. Define `g` as calibration byte +0x19 and `t` as byte +0x1a. The stock table selects multiplier 100, 25, 50 or 75 for g=0, 1, 2 or 3. Above 3 the multiplier is zero. The common denominator is `1600 + multiplier×t`. The shared starting triple in both output lanes is:

- First halfword is calibration +0x10 plus calibration +0x11 times input byte +0x7e.
- Let `s` be calibration +0x17 plus calibration +0x18 times input byte +0x7d. The second halfword is `floor(1600×s / denominator)`.
- Third halfword is the low 16 bits of `floor((1600+100×t)×s / denominator)`.

The helper writes both triples and copies g to output bytes +6 and +14. Each triple goes through the original shared clamp. For input halfwords a, b and c, the bounded output is min(a,b,c,511), min(b,c,511) and min(c,511). The exact conditional writes run in reverse field order within each lane. The native return leaves the pre-clamp third halfword in r0. No API-level return type is inferred.

Each image reproduces 728 full returns with 1,456 original divisions, 75 third-halfword narrowings and 2,096 clamp writes. Another 62 SYNC and 122 CAP cases stop at the actual call instructions before any output write. The verifier checks exact ordered output stores, division arguments, unchanged source and calibration pages, stack guards and preserved registers on complete returns. The separate run without memory hooks agrees. Runtime calibration production, complete CAP and SYNC operations and other mode choices are unverified. Only the E1851 index row advances to DECOMPILED. The true entry, neighboring call targets and existing tag grades receive no extra credit.

## Reproduction

Save both scripts in PACKET. Run with Python assertions, Unicorn, Capstone and the corrected 58,144-row SQLite index. Both original ILCE-6400 v2.00 stock ORIL extractions are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf baf529da
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf baf529da
```

Matching receipt SHA-256 is `3cfdf49aa27ad0e01f0f822e0bded9d63934f8767bad8637201e430554d2e783`.

### verify.py

```python
"""Replay the original CalcCoring scalar route and verify neighboring gates."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys
from struct import pack_into

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
TRUE, INDEXED, CHILD, DIV = 0x6399e6a4,0x6399e6ac,0x63996f44,0x635d9b28
SYNC, CAP, SLOT, CAL = 0x6399e6e8,0x6399e716,0x645a771c,0x6449131d
OUT, IN, STACK, END = (0x24800000+i*4096 for i in range(4))
SP = STACK+0x800
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((TRUE,0x6399e768),(CHILD,0x63996fe6),(DIV,0x635d9d7a))


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def verify(image, observe):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    executable = {pc&~4095 for lo,hi in CODE for pc in range(lo,hi,2)}
    for page in sorted(executable|{SLOT&~4095}):
        vm.mem_map(page,4096,5 if page in executable else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,prot in ((OUT,3),(IN,1),(STACK,3),(CAL&~4095,1)):
        vm.mem_map(page,4096,prot)
    divisions, writes, child, reads = [],[],[],[]
    counts = Counter()
    digest = sha256()

    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        assert pc!=0x6399e71c, "report path outside fixture"
        if pc in (SYNC,CAP):
            cpu.emu_stop()
        if pc==DIV:
            divisions.append(tuple(cpu.reg_read(r) for r in R[:2]))
        if pc==CHILD:
            child.append(tuple(cpu.reg_read(r) for r in R[:2]))

    def memory(cpu,kind,addr,size,value,_):
        if SP-200<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=addr<addr+size<=OUT+16
            writes.append((addr-OUT,size,value&((1<<(8*size))-1)))
        else:
            assert (OUT<=addr<addr+size<=OUT+16 or IN<=addr<addr+size<=IN+0x8c
                    or CAL<=addr<addr+size<=CAL+0x1b or addr in
                    (SLOT,0x6399e768,0x6399e76c,0x63996fe8,0x63996fec)
                    or 0x63996f86<=addr<addr+size<=0x63996f8a),hex(addr)
            reads.append(addr)

    vm.hook_add(u.UC_HOOK_CODE,code)
    if observe:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    def run(mode, record_gate, relay, state, params):
        tag, tuning, constant0, slope0, constant1, slope1, x,y = params
        calib = bytearray([0x35])*4096
        for off,val in ((0,state),(0x19,tag),(0x1a,tuning),(0x10,constant0),(0x11,slope0),
                        (0x17,constant1),(0x18,slope1)):
            calib[(CAL&4095)+off]=val
        inp = bytearray([0x68])*4096
        for off,val in ((0x2c,record_gate),(0x88,mode)):
            pack_into("<I",inp,off,val)
        inp[0x79],inp[0x7d],inp[0x7e] = relay,y,x
        expected = bytearray([0xa5])*4096
        vm.mem_write(OUT,bytes(expected))
        vm.mem_write(IN,bytes(inp))
        vm.mem_write(CAL&~4095,bytes(calib))
        vm.mem_write(STACK,b"\x52"*4096)
        regs = [OUT,IN]+[0x7e570000+i for i in range(2,13)]
        for reg,val in zip(R,regs,strict=True):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        for sequence in (divisions,writes,child,reads):
            sequence.clear()
        vm.emu_start(TRUE|1,END,count=500)
        active = mode!=5 and state==1 and relay==1 and (mode not in (1,2) or record_gate==0)
        if active:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
            assert child==[(OUT,IN)]
            factor={0:100,1:25,2:50,3:75}.get(tag,0)
            denom=1600+factor*tuning
            first=constant0+slope0*x
            scale=constant1+slope1*y
            second=(1600*scale)//denom
            third_raw=((1600+100*tuning)*scale)//denom
            third=third_raw&65535
            assert divisions==[(1600*scale,denom),((1600+100*tuning)*scale,denom)]
            assert vm.reg_read(R[0])==third
            want=[(6,1,tag),(0,2,first),(2,2,second),(14,1,tag),(8,2,first),
                  (10,2,second),(4,2,third),(12,2,third)]
            a,b,c=min(first,second,third,511),min(second,third,511),min(third,511)
            for lane in (0,8):
                want.extend((lane+off,2,new) for off,old,new in
                            ((4,third,c),(2,second,b),(0,first,a)) if old!=new)
            for off,width,value in want:
                expected[off:off+width]=value.to_bytes(width,"little")
            if observe:
                assert writes==want,(mode,params,writes,want)
                assert reads.count(SLOT)==2 and reads.count(CAL)==1
            counts["native_returns"]+=1
            counts["width_narrowings"]+=third_raw!=third
            counts["clamp_updates"]+=len(want)-8
            digest.update(repr((mode,record_gate,relay,state,params,divisions,want)).encode())
        else:
            expected_pc=SYNC if mode in (1,2) else CAP
            assert vm.reg_read(arm.UC_ARM_REG_PC)==expected_pc
            assert [vm.reg_read(r) for r in R[:2]]==[OUT,IN]
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-16 and not child and not divisions
            assert not writes
            counts["sync_boundaries" if expected_pc==SYNC else "cap_boundaries"]+=1
            digest.update(repr((mode,record_gate,relay,state,params,expected_pc)).encode())
        assert vm.mem_read(OUT,4096)==expected and vm.mem_read(IN,4096)==inp
        assert vm.mem_read(CAL&~4095,4096)==calib
        assert vm.mem_read(STACK,0x738)==b"\x52"*0x738 and vm.mem_read(SP,0x800)==b"\x52"*0x800

    for mode,tag,tuning,vector in product((1,2,3,4,6),(0,1,2,3,4,255),(0,1,63,255),
            ((0,0,0,0,1,1),(0,1,0,1,255,255),(100,2,3,1,255,255),
             (255,255,255,255,255,255),(13,17,19,29,33,27),(1,1,1,1,1,0))):
        run(mode,int(mode in (3,4,6)),1,1,(tag,tuning,*vector))
    for mode,record_gate,relay,state in product(range(1,7),(0,1),(0,1,2,255),(0,1,2,255)):
        run(mode,record_gate,relay,state,(3,17,11,13,17,19,23,29))
    return dict(image=SHA,observations=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    image=stock(sys.argv[1])
    results=verify(image,True)
    assert verify(image,False)==results
    print(json.dumps(results,sort_keys=True))
```

### membership.py

```python
"""Authenticate the complete CalcCoring entry, alternate path and prior grade."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CAL, CHILD, DIV, INDEXED, SHA, SLOT, TRUE, stock

REFS = ("b0716cbf","baf529da","f378be83","a61915c5")
ORIGIN = "600606cb"
RECORD = "docs/evidence/1851-avcam-yc-coring-layout-and-order.md"
PRIOR = {RECORD,"docs/evidence/1859-avcam-yc-dual-coefficient-adjustment.md"}
SHARD = "docs/avcam-map/shards/S9R_residue.json"
INCOMING = ((0x6399fb74,0x6399f718),(0x6399febc,0x6399fbf8))


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(pc):
        insn, = decoder.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    for site,dest in ((*((site,TRUE) for site,_ in INCOMING), (0x6399e70c,CHILD),
                       (0x63996fb6,DIV),(0x63996fce,DIV))):
        assert op(site)==("bl",f"#{dest:#x}")
    assert op(TRUE)==("ldr.w","r2, [r1, #0x88]")
    assert op(0x6399e6aa)==("cmp","r2, #6")
    assert op(0x6399e6ac)==("push","{r4, r5, r6, lr}")
    assert op(0x6399e6b4)==("bhi","#0x6399e71c")
    for add,base_lit,slot_lit in ((0x6399e6ae,0x6399e768,0x6399e76c),
                                  (0x63996f48,0x63996fe8,0x63996fec)):
        base=(add+4+word(base_lit))&0xffffffff
        assert base==0x645a21e4 and base+word(slot_lit)==SLOT and word(SLOT)==CAL
    raw=image[0x63996f86-BASE:0x63996f8a-BASE]
    assert tuple(0x63996f86+2*i for i in raw)==(0x63996f8a,0x63996f90,0x63996f96,0x63996f9c)
    assert (0x6399e724+word(0x6399e770))&0xffffffff==0x63f2a378
    label=b"YC: CalcCoring: ApiIdx = 0x%x\0"
    assert image[0x63f2a378-BASE:0x63f2a378-BASE+len(label)]==label
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        assert owners.get(INDEXED,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(INDEXED,)).fetchall()==[
            (200,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (TRUE,)).fetchall()==[(site,caller,"bl") for site,caller in INCOMING]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",
                          (CHILD,)).fetchall()==[(0x6399e70c,INDEXED,"bl")]
        assert db.execute("select 1 from string_ref where function_va=? and string_va=?",
                          (INDEXED,0x63f2a378)).fetchone()
        for va in (TRUE,CHILD):
            assert not db.execute("select 1 from function where va=?",(va,)).fetchone()
    old,new=(json.loads(git("show",f"{r}:{SHARD}"))["functions"] for r in (ORIGIN+"^",ORIGIN))
    assert tuple(new[k]-old[k] for k in ("unmapped","located","decompiled","spec_ready"))==(-6,5,0,1)
    credit=git("show",f"{ORIGIN}:{RECORD}")
    assert "Three S9R candidate rows in the packaged ILCE-6400 v2.00 image contribute LOCATED." in credit
    assert "| `0x6399e6ac` |" in credit
    for ref in refs:
        assert git("show",f"{ref}:{RECORD}")==credit
        for ledger in ("leaf-functions","setting-functions"):
            rows=git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0)!=INDEXED for line in rows)
        hits=git("grep","-il",f"{INDEXED:x}",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources")
        assert {line.split(":",1)[1] for line in hits.splitlines()}==PRIOR
    print(json.dumps(dict(image=SHA, indexed=hex(INDEXED), entry=hex(TRUE), indexed_size=200,
                          credit_origin=ORIGIN, refs=refs),sort_keys=True))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS)
```
