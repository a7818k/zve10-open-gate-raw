# E2340 — Frame-count scaling and retained minimum

The stock 68-byte S9R entry `0x63c3d57a` updates two doublewords of a private frame record. The original parent `0x6369ffcc` calls its two sibling wrappers at `0x636a0272` and `0x636a027e`. The first site obtains the low and high count words directly from the input record at r5. E1800 identifies the same preserved pair at the `sakuhinka` report site. The sibling BLs at `0x63678e98` and `0x63678e20` both pass the pair as r2/r3 and the original wrapper's object plus eight as r0.

The local predicate at `0x63c3d494` tests whether byte +0x435 equals zero. Let `n` be the unsigned 64-bit count and `old` the unsigned doubleword at object +0x48 before the call. The original writes `2n mod 2^64` if the predicate is true, or `n` otherwise, to object +0x38. It then writes the same new value to +0x48 exactly when `old` is strictly greater than the new value and differs from the all-ones sentinel. Equality preserves the old value without a store. The observed r0 at return is the low word of `old`. The callers overwrite r0 before the next call.

Each extraction verified 475 direct native returns, including all 256 flag-byte encodings, and 219 windows from each of the original wrapper paths. The windows run `0x63678e90..0x63678e9c` and `0x63678e18..0x63678e24`, ending immediately after the local helper returns. They start after their separate report calls with private r4/r5 and r6 values. The verifier checks exact calls, each ordered output word, neighboring bytes, the stack pointer and preserved registers. The cases collectively include 385 retained updates, 144 equality cases, 144 sentinel cases, 36 wrapped products, and values on both sides of 32-bit carry and unsigned 64-bit sign boundaries.

One exact S9R row advances from UNMAPPED to SPEC_READY for the local numerical transformation. The unindexed predicate, the siblings, and the `sakuhinka` tag carry no additional credit. The source of the original incoming count and downstream uses of the frame record remain outside the replay.

## Separate format observation

E1800 established the aligned u64 argument and stopped at the reporter. The original report path allocates a local 0x200-byte record with a 0x14-byte header. A separate private replay starts at `0x639d3dec` after header creation, with 0x1ec capacity for the text. It follows the original call to `0x63abea24` and stops on return at `0x639d3dfa`. Header creation and any delivery never execute.

All 11 fixtures with the stock `%llu` format emit the 37 ASCII bytes `[INPUT     ][sakuhinka]num_of_frames=` followed by NUL, with the rest of the destination untouched. The formatter reads neither the aligned count words nor the padding word. Eleven prepared `%u` controls through the same window consume one word and produce the expected unsigned decimal digits. This establishes the observed result for this local format and route. It supplies no end-to-end display or producer proof, so the one-format `sakuhinka` tag stays DECOMPILED.

## Reproduction

Use Python assertions, Unicorn 2.1.4 and the Capstone 5.0.7 binding (5.0.9 distribution). Save both Python fences together and run from the repository root. The numerical probe uses the SHA-pinned E1858 replay fence. Membership uses the corrected 58,144-entry index. Both independently extracted ILCE-6400 v2.00 stock images contain 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f ac37ca11
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f ac37ca11
```

The matching receipts have SHA-256 `9066122e1615ed1e2b9db0c809a85a4efac2ccc5305de7d05846827322c78486`.

### verify.py

```python
"""Verify stock frame count scaling and the separate sakuhinka formatting window."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START,FORMAT,STOP=0x639d3dec,0x63abea24,0x639d3dfa
LITERAL=0x63eb1ac1
STACK=0x13000000
SP=STACK+0x1e00
DEST=STACK+0x800
LOCALE,INIT=0x643aa2c0,0x6455e6d4
CODE=(0x639d3000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,
      0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,LITERAL & ~4095,LOCALE & ~4095,INIT & ~4095)
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))


def probe(raw,count,control=False):
    assert __debug__ and sha256(raw).hexdigest()==SHA
    actual=b"[INPUT     ][sakuhinka]num_of_frames=%llu\0"
    assert raw[LITERAL-BASE:LITERAL-BASE+len(actual)]==actual
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in CODE+DATA:
        permission=u.UC_PROT_READ
        if page in CODE:
            permission|=u.UC_PROT_EXEC
        if page in (LOCALE&~4095,INIT&~4095):
            permission|=u.UC_PROT_WRITE
        vm.mem_map(page,4096,permission)
        vm.mem_write(page,raw[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*8192)
    pointer=LITERAL
    if control:
        pointer=SP+0x80
        vm.mem_write(pointer,b"%u\0")
    vm.mem_write(SP+0x20,pack("<II",pointer,SP+0x44))
    vm.mem_write(SP+0x44,(pack("<I",count&0xffffffff) if control else pack("<IQ",0x3ced1597,count)))
    vm.reg_write(R[4],DEST)
    vm.reg_write(R[5],0x14)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    calls=[]
    operands=[]

    def run(cpu,pc,size,_):
        if pc==STOP:
            cpu.emu_stop()
        if pc==FORMAT:
            assert [cpu.reg_read(r) for r in R[:4]]==[DEST,0x1ec,pointer,SP+0x44]
            calls.append(pc)
        if pc&~4095==START&~4095:
            assert START<=pc<=STOP,hex(pc)

    def write(cpu,kind,a,n,value,_):
        assert any(lo<=a<a+n<=hi for lo,hi in (
            (DEST,DEST+0x1ec),(SP-4096,SP),(LOCALE,LOCALE+54),(INIT,INIT+8))),hex(a)

    def read(cpu,kind,address,width,value,_):
        operands.append((address-(SP+0x44),width))

    vm.hook_add(u.UC_HOOK_MEM_READ,read,begin=SP+0x44,end=SP+0x4f)
    vm.hook_add(u.UC_HOOK_CODE,run)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    vm.emu_start(START|1,0,count=40000)
    expected=str(count&0xffffffff).encode() if control else actual[:-5]
    assert calls==[FORMAT] and vm.reg_read(arm.UC_ARM_REG_PC)==STOP
    assert vm.reg_read(R[0])==len(expected)
    assert vm.mem_read(DEST-8,0x1fc)==b"\xa5"*8+(expected+b"\0").ljust(0x1f4,b"\xa5")
    assert operands==([(0,4)] if control else []), operands
    return expected.decode()


SCALE,PREDICATE=0x63c3d57a,0x63c3d494
WINDOWS=((0x63678e90,0x63678e9c),(0x63678e18,0x63678e24))
MASK=(1<<64)-1


def reducer():
    path=Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    source,=re.findall(r"^### replay.py\n\n```python\n(.*?)^```",path.read_text(),re.M|re.S)
    assert sha256(source.encode()).hexdigest()=="0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    h={"__name__":"e1858_replay"}
    exec(compile(source,str(path),"exec"),h)
    code=((PREDICATE,0x63c3d4a2),(SCALE,0x63c3d5b6))
    obj=h["A"]+8
    scratch=((obj+0x30,obj+0x58),)
    digest=sha256()
    stats=Counter()

    def trial(route,mode,count,old):
        doubled=count*(2 if mode==0 else 1)
        result=doubled&MASK
        initial=bytearray(b"\xa5"*0x28)
        pack_into("<Q",initial,0x18,old)
        expected=initial.copy()
        pack_into("<Q",expected,8,result)
        update=old!=MASK and result<old
        if update:
            pack_into("<Q",expected,0x18,result)
        regs={i:0xa7532100+i for i in range(4,12)}
        lo,hi=count&0xffffffff,count>>32
        if route==0:
            regs.update({0:obj,1:0xa5620987,2:lo,3:hi})
            entry,stop=SCALE,h["RET"]
            path=code
        else:
            entry,stop=WINDOWS[route-1]
            regs.update({4:lo,5:hi,6:obj-8,1:0xa5620987})
            path=(*code,(entry,stop))
        ret,writes,calls,_,actual,saved=h["replay"](
            entry,regs,path,scratch=scratch,readonly=((obj+0x435,obj+0x436),),
            staged=((obj+0x30,initial),(obj+0x435,bytes([mode]))),
            stop=stop,limit=120,stack_bytes=64,calls=(SCALE,PREDICATE))
        assert calls==[(SCALE,(obj,regs[1],lo,hi)),(PREDICATE,(obj,regs[1],lo,hi))]
        assert ret==(old&0xffffffff)
        assert actual==[expected] and saved[4:12]==tuple(regs[i] for i in range(4,12))
        expected_writes=[(obj+0x38,4,result&0xffffffff),(obj+0x3c,4,result>>32)]
        if update:
            expected_writes.extend(((obj+0x48,4,result&0xffffffff),(obj+0x4c,4,result>>32)))
        assert writes==expected_writes,writes
        digest.update(repr((route,mode,count,old,writes)).encode())
        stats[("direct_returns","report_sibling_windows","alternate_sibling_windows")[route]]+=1
        stats["updates"]+=update
        stats["sentinels"]+=old==MASK
        stats["equal"]+=old==result
        stats["wrapped"]+=doubled>MASK

    counts=(0,1,10,(1<<31)-1,1<<31,(1<<32)-1,1<<32,0x1234567887654321,
            (1<<63)-1,1<<63,1<<63|1,MASK)
    for route,mode,count in product(range(3),(0,1,2,255),counts):
        result=(count*(2 if mode==0 else 1))&MASK
        old_values={0,MASK,min(result+1,MASK),max(0,result-1),result}
        for old in sorted(old_values):
            trial(route,mode,count,old)
    for mode in range(256):
        trial(0,mode,0x7fffffff,0x100000000)
    return dict(counts=dict(stats),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    data=Path(sys.argv[1]).read_bytes()
    cases=(0,1,9,10,2**32-1,2**32,2**32+1,2**63-1,2**63,2**64-1,0x89abcdef01234567)
    native=[probe(data,n) for n in cases]
    controls=[probe(data,n,True) for n in cases]
    print(json.dumps({"image":SHA,"scale":reducer(),"format_cases":len(cases),
                      "control_cases":len(controls),"stock_text":native[0]},sort_keys=True))
```

### membership.py

```python
"""Check the exact frame-count function, both siblings and previous grades."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from tools.research import avcam_shards
from verify import BASE, LITERAL, PREDICATE, SCALE, SHA, WINDOWS

REFS=("edd7be1f","ac37ca11")
EDGES=((0x63678e20,0x63678dd8),(0x63678e98,0x63678e50))


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    assert all(op(start)==("add.w","r0, r6, #8") for start,_ in WINDOWS)
    assert all(op(site)==("bl",f"#{SCALE:#x}") for site,_ in EDGES)
    assert op(0x63c3d582)==("bl",f"#{PREDICATE:#x}")
    assert op(0x636a026e)==("ldrd","r2, r3, [r5]")
    assert op(0x636a0272)==("bl","#0x63678e50")
    assert op(0x636a027e)==("bl","#0x63678dd8")
    assert op(0x63678e8c)==("bl","#0x63d5ad58")
    assert op(0x639d3df6)==("bl","#0x63abea24")
    fmt=b"[INPUT     ][sakuhinka]num_of_frames=%llu\0"
    assert raw[LITERAL-BASE:LITERAL-BASE+len(fmt)]==fmt
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(SCALE,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(SCALE,)).fetchall()==[
            (68,"code","prologue")]
        assert db.execute("select size from function where va=?",(PREDICATE,)).fetchall()==[]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (SCALE,)).fetchall()==[(pc,owner,"bl") for pc,owner in EDGES]
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for kind in ("leaf-functions","setting-functions"):
            rows=git("show",f"{commit}:docs/avcam-map/{kind}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0)!=SCALE for line in rows)
        found=subprocess.run(["git","grep","-il",f"{SCALE:x}",commit,"--","docs/evidence",
                              "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert found.returncode==1 and not found.stdout and not found.stderr
        domain=json.loads(git("show",f"{commit}:docs/avcam-map/shards/S9R_residue.json"))
        row,=[row for row in domain["items"]["tags"] if row["tag"]=="sakuhinka"]
        assert row["state"]=="DECOMPILED" and row["strings"]==1 and "E1800" in row["notes"]
        audited.append(commit)
    return dict(image=SHA,indexed_size=68,domain="9R",refs=audited,tag="DECOMPILED")


if __name__=="__main__":
    print(json.dumps(check(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
