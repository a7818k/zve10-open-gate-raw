# E2308 — Raw-capture exposure reference and quotient

The packaged ILCE-6400 v2.00 ORIL image contains an exact 92-byte indexed
S9R entry at `0x63b7e8ec`. The original caller at `0x63b8209c` is in
the function at `0x63b81f98`, which references the stock
`EC_CaptureRaw_DSLRGP.cpp` string through the PC-relative add at
`0x63b8215c`. The caller loads the code with LDRH, points the fifth
argument at its record’s `+0x78` word and passes a stack-local output
pointer in r3. Three other direct BLs target the same entry.

The numerical ABI takes a private record in r0, a positive scale/divisor
in r1, a zero-extended exposure-code halfword in r2, a destination word in
r3 and a separate reference destination pointer at entry SP. The proved
contract admits codes through 8192, selector byte 0 or 1, and aligned
disjoint readable input, output words and stack. Halfword inputs at
record `+0x10` and `+0x18` are unsigned. The two assigned words use
ordinary 32-bit arithmetic.

- When the code is at most 5607, the helper publishes zero to the reference
  destination and returns zero. The r3 destination is untouched.
- Above 5607, define U32(x) as x modulo 2³². The preparation call computes
  `term = U32((u16[+0x18] - u16[+0x10]) * divisor)` and publishes
  `reference = U32(u32[+0] - term - u32[+8])`. The native equality
  shortcut when the first word equals the term yields the same expression.
- The original gain call supplies reference code 4096 and scale 256000000
  for either admitted selector byte. The E1893 algorithm computes, for
  `t = 4096 - code`, the product of that scale and
  `65536 + u16[0x64590384 + 4*(t mod 256)]`, then logically shifts it
  right by `16 - floor(t/256)`.
- The helper divides the unsigned maximum of `term` and
  `U32(gain - reference)` by the positive divisor, rounds down,
  publishes the quotient to the r3 destination and returns it in r0.

The original helper and arithmetic callees execute through the parent’s
native return. Fixtures exercise the threshold on both sides and exactly
at 5607, both halfword orderings and equality, gain/reference equality,
modular subtraction, the unsigned maximum, several positive divisors
and both selector bytes. The harness checks exact output stores and
complete output-page canaries, input preservation, stack canaries,
restored SP, callee-saved registers and arithmetic call operands. The
selector byte is supplied by the fixture at its original address. The
producer of that byte, larger code ranges and physical exposure behavior
remain outside this numerical contract.

The corrected 58,144-function index and frozen Git refs `34fad715` and
`d63d1cb3` establish exact ownership and prior-credit provenance. On
both refs the only mention of this entry is the E1966 leaf ledger’s
incoming-bl witness at `0x63b7e90a` for `0x63db9728`. That row credits
the preparation **child**. The gain child is already credited by E1893,
and the threshold child at `0x63db971a` is unindexed. This evidence adds
one S9R `UNMAPPED → SPEC_READY` row for the complete local quotient
contract in the admitted domain. Other incoming gain functions remain
outside the new count.

## Reproduction

The image must be 16,674,456 bytes and match SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Copy the two Python blocks into the indicated files in one directory.
From the repository root, use Python without optimization, Unicorn
2.1.4 and Capstone 5.0.7. The supplied xref index is opened read-only.

```sh
python "$PACKET/verify.py" "$ORIL_A" > /tmp/e2308-a.json
python "$PACKET/verify.py" "$ORIL_B" > /tmp/e2308-b.json
cmp /tmp/e2308-a.json /tmp/e2308-b.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_A" "$AVCAM_INDEX" 34fad715
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_B" "$AVCAM_INDEX" 34fad715
```

Each extraction gives 1,536 native parent returns, 576 at or below the
cutoff and 960 above. The active cases include 388 maxima selected from
the prepared term strictly over the gain difference, 240 gain/reference
equalities, 80 baseline/term equalities and 230 gain subtractions that
wrap. The byte-identical JSON receipts hash to
`3a76d9c71067909729c739fc77509bdeb14b680d56c2b2ed083a844f87c6f6a9`.

### verify.py

```python
"""Replay the original capture exposure quotient over private numeric records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY=0x63b7e8ec
TEST,PREP,GAIN,DIV=0x63db971a,0x63db9728,0x63b4cfe8,0x635d9b28
MODE,SLOT,TABLE_SLOT,TABLE=0x6441ca68,0x645a4798,0x645a3144,0x64590384
CODE=((ENTRY,0x63b7e942),(TEST,0x63db9748),(GAIN,0x63b4d02a),
      (DIV,0x635d9d7a),(0x63940224,0x6394024a),(0x63ac30a8,0x63ac30c0))
RET,STACK,REC,OUT=(0x10000000+4096*i for i in range(4))
SP=STACK+2048
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=(1<<32)-1

def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert read(image,SLOT,4)==MODE and read(image,TABLE_SLOT,4)==TABLE
    assert read(image,0x63b7e944,4)==256000000
    return image

def read(image,va,n):
    return int.from_bytes(image[va-BASE:va-BASE+n],"little")

def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    executable={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in sorted(executable|{SLOT&~4095,TABLE&~4095,TABLE_SLOT&~4095}):
        vm.mem_map(p,4096,5 if p in executable else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for page,perm in ((STACK,3),(OUT,3),(REC,1),(MODE&~4095,1)):
        vm.mem_map(page,4096,perm)
    calls,writes=[],[]
    def instruction(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc in (TEST,PREP,GAIN,DIV):
            calls.append((pc,*[cpu.reg_read(r) for r in REG[:4]]))
    def access(cpu,kind,addr,n,value,_):
        if SP-128<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert n==4 and addr in (OUT+16,OUT+32)
            writes.append((addr,value&MASK))
            return
        assert any(lo<=addr<addr+n<=hi for lo,hi in (
            (SP,SP+4),(REC,REC+64),(OUT+32,OUT+36),(MODE+1,MODE+2),
            (SLOT,SLOT+4),(TABLE_SLOT,TABLE_SLOT+4),(TABLE,TABLE+1024),
            (0x63b7e944,0x63b7e948),(0x63b4d02c,0x63b4d038),
            (0x6394027c,0x63940284))), (hex(addr),n)
    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    counts=dict(below=0,above=0,clamped=0,wrapped=0,equal_delta=0,equal_product=0)
    digest=sha256()
    for mode,code,stride,pair,baseline,correction in product(
            (0,1),(4096,5606,5607,5608,5609,5701,6119,8192),
            (1,7,128,1024),((20,20),(20,49),(49,20)),
            (0,800,1000000,None),(0,51)):
        left,right=pair
        difference=(right-left)*stride&MASK
        t=4096-code
        gain=(256000000*(65536+read(image,TABLE+4*(t%256),2)))>>(16-t//256)
        matched=baseline is None
        if matched:
            baseline=(gain+difference+correction)&MASK
        raw=bytearray([0xa7])*64
        pack_into("<I",raw,0,baseline); pack_into("<I",raw,8,correction)
        pack_into("<H",raw,0x10,left); pack_into("<H",raw,0x18,right)
        vm.mem_write(REC,bytes(raw))
        vm.mem_write(MODE+1,bytes([mode]))
        vm.mem_write(STACK,b"\x47"*4096)
        vm.mem_write(SP,pack("<I",OUT+32))
        out=bytearray([0x54])*4096
        vm.mem_write(OUT,bytes(out))
        regs=[REC,stride,code,OUT+16]+[0x21400000+i for i in range(4,13)]
        for r,value in zip(REG,regs,strict=True): vm.reg_write(r,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear(); writes.clear()
        vm.emu_start(ENTRY|1,RET,count=250)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REG[4:12]]==regs[4:12]
        if code<=5607:
            counts["below"]+=1
            expected=[(OUT+32,0)]
            assert [pc for pc,*_ in calls]==[TEST]
            answer=0
        else:
            counts["above"]+=1
            reference=(baseline-difference-correction)&MASK
            counts["equal_product"]+=baseline==difference
            counts["equal_delta"]+=gain==reference
            assert not matched or gain==reference
            delta=(gain-reference)&MASK
            numerator=max(delta,difference)
            counts["clamped"]+=numerator!=delta
            counts["wrapped"]+=gain<reference
            answer=numerator//stride
            expected=[(OUT+32,reference),(OUT+16,answer)]
            assert [pc for pc,*_ in calls]==[TEST,PREP,GAIN,DIV]
            assert calls[1][1:]==(REC,stride,SP-28,OUT+32)
            assert calls[2][1:4]==(code,4096,256000000)
            assert calls[3][1:3]==(numerator,stride)
        assert calls[0][1]==code and vm.reg_read(REG[0])==answer
        assert writes==expected
        for addr,value in expected: pack_into("<I",out,addr-OUT,value)
        assert vm.mem_read(OUT,4096)==out and vm.mem_read(REC,64)==raw
        assert vm.mem_read(STACK,2048-128)==b"\x47"*(2048-128)
        assert vm.mem_read(SP,2048)==pack("<I",OUT+32)+b"\x47"*2044
        digest.update(repr((mode,code,stride,pair,baseline,correction,calls,writes)).encode())
    assert all(counts.values())
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify corrected ownership, original capture linkage and prior credit."""
import json
from pathlib import Path
from struct import unpack_from
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, TEST, PREP, GAIN, DIV, SHA, stock

REFS=("34fad715","d63d1cb3")
INCOMING=((0x63b7e9f8,0x63b7e948),(0x63b8209c,0x63b81f98),
          (0x63b84b00,0x63b848e8),(0x63b84c38,0x63b848e8))
OUTGOING=((0x63b7e8fc,TEST),(0x63b7e90a,PREP),(0x63b7e916,GAIN),(0x63b7e932,DIV))

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    for pc,callee in (*OUTGOING,*((pc,ENTRY) for pc,_ in INCOMING)):
        assert op(pc)==("bl",f"#{callee:#x}")
    assert op(0x63b8215c)==("add","r1, pc")
    pool=unpack_from("<I",image,0x63b82620-BASE)[0]
    assert (pool+0x63b82160)&0xffffffff==0x63f79c03
    assert image[0x63f79c03-BASE:].split(b"\0",1)[0]==b"EC_CaptureRaw_DSLRGP.cpp"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert dict(db.execute("select key,value from meta"))["image_sha256"]==SHA
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone()==(92,"code","prologue")
        assert db.execute("select site_va,caller_va from call_edge where callee_va=? and kind='bl' order by site_va",(ENTRY,)).fetchall()==list(INCOMING)
        assert db.execute("select site_va,callee_va from call_edge where caller_va=? and kind='bl' order by site_va",(ENTRY,)).fetchall()==list(OUTGOING)
        assert db.execute("select count(*) from string_ref join string on va=string_va where function_va=? and text=?",
                          (0x63b81f98,"EC_CaptureRaw_DSLRGP.cpp")).fetchone()==(1,)
        assert db.execute("select count(*) from function where va=?",(TEST,)).fetchone()==(0,)
        signals=avcam_shards._signals(db)
        assert len(signals["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(signals),signals).get(ENTRY,"9R")=="9R"
    commits=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for ledger in ("leaf-functions","setting-functions"):
            rows=[json.loads(s) for s in git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl").splitlines()]
            assert all(int(str(row["va"]),0)!=ENTRY for row in rows)
            if ledger=="leaf-functions":
                assert any(int(str(row["va"]),0)==PREP for row in rows)
        match=subprocess.run(("git","grep","-in",f"{ENTRY:x}",commit,"--",
                              "docs/evidence","docs/avcam-map","docs/map/sources"),capture_output=True)
        assert match.returncode==0 and not match.stderr
        line,=match.stdout.decode().splitlines()
        _,path,_,record=line.split(":",3)
        assert path=="docs/avcam-map/leaf-functions.jsonl"
        row=json.loads(record)
        assert int(row["va"],0)==PREP and row["roles"]["leaf"]==["E1966"]
        assert int(row["entry_witness"]["caller"],0)==ENTRY
        assert int(row["entry_witness"]["site"],0)==0x63b7e90a
        commits.append(commit)
    return dict(image=SHA,entry=hex(ENTRY),indexed_bytes=92,incoming=4,outgoing=4,refs=commits)

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
