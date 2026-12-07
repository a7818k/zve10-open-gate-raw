# E2280 — Complete packed color endpoint pairs

E2185 gave `0x63d94f8e` DECOMPILED credit for the positive, ordered and signed-safe intervals. E2200 independently closed the scalar child `0x63aece90`. This replay closes the remaining local numerical domains in the original packed caller. Its exact 40-byte row is in S9R, with an incoming BL at `0x63aecffc` in `0x63aecfc4`. The two scalar call sites are `0x63d94f9a` and `0x63d94fa6`.

The original splits r0 into two unsigned 16-bit coordinates. It loads the record pointer from link +4 once per lane. The low-coordinate lane uses the interval at record +0x88 and the high-coordinate lane uses +0x90. Each interval stores four unsigned halfwords in the order y0, y1, x0, x1. The caller packs the two original scalar outputs in their input lane order. Each scalar runs unchanged. Equal endpoints yield 65,535 without a rounding-byte read or division. Otherwise it uses the signed low word of the coordinate displacement times the endpoint difference. The bias and anchor addition are also signed word arithmetic. With the rounding bit clear it adds half the signed span, truncated toward zero, to the numerator. With the bit set it subtracts that half when the signed numerator and span lack the same nonzero sign. After truncating division and adding y0, the result saturates to 1 through 65,535. The arithmetic oracle excludes the signed overflow pair INT32_MIN/−1.

Each stock extraction passes 392 native packed-pair returns. Among these are 96 pairs with exactly one equal-span lane. The 784 scalar calls cover 112 equal spans, 224 reversed spans, 168 extrapolated coordinates, 168 widened products that wrap to a word, and 56 bias wraps. The fixtures cross the lane cases and both rounding routes. A code-hook run with no memory callbacks reproduces the same outputs and actual child operands. The separate memory-checked run verifies the two link reads, both interval layouts, conditional rounding-slot reads, stable private records, restored SP and preserved registers. The rounding bit is staged in a private record selected through the original slot. The study establishes the local operator on private numerical data. It leaves stock production of interval operands and downstream image application unresolved.

Only the packed pair advances to SPEC_READY. The existing E2185 origin and its exact grade are checked, along with the E2180 and E2200 supporting mentions. No other grades are proposed. Local peer snapshots through #636 were checked for an overlapping claim.

## Reproduction

Use Python assertions, Capstone, Unicorn and the corrected 58,144-row index. Save both scripts under PACKET. Both stock ILCE-6400 v2.00 ORIL extractions contain 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching receipt SHA-256 is `64a19b531c81ece4e2f47a98b9ad1d910ea2dd24d779ae2c727164da569899b2`.

### verify.py

```python
"""Replay the stock packed color endpoint pair."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SCALAR, ENTRY = 0x63aece90, 0x63d94f8e
BIT, ROUND, DIV32 = 0x63d8dcce, 0x63d91508, 0x635d9da0
SLOT = 0x645a3cb4
STACK, ROW, FLAGS, RET = range(0x14300000,0x14700000,0x100000)
SP = STACK + 0x800
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK = (1<<32)-1
CODE = ((SCALAR,0x63aeceec),(ENTRY,ENTRY+40),(BIT,BIT+8),(ROUND,ROUND+48),
        (0x635d9b28,0x635da022))


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def signed(value):
    return (value + (1<<31)) % (1<<32) - (1<<31)


def trunc(n,d):
    return (abs(n)//abs(d))*(-1 if (n<0)!=(d<0) else 1)


def endpoint(x,row,flag):
    y0,y1,x0,x1=row
    span=x1-x0
    if span==0:
        return 65535,[],(False,False)
    raw=(x-x0)*(y1-y0)
    n=signed(raw)
    half=trunc(span,2)
    bias = half if (not flag or (n!=0 and (n>0)==(span>0))) else -half
    adjusted=signed(n+bias)
    assert (adjusted,span)!=(-(1<<31),-1)
    q=trunc(adjusted,span)
    value=signed(y0+q)
    edges=[(BIT,(flag<<2,2))]
    if flag:
        edges.append((ROUND,(n&MASK,span&MASK)))
    edges.append((DIV32,(adjusted&MASK,span&MASK)))
    return min(65535,max(1,value)),edges,(raw!=n,n+bias!=adjusted)


def replay(image, audit):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    for page in code_pages | {SLOT & ~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code_pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,permissions in ((STACK,3),(ROW,1),(FLAGS,1)):
        vm.mem_map(page,4096,permissions)
    vm.mem_write(SLOT,pack("<I",FLAGS))
    calls,reads=[],[]
    points={SCALAR:2,BIT:2,ROUND:2,DIV32:2}
    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in points:
            calls.append((pc,tuple(cpu.reg_read(r) for r in R[:points[pc]])))
    def memory(_,kind,addr,size,value,data):
        if SP-160<=addr<addr+size<=SP:
            return
        assert kind==u.UC_MEM_READ,hex(addr)
        reads.append((addr,size))
    vm.hook_add(u.UC_HOOK_CODE,code)
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    regs=tuple(0x4fa00000+i for i in range(13))
    pattern=bytes((i*19+5)&255 for i in range(4096))
    digest=sha256()
    counts=dict(pairs=0,equal=0,reversed=0,extrapolated=0,product_wrap=0,bias_wrap=0,mixed_equal=0)

    def call(args,want,want_edges,want_reads):
        calls.clear()
        reads.clear()
        vm.mem_write(STACK,b"\x7d"*4096)
        for reg,val in zip(R,regs,strict=True):
            vm.reg_write(reg,val)
        vm.reg_write(R[0],args[0])
        vm.reg_write(R[1],args[1])
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.emu_start(ENTRY|1,RET,count=900)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==want and calls==want_edges,(args,want,vm.reg_read(R[0]),calls,want_edges)
        assert tuple(vm.reg_read(reg) for reg in R[4:12])==regs[4:12]
        if audit:
            assert reads==want_reads,(args,reads,want_reads)
        assert bytes(vm.mem_read(STACK,0x760))==b"\x7d"*0x760
        assert bytes(vm.mem_read(SP,0x800))==b"\x7d"*0x800

    vectors = (
        (0, (0,65535,0,65535)), (65535,(65535,0,0,65535)),
        (65535,(0,65535,0,65535)), (0,(0,65535,65535,0)),
        (32767,(19,480,9,9)), (233,(19,480,233,233)),
        (65535,(17,900,20,40)), (0,(900,17,40,20)),
        (32767,(0,65534,0,32769)), (32769,(65534,0,32769,0)),
        (17,(20,21,16,18)), (17,(21,20,16,18)),
        (32769,(0,65534,0,32769)), (32767,(65535,0,65535,0)),
    )
    for first, second, flag in product(vectors, vectors, range(2)):
        row_bytes = bytearray(pattern)
        row_bytes[0x204:0x208] = pack("<I", ROW)
        row_bytes[0x88:0x98] = pack("<8H", *first[1], *second[1])
        vm.mem_write(ROW, bytes(row_bytes))
        vm.mem_write(FLAGS, pattern[:3]+bytes((flag<<2,))+pattern[4:])
        operands = 0
        out = 0
        edges = []
        wanted = []
        equal = []
        for lane,(x,row) in enumerate((first,second)):
            p = ROW+0x88+8*lane
            wanted.append((ROW+0x204,4))
            value, child_edges, wrap = endpoint(x,row,flag)
            edges.extend([(SCALAR,(x,p)), *child_edges])
            wanted.extend(((p+4,2),(p+6,2),(0x63aeceec,4),(p+2,2),(p,2)))
            x0,x1 = row[2:]
            if x0!=x1:
                wanted.extend(((0x63aecef0,4),(SLOT,4),(FLAGS+3,1)))
            equal.append(x0==x1)
            counts["reversed"] += x0>x1
            counts["extrapolated"] += not min(x0,x1)<=x<=max(x0,x1)
            counts["product_wrap"] += wrap[0]
            counts["bias_wrap"] += wrap[1]
            out |= value << (16*lane)
            operands |= x << (16*lane)
        counts["pairs"] += 1
        counts["equal"] += sum(equal)
        counts["mixed_equal"] += equal[0] != equal[1]
        call((operands,ROW+0x200),out,edges,wanted)
        assert vm.mem_read(ROW,4096)==row_bytes
        digest.update(repr((first,second,flag,out,edges)).encode())
    assert all(counts.values()),counts
    return dict(image_sha256=SHA,cases=counts,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    assert __debug__
    image=stock(sys.argv[1])
    audited=replay(image,True)
    assert replay(image,False)==audited
    print(json.dumps(audited,indent=2,sort_keys=True))
```

### membership.py

```python
"""Verify packed color pair ownership, original call edges and grade history."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SCALAR, SHA, SLOT, stock

ORIGIN = "4de8a8f9da3cb765ae3bbdbf63ed24659d8b2c52"
PRIOR = {"2180-avcam-signed-color-endpoints-and-hybrid-reciprocal-gains.md",
         "2185-avcam-color-reference-normalization-and-packed-coefficient-selection.md",
         "2200-avcam-signed-color-span-and-reference-rounding.md"}
GRADE = "docs/evidence/2185-avcam-color-reference-normalization-and-packed-coefficient-selection.md"
SHARD = "docs/avcam-map/shards/S9R_residue.json"


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(image,index,refs):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site,target in ((0x63aecffc,ENTRY),(0x63d94f9a,SCALAR),(0x63d94fa6,SCALAR)):
        insn, = decoder.disasm(image[site-BASE:site-BASE+4],site,1)
        assert (insn.mnemonic,insn.op_str) == ("bl",f"#{target:#x}")
    pool_a,pool_b = unpack_from("<II", image, 0x63aeceec-BASE)
    assert (pool_a+0x63aecea0+pool_b)&0xffffffff == SLOT
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        assert domains.get(ENTRY,"9R") == "9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall() == [
            (40,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall() == [
            (0x63aecffc,0x63aecfc4,"bl")]
        assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",
                          (ENTRY,)).fetchall() == [(0x63d94f9a,SCALAR,"bl"),(0x63d94fa6,SCALAR,"bl")]
    evidence = git("show", f"{ORIGIN}:{GRADE}")
    assert any(line.startswith("| `0x63d94f8e` | 40 |") and "UNMAPPED → DECOMPILED" in line
               for line in evidence.splitlines())
    old, new = (json.loads(git("show",f"{r}:{SHARD}"))["functions"] for r in (ORIGIN+"^",ORIGIN))
    assert tuple(new[k]-old[k] for k in ("unmapped","located","decompiled","spec_ready")) == (-5,0,4,1)
    for ref in refs:
        assert git("show", f"{ref}:{GRADE}") == evidence
        for ledger in ("leaf-functions","setting-functions"):
            rows = git("show", f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]),0) != ENTRY for row in rows)
        hits = git("grep","-ilE",rf"(^|[^0-9a-f])(0x)?{ENTRY:x}([^0-9a-f]|$)",ref,"--",
                   "docs/evidence","docs/avcam-map/shards","docs/map/sources").splitlines()
        assert {Path(line).name for line in hits} == PRIOR, hits
    print(json.dumps(dict(image=SHA, exact_entry=hex(ENTRY), bytes=40, prior_origin=ORIGIN, refs=refs),sort_keys=True))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("b0716cbf","469bb949"))
```
