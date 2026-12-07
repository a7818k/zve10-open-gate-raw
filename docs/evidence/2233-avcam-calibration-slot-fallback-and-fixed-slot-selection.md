# E2233 — Calibration slot fallback and fixed-slot selection

E2230 recorded values from these three original selectors in the calibration owner `0x63dc5a88` as part of the call chain to E2227. It graded the owner and three other selectors. Here each of the remaining three selectors is tested independently through its original returns. The common owner's BLs establish provenance, alongside a second exact original caller at `0x6395a5c4`. This replay enters the three verified starts directly.

| Exact S9R entry | Indexed bytes | Original BLs in `0x63dc5a88` | Private context slots |
| --- | ---: | --- | --- |
| `0x63d41828` | 48 | `0x63dc5ac6`, `0x63dc5afe` | +0x1ec and +0x210, each plus 12×index |
| `0x63d41858` | 50 | `0x63dc5b08` | +0x6cc and +0x6f0, each plus 12×index |
| `0x63d418a8` | 36 | `0x63dc5b10` | +0x7bc, independent of r1 |

The unchanged getter at `0x63cbe090` reads the 32-bit word at slot +4. The paired selectors return the primary slot address if its word is nonzero. Only when that word is zero do they read the fallback slot word and return its slot address if present. Both missing yields zero. The fixed selector reads just one word and returns the slot address or zero. The returned slot addresses are distinct from the values loaded from them, which are used only as presence checks in this study. The fixed routine ends at the return at `0x63d418be`. Its original 24 bytes exclude the three subsequent branch thunks at `0x63d418c0`, `0x63d418c4`, and `0x63d418c8` that lie in the 36-byte indexed span.

The paired calls exercise initialized, aligned contexts with indices 0, 1 and 2, all four presence combinations, and nonzero values that distinguish word tests from byte, halfword or signed comparisons. The fixed call varies the incoming r1, which the original routine ignores, including values outside the bank index range. Independent address formulas predict exact reads, returned slot addresses, short circuit, stack saves and register restoration. The verifier checks the entire context page unchanged and the entire stack page against its expected private save area and surrounding canaries. Each stock extraction yields 528 complete native returns, of which 54 select fallback and 78 return zero. The live producers and consumers of slot words and the physical use of these records are outside scope.

All three entries were UNMAPPED and qualify for SPEC_READY. E2230 lists them as dependencies and E2224 uses `0x63d418a8` as an exclusive code bound. No tag or other function grade changes.

## Reproduction

Use Python with assertions enabled, Capstone and Unicorn from the repository root. Both independent ILCE-6400 v2.00 stock ORIL images are 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts together under `PACKET`. Use the corrected 58,144-entry first-party SQLite index as `AVCAM_INDEX`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Membership defaults to `add90a8b`. Both images also pass with the explicit refs `add90a8b 0ff369b1` after the index path. The matching receipt SHA-256 is `906d23deafe66a6176509f84f6fbe0e840a5f668d389b7aa12bc6618310785d2`.

### verify.py

```python
"""Replay three original photo calibration slot selectors in isolation."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, GETTER = 0x635c6000, 0x63cbe090
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRIES, INDEX_SIZES, CODE_SIZES = (0x63d41828,0x63d41858,0x63d418a8),(48,50,36),(48,50,24)
CTXPAGE, STACK, RET = 0x1a000000,0x1a100000,0x1a200000
SP = STACK+0x800
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = tuple((a,a+n) for a,n in zip(ENTRIES,CODE_SIZES,strict=True))+((GETTER,GETTER+4),)


def stock(path):
    image = Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({lo&~4095 for lo,_ in CODE}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for lo,hi in CODE:
        vm.mem_write(lo,image[lo-BASE:hi-BASE])
    vm.mem_map(CTXPAGE,4096,u.UC_PROT_READ)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    reads, writes, getters = [], [], []

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==GETTER:
            getters.append(cpu.reg_read(R[0]))

    def memory(cpu,kind,a,n,value,_):
        assert n==4 and a%4==0
        if kind==u.UC_MEM_WRITE:
            assert SP-16<=a<SP
            writes.append((a,value&0xffffffff))
        elif not SP-16<=a<SP:
            reads.append(a)

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    seed = [0xc2594700+i for i in range(13)]
    sentinel = bytes((29+37*i)%256 for i in range(4096))
    counts = Counter()
    digest = sha256()
    for which, shift, primary, fallback in product(
            range(3),(0,0x84,0x400),(0,1,0x100,0x80000000),(0,4,0x10000,0xffffffff)):
        indices = (0,1,2,0xffffffff,0x80000000) if which==2 else (0,1,2)
        for index in indices:
            ctx = CTXPAGE+shift
            raw = bytearray(sentinel)
            offsets = ((0x1ec,0x210),(0x6cc,0x6f0),(0x7bc,))[which]
            slots = [ctx+off+(index*12 if which<2 else 0) for off in offsets]
            values = (primary,fallback)[:len(slots)]
            for slot,value in zip(slots,values,strict=True):
                pack_into("<I",raw,slot-CTXPAGE+4,value)
            winner = next((i for i,value in enumerate(values) if value),None)
            visited = slots if winner is None else slots[:winner+1]
            expected = 0 if winner is None else slots[winner]
            vm.mem_write(CTXPAGE,bytes(raw))
            vm.mem_write(STACK,sentinel)
            for reg,value in zip(R,(ctx,index,*seed[2:]),strict=True):
                vm.reg_write(reg,value)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
            for log in (reads,writes,getters):
                log.clear()
            vm.emu_start(ENTRIES[which]|1,RET,count=64)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert vm.reg_read(R[0])==expected
            assert [vm.reg_read(r) for r in R[4:12]]==seed[4:12]
            assert getters==visited and reads==[slot+4 for slot in visited]
            saved=(*seed[4:7],RET|1) if which<2 else (seed[4],RET|1)
            stack=bytearray(sentinel)
            pack_into("<"+"I"*len(saved),stack,0x800-4*len(saved),*saved)
            assert writes==[(SP-4*len(saved)+4*j,v) for j,v in enumerate(saved)]
            assert vm.mem_read(STACK,4096)==stack and vm.mem_read(CTXPAGE,4096)==raw
            counts[f"{ENTRIES[which]:#x}"]+=1
            counts[("primary" if winner==0 else "fallback" if winner==1 else "absent")]+=1
            digest.update(repr((which,shift,index,primary,fallback,reads,expected)).encode())
    print(json.dumps(dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest()),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify the exact S9R slot selectors, original calls and prior mentions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRIES, GETTER, INDEX_SIZES, SHA, stock

CALLS = ((0x6395a610,0x6395a64a,0x63dc5ac6,0x63dc5afe),
         (0x6395a654,0x63dc5b08),(0x6395a65c,0x63dc5b10))
STOPS = (0x63d41840,0x63d41856,0x63d41872,0x63d41888,0x63d418be)
E2224 = "docs/evidence/2224-avcam-white-balance-coefficient-publication.md"
E2230 = "docs/evidence/2230-avcam-calibration-record-slot-selection.md"


def check(path,index,*refs):
    image = stock(path)
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i, = md.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    assert op(GETTER)==("ldr","r0, [r0, #4]") and op(GETTER+2)==("bx","lr")
    sig = ("pop","{r4, r5, r6, pc}")
    assert tuple(op(pc) for pc in STOPS)==(sig,sig,sig,sig,("pop","{r4, pc}"))
    assert [op(pc) for pc in (0x63d418c0,0x63d418c4,0x63d418c8)]==[
        ("b.w","#0x63954f80"),("b.w","#0x6395800c"),("b.w","#0x63d416e0")]
    assert op(0x63dc5ac4)==op(0x63dc5b0e)==("mov","r0, r4")
    assert op(0x63dc5ac0)==("movs","r1, #2")
    assert op(0x63dc5b0c)==("mov","r6, r0")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size,sites in zip(ENTRIES,INDEX_SIZES,CALLS,strict=True):
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[
                (pc,0x6395a5c4 if pc<0x63dc5a88 else 0x63dc5a88,"bl") for pc in sites]
            assert all(op(pc)==("bl",f"#{va:#x}") for pc in sites)
    refs = refs or ("add90a8b",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw = subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert not set(ENTRIES).intersection(int(str(r["va"]),0) for r in map(json.loads,raw.splitlines()))
        for va in ENTRIES:
            hit = subprocess.run(["git","grep","-in",f"{va:x}",ref,"--","docs/evidence","docs/map/sources",
                                  "docs/avcam-map/shards"],capture_output=True,text=True)
            assert not hit.stderr and hit.returncode in (0,1)
            paths_seen = set()
            for line in hit.stdout.splitlines():
                parts = line.split(":",3)
                path,match = parts[1],parts[-1]
                assert path not in paths_seen
                paths_seen.add(path)
                assert ((path==E2224 and va==ENTRIES[2] and "(SLOT,0x63d418a8)" in match)
                        or (path==E2230 and match.startswith("METHODS="))),line
    print(json.dumps(dict(image=SHA,shard="S9R",entries=[hex(v) for v in ENTRIES],
                          index_sizes=INDEX_SIZES,refs=refs),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```
