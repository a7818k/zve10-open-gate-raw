# E2238 — Paired white-balance record publication

E2224 verified the RdcWB coefficient and clipping transfer with both optional records absent. This study runs the two optional branches with private records present. The original RdcWB owner `0x63bece48` calls `0x63ccde10` with a zero word at `0x63bece6c` if the selected slot is present, and with a one word at `0x63becf14` using the slot in r4. These are two separately entered original caller slices. The second begins after the earlier reporting operations. The replay stages the slot registers and leaves those preceding operations outside its scope.

The exact 30-byte S9R entry `0x63ccde10` reads slot +0xc, then slot +0x10. Each nonzero record pointer invokes the same original child with the supplied r1 word. The first child is reached by BL and returns to the second slot read. If the second slot is present, the original epilogue restores LR before tail-branching to the child. A missing second slot returns with zero in r0, even if the first call wrote a word. A present second slot returns with destination base +0x10000 in r0. The model tests neither, either, and both slots, including two distinct objects that share a destination. The ordered trace verifies both writes in the shared-destination case.

The second exact S9R entry is `0x63cc1bd4`, with indexed size 138 bytes and a native wrapper of 18 bytes. It calls the original getter `0x63cbe090` to read the record pointer at +4, then tail-branches at `0x63cc1be2` to the eight-byte original leaf `0x63cc13e0`. That leaf writes the r1 word to the private destination at base +0x1001c and returns through the original LR with r0 equal to base +0x10000. The wrapper ends before `0x63cc1be6`; subsequent bytes in its index span are outside the contract. The leaf has no index row.

Each stock extraction reproduces 75 direct paired returns, 30 direct child returns, 30 caller windows and 156 native leaf stores across those runs. The fixtures use initialized word-aligned slots, valid private destinations, zero and nonzero record selectors, and direct input words with high bits set. The independent oracle compares exact ordered record reads and destination writes, unchanged input pages, destination and stack canaries, restored callee-saved registers, and SP. The starts and caller continuations are pinned. All observed destinations are private fixtures. The origin and physical meaning of the word and destination remain open.

Both exact entries were UNMAPPED and qualify for SPEC_READY. E2224's null-only dependency mention provides no earlier grade. No grade changes for the owner, the unindexed leaf, or any tag.

## Reproduction

Use Python with assertions enabled from the repository root, Capstone and Unicorn, and the corrected 58,144-entry first-party SQLite index. Both independent ILCE-6400 v2.00 stock ORIL images have length 16,674,456, base `0x635c6000`, and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts together under `PACKET`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Membership defaults to `bc787a14`. Both images also pass with explicit baselines `bc787a14 e565076d` after the index path. Matching receipt SHA-256 is `7436a8f8d8786348f04c52d8d447e3dc2483c2c4750a1e05853cf76c9fb855b1`.

### verify.py

```python
"""Run the stock paired local calibration publication with private records."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, OWNER = 0x635c6000, 0x63bece48
PUBLISH, CHILD, GETTER, LEAF = 0x63ccde10, 0x63cc1bd4, 0x63cbe090, 0x63cc13e0
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STARTS, STOPS = (0x63bece68,0x63becf10),(0x63bece70,0x63becf18)
CODE = ((PUBLISH,PUBLISH+30),(CHILD,CHILD+18),(GETTER,GETTER+4),(LEAF,LEAF+8),
        *zip(STARTS,STOPS,strict=True))
CTX, STACK, RET = 0x1b100000,0x1b200000,0x1b300000
BASES = (0x1b400000,0x1b500000)
OUTS = tuple(a+0x1001c for a in BASES)
SP = STACK+0x800
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({a&~4095 for a,_ in CODE}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for lo,hi in CODE:
        vm.mem_write(lo,image[lo-BASE:hi-BASE])
    vm.mem_map(CTX,4096,u.UC_PROT_READ)
    pages=[a&~4095 for a in OUTS]
    for page in (*pages,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    access,child_calls,leaf_calls=[],[],[]

    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (CHILD,LEAF):
            log=child_calls if pc==CHILD else leaf_calls
            log.append(tuple(cpu.reg_read(r) for r in R[:2]))

    def memory(cpu,kind,addr,size,value,_):
        assert size==4 and addr%4==0
        if not SP-24<=addr<SP:
            access.append((kind,addr,value&0xffffffff if kind==u.UC_MEM_WRITE else 0))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    seed=[0xf8113020+i for i in range(13)]
    sentinel=bytes((i*13+39)%256 for i in range(4096))
    digest=sha256()
    counts=Counter()
    paired=[(0,0),(1,0),(0,2),(1,2),(1,3)]
    for route, shifted, request, pattern in product(
            ("publish","child","first","second"),(0,0x94,0x4d8),
            (0,1,0x100,0x80000000,0xffffffff),paired):
        if route in ("first","second") and request!=0:
            continue
        if route=="child" and pattern not in ((1,0),(0,2)):
            continue
        first,second=pattern
        slot=CTX+0x20+shifted
        objects=(CTX+0x800,CTX+0x820,CTX+0x840)
        targets=(0,1,0)
        raw=bytearray(sentinel)
        for obj,target in zip(objects,targets,strict=True):
            pack_into("<I",raw,obj-CTX+4,BASES[target])
        for off,i in zip((12,16),pattern,strict=True):
            pack_into("<I",raw,slot-CTX+off,objects[i-1] if i else 0)
        vm.mem_write(CTX,bytes(raw))
        for page in (*pages,STACK):
            vm.mem_write(page,sentinel)
        regs=seed.copy()
        regs[0]=slot
        regs[1]=request
        end=RET
        model=[]
        child=[]
        leaves=[]
        out=[bytearray(sentinel) for _ in pages]
        read,write=u.UC_MEM_READ,u.UC_MEM_WRITE
        if route=="child":
            selected=first or second
            begin=CHILD
            regs[0]=objects[selected-1]
            positions=((None,selected),)
        else:
            begin=PUBLISH
            positions=tuple(zip((12,16),pattern,strict=True))
            if route in ("first","second"):
                n=int(route=="second")
                begin,end=STARTS[n],STOPS[n]
                request=n
                if n:
                    regs[4]=slot
                elif not first and not second:
                    regs[0]=0
                    positions=()
        result=0
        for off,selected in positions:
            if off is not None:
                model.append((read,slot+off,0))
            if selected:
                obj=objects[selected-1]
                idx=targets[selected-1]
                model.extend(((read,obj+4,0),(write,OUTS[idx],request)))
                child.append((obj,request))
                leaves.append((BASES[idx],request))
                pack_into("<I",out[idx],OUTS[idx]-pages[idx],request)
                result=BASES[idx]+0x10000
            else:
                result=0
        for r,v in zip(R,regs,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        for log in (access,child_calls,leaf_calls):
            log.clear()
        vm.emu_start(begin|1,end,count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==end
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==result
        assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        assert (access,child_calls,leaf_calls)==(model,child,leaves)
        assert vm.mem_read(CTX,4096)==raw
        assert all(vm.mem_read(page,4096)==want for page,want in zip(pages,out,strict=True))
        stack=vm.mem_read(STACK,4096)
        assert stack[:0x7e8]==sentinel[:0x7e8] and stack[0x800:]==sentinel[0x800:]
        counts[route]+=1
        counts["leaf_stores"]+=len(leaves)
        digest.update(repr((route,shifted,request,pattern,result,access,child_calls)).encode())
    print(json.dumps(dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest()),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify exact publication owners and distinguish prior null-only use."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CHILD,GETTER,LEAF,OWNER,PUBLISH,SHA,stock

PRIOR="docs/evidence/2224-avcam-white-balance-coefficient-publication.md"
EDGES={
    PUBLISH:((0x63bece6c,OWNER),(0x63becf14,OWNER)),
    CHILD:((0x637575f2,0x63757348),(0x63ccde1a,PUBLISH)),
}


def check(path,index,*refs):
    image=stock(path)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=md.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    anchors={
        0x63bece68:("cbz","r0, #0x63bece70"),
        0x63bece6a:("movs","r1, #0"),
        0x63becf10:("mov","r0, r4"),
        0x63becf12:("movs","r1, #1"),
        0x63ccde14:("ldr","r0, [r0, #0xc]"),
        0x63ccde1e:("ldr","r0, [r4, #0x10]"),
        0x63ccde28:("b.w",f"#{CHILD:#x}"),
        0x63cc1bd8:("bl",f"#{GETTER:#x}"),
        0x63cc1be2:("b.w",f"#{LEAF:#x}"),
        GETTER:("ldr","r0, [r0, #4]"),
        LEAF:("add.w","r0, r0, #0x10000"),
        LEAF+4:("str","r1, [r0, #0x1c]"),
        LEAF+6:("bx","lr"),
    }
    for a,want in anchors.items():
        assert op(a)==want,(hex(a),op(a),want)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(s),s)
        for va,size in ((PUBLISH,30),(CHILD,138)):
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(pc,caller,"bl") for pc,caller in EDGES[va]]
            assert all(op(pc)==("bl",f"#{va:#x}") for pc,_ in EDGES[va])
        assert not db.execute("SELECT 1 FROM function WHERE va=?",(LEAF,)).fetchall()
    refs=refs or ("bc787a14",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0) not in EDGES for row in map(json.loads,raw.splitlines()))
        for va in EDGES:
            hit=subprocess.run(["git","grep","-il",f"{va:x}",ref,"--","docs/evidence","docs/map/sources",
                                "docs/avcam-map/shards"],capture_output=True,text=True)
            assert not hit.stderr and hit.returncode==int(va==CHILD)
            assert hit.stdout.splitlines()==([f"{ref}:{PRIOR}"] if va==PUBLISH else [])
        previous=subprocess.check_output(["git","show",f"{ref}:{PRIOR}"],text=True)
        assert "two optional callbacks null records" in previous
        assert f"MODE, PTR, TOGGLE=0x63d40fb4,0x63cbe090,{PUBLISH:#x}" in previous
    print(json.dumps(dict(image=SHA,shard="S9R",entries=[hex(a) for a in EDGES],
                          sizes=[30,138],refs=refs),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```
