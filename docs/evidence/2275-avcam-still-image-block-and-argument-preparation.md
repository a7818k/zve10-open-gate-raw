# E2275 — Still-image block and argument preparation

E2261 traces the rectangle-alignment call in the still-image owner at `0x638bb184`. E2265 traces its block calculation through `0x638bb4f8` and independently verifies the indexed store later in the parent. This run starts at `0x638bb4c4`, two native word loads earlier, and continues uninterrupted to `0x638bb51a`. The instruction there is the BL into the separate E2258 owner and is outside the replay. The corrected index assigns the 1,408-byte entry to S9R and records an original incoming BL at `0x638d2cd0` in `0x638d2c20`.

At window entry, r4, r3 and r5 reference three aligned private records. The original loads add the words at r4+0x20 and r3+8 modulo 2³². For that total t, block unit b=8,388,608, and size s in r7, the original stores t at SP+0xf8 and floor(t/b)×b at SP+0xb4 and SP+0xf4. It stores the upward-aligned low-word remainder at SP+0xb8. The upward calculation adds b−1 modulo 2³² before unsigned division and multiplication by b. Both original division paths execute.

The first outgoing stack word is 4 when the r4+0x28 word equals 4 or the r5+0x4c selector equals 1, and 1 otherwise. Stack +4 retains the complete selector. Stack +8 and +0xc point to frame offsets +0x114 and +0x110. At the boundary the original leaves r0=SP+0x1c, r1=SP+0xa0, r2 as the word read from r5+0x48, and r3=0. Each of the 2,880 runs checks the exact non-scratch writes, ordered divider inputs, registers, stable SP, private record bytes and outer stack guards. The varied settings establish local equality and word-width rules. Their semantic names and stock producer constraints are unresolved. The fixture treats earlier register and frame state as inputs. The owner entry, later indexed publication and complete return are outside this run.

Only the exact owner advances from UNMAPPED to LOCATED. E1937, E2153, E2258, E2261 and E2265 cite this address as supporting context. The portable baseline check uses `68e4011a` and `633888a9`. The same exact-address and ledger checks passed on peer heads `c095888f` and `9b93b07e`. Earlier helper and tag grades are unaffected.

## Reproduction

Use Python with assertions, Unicorn, Capstone and the corrected 58,144-row index. Save both scripts under PACKET. Both independent ILCE-6400 v2.00 ORIL extracts have 16,674,456 bytes and image SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, with loaded base `0x635c6000`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching receipt SHA-256 is `b9a6ee169774810d029a12e4519f2c509d6ac1aab4c6c4b4d5c79261e713c9dc`.

### verify.py

```python
"""Replay original still-image block arithmetic through the first call boundary."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FLOOR, WINDOW, STOP = 0x63d2afce, 0x638bb4c4, 0x638bb51a
CODE = ((FLOOR,0x63d2afda),(WINDOW,STOP),
        (0x63d2afb0,0x63d2afc0),(0x635d9b28,0x635d9d7a))
TABLE, STACK, END = 0x22500000,0x22501000,0x22502000
SP, BLOCK, MASK = STACK+0x800,1<<23,(1<<32)-1
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    assert __debug__
    data = Path(path).read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == SHA
    return data


def verify(image):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({pc & ~4095 for lo,hi in CODE for pc in range(lo,hi,2)}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in TABLE, STACK:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    writes, calls = [], []
    digest = sha256()

    def code(cpu,pc,size,_):
        assert any(lo <= pc < pc+size <= hi for lo,hi in CODE),hex(pc)
        if pc in (0x63d2afb0,FLOOR,0x635d9b28):
            calls.append((pc,cpu.reg_read(R[0]),cpu.reg_read(R[1])))

    def write(cpu,access,address,size,value,_):
        if SP-32 <= address < address+size <= SP:
            return
        assert TABLE <= address < address+size <= TABLE+4096 or SP <= address < address+size <= SP+0x10c
        writes.append((address,size,value&((1<<(8*size))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)

    def run(entry,args,expected,want_calls,table,start_stack,stop=END):
        writes.clear()
        calls.clear()
        vm.mem_write(TABLE,bytes(table))
        vm.mem_write(STACK,bytes(start_stack))
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        regs = [args.get(i,0x55440000+i) for i in range(13)]
        for reg,value in zip(R,regs):
            vm.reg_write(reg,value)
        vm.emu_start(entry|1,stop,count=400)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert writes==expected and calls==want_calls,(hex(entry),args,writes,calls)
        for address,size,value in expected:
            buf, base = (table,TABLE) if address<TABLE+4096 else (start_stack,STACK)
            buf[address-base:address-base+size] = value.to_bytes(size,"little")
        assert vm.mem_read(TABLE,4096)==table
        assert vm.mem_read(STACK,0x7e0)==start_stack[:0x7e0]
        assert vm.mem_read(SP,0x800)==start_stack[0x800:]
        if stop==END:
            assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        result = vm.reg_read(R[0])
        digest.update(json.dumps([entry,args,result,writes,calls],sort_keys=True).encode())
        return result

    windows = 0
    for base,offset,size,mode,select,word in product((0,BLOCK-1,BLOCK,3*BLOCK,0xff000000),
                                        (0,1,19,BLOCK-1),(1,17,BLOCK,BLOCK+1),(0,1,4),(0,1,2,0xffffffff),(0,127,4096)):
        total=(base+offset)&MASK
        origin=total//BLOCK*BLOCK
        rest=(size+total-origin)&MASK
        ceiling=((rest+BLOCK-1)&MASK)//BLOCK*BLOCK
        calls_expected=[(FLOOR,total,BLOCK),(0x635d9b28,total,BLOCK),
                        (0x63d2afb0,rest,BLOCK),(0x635d9b28,(rest+BLOCK-1)&MASK,BLOCK)]
        expected=[(SP+o,n,v) for o,n,v in ((0x104,4,0),(0xf8,4,total),(0x108,4,0x37),
                                           (0xb0,1,1),(0xb4,4,origin),(0xf4,4,origin),(0xb8,4,ceiling))]
        variant = 4 if mode == 4 or select == 1 else 1
        expected += [(SP+o,4,v) for o,v in ((0,variant),(4,select),(8,SP+0x114),(12,SP+0x110))]
        table,start_stack=bytearray([0xb7])*4096,bytearray([0x5a])*4096
        pack_into("<I",table,0x28,mode)
        pack_into("<I",table,0x20,base)
        pack_into("<I",table,0x208,offset)
        pack_into("<II",table,0x148,word,select)
        pack_into("<I",start_stack,0x898,0x37)
        assert run(WINDOW,{1:BLOCK,3:TABLE+0x200,4:TABLE,5:TABLE+0x100,7:size},
                   expected,calls_expected,table,start_stack,STOP)==SP+0x1c
        assert [vm.reg_read(r) for r in R[0:4]]==[SP+0x1c,SP+0xa0,word,0]
        assert vm.reg_read(R[6])==origin and vm.reg_read(R[7])==(size+total)&MASK
        digest.update(json.dumps([mode,select,word,variant]).encode())
        windows += 1
    return dict(image=SHA,joined_windows=windows,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify the indexed still-image owner and the provenance of the local window."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, stock

OWNER = 0x638bb184
EDGES = ((0x638d2cd0, OWNER), (0x638bb400, 0x63d2aad8),
         (0x638bb4d4, 0x63d2afce), (0x638bb4ec, 0x63d2afb0),
         (0x638bb51a, 0x638bc6e8))
BASELINE = ("68e4011a", "633888a9")


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def check(image, index, refs):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site, target in EDGES:
        instruction, = decoder.disasm(image[site-BASE:site-BASE+4], site, 1)
        assert (instruction.mnemonic, instruction.op_str) == ("bl", f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        assert owners.get(OWNER, "9R") == "9R"
        assert db.execute("select size, region, origins from function where va=?", (OWNER,)).fetchall() == [
            (1408, "code", "prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?", (OWNER,)).fetchall() == [
            (0x638d2cd0, 0x638d2c20, "bl")]
        for site, target in EDGES[1:]:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?", (site,)).fetchall() == [
                (OWNER, target, "bl")]
    for ref in refs:
        shard = json.loads(git("show", f"{ref}:docs/avcam-map/shards/S9R_residue.json"))
        assert str(hex(OWNER)) not in json.dumps(shard["functions"]).lower()
        for name in ("leaf-functions", "setting-functions"):
            rows = git("show", f"{ref}:docs/avcam-map/{name}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]), 0) != OWNER for row in rows)
        paths = git("grep", "-il", f"{OWNER:x}", ref, "--", "docs/evidence", "docs/map/sources",
                    "docs/avcam-map").splitlines()
        allowed = {"1937", "2153", "2258", "2261", "2265"}
        evidence = {Path(path).name[:4] for path in paths if ":docs/evidence/" in path}
        assert evidence <= allowed and {"1937", "2153"} <= evidence
        for path in paths:
            assert ":docs/evidence/" in path or path.endswith("S9R_residue.json")
    print(json.dumps(dict(image=SHA, owner=f"{OWNER:#x}", index_size=1408, refs=refs, edges=EDGES), sort_keys=True))


if __name__ == "__main__":
    assert __debug__
    check(stock(sys.argv[1]), sys.argv[2], sys.argv[3:] or BASELINE)
```
