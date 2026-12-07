# E2265 — Still-image block alignment and indexed preparation records

E2261 establishes the original still-image path at `0x638bb184` through its rectangle-alignment call. This evidence follows two different original calls in the same function. The corrected fixed index assigns both entries to S9R, with 38 bytes at `0x63d2aed0` and 254 at `0x63d2afce`. Those are denominator lengths. The decoded native bodies end with `pop {r4, pc}` at `0x63d2aee6` and `0x63d2afd8`, respectively.

| Exact entry | Original call provenance | Local result |
| --- | --- | --- |
| `0x63d2aed0` | BL at `0x638bb54c`. The caller loads the byte index from `[r5]` and the destination pointer from `[r6,#8]`. The two words come from frame offsets `+0xf8` and `+0x114`. | Returns the original unsigned index. A nonnull destination and index at most 149 admit three ordered writes at `destination + 12*index + 0x28`, `+0x2c`, and `+0x30` respectively. The writes are the index byte and two unchanged 32-bit inputs. The three padding bytes and other slots are preserved. Either guard returns without publishing. |
| `0x63d2afce` | Five BL sites at `0x638bb362`, `0x638bb370`, `0x638bb38a`, `0x638bb39c` and `0x638bb4d4` in the same owner. The corrected index also identifies two stock calls at `0x638bdb50` and `0x638bdb7c`. | On u32 input and positive u32 unit, calls the native unsigned divider and returns `(input // unit) * unit` at full width. The tested positive-unit domain includes one, nonpowers of two, 8 MiB, `0x80000000`, and `0xffffffff`. |

The original caller also has a local numerical window at `0x638bb4c8..0x638bb4f8` with an exclusive end. The preceding native instructions load the two terms and set the unit to `0x800000`. Replay supplies the loaded terms and prepared frame at the window entry. Their low-word sum is written to `sp+0xf8`. The native downward helper publishes its floor multiple at `sp+0xb4` and later `sp+0xf4`. The caller subtracts that floor from the low-word sum plus the incoming size and passes the result to the original upward alignment at `0x63d2afb0`. Its return, computed using unsigned division of the low word of `remaining + 0x7fffff`, multiplied back by `0x800000`, is stored at `sp+0xb8`. The replay checks all seven ordered writes and stops before executing `0x638bb4f8`. The two helpers in that window execute normally. The two record words are treated as opaque numerical data. The parent, upward helper and divider earn no new function credit. The experiment ends before any request execution or codec operations.

Both exact entries advance from UNMAPPED to SPEC_READY for the stated local numerical contracts. Baselines `1dccd3a9` and `ad540ea5` carry no function credit for either entry. E2261 mentions `0x63d2afce` once as the exclusive end of a different helper, whose result narrows to a halfword.

## Reproduction

The verifier accepts the original ILCE-6400 V2.00 ORIL flat image, 16,674,456 bytes, base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Use Python without optimization, Unicorn 2, Capstone 5, the first-party corrected E0759 SQLite index, and locally available baseline Git objects. Save the two Python listings as `verify.py` and `membership.py` in the same directory and invoke from the repository root.

```sh
python -B "$PROBE/verify.py" "$ORIL_A" > receipt.json
python -B "$PROBE/verify.py" "$ORIL_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
PYTHONPATH=. python -B "$PROBE/membership.py" "$ORIL_A" "$AVCAM_INDEX" 1dccd3a9 ad540ea5
PYTHONPATH=. python -B "$PROBE/membership.py" "$ORIL_B" "$AVCAM_INDEX" 1dccd3a9 ad540ea5
```

Each extraction independently passed 266 downward-alignment native returns, 1,240 indexed-record native returns and 160 owning caller windows. The receipt SHA-256 is `2f491d0911771cfdfbe2c2aa9419559ece12be864c02db051e683bd23579b10f` and the ordered observation digest is `f15966230abb37b09da9d76dd613eb8c44cbd10142122f90dc84d29ae6b2cf67`. The replay maps original pages read/execute, limits execution to listed spans and uses only private table and stack pages. It checks exact writes and both outer stack guards, and requires native return on both standalone entries. The store's nonnull scope requires aligned writable space for the selected slot. The downward helper's contract covers positive alignment units.

### verify.py

```python
"""Replay the original still-image block arithmetic and private indexed store."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FLOOR, RECORD, WINDOW, STOP = 0x63d2afce, 0x63d2aed0, 0x638bb4c8, 0x638bb4f8
CODE = ((FLOOR,0x63d2afda),(RECORD,0x63d2aee8),(WINDOW,STOP),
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

    result = dict(floor_returns=0, record_returns=0, frame_windows=0)
    for d,n_adjust in product((1,2,3,4,7,8,16,31,257,65535,65536,BLOCK,0x80000000,MASK),
                              (0,1,-1,-2)):
        values = sorted({0,1,MASK,(d+n_adjust)&MASK,(2*d+n_adjust)&MASK})
        for n in values:
            traces = [(FLOOR,n,d),(0x635d9b28,n,d)]
            assert run(FLOOR,{0:n,1:d},[],traces,bytearray(4096),bytearray(4096)) == n//d*d
            result["floor_returns"] += 1

    for index,offset,salt in product((*range(150),150,151,0x7fffffff,0x80000000,MASK),
                                    (None,0,4,32), (0x39,0xa7)):
        ptr = 0 if offset is None else TABLE+offset
        a,b = 0x81230000|(salt<<8)|(index&255),0xf7650000^index
        loc = (ptr+0x28+12*index)
        expected = [] if not ptr or index>=150 else [(loc,1,index),(loc+4,4,a),(loc+8,4,b)]
        assert run(RECORD,{0:index,1:ptr,2:a,3:b},expected,[],
                   bytearray([salt])*4096,bytearray([salt^255])*4096)==index
        result["record_returns"] += 1

    for base,offset,size,mode in product((0,BLOCK-1,BLOCK,3*BLOCK,0xff000000),
                                        (0,1,19,BLOCK-1),(1,17,BLOCK,BLOCK+1),(1,4)):
        total=(base+offset)&MASK
        origin=total//BLOCK*BLOCK
        rest=(size+total-origin)&MASK
        ceiling=((rest+BLOCK-1)&MASK)//BLOCK*BLOCK
        calls_expected=[(FLOOR,total,BLOCK),(0x635d9b28,total,BLOCK),
                        (0x63d2afb0,rest,BLOCK),(0x635d9b28,(rest+BLOCK-1)&MASK,BLOCK)]
        expected=[(SP+o,n,v) for o,n,v in ((0x104,4,0),(0xf8,4,total),(0x108,4,0x37),
                                           (0xb0,1,1),(0xb4,4,origin),(0xf4,4,origin),(0xb8,4,ceiling))]
        table,start_stack=bytearray([0xb7])*4096,bytearray([0x5a])*4096
        pack_into("<I",table,0x28,mode)
        pack_into("<I",start_stack,0x898,0x37)
        assert run(WINDOW,{0:base,1:BLOCK,3:offset,4:TABLE,7:size},
                   expected,calls_expected,table,start_stack,STOP)==ceiling
        assert vm.reg_read(R[6])==origin and vm.reg_read(R[7])==(size+total)&MASK
        result["frame_windows"] += 1
    return dict(image=SHA,observations=result,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify exact corrected entries, native edges and prior-credit history."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, FLOOR, RECORD, SHA, stock

OWNER=0x638bb184
EDGES=tuple((site,OWNER,FLOOR) for site in (0x638bb362,0x638bb370,0x638bb38a,0x638bb39c,0x638bb4d4))
EDGES+=((0x638bb4ec,OWNER,0x63d2afb0),(0x638bb54c,OWNER,RECORD),
        (0x638bdb50,0x638bd9d0,FLOOR),(0x638bdb7c,0x638bd9d0,FLOOR))
PRIOR="docs/evidence/2261-avcam-still-image-rectangle-rounding.md"


def check(image,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(pc):
        insn,=dc.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    for site,_,dest in EDGES:
        assert instruction(site)==("bl",f"#{dest:#x}")
    assert instruction(0x638bb4b6)==("mov.w","r1, #0x800000")
    assert instruction(0x638bb4c4)==("ldr","r0, [r4, #0x20]")
    assert instruction(0x638bb4c6)==("ldr","r3, [r3, #8]")
    assert instruction(0x638bb546)==("ldrb","r0, [r5]")
    assert instruction(0x638bb548)==("ldr","r2, [sp, #0xf8]")
    assert instruction(0x638bb542)==("ldr","r3, [sp, #0x114]")
    assert instruction(0x638bb54a)==("ldr","r1, [r6, #8]")
    assert instruction(0x63d2aed6)==("bhi","#0x63d2aee6")
    assert instruction(0x63d2aee6)==("pop","{r4, pc}")
    assert instruction(0x63d2afd8)==("pop","{r4, pc}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,length in ((OWNER,1408),(RECORD,38),(FLOOR,254)):
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (length,"code","prologue")]
        for va in (RECORD,FLOOR):
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall()==[(site,parent,"bl") for site,parent,dest in EDGES if dest==va]
        for site,parent,dest in EDGES:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(parent,dest,"bl")]
    mentions={}
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0) not in (FLOOR,RECORD) for line in raw.splitlines())
        hit=subprocess.run(["git","grep","-inEi",f"{FLOOR:x}|{RECORD:x}",ref,"--","docs/evidence",
                            "docs/map/sources","docs/avcam-map"],capture_output=True,text=True)
        assert hit.returncode in (0,1) and not hit.stderr
        for line in hit.stdout.splitlines():
            assert line.startswith(f"{ref}:{PRIOR}:") and "(0x63d2afc0,0x63d2afce)" in line
        mentions[ref]=len(hit.stdout.splitlines())
    print(json.dumps(dict(image=SHA,shard="S9R",entries=[hex(RECORD),hex(FLOOR)],refs=refs,
                          exclusive_bound_mentions=mentions,native_bl=len(EDGES)),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("1dccd3a9","ad540ea5"))
```
