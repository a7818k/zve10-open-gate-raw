# E2133 — EC SRP metering source selection and log bias

The corrected index assigns the exact 84-byte Thumb start `0x63bbf7f4` to S9R. Original BL `0x63bbd21c` belongs to the 2,392-byte EC SRP imaging caller `0x63bbd08c` identified by E1938 and E2129. The caller's instruction just before that BL zero-extends a halfword into r3. The new replay verifies this separately indexed sibling, with no prior attribution on `ffd8e757` or `73d1cca5`.

For separate local input records A and B, incoming r2 is a fallback word and r3 is a preferred word. The original slot at `0x645a3448` points at a byte at `0x6449aa51`. The fixtures vary that byte independently and keep the original slot unchanged. The native routine selects the first applicable path below.

| Condition | Result |
| --- | --- |
| Configured byte G is nonzero | Pass the low word of `(16 × G) × u32(B+4)` to the original log-bias routine. |
| G is zero and `u32(A+0x6e8)` is 0 or 1 | Pass the low word of `u32(B+4) × u16(B+0x18) + 256 × (max(U,V) + W)` to the same routine. |
| G is zero, the word is 2, and incoming r3 is nonzero | Return r3 unchanged. |
| All other cases | Return r2 unchanged. |

The second route invokes two original read-only helpers. The first takes the maximum of U and V, independently staged unsigned halfwords at `0x64451e82` and `0x64452012`. The second reads W, an unsigned halfword at `0x64451e44`. Both apply the eight-bit shift before returning. The original pointer slots continue to resolve to the same three prepared record addresses. The helpers at `0x63c00d0c` and `0x63c00cf4` lack exact index entries and receive no credit.

Both arithmetic routes restore the stack frame and tail-branch at `0x63bbf82a` to E1893's original `0x63b4d088`. It returns the low unsigned halfword of `0x1900 + L(500000) − L(argument)`. As in E1893, `L(0)` uses input 1. Other inputs are normalized to put their highest set bit in bit 31. The function adds 256 times the bit index to an original table byte, using normalized bits 30 through 23 as the table index. Both table choices behind the prepared mode byte are tested. The two scalar fallback routes keep the complete word, including nonzero high bits in checker fixtures.

The independent model checks arithmetic and exact ordered native reads, both table addresses, the original child call order and log-bias operands, return PC, SP, callee-saved registers and untouched bytes outside the bounded stack window. No external reads or writes occur. Each of the two stock extractions reproduced 9,600 full native returns, comprising 7,200 configured-byte, 960 combined-level, 320 preferred-word and 1,120 fallback cases. Fixtures vary all four paths, full-word enum discrimination, unsigned word endpoints, both level orderings and equality, zero-log substitution and 32-bit multiplication and sum wrap.

The complete local numerical contract supports **UNMAPPED → SPEC_READY** for `0x63bbf7f4`. Live record sources, physical exposure units and broader EC SRP decisions remain open. Shared E1893 helpers retain prior attribution.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 with Python assertions enabled. Independently extract both copies of stock ILCE-6400 v2.00 ORIL. They must have 16,674,456 bytes, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Place both scripts together and run from the repository root.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
PYTHONPATH=. python membership.py "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite"
PYTHONPATH=. python membership.py "$IMAGE_B" "$INDEX_DIR/avcam_map.sqlite"
python verify.py "$IMAGE_A" > receipt.json
python verify.py "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

The identical receipt SHA-256 is `4886d4f0d07008d04020c20496f7dacd694fc60957699d913cbd89d5905446c6`.

### verify.py

```python
"""Replay the stock EC SRP metering source selector on private numeric records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, BIAS, LOG = 0x63bbf7f4, 0x63b4d088, 0x63b4cfa0
GET_MAX, GET_LEVEL = 0x63c00d0c, 0x63c00cf4
GATE, MODE = 0x6449aa51, 0x6441ca68
MAX_A, MAX_B, LEVEL = 0x64451e7c, 0x6445200c, 0x64451e2c
SLOTS = {0x645a3448:GATE, 0x645a4798:MODE, 0x645a4c38:MAX_A,
         0x645a5b74:MAX_B, 0x645a9570:LEVEL}
TABLES = (0x63f7ab7b,0x63f7aa5e)
CODE = ((ENTRY,0x63bbf840),(BIAS,0x63b4d0a4),(LOG,0x63b4cfd8),
        (GET_MAX,0x63c00d26),(GET_LEVEL,0x63c00d02))
ROM = ((0x63bbf840,0x63bbf848),(0x63b4d0a4,0x63b4d0a8),(0x63b4cfd8,0x63b4cfe8),
       (0x63c00d28,0x63c00d34),(0x63c00d04,0x63c00d0c),
       *((a,a+4) for a in SLOTS), *((a,a+256) for a in TABLES))
A,B,STACK,RET = (0x1c000000+i*4096 for i in range(4))
SP = STACK+0x800
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
MASK = 0xffffffff


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def numlog(image,value,mode):
    value=value or 1
    order=value.bit_length()-1
    index=((value << (31-order))>>23)&255
    return 256*order+image[TABLES[mode]+index-BASE], TABLES[mode]+index


def replay(image, fixture):
    gate,mode,bank,scale,count,max_a,max_b,level,fallback,prefer = fixture
    if gate:
        bias_arg=((gate<<4)*scale)&MASK
        route="fixed"
    elif bank<=1:
        bias_arg=(scale*count+(max(max_a,max_b)<<8)+(level<<8))&MASK
        route="levels"
    else:
        bias_arg=None
        route="preferred" if bank==2 and prefer else "fallback"
    reads=[(GATE,1)]
    if gate:
        reads.append((B+4,4))
    else:
        reads.append((A+0x6e8,4))
    if route=="levels":
        reads.extend(((B+0x18,2),(B+4,4),(MAX_B+6,2),(MAX_A+6,2),(LEVEL+0x18,2)))
    if bias_arg is None:
        expected=prefer if route=="preferred" else fallback
    else:
        reference,ref_addr=numlog(image,500000,mode)
        logarithm,log_addr=numlog(image,bias_arg,mode)
        expected=(0x1900+reference-logarithm)&65535
        reads.extend(((MODE,1),(ref_addr,1),(MODE,1),(log_addr,1)))

    inputs={GATE:pack("<B",gate), MODE:pack("<B",mode), A+0x6e8:pack("<I",bank),
            B+4:pack("<I",scale), B+0x18:pack("<H",count),
            MAX_A+6:pack("<H",max_a), MAX_B+6:pack("<H",max_b),
            LEVEL+0x18:pack("<H",level)}
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in (*ROM,*CODE) for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for page in sorted(pages):
        perms=u.UC_PROT_READ
        if any(lo&~4095==page for lo,_ in CODE):
            perms|=u.UC_PROT_EXEC
        cpu.mem_map(page,4096,perms)
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in sorted({address&~4095 for address in inputs}):
        assert page not in pages
        cpu.mem_map(page,4096,u.UC_PROT_READ)
    for addr,value in inputs.items():
        cpu.mem_write(addr,value)
    for addr,value in SLOTS.items():
        assert unpack_from("<I",image,addr-BASE)[0]==value
    cpu.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.mem_write(STACK,b"\x71"*4096)
    cpu.mem_map(RET,4096,u.UC_PROT_EXEC)
    args=(A,B,fallback,prefer,*[0x52ac0000+i for i in range(4,13)])
    for reg,value in zip(REG,args):
        cpu.reg_write(reg,value)
    cpu.reg_write(arm.UC_ARM_REG_SP,SP)
    cpu.reg_write(arm.UC_ARM_REG_LR,RET|1)
    accessed,calls=[],[]
    traced={BIAS,LOG,GET_MAX,GET_LEVEL}
    input_ranges=(*[(a,a+len(v)) for a,v in inputs.items()],*((a,a+256) for a in TABLES))

    def instruction(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in traced:
            calls.append((pc,cpu.reg_read(REG[0])))

    def memory(_,kind,addr,n,value,__):
        if SP-64<=addr<addr+n<=SP:
            return
        assert kind==u.UC_MEM_READ and any(lo<=addr<addr+n<=hi for lo,hi in (*ROM,*input_ranges)),hex(addr)
        if any(lo<=addr<addr+n<=hi for lo,hi in input_ranges):
            accessed.append((addr,n))

    cpu.hook_add(u.UC_HOOK_CODE,instruction)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    cpu.emu_start(ENTRY|1,RET,count=512)
    got=cpu.reg_read(REG[0])
    assert cpu.reg_read(arm.UC_ARM_REG_PC)==RET and got==expected,(fixture,got,expected)
    assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [cpu.reg_read(reg) for reg in REG[4:12]]==list(args[4:12])
    assert cpu.mem_read(STACK,0x800-64)==b"\x71"*(0x800-64)
    assert cpu.mem_read(SP,32)==b"\x71"*32
    assert accessed==reads,(fixture,accessed,reads)
    wanted=[GET_MAX,GET_LEVEL] if route=="levels" else []
    if bias_arg is not None:
        wanted.extend((BIAS,LOG,LOG))
        assert calls[-3:]==[(BIAS,bias_arg),(LOG,500000),(LOG,bias_arg)]
    assert [pc for pc,_ in calls]==wanted
    return route,got,accessed,calls


def verify(image):
    cases=product((0,1,127,255),(0,1),(0,1,2,3,0xffffffff),
                  (0,1,255,0x7fffffff,0xffffffff),(0,1,257,65535),
                  ((0,0,0),(7,9,5),(9,7,65535),(65535,65535,65535)),
                  ((0x80000001,0),(0x80000001,0x55ff0088),(0,1)))
    digest=sha256()
    counts={}
    for ga,mo,ba,sc,co,levels,inputs in cases:
        fixture=(ga,mo,ba,sc,co,*levels,*inputs)
        result=replay(image,fixture)
        route=result[0]
        counts[route]=counts.get(route,0)+1
        digest.update(json.dumps((fixture,result),separators=(",",":")).encode())
    return {"image_sha256":SHA, "native_returns":sum(counts.values()),
            "routes":counts,"transcript_sha256":digest.hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check the exact metering-source index identity and prior attribution."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BIAS, ENTRY, GET_LEVEL, GET_MAX, SHA, stock

CALLER, SITE = 0x63bbd08c, 0x63bbd21c


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(site):
        i,=cs.disasm(image[site-BASE:site-BASE+4],site,count=1)
        return i.mnemonic,i.op_str

    assert op(SITE)==("bl",f"#{ENTRY:#x}")
    assert op(0x63bbd218)==("ldrh.w","r3, [r4, #0x72]")
    assert op(0x63bbf818)==("bl",f"#{GET_MAX:#x}")
    assert op(0x63bbf81e)==("bl",f"#{GET_LEVEL:#x}")
    assert op(0x63bbf82a)==("b.w",f"#{BIAS:#x}")
    label=b"EC: SRP InfoRam : NULL\0"
    start=0x63f7a737-BASE
    assert image[start:start+len(label)]==label

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (84,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",
                          (ENTRY,)).fetchall()==[(SITE,CALLER,"bl")]
        assert db.execute("SELECT size FROM function WHERE va=?",(CALLER,)).fetchall()==[(2392,)]
        assert not db.execute("SELECT va FROM function WHERE va IN (?,?)",(GET_MAX,GET_LEVEL)).fetchall()
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            lines=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,lines.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        found=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs"],text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout,(ref,found.stdout,found.stderr)
    return {"image_sha256":SHA,"va":hex(ENTRY),"index_size":84,"domain":"9R",
            "caller":hex(CALLER),"call_site":hex(SITE),
            "prior_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757","73d1cca5"]),indent=2))
```
