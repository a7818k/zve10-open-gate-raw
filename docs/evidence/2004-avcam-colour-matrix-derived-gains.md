# E2004 — Three gains derived from a color matrix

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`,
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E1805's matrix caller at `0x63ae8c68` passes three stack records to
`0x63ae89cc` at BL `0x63ae8de2`. A second exact BL is at `0x63ae8b92`,
in the caller whose native entry is `0x63ae8b00`. The index
attributes that BL to the interior push at `0x63ae8b02`. The
corrected index lists one 310-byte S9R entry at the callee. E1991 mentions it solely as the exclusive end
of a separate literal window.


## Caller entry attribution

Five original BL instructions at `0x63ac6c36`, `0x63ac6de6`,
`0x63ac84ec`, `0x63ac9778` and `0x63acca96` all target
`0x63ae8b00`. Its first instruction reserves eight bytes with
`sub sp, #8` and falls directly into the push at `0x63ae8b02`.
The common epilogue releases the local frame and saved registers,
then restores those first eight bytes at `0x63ae8c40` and
returns at `0x63ae8c42`. The fixed index has no entry at
`0x63ae8b00`. It has a 358-byte prologue row at `0x63ae8b02`
with no indexed incoming calls. That row explains the index's
source attribution for BL `0x63ae8b92`. The five callers and
paired stack adjustments identify the actual entry. This
correction carries no independent caller or interior function
credit. The 310-byte callee replay and its grade are unchanged.

The original operation expects a readable and writable u16 gain
triple in r0, three rows of three signed i32 coefficients in r1,
and a writable u16 output triple in r2. The local replay uses aligned,
disjoint records and a private stack. Its admitted coefficient
domain is signed 16-bit values stored as words. Two configuration
inputs come from the stock slot `0x645a3cb4 → 0x643349b8`. The
harness privately stages the byte at +0x0b and a halfword at +0xd00
within 0–4095. The static cap rule first substitutes 4095 for
zero, then shifts left by two and narrows to u16.

The function replaces each zero input gain with one in place.
For each coefficient row it accumulates the three terms
`trunc(coefficient × 32768 / gain)` with signed division. A
nonpositive sum gives the default integer 134,217,728. A positive
sum gives `floor(134217728 / sum)`. The original clamps each result
to 1 through the cap and stores the three results in order.

If bit 1 of the configuration byte is set, the middle input gain
is multiplied by four and narrowed to a halfword in place. Using
the preceding clamped middle output as a positive denominator,
the two outer outputs are recomputed as
`clamp(floor(newMiddleGain × oldOuterOutput / oldMiddleOutput))`.
The routine stores the first, third and middle outputs in that
order. The final middle output is the new middle gain without
an additional cap. The original restores SP and r4–r11. The
observed residual r0 is zero on the base route and the cap on
the extra route. No caller use of that residual is asserted.

The verifier runs 625 original native returns per extraction.
The fixtures cover individual coefficient positions, signed
truncation, negative and zero sums, clamp endpoints, default
gains, the two normalization routes and middle-gain narrowing.
It checks exact non-stack store order and values, destination
canaries, both original divider paths, executable/read ranges
and the native return. The runtime producer of the configuration
fields and later pixel effects remain open.

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected stock
SQLite index. Set PACKET to the directory containing both scripts,
and run from the project checkout with the pinned commits.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The coefficient terms and row sums use signed 64-bit arithmetic. The default membership check uses merged main and the #419 parent. Optional Git revisions can follow the index.

The twin replay receipt SHA-256 is
`ad3b11f2af8f88416d22388736a8af056a6deac6154e799a02560962a3e98217`.
Membership checks the original BLs, exact row, stock literal and
pointer, and the sole benign boundary mention on main and the
pinned peer refs including #419 and #421. One `SPEC_READY`
transition contributes about 0.000516 percentage points overall.

The higher-weight S1B photographic settings stay at their existing
grades. E1789, E1903 and E1904 verify local behavior, with APS-C
bounded at the settings-apply call when tracing is gated, frame
size at the shared event recorder, view angle at its settings
boundary and refocus at the message sender.

### verify.py

```python
"""Replay the stock CC matrix-derived gain coefficients on private records."""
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
ENTRY = 0x63ae89cc
CONFIG, SLOT = 0x643349b8, 0x645a3cb4
STACK, INPUT, MATRIX, OUT, RET = (0x10000000+i*4096 for i in range(5))
SP = STACK+2048
CODE = ((ENTRY,0x63ae8af6),(0x63d92986,0x63d92990),(0x63d3c1fe,0x63d3c210),
        (0x63d8dcce,0x63d8dcd6),(0x635d9b28,0x635da034),
        (0x63ac40c8,0x63ac40fe),(0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510))
DATA = ((0x63ae8af8,0x63ae8b00),(SLOT,SLOT+4),(CONFIG+0xb,CONFIG+0xc),(CONFIG+0xd00,CONFIG+0xd02),
        (INPUT,INPUT+6),(MATRIX,MATRIX+36),(OUT,OUT+6))
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12))


def oracle(rates, rows, limit, flag):
    gain = [max(1,x) for x in rates]
    cap = ((limit or 4095)*4) % 65536
    def clamp(value):
        return min(cap, value) if value>cap else max(1,value)
    results = []
    baseline_stores = [(INPUT+2*i,1) for i,x in enumerate(rates) if not x]
    for row in rows:
        total = sum((1 if a>=0 else -1)*(abs(a)*32768//b) for a,b in zip(row,gain))
        results.append(clamp(134217728//total if total>0 else 134217728))
    baseline_stores += [(OUT+2*i,x) for i,x in enumerate(results)]
    if flag & 2:
        gain[1] = gain[1]*4 % 65536
        middle = results[1]
        assert middle
        results = [clamp(gain[1]*results[0]//middle), gain[1],
                   clamp(gain[1]*results[2]//middle)]
        baseline_stores += [(INPUT+2,gain[1]),(OUT,results[0]),(OUT+4,results[2]),(OUT+2,results[1])]
    return gain,results,cap if flag&2 else 0,baseline_stores


def run(image):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {p for lo,hi in (*CODE,*DATA[:4]) for p in range(lo&~4095,(hi+4095)&~4095,4096)}:
        vm.mem_map(page,4096,5 if any(lo<page+4096 and hi>page for lo,hi in CODE) else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (STACK,INPUT,MATRIX,OUT,RET):
        vm.mem_map(page,4096,1 if page==MATRIX else 5 if page==RET else 3)
    writes=[]
    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
    def access(cpu,kind,a,n,value,_):
        if SP-320<=a<a+n<=SP:
            return
        assert any(lo<=a<a+n<=hi for lo,hi in DATA),(hex(a),n)
        if kind==u.UC_MEM_WRITE:
            assert n==2 and a in (INPUT,INPUT+2,INPUT+4,OUT,OUT+2,OUT+4)
            writes.append((a,value))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    digest=sha256()
    count=0
    for rates,rows,limit,flag in product(
        ((0,0,0),(1,16,257),(128,256,384),(4096,2048,65535),(65535,16384,32768)),
        (((0,0,0),(0,0,0),(0,0,0)),((4,0,0),(0,4,0),(0,0,4)),
         ((100,1700,31),(1000,129,600),(123,456,999)),
         ((4096,1024,511),(1,2,3),(32767,8192,32767)),
         ((-300,-1,-400),(-1,0,1),(-32768,0,32767))),
        (0,1,16,1023,4095),(0,1,2,3,0xff),
    ):
        gains,output,r0,expected_stores=oracle(rates,rows,limit,flag)
        vm.mem_write(INPUT,pack("<3H",*rates))
        vm.mem_write(MATRIX,pack("<9i",*(a for row in rows for a in row)))
        vm.mem_write(OUT,b"\xda"*16)
        vm.mem_write(CONFIG+0xb,bytes([flag]))
        vm.mem_write(CONFIG+0xd00,pack("<H",limit))
        saved=tuple(0x5fa4b000+i for i in range(8))
        for reg,value in zip(REG,(INPUT,MATRIX,OUT,0,*saved)):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        writes.clear()
        vm.emu_start(ENTRY|1,RET,count=7000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(r) for r in REG[4:])==saved
        assert vm.reg_read(REG[0])==r0,(flag,r0,vm.reg_read(REG[0]))
        assert bytes(vm.mem_read(INPUT,6))==pack("<3H",*gains)
        assert bytes(vm.mem_read(OUT,16))==pack("<3H",*output)+b"\xda"*10,(rates,rows,limit,flag,output,vm.mem_read(OUT,6).hex())
        assert writes==expected_stores, (rates, rows, limit, flag, writes, expected_stores)
        digest.update(pack("<7H",*gains,*output,r0))
        count+=1
    return {"cases":count,"image_sha256":SHA,"outputs_sha256":digest.hexdigest()}


if __name__=="__main__":
    assert __debug__
    blob=Path(sys.argv[1]).read_bytes()
    assert len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    print(json.dumps(run(blob),sort_keys=True,indent=2))
```

### membership.py

```python
"""Check exact index membership, CC native call sites and historical attribution."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import json
import re
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards
from verify import BASE, ENTRY, SHA, SLOT, CONFIG

REFS = ("dbc5b7e5", "0ff7464a")
# Indexed owners of the two original BLs into the verified callee.
CALLERS = ((0x63ae8b92, 0x63ae8b02), (0x63ae8de2, 0x63ae8c68))
NATIVE, INTERIOR = 0x63ae8b00, 0x63ae8b02
INCOMING = {
    (0x63ac6c36, 0x63ac6a98), (0x63ac6de6, 0x63ac6c5c),
    (0x63ac84ec, 0x63ac82a4), (0x63ac9778, 0x63ac9626),
    (0x63acca96, 0x63acc8bc),
}


def check_caller_entry(db, image, cs):
    def insn(va):
        return next(cs.disasm(image[va-BASE:va-BASE+4], va))

    def operation(va):
        word = insn(va)
        return word.mnemonic, word.op_str, word.size

    assert [operation(va) for va in (NATIVE, INTERIOR, 0x63ae8c3a, 0x63ae8c3c, 0x63ae8c40, 0x63ae8c42)] == [
        ("sub", "sp, #8", 2),
        ("push.w", "{r4, r5, r6, r7, r8, lr}", 4),
        ("add", "sp, #0xb8", 2),
        ("pop.w", "{r4, r5, r6, r7, r8, lr}", 4),
        ("add", "sp, #8", 2),
        ("bx", "lr", 2),
    ]
    assert operation(0x63ae8b06) == ("sub", "sp, #0xb8", 2)
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (INTERIOR,)).fetchall() == [
        (358, "code", "prologue")]
    assert not db.execute("SELECT 1 FROM function WHERE va=?", (NATIVE,)).fetchone()
    assert not db.execute("SELECT 1 FROM call_edge WHERE callee_va=?", (INTERIOR,)).fetchone()
    assert set(db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? AND kind='bl'", (NATIVE,))) == INCOMING
    for site, _ in INCOMING:
        assert operation(site) == ("bl", f"#{NATIVE:#x}", 4)


def membership(image, index, refs):
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    w=lambda va: unpack_from("<I",image,va-BASE)[0]
    assert 0x63ae89f8+w(0x63ae8af8)+w(0x63ae8afc)==SLOT and w(SLOT)==CONFIG
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        assert owner.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[(310,"code","prologue")]
        assert set(db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? AND kind='bl'",(ENTRY,)))==set(CALLERS)
        check_caller_entry(db, image, cs)
        for site,_ in CALLERS:
            i=next(cs.disasm(image[site-BASE:site-BASE+4],site))
            assert (i.mnemonic,i.op_str)==("bl",f"#{ENTRY:#x}")
    for ref in refs:
        hits=subprocess.check_output(
            ["git","grep","-i","-E",f"{ENTRY:#x}|{ENTRY}",ref,"--","docs"],text=True).splitlines()
        assert len(hits)==1 and hits[0].endswith(
            "original=((0x63ae89c4,0x63ae89cc),(SLOT,SLOT+4))"), (ref,hits)
        assert ":docs/evidence/1991-avcam-color-correction-average-and-gain-lanes.md:" in hits[0]
    return {"entry":hex(ENTRY),"size":310,"shard":"9R","denominator":58144,"refs":list(refs),
            "caller_native":hex(NATIVE),"caller_indexed_interior":hex(INTERIOR),
            "native_incoming":[hex(site) for site,_ in sorted(INCOMING)]}


if __name__=="__main__":
    assert __debug__
    stock,index=map(Path,sys.argv[1:3])
    print(json.dumps(membership(stock.read_bytes(),index,sys.argv[3:] or REFS),sort_keys=True,indent=2))
```
