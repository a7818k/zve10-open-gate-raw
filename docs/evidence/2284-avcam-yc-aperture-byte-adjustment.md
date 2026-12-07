# E2284 — YC aperture-byte threshold and offset adjustment

E1861 and E1865 identify the original YC CalcApgain caller `0x6399efc0`. At its three BL sites `0x6399f09e`, `0x6399f2fe`, and `0x6399f360`, the caller sets r0 and r1 to adjacent bytes at output +2 and +3 and sign-extends the input byte at +0x80 into r2. The successive r3 settings at those three sites are 1, 1, and 0. The original adjustment function begins at `0x639979e0`. Its S9R row is 508 bytes, including the two literal words after the last native return at `0x63997bca`.

The original dispatch index is `u32(r2+4)`. Indices 0–3 use floor-at-zero subtraction in both output lanes. Indices 5–8 add both offsets and retain the low byte. Index 4 and every index above 8 return without reading output or calibration memory. The two original dispatch tables cover these same index groups. The r3 zero case uses the pointer in stock slot `0x645a3298`, which contains `0x64422748`. A nonzero r3 uses stock slot `0x645a9af4`, which contains `0x644248a8`.

| Dispatch index | r3=0 calibration byte offsets | r3≠0 calibration byte offsets |
| --- | --- | --- |
| i=0–3 | 0x433−i, 0x42b−i | 0x1bd−2i, 0x1bc−2i |
| i=5–8, j=i−5 | 0x42c+j, 0x424+j | 0x1af+2j, 0x1ae+2j |

Both routes that write an output read and store the first byte before reading and storing the second. If the output pointers alias, the second operation consumes the already updated byte. The original returns the first pointer and preserves the callee-saved registers and SP.

Each stock extraction reproduced 9,174 complete native returns. These include 4,286 additions, 4,168 subtractions, and 720 no-op cases. The corpus includes 1,033 aliased destinations, 2,774 cases with addition wrap, and 851 cases with equality at a subtraction threshold. The verifier checks both output reads, both calibration-byte reads, the selected pointer-slot read, ordered writes, the full output page and stack canaries. The no-memory-observer variant independently matches the same outputs and case transcript. The calibration RAM contents are private fixtures at the original stock addresses. The proof establishes the local transformation and its encoded selection. The origins and image effects of the calibration bytes remain open.

Only this exact entry advances from UNMAPPED to SPEC_READY. The related CAP coring interpolation owner `0x6399dd10` has separate original mode-dependent interpolation inputs and is outside this replay. The checked baselines `b0716cbf`, `c4b9d72e`, and `f378be83`, plus local peer #636 `e8a744e2`, show no prior exact credit for this entry.

## Reproduction

Save both scripts under PACKET. Use Python assertions, Capstone, Unicorn and the corrected 58,144-row index. The two original ILCE-6400 v2.00 stock extracts contain 16,674,456 bytes at base `0x635c6000` and have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf c4b9d72e
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf c4b9d72e
```

Matching receipt SHA-256 is `11bc0dc5d467dfd7d96328c1d0404d733be4a011e157e3ed6c261c7c36983abe`.

### verify.py

```python
"""Replay the original paired aperture-byte adjustment against a scalar model."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, CEILING = 0x639979e0, 0x63997bcc
BANKS = ((0x645a3298,0x64422748),(0x645a9af4,0x644248a8))
DATA, STACK, END = 0x24600000, 0x24601000, 0x24602000
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
MASK = 0xffffffff


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def replay(image, observe):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page, prot in ((ENTRY&~4095,5),*((slot&~4095,1) for slot,_ in BANKS)):
        vm.mem_map(page,4096,prot)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for _,base in BANKS:
        vm.mem_map(base&~4095,4096,u.UC_PROT_READ)
    for page in (DATA,STACK):
        vm.mem_map(page,4096,3)
    reads, writes = [], []
    digest = sha256()

    def code(cpu,pc,size,_):
        assert ENTRY<=pc<pc+size<=CEILING, hex(pc)

    def memory(cpu,kind,addr,size,value,_):
        if SP-12<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert addr in (DATA+19,DATA+27) and size==1
            writes.append((addr,value&255))
        else:
            reads.append((addr,size))

    vm.hook_add(u.UC_HOOK_CODE,code)
    if observe:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    def offsets(selector, active):
        if selector<4:
            return (0x1bd-2*selector,0x1bc-2*selector) if active else (0x433-selector,0x42b-selector)
        slot = selector-5
        return (0x1af+2*slot,0x1ae+2*slot) if active else (0x42c+slot,0x424+slot)

    counts = dict(returns=0,additions=0,subtractions=0,unchanged=0,aliased=0,wrapped=0,equal=0)
    cals = {base:bytearray(4096) for _,base in BANKS}
    for level in (1,27,129,241):
        for _,base in BANKS:
            cal = cals[base]
            for offset in range(0x1ae,0x434):
                cal[(base&4095)+offset] = (level+29*offset+(base&255))&255
            vm.mem_write(base&~4095,bytes(cal))
        for selector,gate,alias in product((-5,-4,-3,-2,-1,0,1,2,3,4,5,0x80000000,0x7fffffff),
                                            (0,1,0x80000000), (False,True)):
            SLOT,CAL = BANKS[bool(gate)]
            cal = cals[CAL]
            table = (selector+4)&MASK
            usable = table<9 and table!=4
            adds = table>4
            a,b = (DATA+19,DATA+19 if alias else DATA+27)
            offsets_pair = offsets(table,gate) if usable else (0,0)
            t,u8 = [cal[(CAL&4095)+o] for o in offsets_pair]
            sample = sorted({0,1,255,t,max(0,t-1),min(255,t+1),u8,max(0,u8-1),min(255,u8+1)})
            for x,y in product(sample,sample):
                if alias and x!=y:
                    continue
                input_page = bytearray([0x8b])*4096
                input_page[a-DATA], input_page[b-DATA] = x,y
                want = input_page.copy()
                expected_writes = []
                if usable:
                    first = ((x+t)&255) if adds else max(0,x-t)
                    second_input = first if alias else y
                    second = ((second_input+u8)&255) if adds else max(0,second_input-u8)
                    want[a-DATA], want[b-DATA] = first,second
                    expected_writes = [(a,first),(b,second)]
                    counts["additions" if adds else "subtractions"] += 1
                    counts["wrapped"] += int(adds and (x+t>255 or second_input+u8>255))
                    counts["equal"] += int(not adds and (x==t or second_input==u8))
                else:
                    counts["unchanged"] += 1
                vm.mem_write(DATA,bytes(input_page))
                vm.mem_write(STACK,b"\x5b"*4096)
                args = [a,b,selector&MASK,gate] + [0x44101000+i for i in range(4,13)]
                for reg,value in zip(REG,args):
                    vm.reg_write(reg,value)
                vm.reg_write(arm.UC_ARM_REG_SP,SP)
                vm.reg_write(arm.UC_ARM_REG_LR,END|1)
                reads.clear()
                writes.clear()
                vm.emu_start(ENTRY|1,END,count=100)
                assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
                assert vm.reg_read(REG[0])==a and [vm.reg_read(r) for r in REG[4:12]]==args[4:12]
                if observe:
                    assert writes==expected_writes, (table,gate,alias,x,y,writes,expected_writes)
                    measured = [(addr,size) for addr,size in reads if CAL<=addr<CAL+0x434]
                    assert measured==[(CAL+o,1) for o in offsets_pair] if usable else not measured
                    assert [(addr,size) for addr,size in reads if DATA<=addr<DATA+4096]==(
                        [(a,1),(b,1)] if usable else [])
                    assert sum(addr==SLOT for addr,_ in reads)==int(usable)
                assert vm.mem_read(DATA,4096)==want
                assert vm.mem_read(STACK,0x7f4)==b"\x5b"*0x7f4
                assert vm.mem_read(SP,0x800)==b"\x5b"*0x800
                counts["returns"] += 1
                counts["aliased"] += alias
                digest.update(repr((selector,gate,alias,x,y,offsets_pair,expected_writes)).encode())
    assert all(vm.mem_read(base&~4095,4096)==data for base,data in cals.items())
    return dict(image=SHA,cases=counts,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    image = stock(sys.argv[1])
    result = replay(image,True)
    assert replay(image,False)==result
    print(json.dumps(result,sort_keys=True))
```

### membership.py

```python
"""Verify exact aperture helper ownership, selector tables and original callers."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BANKS, BASE, ENTRY, SHA, stock

PARENT = 0x6399efc0
SITES = (0x6399f09e,0x6399f2fe,0x6399f360)
REFS = ("b0716cbf","c4b9d72e","f378be83")


def check(image,index,refs):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(pc):
        insn, = decoder.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]

    label = b"YC: CalcApgain: ApiIdx = 0x%x\0"
    assert image[0x63f2a3b1-BASE:0x63f2a3b1-BASE+len(label)]==label
    for site, flag in zip(SITES,(1,1,0),strict=True):
        for pc, expected in ((site-10,("adds","r0, r6, #2")), (site-8,("adds","r1, r6, #3")),
                             (site-6,("ldrsb.w","r2, [r4, #0x80]")),
                             (site-2,("movs",f"r3, #{flag}")), (site,("bl",f"#{ENTRY:#x}"))):
            assert op(pc)==expected,(hex(pc),op(pc),expected)
    got = (0x639979ea+word(0x63997bcc))&0xffffffff
    assert got==0x645a21e4
    for (slot,base),literal in zip(BANKS,(0x63997bd4,0x63997bd0),strict=True):
        assert got+word(literal)==slot and word(slot)==base
    for table,fmt,targets in (
        (0x639979f6,"<9H",(0x63997a08,0x63997a26,0x63997a44,0x63997a62,0x63997bca,
                         0x63997a80,0x63997a96,0x63997aac,0x63997ac2)),
        (0x63997ae0,"<9B",(0x63997aea,0x63997b08,0x63997b26,0x63997b44,0x63997bca,
                         0x63997b6c,0x63997b82,0x63997b98,0x63997bb2))):
        assert tuple(table+2*n for n in unpack_from(fmt,image,table-BASE))==targets
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals = avcam_shards._signals(db)
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("select 1 from string_ref where function_va=? and string_va=?",
                          (PARENT,0x63f2a3b1)).fetchone()
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (508,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==[(site,PARENT,"bl") for site in SITES]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text = subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in text.splitlines())
        hits = subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence",
                              "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),shard="S9R",indexed_bytes=508,
                          sites=[hex(site) for site in SITES],refs=refs),sort_keys=True))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS)
```
