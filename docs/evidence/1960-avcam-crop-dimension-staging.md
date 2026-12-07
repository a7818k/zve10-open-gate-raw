# E1960 — Eight-word crop dimension staging

The stock Thumb function at `0x63cbed48` writes eight words derived from two ordinary crop records. The corrected 58,144-entry index assigns its 376-byte prologue to S9R. The E1950 crop adapter at `0x63cbb6b0` calls it at `0x63cbb798` after the paired record transfer, staging its four register arguments and seven stack pointers. The second indexed BL reaches the same entry from `0x63cbc15c` at `0x63cbc198`. This is one new SPEC_READY entry. E1950 identifies the adapter. E1953 in PR #396 and E1957 in PR #398 describe separate crop routines. This record credits only the eight-word staging routine.

## Local contract

Use disjoint word-aligned readable input records and eight distinct aligned writable output words. AAPCS input r0 addresses the first record, r1 the descriptor, r2 the flag and r3 the first output. Seven more output pointers occupy entry-SP offsets 0 through 24 in increasing order. The normal E1950 call zero-extends a byte from caller state into r2. The local code tests r2 for zero. It tests the full descriptor word +4 for equality to 1. Let x and z be the descriptor words at +8 and +0x10, and a, b, c and d the first record's four words at +0x70 through +0x7c. z is only read on paths where descriptor +4 differs from 1.

Let U be the branch's rounded constant, W = 18 × U, K = 2 × U × c, O = x + 2 × U × a + W × b and D = z − x. The native alignment helper rounds the supplied positive constant up to a multiple of 4. All output arithmetic uses low 32-bit words, so negative mathematical differences are stored modulo 2³². Output words below appear in pointer order. The r0 column records the original machine return value.

| Descriptor +4 | Flag | U | Output words | r0 |
| --- | --- | ---: | --- | --- |
| 1 | nonzero | 56 | O, K, W−K, d−1, 0, 0, 0, 0 | W |
| 1 | zero | 80 | O, K, 7W−K, 2, W−K−14W, d−1, 0, 0 | W−K |
| Other | nonzero | 84 | O, K, D−K, 1, W−K−D, d−1, 0, 0 | W−K |
| Other | zero | 48 | O, K, D−K, 1, 7W−K−D, 2, W−D−K−14W, d−1 | W |

The original executes from the exact prologue through incoming LR with only the image routine and its native local alignment helper allowed. Each run checks ordered 32-bit output stores, full canary and input records, the helper arguments, expected non-stack read footprint, r0, restored r4–r12 and original SP. The helper itself has no exact function-index row. The 320-case corpus independently stages the four paths with 48, 16, 192 and 64 returns in the table's branch order. It includes nonzero byte values 1, 0x80, 0xff, both a full-word 0x101 and high-bit full descriptor word discriminator, and subtractive cases crossing zero. Independent x, z, a, b, c, d and permuted output pointers distinguish the fields. The enclosing adapter, physical dimensions and caller-specific units for these words remain outside the contract.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7. The verifier independently checks each local stock ILCE-6400 v2.00 ORIL extraction against 16,674,456 bytes at `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `PACKET` to this directory and use the corrected SQLite index from the pinned image. The optional Git revision arguments give exact peer documentation overlap checks. The local membership receipt uses `21ac1d48`, `9b8b258d`, `275601aa` and `fcaee18e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 21ac1d48
```

The two receipts match SHA-256 `837a7730ba6610293014cad289d443c1bfe5cb9167fd533c06bcc175e4d93d39`.

### verify.py

```python
"""Replay stock Thumb dimension-record arithmetic with an independent word oracle."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import random
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, HELPER = 0x63cbed48, 0x63cbb0e2
STACK, SOURCE, DESC, OUT, RET = (0x11000000 + i*4096 for i in range(5))
SP = STACK + 0x800
REGS = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
RANGES = ((ENTRY,ENTRY+376),(HELPER,HELPER+12))
MASK = 0xffffffff


def stock(path):
    if not __debug__:
        raise RuntimeError("Run the verifier with assertions enabled")
    image=Path(path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def oracle(mode, flag, x, z, a, b, c, d):
    delta=z-x
    if mode==1:
        unit=56 if flag else 80
    else:
        unit=84 if flag else 48
    width=18*unit
    cut=2*unit*c
    origin=x+2*unit*a+width*b
    if mode==1 and flag:
        outputs=(origin,cut,width-cut,d-1,0,0,0,0)
        result=width
    elif mode==1:
        outputs=(origin,cut,7*width-cut,2,width-cut-14*width,d-1,0,0)
        result=width-cut
    elif flag:
        outputs=(origin,cut,delta-cut,1,width-cut-delta,d-1,0,0)
        result=width-cut
    else:
        outputs=(origin,cut,delta-cut,1,7*width-cut-delta,2,width-delta-cut-14*width,d-1)
        result=width
    return tuple(value&MASK for value in outputs),result&MASK


def replay(image, mode, flag, fields, layout):
    x,z,a,b,c,d=fields
    expected,result=oracle(mode,flag,*fields)
    source=bytearray(b"\xb6"*4096)
    desc=bytearray(b"\xc7"*4096)
    initial=bytearray(b"\xd5"*4096)
    pack_into("<4I",source,0x70,a,b,c,d)
    pack_into("<II",desc,4,mode,x)
    pack_into("<I",desc,0x10,z)
    pointers=tuple(OUT+offset for offset in layout)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for lo,_ in RANGES:
        page=lo&~4095
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for page,record,perms in ((SOURCE,source,u.UC_PROT_READ),(DESC,desc,u.UC_PROT_READ),
                              (OUT,initial,u.UC_PROT_READ|u.UC_PROT_WRITE)):
        vm.mem_map(page,4096,perms)
        vm.mem_write(page,bytes(record))
    vm.mem_write(SP,pack("<7I",*pointers[1:]))
    for i,reg in enumerate(REGS):
        vm.reg_write(reg,(SOURCE,DESC,flag,pointers[0])[i] if i<4 else 0xac170000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes,helper_args=[],[],[]
    expected_reads={(SOURCE+o,4) for o in range(0x70,0x80,4)}
    expected_reads.update(((DESC+4,4),(DESC+8,4)))
    if mode!=1:
        expected_reads.add((DESC+0x10,4))
    if not (mode==1 and flag):
        expected_reads.add((pointers[1],4))

    def code(machine,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in RANGES),hex(pc)
        if pc==HELPER:
            helper_args.append((machine.reg_read(REGS[0]),machine.reg_read(REGS[1])))

    def mem(_machine,kind,address,size,value,_):
        if kind==u.UC_MEM_WRITE:
            if SP-40<=address<address+size<=SP:
                return
            assert size==4 and address in pointers,(hex(address),size)
            writes.append((address,value&MASK))
        else:
            if SP-40<=address<address+size<=SP+28:
                return
            assert (address,size) in expected_reads,(hex(address),size)
            reads.append((address,size))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    vm.emu_start(ENTRY|1,RET,count=220)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REGS[4:]]==[0xac170000+i for i in range(4,13)]
    assert vm.reg_read(REGS[0])==result
    assert helper_args==[((0x37 if flag else 0x4d) if mode==1 else (0x51 if flag else 0x2d),4)]
    assert set(reads)==expected_reads
    assert writes==list(zip(pointers,expected))
    for offset,word in zip(layout,expected):
        pack_into("<I",initial,offset,word)
    assert vm.mem_read(OUT,4096)==initial
    assert vm.mem_read(SOURCE,4096)==source and vm.mem_read(DESC,4096)==desc
    return pack("<9I",*expected,result)


def main(image):
    rng=random.Random(1958)
    digest=sha256()
    groups={}
    for mode,flag in product((0,1,2,0x101,0x80000000),(0,1,0x80,0xff)):
        for _ in range(16):
            x=rng.randrange(0,4096)
            z=x+rng.randrange(128,4097)
            fields=(x,z,rng.randrange(0,20),rng.randrange(0,8),rng.randrange(0,8),rng.randrange(1,9))
            layout=rng.sample(tuple(range(4,4092,4)),8)
            digest.update(replay(image,mode,flag,fields,layout))
            key=f"mode_{'1' if mode==1 else 'other'}_flag_{'nonzero' if flag else 'zero'}"
            groups[key]=groups.get(key,0)+1
    print(json.dumps({"image_sha256":SHA,"entry":hex(ENTRY),"returns":sum(groups.values()),
                      "groups":groups,"output_sha256":digest.hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify native callers, index ownership and exact prior evidence mentions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, HELPER, SHA, stock

EDGES = ((0x63cbb798,0x63cbb6b0),(0x63cbc198,0x63cbc15c))
ALIGN_SITES = (0x63cbed6e,0x63cbedb2,0x63cbee0a,0x63cbee60)


def main(image,database,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def call(site,target):
        instruction,=decoder.disasm(image[site-BASE:site-BASE+4],site)
        assert (instruction.mnemonic,int(instruction.op_str[1:],0))==("bl",target)

    path=Path(database).resolve().as_uri()+"?mode=ro"
    with sqlite3.connect(path,uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size, region, origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (376,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(site,caller,"bl") for site,caller in EDGES]
        assert db.execute("SELECT va FROM function WHERE va=?",(HELPER,)).fetchall()==[]
        for site, _ in EDGES:
            call(site,ENTRY)
        for site in ALIGN_SITES:
            call(site,HELPER)
    for ref in refs:
        matches=subprocess.run(["git","grep","-il",f"{ENTRY:08x}",ref,"--","docs"],
                               capture_output=True,text=True)
        assert matches.returncode==1 and not matches.stdout,(ref,matches.stdout,matches.stderr)
    print(json.dumps({"image_sha256":SHA,"entry":hex(ENTRY),"size":376,"domain":"9R",
                      "index_functions":58144,"incoming_sites":[hex(site) for site,_ in EDGES],
                      "local_alignment_sites":[hex(site) for site in ALIGN_SITES],
                      "checked_refs":refs},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["21ac1d48"])
```
