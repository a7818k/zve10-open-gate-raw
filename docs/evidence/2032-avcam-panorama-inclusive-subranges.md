# E2032 — Panorama inclusive subrange compaction

The ILCE-6400 v2.00 stock ORIL comprises 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

The original panorama caller at `0x63d29e2a` calls `0x63d283ee`, which passes two inclusive ranges to the compaction routines below. The caller adjusts one endpoint for the 6-byte stream before the first call. The replay enters each callee on private records, independently of the caller's endpoint selection.

| Exact entry | Indexed bytes | Incoming BL | Consecutive record size |
| --- | ---: | --- | ---: |
| `0x63d28322` | 74 | `0x63d284a6` | 6 |
| `0x63d2836c` | 74 | `0x63d284b4` | 72 |

At entry r0 addresses an aligned descriptor with a u32 element count at +0 and the storage pointer at +8. r1 and r2 hold unsigned first and last indices. A null storage pointer, first greater than last, or last at least the original count bypasses all stores and returns the descriptor pointer. For each entry Capstone verifies `CMP r1,r2; BHI` for the first range test and `CMP r2,r3; BHS` for the count test. Otherwise the original calls the stock ARM copy routine at `0x63ab8098` for each element from first through last in increasing order. Source is element `first+i`, destination is element `i`, and length is the fixed size in the table. Then it sets the descriptor count to `last-first+1` and r0 holds the final destination address. Bytes after the selected prefix stay intact. A start of zero copies each record to its identical address.

The admitted local contract uses separate private descriptor, storage and stack, a word-aligned array base, enough readable and writable storage for the original record count, and address arithmetic within the supplied array. The fixtures test original counts zero through five, all first and last indices zero through five, both null and nonnull storage, two aligned buffer positions and differing record bytes. A further 48 controls use counts 1 and 5 and place `0x7fffffff`, `0x80000000`, or `0xffffffff` in one endpoint at a time, with the other set to zero. Each returns without a copy or store. The native 6-byte case can place a particular element at a two-byte alignment. The verifier checks original Thumb and ARM execution, ordered per-element copy arguments, allowed writes, exact final data and neighboring bytes, r0, SP and callee-saved registers. No allocator or image capture operation is part of this contract.

All 1,344 cases return through original instructions. 140 take the copy and count-update path, and 1,204 bypass it. The two exact S9R entries are absent from existing documentation and ledgers at `d6f385ec` and are distinct from the separately verified panorama default initializers. The complete local contracts support SPEC_READY.

## Reproduction

Use Unicorn 2.1.4, Capstone 5.0.7 and the corrected SQLite index. Place both scripts under `PACKET` and run from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" d6f385ec
```

Twin receipt SHA-256 is `3e0e3eb9a99150e349185a7812c7f78070571070d05700b83267e0137c5dfb99`.

### verify.py

```python
"""Replay stock panorama inclusive range compaction with its original copy helper."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRIES=(0x63d28322,0x63d2836c)
COPY=0x63ab8098
OBJ,BUF,STACK,RET=(0x1ee00000+i*4096 for i in range(4))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    blob=Path(path).read_bytes()
    assert __debug__ and len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    return blob


def run(blob,part,extent,first,last,offset):
    entry=ENTRIES[part]
    stride=(6,72)[part]
    valid=offset is not None and first<=last<extent
    count=last-first+1 if valid else extent
    old=bytes((i*3+i//stride*41+17)&255 for i in range(4096))
    expected=bytearray(old)
    if valid:
        expected[offset:offset+stride*count]=old[offset+stride*first:offset+stride*(last+1)]
    address=0 if offset is None else BUF+offset
    calls=[]
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for a in (entry&~4095,COPY&~4095):
        vm.mem_map(a,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(a,blob[a-BASE:a-BASE+4096])
    for p in (OBJ,BUF,STACK):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    record=pack("<III",extent,0xa47153d2,address)+b"\xcd"*32
    vm.mem_write(OBJ,record)
    vm.mem_write(BUF,old)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,([OBJ,first,last][i] if i<3 else 0x67900000+i))
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    def code(cpu,pc,n,_):
        assert entry<=pc<pc+n<=entry+74 or COPY<=pc<pc+n<=0x63ab8290,hex(pc)
        if pc==COPY:
            calls.append([cpu.reg_read(r) for r in REG[:3]])
    def write(cpu,kind,a,n,v,_):
        assert SP-64<=a<a+n<=SP or (valid and (
            (a,n,v)==(OBJ,4,count) or address<=a<a+n<=address+stride*count)), (hex(a),n,v)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    vm.emu_start(entry|1,RET,count=3000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:12]]==[0x67900000+i for i in range(4,12)]
    assert vm.reg_read(REG[0])==(address+stride*(count-1) if valid else OBJ)
    assert calls==([[address+stride*i,address+stride*(first+i),stride] for i in range(count)] if valid else [])
    assert vm.mem_read(OBJ,len(record))==pack("<I",count)+record[4:]
    assert vm.mem_read(BUF,4096)==expected
    return [entry,extent,first,last,offset,calls]


def main(blob):
    rows=[run(blob,part,extent,first,last,offset)
          for part,extent,first,last,offset in product(range(2),range(6),range(6),range(6),(16,28,None))]
    high_indices=(0x7fffffff,0x80000000,0xffffffff)
    controls=[run(blob,part,extent,first,last,offset)
              for part,extent,offset,high in product(range(2),(1,5),(16,28),high_indices)
              for first,last in ((high,0),(0,high))]
    assert not any(row[-1] for row in controls)
    rows.extend(controls)
    print(json.dumps({"image_sha256":SHA,"cases":len(rows),"accepted":sum(bool(r[-1]) for r in rows),
                      "high_index_controls":len(controls),"case_sha256":sha256(json.dumps(rows).encode()).hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check the panorama compaction call chain and exact corrected index rows."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, COPY, ENTRIES, SHA, stock

OWNER=0x63d283ee
EDGES=((0x63d284a6,ENTRIES[0],OWNER),(0x63d284b4,ENTRIES[1],OWNER),
       (0x63d29e2a,OWNER,0x63d29dee))


def verify(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(a):
        i=next(decoder.disasm(image[a-BASE:a-BASE+4],a))
        return i.mnemonic,i.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for entry in ENTRIES:
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (74,"code","prologue")]
        for site,target,caller in EDGES:
            assert db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=?",(target,)).fetchall()==[(site,caller)]
            assert insn(site)==("bl",f"#{target:#x}")
        for entry in ENTRIES:
            limit=entry+0x46
            assert insn(entry+0x12)==("cmp","r1, r2")
            assert insn(entry+0x14)==("bhi",f"#{limit:#x}")
            assert insn(entry+0x18)==("cmp","r2, r3")
            assert insn(entry+0x1a)==("bhs",f"#{limit:#x}")
        for site in (0x63d2835c,0x63d283a6):
            assert insn(site)==("blx",f"#{COPY:#x}")
    for ref in refs:
        for entry in ENTRIES:
            result=subprocess.run(["git","grep","-il",f"{entry:x}",ref,"--","docs"],capture_output=True)
            assert result.returncode==1,result.stdout
    return {"entries":[hex(a) for a in ENTRIES],"shard":"9R","refs":refs}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["d6f385ec"]),indent=2))
```
