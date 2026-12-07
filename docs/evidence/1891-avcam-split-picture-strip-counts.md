# E1891 — Still-image split-copy sizing

The source is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-row index used here has SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`.

## JPEG report attribution

The original setup before the E1863 reporters starts with `mov r3,r0` and a literal load at `0x639f56e8` and `0x639f5710`. The next instructions save the untouched incoming r1 at `0x639f56f0` and `0x639f5718`, respectively. The complete original sequence preserves the word for the two report operands already documented in E1863. The corrected index provides no incoming edge to either setup address or its interior prologue. The exact image has no odd absolute pointer for these four addresses. These bounded checks leave the upstream producer unresolved. E1863's three tag grades remain LOCATED. Neither reporter executes in this replay.

## Independent original split sizing

| Original class | Exact S9R owner | Indexed bytes | Table slot | Exclusive stop | Fixtures |
| --- | --- | ---: | --- | --- | ---: |
| `ModuleSplitDecodeCopy` | `0x63c7018e` | 278 | `0x644ea20c` | `0x63c701ce` | 11 |
| `ModuleSplitDecodeCopy` | `0x63c702b4` | 400 | `0x644ea208` | `0x63c70314` | 33 |
| `ModuleSplitDecodeCopyRotate` | `0x63c70672` | 290 | `0x644ea240` | `0x63c706b4` | 11 |

The replay uses aligned, disjoint records and a private aligned stack. Each parent uses a u16 prepared extent and the original threshold 8,188. An extent at or below the threshold produces count one. With an extent above the threshold the native helper computes the ceiling of extent divided by the selected step. For positive u16 extents the resulting counts fit the byte used by the last two parents.

- The first parent copies 268 bytes from object +0x48c to frame +0x18. Its extent comes from copied offset +0x58. At the stop, r11 holds the count. R4 holds zero at or below the threshold and 8,188 otherwise.
- The second and third parents copy the 24 bytes at object +0x440 to the output record in r2. Their extents come from object +0x3d8 and +0x3da, respectively. The second parent reads the word at `(*(r1+4)) + 0x64` only above the threshold. Equality to one selects a step of 8,128, the original 8,188 threshold rounded down to a multiple of 64. Other tested word values retain the step of 8,188. The resulting count is stored as a word at frame +0x10. The third parent uses 8,188 and holds the count in r9.

The fixtures distinguish the threshold at 8,187/8,188/8,189, the step boundaries at 16,256/16,257 and 16,376/16,377, and the top u16 extent. The first parent verifies an exact stack copy from a prepared record. The other two verify the full 24-byte output and its eight untouched trailing canary bytes. All 55 cases check the original stop PC, frame size and exact non-stack data-byte access multiplicity, and execute the original division, temporary constructor and record load/store instructions as applicable. The verified counts are for split planning. The output JPEG byte count, subsequent split traversal and full parent returns remain open. LOCATED is proposed for these three exact parents.

## Reproduction

Use Python and Unicorn 2.1.4. Use the image-matched SQLite index enriched with original xrefs for membership. Optional ledger paths follow the database argument.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

Both receipts match SHA-256 `3dc6be6866ced22cf1f7a45bdd5be2d2d51177aeb3783f469db2a2b724c91c6e`. Exact owner addresses were absent from evidence and av-cam ledgers at main `16ac893` and #299 `6c35a75`, #306 `45b01fe`, and #307 `831fc8e`.

### verify.py

```python
"""Replay bounded original split-copy sizing windows."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=512,
           end=None,stack_bytes=0):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
    pages={}
    writes=[]
    reads=[]
    pcs=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)

    def memory(machine,kind,addr,n,value,_):
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            reads.append((addr,n))
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.emu_start(entry|1,end,count=limit)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==end
    return (tuple(vm.reg_read(reg) for reg in REGS), vm.reg_read(arm.UC_ARM_REG_SP),
            writes, reads, pcs, [bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch],
            bytes(vm.mem_read(SP-stack_bytes,stack_bytes)))
from collections import Counter
from struct import pack_into

COPY_FIRST, COPY_RECORD, ROTATED = 0x63C7018E, 0x63C702B4, 0x63C70672
LIMIT = 8188
MATH = ((0x636B471C,0x636B472A),(0x63C66D4C,0x63C66D5C),(0x635D9DA0,0x635DA022))
LITERALS = ((0x636B472C,0x636B4734),(0x645A68AC,0x645A68B0))
BASE_READS = [(0x636B472C,8),(0x645A68AC,4)]


def span(ranges):
    return Counter(i for lo, size in ranges for i in range(lo, lo+size))


def unit_count(extent, step):
    return 1 if extent <= LIMIT else (extent + step - 1) // step


def first(extent):
    # Input bytes come from an already prepared picture record.
    source = bytearray((37*i+11)&255 for i in range(0x10C))
    pack_into("<H", source, 0x58, extent)
    regs, sp, writes, reads, trace, memory, stack = replay(COPY_FIRST, {0:DEST},
        ((COPY_FIRST,0x63C701CE),(0x63AB8098,0x63AB8200),*MATH), original=LITERALS,
        readonly=((DEST+0x48C,DEST+0x598),), staged=((DEST+0x48C,source),),
        end=0x63C701CE,stack_bytes=0x170)
    frame=SP-0x150
    assert sp==frame and not writes and not memory
    assert span(reads)==span([(DEST+0x48C,len(source)),*BASE_READS])
    assert regs[11]==unit_count(extent,LIMIT) and regs[4]==(LIMIT if extent>LIMIT else 0)
    pos=frame-(SP-len(stack))+0x18
    assert stack[pos:pos+len(source)]==source
    return [extent,regs[11],regs[4],len(trace),sha256(source).hexdigest()]


def record(entry, extent, flag):
    is_rotate=entry==ROTATED
    axis=0x3DA if is_rotate else 0x3D8
    end=0x63C706B4 if is_rotate else 0x63C70314
    source=bytearray((53*i+extent)&255 for i in range(0x460))
    pack_into("<H",source,axis,extent)
    box=bytes(source[0x440:0x458])
    code=[(entry,end),*MATH]
    if not is_rotate:
        code.append((0x63C702A4,0x63C702B4))
    reads=[(DEST+axis,2),(DEST+axis,2),(DEST+0x440,24),*BASE_READS]
    if not is_rotate and extent>LIMIT:
        reads += [(B+4,4),(A+0x64,4)]
    regs, sp, writes, observed, trace, (actual,), stack=replay(entry,{0:DEST,1:B,2:B+0x100},
        code,readonly=((DEST,DEST+len(source)),(B+4,B+8),(A+0x64,A+0x68)),
        original=LITERALS,scratch=((B+0x100,B+0x120),),
        staged=((DEST,source),(B+4,pack("<I",A)),(A+0x64,pack("<I",flag)),(B+0x100,b"\x95"*32)),
        end=end,stack_bytes=0x60)
    assert span(observed)==span(reads),(hex(entry),observed,reads)
    assert span((address,size) for address,size,_ in writes)==span([(B+0x100,24)])
    assert actual==box+b"\x95"*8
    if is_rotate:
        assert sp==SP-0x38
        count=regs[9]
    else:
        assert sp==SP-0x48
        count=unpack_from("<I",stack,sp-(SP-len(stack))+0x10)[0]
        expected_step=0 if extent<=LIMIT else (8128 if flag==1 else LIMIT)
        assert regs[5]==expected_step
    assert count==unit_count(extent,8128 if not is_rotate and flag==1 else LIMIT)
    return [extent,flag,count,len(trace),sha256(actual).hexdigest()]


if __name__=="__main__":
    extents=(16,640,8187,8188,8189,16256,16257,16376,16377,32768,65535)
    assert orig(0x639F56E8,10).hex()== "0346074810b578440c46"
    assert orig(0x639F5710,10).hex()== "0346074810b578440c46"
    print(json.dumps({"image_sha256":SHA,"first":[first(n) for n in extents],
                      "copy":[record(COPY_RECORD,n,f) for n in extents for f in (0,1,2)],
                      "rotate":[record(ROTATED,n,0) for n in extents]},indent=2))
```

### membership.py

```python
"""Check indexed ownership and original class/call provenance."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
import json
import sqlite3
import sys

from tools.research import avcam_shards

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS = ((0x63C7018E, 278), (0x63C702B4, 400), (0x63C70672, 290))
SLOTS = (
    (0x644EA1D8, 0x644EA20C, 0x63C7018E, b"21ModuleSplitDecodeCopy"),
    (0x644EA1D8, 0x644EA208, 0x63C702B4, b"21ModuleSplitDecodeCopy"),
    (0x644EA210, 0x644EA240, 0x63C70672, b"27ModuleSplitDecodeCopyRotate"),
)
REPORTS = (0x639F56E8, 0x639F56EC, 0x639F5710, 0x639F5714)


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    database = Path(sys.argv[2]).resolve()
    db = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)

    def word(address):
        return unpack_from("<I", image, address - BASE)[0]

    for entry, size in ROWS:
        assert owners.get(entry, "9R") == "9R"
        assert db.execute("SELECT size, region, origins FROM function WHERE va=?", (entry,)).fetchall() == [
            (size, "code", "prologue")
        ]
    for header, slot, target, name in SLOTS:
        assert word(header) == 0 and word(slot) == target | 1
        name_offset = word(word(header + 4) + 4) - BASE
        assert image[name_offset:].split(b"\0", 1)[0] == name
    for entry in REPORTS:
        assert db.execute("SELECT site_va FROM call_edge WHERE callee_va=?", (entry,)).fetchall() == []
        assert image.find(pack("<I", entry | 1)) == -1
    for name in sys.argv[3:]:
        ledger = Path(name).read_text().lower()
        assert all(f"{entry:08x}" not in ledger and str(entry) not in ledger for entry, _ in ROWS), name
    print(json.dumps({"denominator": 58144, "image_sha256": SHA, "index_sha256": sha256(database.read_bytes()).hexdigest(),
                      "shard": "9R", "rows": [[hex(va), size] for va, size in ROWS],
                      "slots": [[hex(header), hex(slot), hex(target), name.decode()] for header, slot, target, name in SLOTS],
                      "report_addresses_with_no_indexed_bl_or_odd_pointer": [hex(va) for va in REPORTS],
                      "checked_ledgers": len(sys.argv) - 3}, indent=2))


if __name__ == "__main__":
    main()
```
