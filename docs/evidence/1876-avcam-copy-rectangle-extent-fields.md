# E1876 — Rectangle copy and rotated-copy extent fields

The packaged ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index used here has SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`. It includes two distinct S9R prologue rows. Original offset-to-top-zero tables contain the exact Thumb pointers and typeinfo names.

| Original type | Entry | Header | Slot | Indexed bytes | Executed body bytes |
| --- | --- | --- | --- | ---: | ---: |
| `ModuleSplitDecodeCopy` | `0x63c6ffb4` | `0x644ea1d8` | `0x644ea1fc` | 72 | 72 |
| `ModuleSplitDecodeCopyRotate` | `0x63c704c4` | `0x644ea210` | `0x644ea234` | 74 | 72 |

Both original returns are at entry +70. The second index span includes the first halfword of the adjacent routine. The verifier rejects execution outside the 72-byte body. E1874 covers separate entries in the same classes, including the subsequent copy and rotation write-back routines.

## Local record contract

The methods take a writable object in r0 and an aligned link record in r1 with a pointer at +4 to a separate readable source. The object, link, source and stack occupy disjoint memory. The original copies 24 source bytes at +0x44 into the object at +0x114, then reads back that span and copies it to +0xfc. Both zero-extend the object's unsigned halfword at +0x8a and publish it as a word at +0x370.

The final two output words differ by class. Copy writes unsigned source halfwords +0x5a and +0x56 to object +0x134 and +0x138, respectively. CopyRotate writes +0x58 and +0x54 to the same destinations. Distinct values in all four positions distinguish the variants. Values with the top bit set distinguish unsigned extension from signed extension. This is a rectangle-record field transfer. The caller's image orientation and pixel processing are beyond the local return.

The replay verifies 24 complete returns per entry. Each call checks all 16 non-stack reads and 15 output word stores in order, the exact 16-byte stack frame, return value zero and restoration of SP and r4–r11. It also compares the complete staged object and both input records with surrounding canaries. Both methods execute their original leaf instructions without calling another routine. SPEC_READY is proposed for the stated aligned local record contract.

## Reproduction

Use Python and Unicorn 2.1.4. Run the independent membership check from the repository root with a corrected image-matched SQLite index with xrefs. Pass any additional prior ledger paths after the database.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

Both receipts match SHA-256 `7c03caf7e45c106919056ca614f50284e307b5a8a252f453688c6908be6b480e`. The two exact entry addresses were absent from evidence and av-cam map ledgers on upstream main `3a16cc4` and the checked owned heads #294 `2e4bb32`, #287 `bfe4609` and #265 `a2975ae`.

### verify.py

```python
"""Replay the two original split-decode record-copy methods."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6,
    UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OBJ, LINK, SRC, SP, STOP = 0x11000100, 0x12000100, 0x13000100, 0x14000800, 0x15000100
REGS = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
        UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11)
ENTRIES = ((0x63C6FFB4, 72, (22, 18)), (0x63C704C4, 72, (20, 16)))


def run(image, entry, body, fields, seed, height, quad):
    machine = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    page = entry & ~0xFFF
    machine.mem_map(page, 0x1000)
    machine.mem_write(page, image[page - BASE:page - BASE + 0x1000])
    machine.mem_protect(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    for address in (OBJ, LINK, SRC, SP, STOP):
        machine.mem_map(address & ~0xFFF, 0x1000)
    original = bytearray((i * 17 + seed * 41) & 255 for i in range(0x400))
    struct.pack_into("<H", original, 0x8A, height)
    source = bytearray((i * 37 + seed * 53) & 255 for i in range(0x80))
    struct.pack_into("<4H", source, 0x54, *quad)
    link = struct.pack("<IIII", 0x14375281, SRC, 0x38A16920, 0x32A95716)
    record = source[0x44:0x5C]
    expected = original[:]
    expected[0xFC:0x114] = expected[0x114:0x12C] = record
    words = [int.from_bytes(record[i:i + 2], "little") for i in fields]
    struct.pack_into("<2I", expected, 0x134, *words)
    struct.pack_into("<I", expected, 0x370, height)
    for address, data in ((OBJ, original), (SRC, source), (LINK, link)):
        machine.mem_write(address - 8, bytes.fromhex("31fa92df475c682b") + data + bytes.fromhex("83eb54ac6719fd02"))

    expected_reads = [(LINK + 4, 4)]
    expected_reads += [(SRC + 0x44 + i, 4) for i in range(0, 24, 4)]
    expected_reads += [(OBJ + 0x114 + i, 4) for i in range(0, 24, 4)]
    expected_reads += [(OBJ + 0x8A, 2)] + [(OBJ + 0xFC + i, 2) for i in fields]
    expected_writes = [(OBJ + i, 4) for start in (0x114, 0xFC) for i in range(start, start + 24, 4)]
    expected_writes += [(OBJ + offset, 4) for offset in (0x370, 0x134, 0x138)]
    reads, writes, stack_reads, stack_writes, pcs = [], [], [], [], []

    def memory(_uc, access, address, size, value, _data):
        if SP - 16 <= address < SP:
            (stack_reads if access == UC_MEM_READ else stack_writes).append((address, size))
            return
        if access == UC_MEM_READ:
            reads.append((address, size))
        else:
            writes.append((address, size))
            assert OBJ <= address < address + size <= OBJ + len(expected)
            assert value == int.from_bytes(expected[address - OBJ:address - OBJ + size], "little")

    def instruction(_uc, address, size, _data):
        assert entry <= address < address + size <= entry + body, hex(address)
        pcs.append(address)

    saved = [0xAB459280 + 13 * i for i in range(len(REGS))]
    for reg, value in zip(REGS, saved):
        machine.reg_write(reg, value)
    for reg, value in ((UC_ARM_REG_R0, OBJ), (UC_ARM_REG_R1, LINK), (UC_ARM_REG_SP, SP), (UC_ARM_REG_LR, STOP | 1)):
        machine.reg_write(reg, value)
    machine.hook_add(UC_HOOK_CODE, instruction)
    machine.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)
    machine.emu_start(entry | 1, STOP, count=80)
    assert pcs[-1] == entry + body - 2
    assert reads == expected_reads and writes == expected_writes
    frame = [(SP + offset, 4) for offset in (-16, -12, -8, -4)]
    assert stack_reads == stack_writes == frame
    assert machine.reg_read(UC_ARM_REG_PC) == STOP and machine.reg_read(UC_ARM_REG_R0) == 0
    assert machine.reg_read(UC_ARM_REG_SP) == SP and machine.reg_read(UC_ARM_REG_LR) == STOP | 1
    assert [machine.reg_read(reg) for reg in REGS] == saved
    for address, data in ((OBJ, expected), (SRC, source), (LINK, link)):
        assert machine.mem_read(address - 8, len(data) + 16) == (
            bytes.fromhex("31fa92df475c682b") + data + bytes.fromhex("83eb54ac6719fd02")
        )
    return [seed, height, *quad, *words, len(reads), len(writes), len(pcs)]


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    quads = [(1, 2, 3, 4), (640, 321, 1920, 1080), (0x8000, 32767, 0xFFFF, 0x8001),
             (23, 0xFFFF, 2, 9999), (0xFFFF, 9, 0x8001, 36), (11, 4, 0x8000, 0xFFFF)]
    batches = {}
    for entry, body, fields in ENTRIES:
        batches[f"0x{entry:08x}"] = [
            run(image, entry, body, fields, seed, height, quad)
            for seed, quad in enumerate(quads)
            for height in (1, 270, 0x8001, 0xFFFF)
        ]
    print(json.dumps({"image_sha256": SHA, "calls": sum(map(len, batches.values())), "cases": batches}, indent=2))


if __name__ == "__main__":
    main()
```

### membership.py

```python
"""Verify exact named image record entries and their native vtable links."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from tools.research import avcam_shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals=avcam_shards._signals(db)
assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
entries=((0x63c6ffb4,72,0x644ea1d8,0x644ea1fc,b"21ModuleSplitDecodeCopy"),
         (0x63c704c4,74,0x644ea210,0x644ea234,b"27ModuleSplitDecodeCopyRotate"))

def word(va):
    return unpack_from("<I",image,va-BASE)[0]

assert len(owners)<=58144
results=[]
for va,size,header,slot,name in entries:
    assert owners.get(va,"9R")=="9R"
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[(size,"code","prologue")]
    assert word(header)==0 and word(slot)==va|1
    assert image[va+70-BASE:va+72-BASE]==bytes.fromhex("70bd")
    typeinfo=word(header+4)
    name_address=word(typeinfo+4)
    assert image[name_address-BASE:].split(bytes(1),1)[0]==name
    results.append([hex(va),size,hex(header),hex(slot),hex(name_address),name.decode()])
for path in sys.argv[3:]:
    raw=Path(path).read_text().lower()
    assert all(f"{va:08x}" not in raw and str(va) not in raw for va,*_ in entries),path
print(json.dumps({"denominator":58144,"shard":"9R","rows":results,"checked_ledgers":len(sys.argv[3:])},indent=2))
```
