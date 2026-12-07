# E1957 — Complete paired crop record transfer

This replay extends the E1950 copy slice to the complete original Thumb function at `0x63cbebfa`. The corrected 58,144-function index assigns the 136-byte prologue entry to S9R. Direct BL sites are `0x63cbb766` in the E1950 paired-crop adapter and `0x63cbc0a8` in the separate caller at `0x63cbbfa0`. E1950 establishes the LOCATED grade on baseline `21ac1d48`. Its S9R aggregate LOCATED credit must be reconciled before applying the promotion. The exact address is absent from the 200-row peer leaf ledger and from the new E1952–E1954 proposals. This promotes that one existing entry to SPEC_READY.

Use three disjoint, readable, word-aligned local records with writable destination and work fields. Incoming r0 points to destination and r1 to source. Destination+4 contains the word pointer to the work record. The prepared private stack is 8-byte aligned. The verifier supplies one page each for source and destination and 0x14000 work bytes. The highest touched byte in each record is source+0x634, destination+0x80 and work+0x1302b, respectively.

1. Copy 27 consecutive source words from +0x164 to the work offsets in the original table at `0x6452ba14`. Then copy eight words from source+0x1d0 using the table at `0x6452b9f4`. The independent oracle pins the ordered offsets, asserts both resolved original table pointers and their contents, and checks exact ordered word writes.
2. Copy 40 bytes from source+0x488 if source byte +0x634 is zero, or from +0x4b0 otherwise, to destination+0x20. Copy 40 bytes from source+0x510 to destination+0x48 and 16 bytes from source+0x500 to destination+0x70.
3. Store bit 0 of the source halfword at +0x18e as the byte at destination+0x80. Load the full work word at +0xe10. When this word is nonzero, return it in r0 with no further output writes. Otherwise reread destination+0x80 and store word 1 at work+0x148 if the byte is zero or work+0x14c otherwise. Both zero-word tails return the work pointer in r0. The latter tail passes 1 in r1.

Both original table-copy loops and all original callees run without substitution. The per-run oracle asserts the incoming return sentinel, restored SP and r4–r12, exact observed read/write byte coverage outside private stack, and full-record contents, including untouched bytes. The 64 cases combine four selector bytes, four source halfwords and four work words to exercise the 48 direct returns and eight returns through each native tail. High-bit and high-half-only fixture words distinguish the zero test from narrower or signed tests. All fixtures are local application records. Physical meaning of downstream application work fields, caller-wide behavior, and aliasing across records remain outside this contract.

## Reproduction

Use Python with Unicorn 2.1.4 and Capstone 5.0.7. The exact stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `PACKET` to this directory and supply two local original extractions and the corrected SQLite index. The membership check verifies image identity, exact index semantics, and the pinned Git baseline without depending on a SQLite file hash.

Save the Python blocks below as `verify.py` and `membership.py` in `PACKET`. To build a fresh stock index, run `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/round24-index` and set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 21ac1d48
```

The twin receipt SHA-256 is `dcc1c02a88ab19b0fd97a7228896efd310c354f31f706a991c290095c3792c71`.

### verify.py

```python
"""Check the native paired crop record transfer on disjoint aligned private records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import random
import struct
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, RET = 0x63cbebfa, 0x10020000
STACK, SRC, DST, WORK = 0x10000000, 0x10001000, 0x10002000, 0x10004000
SP = STACK + 0x800
REGS = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
TABLES = (
    (0x6375f460, 0x6375f450, 0x6452ba14, 0x164,
     (0xe20,0xe28,0xe2c,0xe30,0xe34,0xe38,0xe3c,0xe40,0xe44,0xe48,0xe04,0xe08,
      0xe50,0xe80,0xe84,0xe88,0xe90,0xe94,0xe98,0x13008,0x1300c,0x13014,0x13018,
      0x13020,0x13024,0x13028,0x13004)),
    (0x6375f440, 0x6375f430, 0x6452b9f4, 0x1d0,
     (0xf20,0xf28,0xf2c,0xf30,0xf34,0xf38,0xf3c,0xf08)),
)
CODE = ((ENTRY,ENTRY+136),(0x6375f424,0x6375f43e),(0x6375f444,0x6375f45e),
        (0x63cbe090,0x63cbe094),(0x63cbe5f0,0x63cbe632),(0x63cd0956,0x63cd0960),
        (0x63cbea42,0x63cbea48),(0x63cbe9c0,0x63cbe9c8),(0x63cbe9e8,0x63cbe9ee))


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data) == 16_674_456 and sha256(data).hexdigest() == SHA
    return data


def coverage(accesses):
    return {a + i for a,n in accesses for i in range(n)}


def replay(image, source, dest, work, flag):
    selector = source[0x634]
    bit = source[0x18e] & 1
    expected_dest, expected_work = bytearray(dest), bytearray(work)
    reads = [(DST+4,4),(SRC+0x634,1),(SRC+0x18e,2),(WORK+0xe10,4)]
    work_writes = []
    for literal, pc, table, first, positions in TABLES:
        assert (struct.unpack_from("<I",image,literal-BASE)[0] + pc) & 0xffffffff == table
        assert struct.unpack_from(f"<{len(positions)}I",image,table-BASE) == positions
        reads.extend([(literal,4),(table,4*len(positions)),(SRC+first,4*len(positions))])
        for i, offset in enumerate(positions):
            expected_work[offset:offset+4] = source[first+4*i:first+4*i+4]
            work_writes.append((WORK+offset,4))
    dest_writes = []
    for s, d, size in ((0x4b0 if selector else 0x488,0x20,40),
                       (0x510,0x48,40),(0x500,0x70,16)):
        reads.append((SRC+s,size))
        expected_dest[d:d+size] = source[s:s+size]
        dest_writes.append((DST+d,size))
    expected_dest[0x80] = bit
    dest_writes.append((DST+0x80,1))
    tail = None
    if not flag:
        reads.append((DST+0x80,1))
        offset = 0x14c if bit else 0x148
        expected_work[offset:offset+4] = struct.pack("<I",1)
        work_writes.append((WORK+offset,4))
        tail = 0x63cbe9e8 if bit else 0x63cbe9c0
    vm = uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
    text_pages = {lo & ~4095 for lo,_ in CODE}
    table_pages = {table & ~4095 for _,_,table,_,_ in TABLES}
    for page in sorted(text_pages | table_pages):
        perm = uc.UC_PROT_READ | (uc.UC_PROT_EXEC if page in text_pages else 0)
        vm.mem_map(page,4096,perm)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(RET,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
    vm.mem_map(STACK,4096,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    for addr, data, perm in ((SRC,source,uc.UC_PROT_READ),(DST,dest,uc.UC_PROT_READ|uc.UC_PROT_WRITE),(WORK,work,uc.UC_PROT_READ|uc.UC_PROT_WRITE)):
        vm.mem_map(addr,len(data),perm)
        vm.mem_write(addr,bytes(data))
    for i, reg in enumerate(REGS):
        vm.reg_write(reg,(DST,SRC)[i] if i<2 else 0x98760000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    trace, actual_reads, actual_writes = [], [], []
    stack = coverage([(SP-32,32)])
    read_bytes = coverage(reads) | stack
    write_bytes = coverage(dest_writes+work_writes) | stack

    def execute(_vm, address, size, _data):
        assert any(lo <= address < address+size <= hi for lo,hi in CODE),hex(address)
        trace.append(address)

    def memory(_vm, kind, address, size, _value, _data):
        writing = kind == uc.UC_MEM_WRITE
        assert coverage([(address,size)]) <= (write_bytes if writing else read_bytes),(hex(address),size)
        (actual_writes if writing else actual_reads).append((address,size))

    vm.hook_add(uc.UC_HOOK_CODE,execute)
    vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,RET,count=1024)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(reg) for reg in REGS[4:]]==[0x98760000+i for i in range(4,13)]
    assert vm.reg_read(REGS[0])==(flag if flag else WORK)
    if tail == 0x63cbe9e8:
        assert vm.reg_read(REGS[1])==1
    assert bytes(vm.mem_read(DST,len(dest)))==expected_dest
    assert bytes(vm.mem_read(WORK,len(work)))==expected_work
    assert bytes(vm.mem_read(SRC,len(source)))==source
    assert coverage(actual_reads)-stack==read_bytes-stack
    assert coverage(actual_writes)-stack==write_bytes-stack
    assert [(a,n) for a,n in actual_writes if WORK<=a<WORK+len(work)] == work_writes
    assert trace.count(0x63cbe60c)==2
    assert trace.count(0x63cbe9c0)==int(tail==0x63cbe9c0)
    assert trace.count(0x63cbe9e8)==int(tail==0x63cbe9e8)
    assert (0x63cbec80 in trace)==bool(flag)
    return expected_dest, expected_work


def main(image):
    rng = random.Random(1950)
    digest = sha256()
    cases = 0
    for selector, status, flag in product((0,1,0x80,0xff),(0,1,0xfffe,0xffff),(0,1,0x10000,0x80000000)):
        source = bytearray(rng.randbytes(4096))
        dest, work = bytearray(rng.randbytes(4096)), bytearray(rng.randbytes(0x14000))
        source[0x634] = selector
        struct.pack_into("<H",source,0x18e,status)
        struct.pack_into("<I",dest,4,WORK)
        struct.pack_into("<I",work,0xe10,flag)
        for record in replay(image,source,dest,work,flag):
            digest.update(record)
        cases += 1
    print(json.dumps({"image_sha256":SHA,"entry":hex(ENTRY),"native_returns":cases,
                      "nonzero_flag_returns":48,"zero_flag_tail_148":8,"zero_flag_tail_14c":8,
                      "output_sha256":digest.hexdigest()},indent=2))


if __name__ == "__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check the original indexed owner, call site and prior photo credit."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SHA, stock

EDGES = ((0x63cbb766, 0x63cbb6b0), (0x63cbc0a8, 0x63cbbfa0))
LEAF_PATH = 'docs/avcam-map/leaf-functions.jsonl'
BASELINE = '21ac1d48'


def git(*args):
    return subprocess.check_output(['git', *args], text=True)


def main(image, database, ref):
    with sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        assert owners.get(ENTRY,'9R')=='9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(ENTRY,)).fetchall()==[
            (136,'code','prologue')]
        assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                          (ENTRY,)).fetchall()==[(site,caller,'bl') for site,caller in EDGES]
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,_ in EDGES:
        i,=decoder.disasm(image[site-BASE:site-BASE+4],site)
        assert (i.mnemonic,int(i.op_str[1:],0))==('bl',ENTRY)

    roster=[json.loads(line) for line in git('show',f'{ref}:{LEAF_PATH}').splitlines()]
    assert len(roster)==200 and not any(int(row['va'],16)==ENTRY for row in roster)
    hits=git('grep','-il',f'{ENTRY:08x}',ref,'--','docs').splitlines()
    assert hits==[f'{ref}:docs/evidence/1950-avcam-crop-arguments-and-record-copies.md']
    previous=git('show',hits[0])
    assert any(hex(ENTRY) in line and '| LOCATED |' in line for line in previous.splitlines())
    print(json.dumps({'entry':hex(ENTRY),'image_sha256':SHA,'denominator':58144,'size':136,
                      'domain':'9R','incoming_edges':[[hex(site),hex(caller)] for site,caller in EDGES],
                      'previous':'LOCATED','baseline':ref,'peer_list_size':len(roster)},indent=2))


if __name__=='__main__':
    main(stock(sys.argv[1]),sys.argv[2],sys.argv[3] if len(sys.argv)>3 else BASELINE)
```
