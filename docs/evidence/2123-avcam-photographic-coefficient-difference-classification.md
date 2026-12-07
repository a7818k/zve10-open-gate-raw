# E2123 — Three-lane photographic coefficient comparison

The corrected index assigns one 532-byte S9R prologue to `0x63b48114`. Original callers branch to it at `0x63b4880c` and `0x63b48a4c`. The second caller loads mode `0x50` and passes its record in r1. It then stores the returned byte at +0x6b. Separately, this entry's `0x14`, `0x24`, `0x34` and `0x44` modes call the enclosing routine `0x63b47cb0` that calls E2104's photographic coefficient correction. The E2123 replay executes only outer mode `0x50` and proposes **UNMAPPED → DECOMPILED** for `0x63b48114`. E2104 keeps its existing grade.

The `0x50` path selects a 48-byte row of twelve unsigned words at `0x643d2f84 + 48*i`, where the record byte +0x68e selects index 1, 2 or 3 for `0x24`, `0x34` or `0x44`. These rows are all zero in the packaged file. The replay stages the selected row and two unsigned reference words behind the original pointer at `0x645aa31c` (record +0x48 and +0x4c). The packaged pointer at `0x64562d18` identifies the separate destination. The staged coefficients are numerical fixtures. Their live producer, units and effect on the image remain open.

For lane j, form the unsigned word sum of row words j+3, j+6 and j+9 modulo 2³², divide by 3 and truncate. Subtract the log of row word j from the log of that quotient, then add the first reference log and subtract the second, with word arithmetic. Store each signed result shifted arithmetically by eight as a little-endian halfword at destination +0x78, +0x7a or +0x7c. Two signed relative values come from lane 0 minus lane 1 and lane 2 minus lane 1, each with word subtraction, arithmetic shift by eight and signed halfword narrowing. Four signed limits at +0x69a through +0x6a0 are compared in order. Relative values strictly below or above the first pair yield status 2 or 3. If the first pair passes, the second pair yields status 4 or 5. Passing both pairs yields status 0. Equality is admitted.

The routine writes status to the input record at +0x6a4 and raw result at +0x6a2 (2 on pass, 255 on threshold rejection). It writes the same status byte at destination +0x6b and returns that byte value. An unmatched input-record selector skips all three lane writes and instead writes status 255 and raw result 65535, publishes byte 24, and returns 24.

The log model uses the highest set bit for the integer part and independently rounds the normalized fraction into 512 cells. The halfword in cell i equals the nearest integer to `65536 * log2(1+i/512)`. The verifier compares all 512 cells with the image table. The rounded carry at cell 512 uses the next integer with no table read. For zero the helper reads cell zero and returns zero. The divide-by-three and lookup helpers execute unchanged in the replay and receive no new credit.

The 292 complete native returns include every selected row, coincident and wide limits, lower and upper violations, simultaneous violations testing precedence, zero operands, normalization carry and unsigned sum wrap. The verifier checks exact original child operands, log table read addresses, ordered non-stack writes, preservation of private pages outside the declared fields, stack canaries and callee-saved registers. It stops at the original return and fails on unexpected code or memory access. Other outer modes were outside the replay.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 with the exact ILCE-6400 v2.00 image in two independently extracted files. The stock image hash is checked by both scripts. The membership checker accepts the image-matched corrected SQLite index. It defaults to merged revision `14eada64`. The optional integration revision `edccaf55` passed the same checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Both receipts have SHA-256 `211b063a36d05adf29ef9872631119052d57dda1c8e75dba3ec899c7322915c3`.

### verify.py

```python
"""Replay stock mode 0x50 through its native return using private numerical records."""
from hashlib import sha256
from itertools import product
import json
from math import log2
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY = 0x635c6000, 0x63b48114
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CODE = ((ENTRY, 0x63b4830a), (0x63b4d460, 0x63b4d492), (0x635d9b28, 0x635d9d7a))
SLOTS = {0x645aa31c: 0x64331b10, 0x64562d18: 0x64332504}
REF, OUT = SLOTS.values()
ROWS, TABLE = 0x643d2f84, 0x63e6a074
OBJ, STACK, RET = 0x1d000000, 0x1d001000, 0x1d002000
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
MASK = (1 << 32) - 1


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    return image


def signed(word, bits):
    sign = 1 << (bits - 1)
    return ((word + sign) % (2 * sign)) - sign


def log_model(word):
    exponent = max(0, word.bit_length() - 1)
    if not word:
        return 0, 0
    fraction = word * 1024 // (1 << exponent) - 1024
    cell = (fraction + 1) // 2
    if cell == 512:
        return (exponent + 1) << 16, cell
    return (exponent << 16) + round(65536 * log2(1 + cell / 512)), cell


def case(image, select, row, refs, decision):
    obj = bytearray(b"\xa5" * 4096)
    obj[0x68e] = select
    matched = select in (0x24, 0x34, 0x44)
    row_va = ROWS + 48 * ((select >> 4) - 1) if matched else None
    rows = bytearray(b"\x67" * 8192)
    ref = bytearray(b"\x76" * 4096)
    out = bytearray(b"\x92" * 4096)
    pack_into("<II", ref, (REF & 4095) + 0x48, *refs)
    calls, writes = [], []
    if matched:
        pack_into("<12I", rows, row_va - (ROWS & ~4095), *row)
        values = []
        lookup = [*row[:3], *refs]
        averages = [(row[3+i] + row[6+i] + row[9+i]) & MASK for i in range(3)]
        log_operands = [*lookup, *(v // 3 for v in averages)]
        for i, operand in enumerate(log_operands):
            if i >= 5:
                calls.append((0x635d9b28, averages[i-5], 3))
            calls.append((0x63b4d460, operand, None))
        lv = [log_model(v)[0] for v in log_operands]
        for i in range(3):
            delta = signed(lv[5+i] + lv[3] - lv[4] - lv[i], 32)
            values.append(delta)
            writes.append((OUT+0x78+2*i, 2, (delta >> 8) & 65535))
        a = signed(signed(values[0] - values[1], 32) >> 8, 16)
        b = signed(signed(values[2] - values[1], 32) >> 8, 16)
        low, high = -32768, 32767
        bounds = {0:(a,a,b,b), 2:(a+1,high,b+1,high), 3:(low,a-1,b+1,high),
                  4:(a,a,b+1,high), 5:(a,a,low,b-1), 6:(low,high,low,high)}[decision]
        assert all(low <= x <= high for x in bounds)
        pack_into("<4h", obj, 0x69a, *bounds)
        status = decision if decision != 6 else 0
        raw = 255 if status else 2
        result = status
    else:
        log_operands = []
        status, raw, result = 255, 65535, 24
    writes.extend([(OBJ+0x6a4, 2, status), (OBJ+0x6a2, 2, raw), (OUT+0x6b, 1, result)])
    literals = ((0x63b4830c,0x63b48328), (0x63b4d494,0x63b4d49c))
    original = (*CODE, *literals, *((a,a+4) for a in SLOTS), (TABLE,TABLE+1024))
    private = tuple((a,a+n) for a,n in (
        (OBJ+0x68e,1),(OBJ+0x69a,8),(OBJ+0x6a4,2),(REF+0x48,8)))
    if matched:
        private += ((row_va,row_va+48),)
    uc = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {p for a,b in original for p in range(a & ~4095, (b+4095) & ~4095,4096)}
    for p in sorted(pages):
        uc.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        uc.mem_write(p,image[p-BASE:p-BASE+4096])
    records = ((OBJ,obj,3),(ROWS,rows,1),(REF,ref,1),(OUT,out,3))
    for a, data, perm in (*records, (STACK,b"\xcd"*4096,3),(RET,bytes(4096),5)):
        p = a & ~4095
        uc.mem_map(p,len(data),perm)
        uc.mem_write(p,bytes(data))
    for i, r in enumerate(REG):
        uc.reg_write(r, (0x50,OBJ)[i] if i < 2 else 0xb9270000+i)
    uc.reg_write(arm.UC_ARM_REG_SP,SP)
    uc.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen, reads, entered = [], [], []

    def code(_, pc, size, __):
        assert any(a <= pc < pc+size <= b for a,b in CODE) and pc != 0x63b48174, hex(pc)
        if pc in (0x63b4d460,0x635d9b28):
            entered.append((pc,uc.reg_read(REG[0]),uc.reg_read(REG[1]) if pc==0x635d9b28 else None))

    def access(_, kind, a, n, v, __):
        if SP-40 <= a < a+n <= SP:
            return
        if kind==u.UC_MEM_WRITE:
            seen.append((a,n,v & ((1 << (8*n))-1)))
            assert seen[-1:] == writes[len(seen)-1:len(seen)], (select,decision,seen[-1:],writes)
        else:
            assert any(lo <= a < a+n <= hi for lo,hi in (*original,*private)), (hex(a),n)
            reads.append((a,n))

    uc.hook_add(u.UC_HOOK_CODE,code)
    uc.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    uc.emu_start(ENTRY|1,RET,count=3000)
    assert uc.reg_read(arm.UC_ARM_REG_PC)==RET and uc.reg_read(arm.UC_ARM_REG_SP)==SP
    assert uc.reg_read(REG[0])==result and seen==writes and entered==calls
    assert [uc.reg_read(r) for r in REG[4:12]] == [0xb9270000+i for i in range(4,12)]
    assert [(a,n) for a,n in reads if TABLE<=a<TABLE+1024] == [
        (TABLE+2*i,2) for _,i in map(log_model,log_operands) if i<512]
    for a,n,v in writes:
        data,offset = (obj,a-OBJ) if a>=OBJ and a<OBJ+4096 else (out,a-(OUT&~4095))
        data[offset:offset+n]=v.to_bytes(n,"little")
    for a,data,_ in records:
        assert uc.mem_read(a&~4095,len(data))==data
    assert uc.mem_read(STACK,0x800-40)==b"\xcd"*(0x800-40)
    assert uc.mem_read(SP,0x800)==b"\xcd"*0x800
    return [select,row,refs,decision,result,reads,writes,entered]


def verify(image):
    for addr,target in SLOTS.items():
        assert unpack_from("<I",image,addr-BASE)==(target,)
    assert unpack_from("<512H",image,TABLE-BASE)==tuple(round(65536*log2(1+i/512)) for i in range(512))
    assert image[ROWS-BASE:ROWS-BASE+4*48] == bytes(4*48)
    fixture_rows=((811,1342,423,3100,1050,3970,1600,1050,807,2110,1050,572),
                  (0,1,2,1,0,0,1,0,0,0,0,0),
                  (0xffffffff,1023,4095,0xffffffff,4095,1,1,1023,10000,15,16383,1),
                  (16383,17911,20011,21586,27754,33234,16300,10550,807,21110,1850,572))
    refs_grid=((1,1),(0,8191),(123456,1047),(0xffffffff,0))
    data=[case(image,sel,row,refs,decision) for sel,row,refs,decision in
          product((0x24,0x34,0x44),fixture_rows,refs_grid,(0,2,3,4,5,6))]
    data.extend(case(image,sel,fixture_rows[0],refs_grid[0],0) for sel in (0,0x14,0x25,0xff))
    return {"image_sha256":SHA,"entry":hex(ENTRY),"native_returns":len(data),
            "outcomes":{x:sum(row[4]==x for row in data) for x in (0,2,3,4,5,24)},
            "transcript_sha256":sha256(json.dumps(data,separators=(",",":")).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify stock provenance and exact S9R membership without changing Git state."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SHA, stock

INCOMING = ((0x63b4880c,0x63b48328),(0x63b48a4c,0x63b489f0))


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(address,mnemonic,operands):
        item,=cs.disasm(image[address-BASE:address-BASE+4],address,count=1)
        assert (item.mnemonic,item.op_str)==(mnemonic,operands)

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (532,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(site,parent,"bl") for site,parent in INCOMING]
    for site,_ in INCOMING:
        instruction(site,"bl",f"#{ENTRY:#x}")
    for address,mnemonic,operands in (
        (0x63b48a48,"movs","r0, #0x50"), (0x63b48a4a,"mov","r1, r5"),
        (0x63b48a58,"strb.w","r0, [r3, #0x6b]"),
        (0x63b48174,"bl","#0x63b47cb0"), (0x63b47db6,"bl","#0x63b47c58"),
    ):
        instruction(address,mnemonic,operands)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        found=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode==1,(ref,found.stdout,found.stderr)
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entry":hex(ENTRY),"index_size":532,"previous_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
