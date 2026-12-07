# E1954 — YC coefficient-bank exchange and record-slot selection

The stock ILCE-6400 v2.00 ORIL has 16,674,456 bytes at `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E1875 places the original YC coefficient-bank preparation in caller `0x6394d8b8`, which references the stock `YC: focus_ratio` string at `0x63f1fd43`. The corrected 58,144-row index assigns the three distinct callable entries below to S9R.

| Exact entry | Bytes | Original direct caller sites in `0x6394d8b8` | Verified scope | Grade |
| --- | ---: | --- | --- | --- |
| `0x63967c8c` | 652 | `0x6394dbe4` | 64 transfer windows at `[0x63967ca8,0x63967f10)` | LOCATED |
| `0x639679d4` | 652 | `0x6394dc40` | 64 complementary windows at `[0x639679f0,0x63967c58)` | LOCATED |
| `0x63d41190` | 26 | `0x6394dbfa`, `0x6394dc24` | 9 native returns covering three ordinary slot selectors | SPEC_READY |

## Two coefficient-bank directions

Both successful transfer slices begin after record acquisition. They read its staged result pointer from the live stack at SP+0. r4 and r5 point to a separate aligned 84-byte work array and an independent byte, respectively. The original first slice gathers coefficient pairs from record+0x4c and writes 42 little-endian halfwords to the work array. The second reads that array and writes coefficient bytes back to record+0x4c. The associated byte goes from record+0xa1 to the r5 byte in the first slice and back in the second. Record+0xa0 remains untouched.

For each independent bank of 21 halfwords, the oracle swaps indices 0 and 1, 2 and 3, and so on through 18 and 19. Index 20 stays in place. The pair sequence restarts at the next bank. The tests independently check each direction, including bank boundaries, distinct high and low bytes, and unsigned halfword bit patterns. No physical meaning is assigned to the numeric values or the independent byte. Each slice stops before the original stack restore. The acquisition, reporting routes and caller use of the resulting arrays are outside those grades.

## Indexed record selection

With r0 pointing to a prepared record and r1 set to an ordinary index 0, 1 or 2, the original computes `slot = r0 + 0x90 + 12*r1`. The direct callee `0x63cbe090` reads the aligned word at slot+4 and returns it to the selector. The selector returns the slot address if that word is nonzero and zero otherwise. No field value is dereferenced. The selector restores SP and the preserved registers at the exact native return and modifies only its stack frame. The unindexed word-loading leaf gains no separate credit.

## Reproduction

Use Python with Unicorn 2.1.4 and Capstone 5.0.7. The verifier allows only the stated original code windows, private RAM records and private stack slots. It checks exact ordered reads and writes, destination canaries, and the original stop or return. Two independently extracted stock images produced identical receipts for all 137 cases, SHA-256 `5f7bbaee15a566ec38cc245ff8169ddc0eb96d26d84f5c462b794559179150d0`. The membership verifier checks the exact prologue rows, five original direct calls and the source-literal association on the corrected index with xrefs. The main snapshot `d556df25` and PRs #389 `f219679a`, #390 `4dc4878` and #391 `25b9264` contain no matching entries in their evidence or address ledgers.

Save the Python blocks below as `verify.py` and `membership.py` in `PACKET`. To build the stock index locally, run `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/round23-index` and set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" d556df25
```

### verify.py

```python
"""Reproduce ordinary YC coefficient-bank exchanges and slot selection."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DECODE, ENCODE, SLOT = 0x63967ca8, 0x639679f0, 0x63d41190
DEC_STOP, ENC_STOP, LEAF = 0x63967f10, 0x63967c58, 0x63cbe090
SRC, DST, BYTE, STACK, RET = (0x10000000 + n*4096 for n in range(5))
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{n}") for n in range(13)]
# Pair swaps restart at each of two separately terminated 21-halfword banks.
ORDER = tuple(base + (i ^ 1 if i < 20 else i) for base in (0,21) for i in range(21))


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data) == 16_674_456 and sha256(data).hexdigest() == SHA
    return data


def run(data, begin, stop, ranges, initialize, registers, reads_ok, writes_ok):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {a & ~4095 for a, _ in ranges}
    for p in pages | {RET}:
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        if p != RET:
            vm.mem_write(p,data[p-BASE:p-BASE+4096])
    for p in (SRC,DST,BYTE,STACK):
        permissions = u.UC_PROT_READ
        if any(p<=address<p+4096 for address, size in writes_ok):
            permissions |= u.UC_PROT_WRITE
        vm.mem_map(p,4096,permissions)
        vm.mem_write(p,b"\xa5"*4096)
    for a, b in initialize:
        vm.mem_write(a,b)
    for i, reg in enumerate(REG):
        vm.reg_write(reg,registers.get(i,0xcafe0000+i))
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes,trace = [],[],[]

    def code(machine, pc, size, _):
        assert any(lo<=pc<pc+size<=hi for lo,hi in ranges),hex(pc)
        trace.append(pc)

    def memory(machine, kind, address, size, value, _):
        if kind == u.UC_MEM_READ:
            which, allowed = reads, reads_ok
        else:
            which, allowed = writes, writes_ok
        assert any(lo<=address<address+size<=lo+n for lo,n in allowed),(hex(address),size)
        which.append((address,size))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(begin|1,stop,count=256)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(vm.reg_read(reg) for reg in REG[4:]) == tuple(
        registers.get(i,0xcafe0000+i) for i in range(4,13))
    return vm,reads,writes,trace


def patterns():
    edges = (0,1,0x7fff,0x8000,0xff00,0x00ff,0xffff)
    for n in range(64):
        words = [(0x1011*i + 257*n)&0xffff for i in range(42)]
        words[(5*n)%42] = edges[n % len(edges)]
        yield words, (129*n)&255


def check_exchange(data):
    digest = sha256()
    for words, flag in patterns():
        raw = pack("<42H",*words)
        reordered = pack("<42H",*(words[i] for i in ORDER))
        flag = bytes([flag])
        # Successful acquisition's prepared record pointer in the live stack slot.
        vm,reads,writes,_ = run(data,DECODE,DEC_STOP,((DECODE,DEC_STOP),),
             [(SP,pack("<I",SRC)),(SRC+0x4c,raw),(SRC+0xa1,flag)],{4:DST,5:BYTE},
             [(SP,4),(SRC+0x4c,84),(SRC+0xa1,1)],[(DST,84),(BYTE,1)])
        assert reads == [(SP,4)]+[
            (SRC+0x4c+2*i+shift,1) for i in range(42) for shift in (1,0)]+[(SRC+0xa1,1)]
        assert writes == [(DST+2*i,2) for i in ORDER]+[(BYTE,1)]
        assert bytes(vm.mem_read(DST,4096)) == reordered+b"\xa5"*(4096-84)
        assert bytes(vm.mem_read(BYTE,4096)) == flag+b"\xa5"*4095

        vm,reads,writes,_ = run(data,ENCODE,ENC_STOP,((ENCODE,ENC_STOP),),
             [(SP,pack("<I",DST)),(SRC,raw),(BYTE,flag)],{4:SRC,5:BYTE},
             [(SP,4),(SRC,84),(BYTE,1)],[(DST+0x4c,84),(DST+0xa1,1)])
        assert reads == [(SP,4)]+[
            (SRC+2*i+shift,1) for i in ORDER for shift in (0,1)]+[(BYTE,1)]
        assert writes == [(DST+0x4c+i,1) for i in range(84)]+[(DST+0xa1,1)]
        expected = bytearray(b"\xa5"*4096)
        expected[0x4c:0xa0] = reordered
        expected[0xa1:0xa2] = flag
        assert bytes(vm.mem_read(DST,4096)) == expected
        digest.update(reordered+flag)
    return {"windows_per_owner":64,"output_sha256":digest.hexdigest()}


def check_slot(data):
    digest = sha256()
    for i in (0,1,2):
        slot = SRC + 0x90 + 12*i
        for value in (0, DST, DST+4):
            vm,reads,writes,trace = run(
                data,SLOT,RET,((SLOT,SLOT+26),(LEAF,LEAF+4)),
                [(slot+4,pack("<I",value))],{0:SRC,1:i},
                [(slot+4,4),(SP-8,8)],[(SP-8,8)])
            assert reads == [(slot+4,4),(SP-8,4),(SP-4,4)]
            assert writes == [(SP-8,4),(SP-4,4)]
            assert trace.count(LEAF)==1 and trace[-1]==SLOT+24
            expected = slot if value else 0
            assert vm.reg_read(REG[0])==expected
            digest.update(pack("<4I",i,value,slot,expected))
    return {"returns":9,"result_sha256":digest.hexdigest()}


if __name__ == "__main__":
    image = stock(sys.argv[1])
    print(json.dumps({"image_sha256":SHA,"bank_exchange":check_exchange(image),
                      "slot_selection":check_slot(image)},indent=2))
```

### membership.py

```python
"""Check exact function ownership and direct YC photographic provenance."""
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, stock

ROWS = {0x63967c8c:652,0x639679d4:652,0x63d41190:26}
PARENT = 0x6394d8b8
SOURCE = 0x63f1fd43
EDGES = ((0x6394dbe4,PARENT,0x63967c8c),
         (0x6394dc40,PARENT,0x639679d4),
         (0x6394dbfa,PARENT,0x63d41190),
         (0x6394dc24,PARENT,0x63d41190),
         (0x63d4119c,0x63d41190,0x63cbe090))


def main():
    image = stock(sys.argv[1])
    db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58_144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    for va,size in ROWS.items():
        assert owners.get(va,"9R") == "9R"
        assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall() == [
            (size,"code","prologue")]
    d = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,caller,target in EDGES:
        assert db.execute("select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
                          (site,caller,target)).fetchall() == [("bl",)]
        ins, = d.disasm(image[site-BASE:site-BASE+4],site)
        assert (ins.mnemonic,int(ins.op_str[1:],0)) == ("bl",target)
    assert db.execute("select 1 from string_ref where function_va=? and string_va=?",
                      (PARENT,SOURCE)).fetchone() == (1,)
    assert image[SOURCE-BASE:].split(b"\0",1)[0].startswith(b"YC: focus_ratio")
    pattern = "|".join(fr"(?<![0-9a-f])(?:0x)?{va:08x}(?![0-9a-f])|(?<![0-9]){va}(?![0-9])"
                       for va in ROWS)
    for ref in sys.argv[3:]:
        scan = subprocess.run(["git","grep","-i","-l","-P",pattern,ref,"--","docs/evidence",
                               "docs/avcam-map"],capture_output=True,text=True)
        assert scan.returncode == 1,(ref,scan.stdout,scan.stderr)
    print(json.dumps(dict(image_sha256=SHA,denominator=58144,shard="9R",
                          indexed_rows={hex(va):n for va,n in ROWS.items()},
                          edges=[[hex(x) for x in edge] for edge in EDGES],
                          checked_refs=sys.argv[3:]),indent=2))


if __name__ == "__main__":
    main()
```
