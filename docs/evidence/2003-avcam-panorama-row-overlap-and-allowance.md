# E2003 — Panorama row overlap and allowance

The ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Two original helpers adjust row intervals in the panorama geometry pass that also calls E1996's overlap and edge-reuse routines. E1996's Q15 packers and E2001's callbacks are separate.

| Exact entry | Indexed size | Direct BL from `0x63d2a318` | Pair distance source | Allowed excess |
| --- | ---: | --- | --- | --- |
| `0x63d2a1a2` | 176 B | `0x63d2a36c`, parent flag word +8 bit 2 | Flag byte +4 | Zero |
| `0x63d2a252` | 198 B | `0x63d2a35c`, parent flag word +8 bit 1 | Flag byte +5 | Flag halfword +2 |

The parent's original adjacency check precedes the flag gates. This replay invokes each helper directly on private records. Incoming r0 points to an aligned header whose words +4/+8/+0xc point to metadata, a descriptor and flags. Metadata +6 is the u16 row count, and descriptor +0xc points to the 12-byte rows. Each row has a binary32 base at +4 and u16 lower/upper coordinates at +8/+0xa.

The pair distance is `(flag_byte − 1) & 0xffff`. In ascending row order, for each `i < count − distance` pair row i with row j = i + distance. Form `f32(f32(base[i] + upper[i]) − f32(base[j] + lower[j]))` using current row values. In the second helper, subtract the unsigned allowance with a separate binary32 rounding step. For positive excess the original takes the ceiling of half that excess after binary32 multiplication, then subtracts the adjustment from row i's upper halfword and adds it to row j's lower halfword, in that order. Zero or negative excess causes no writes. Both functions leave the raw 32-bit difference `count − distance` in r0 at native return. With flag byte zero the unsigned distance is 65,535; the tested small records take the no-pair exit. Distance zero uses both endpoints within the same row.

The admitted domain requires finite, ordinary image coordinates with finite binary32 intermediate results and representable u16 endpoints after adjustment. The proof covers distinct aligned header, flags, metadata, descriptor and row storage. It verifies exact ordered non-stack reads and writes, final private records and canaries, native return, SP, r4–r11 and d8. Both original row helpers and the original positive ceiling path execute. The 530 cases cover zero and negative loop bounds, same-row and distinct-row pairs, independently propagated endpoints, fractional excess on both sides of the write gate and of an integer half-excess, and nonzero allowed overlap. Proposed grade is SPEC_READY for the two local numerical contracts. Application-wide geometry meanings and final rendered pixels are outside this proof.

The corrected index assigns both exact prologues to S9R. The membership audit checked merged main `dbc5b7e5`, #412, #419 and #421, including the merged exact leaf ledger. E1996 references `0x63d2a1a2` only as the exclusive limit of the preceding routine. The separately read #420 patch contains neither entry. There are no proposed tag changes.

## Reproduction

Place the two scripts together under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the image-matched corrected index. Optional revisions after the index add local overlap checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" dbc5b7e5
```

The independent image extractions yielded byte-identical receipts with SHA-256 `c281886bf493a8895a5d01c708f8bc86114cbf36cfa560b5de0548734a858c2c`. The 530 native returns check 932 ordered halfword writes.

### verify.py

```python
"""Replay two stock panorama overlap adjustments on private image records."""
from hashlib import sha256
from itertools import product
import json
from math import ceil
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PLAIN, ALLOWED = 0x63d2a1a2, 0x63d2a252
STACK, HEADER, META, DESC, TABLE, FLAGS, RET = (0x19000000 + i*4096 for i in range(7))
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
COMMON = ((0x63d2872e,0x63d28732),(0x63d28804,0x63d28814),(0x63d297da,0x63d297de),
          (0x63ab41cc,0x63ab4254),(0x63ac3b00,0x63ac3c40),(0x63ac3fc0,0x63ac4060),(0x63ac4088,0x63ac409a))


def f32(x):
    return unpack("<f",pack("<f",x))[0]


def verify_case(image, entry, rows, distance, allowance):
    plain = entry == PLAIN
    flag_offset = 4 if plain else 5
    admitted_allowance = 0 if plain else allowance
    count = len(rows)
    records = {addr:bytearray(b"\xa5"*size) for addr,size in
               ((HEADER,0x20),(META,0x20),(DESC,0x20),(TABLE,0x90),(FLAGS,0x20))}
    pack_into("<III",records[HEADER],4,META,DESC,FLAGS)
    pack_into("<H",records[META],6,count)
    pack_into("<I",records[DESC],12,TABLE)
    records[FLAGS][flag_offset] = (distance + 1) & 0xff
    pack_into("<H",records[FLAGS],2,allowance)
    for i,row in enumerate(rows):
        pack_into("<fHH",records[TABLE],12*i+4,*row)

    expected_reads = [(HEADER+12,4),(HEADER+8,4),(FLAGS+flag_offset,1)]
    expected_writes = []
    current = [list(row) for row in rows]
    for i in range(max(0,count-distance)):
        j = i + distance
        x, y = TABLE+12*i, TABLE+12*j
        expected_reads.extend(((HEADER+4,4),(META+6,2),(DESC+12,4),(x+10,2),(DESC+12,4),
                               (x+4,4),(y+8,2)))
        if not plain:
            expected_reads.append((FLAGS+2,2))
        expected_reads.append((y+4,4))
        a, _, upper = current[i]
        b, lower, _ = current[j]
        excess = f32(f32(a+upper)-f32(b+lower))
        excess = f32(excess-admitted_allowance)
        if excess > 0:
            adjustment = ceil(f32(excess*0.5))
            assert 0 <= upper-adjustment and lower+adjustment <= 65535
            current[i][2] = upper-adjustment
            current[j][1] = lower+adjustment
            expected_writes.extend(((x+10,2,upper-adjustment),(y+8,2,lower+adjustment)))
            expected_reads.extend(((DESC+12,4),(y+8,2)))
    expected_reads.extend(((HEADER+4,4),(META+6,2)))
    result = (count-distance) & 0xffffffff

    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code = ((entry,ALLOWED if plain else 0x63d2a314), *COMMON)
    for page in {address & ~4095 for address,_ in code}:
        vm.mem_map(page,4096,u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for address in (STACK,RET):
        vm.mem_map(address,4096,u.UC_PROT_READ | (u.UC_PROT_WRITE if address==STACK else u.UC_PROT_EXEC))
    for address,record in records.items():
        vm.mem_map(address,4096,u.UC_PROT_READ | (u.UC_PROT_WRITE if address==TABLE else 0))
        vm.mem_write(address,bytes(record))
    for i,register in enumerate(REG):
        vm.reg_write(register,HEADER if i==0 else 0x98200000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_D8,0x11223344aabbccdd)
    visited,reads,writes = [],[],[]

    def instruction(_,pc,n,__):
        assert any(lo <= pc < pc+n <= hi for lo,hi in code),hex(pc)
        visited.append(pc)

    def access(_,kind,a,n,value,__):
        if SP-104 <= a < a+n <= SP:
            return
        if kind==u.UC_MEM_WRITE:
            writes.append((a,n,value&((1<<(8*n))-1)))
            assert writes[-1]==expected_writes[len(writes)-1],(writes,expected_writes,rows,distance,allowance)
        else:
            reads.append((a,n))
            assert reads[-1]==expected_reads[len(reads)-1],(list(map(hex,reads[-1])),expected_reads[len(reads)-1])

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(entry|1,RET,count=2400)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==result
    assert [vm.reg_read(r) for r in REG[4:12]]==[0x98200000+i for i in range(4,12)]
    assert vm.reg_read(arm.UC_ARM_REG_D8)==0x11223344aabbccdd
    assert (reads,writes)==(expected_reads,expected_writes)
    for addr,record in records.items():
        for target,n,v in writes:
            if addr<=target<addr+len(record):
                record[target-addr:target-addr+n]=v.to_bytes(n,"little")
        assert vm.mem_read(addr,len(record))==record
    return [entry,rows,distance,allowance,result,len(visited),reads,writes]


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def verify(image):
    cases = []
    for entry, allowance, distance, shift, count in product(
            (PLAIN,ALLOWED), (0,3,16), (0,1,2,4), (-0.5,0,0.25,0.5,1,3.75,11), (0,1,5)):
        rows = tuple((i*shift, 8+i, 19+2*i) for i in range(count))
        cases.append(verify_case(image,entry,rows,distance,allowance))
    for entry, allowance, excess in product((PLAIN,ALLOWED),(0,3),(-0.25,0,0.25,1.75,2,2.25)):
        base = 12 - (allowance if entry==ALLOWED else 0) - excess
        cases.append(verify_case(image,entry,((0,4,20),(base,8,30)),1,allowance))
    for entry in (PLAIN,ALLOWED):
        cases.append(verify_case(image,entry,((0,4,20),(0,8,30)),65535,0))
    return {"image_sha256":SHA,"returns":len(cases),
            "row_halfword_writes":sum(len(row[-1]) for row in cases),
            "case_sha256":sha256(json.dumps(cases).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check exact S9R panorama rows, incoming branches and known prior credits."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, PLAIN, ALLOWED, stock

ROWS={PLAIN:176, ALLOWED:198}
EDGES={PLAIN:((0x63d2a36c,0x63d2a318),), ALLOWED:((0x63d2a35c,0x63d2a318),)}

def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def main(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,caller,"bl") for site,caller in EDGES[va]]
            for site,_ in EDGES[va]:
                i,=d.disasm(image[site-BASE:site-BASE+4],site)
                assert (i.mnemonic,int(i.op_str[1:],0))==("bl",va)
    for ref in refs:
        rows=[json.loads(line) for line in git("show",ref+":docs/avcam-map/leaf-functions.jsonl").splitlines()]
        assert not ({int(row["va"],16) for row in rows}&ROWS.keys())
        result=subprocess.run(["git","grep","-inE","|".join(f"{va:08x}" for va in ROWS),ref,"--","docs"],
                              text=True,capture_output=True)
        # E1996 uses the first entry as the exclusive end of EDGE's code interval.
        assert result.returncode in (0,1), (ref,result.stderr)
        for line in result.stdout.splitlines():
            assert ":docs/evidence/1996-avcam-panorama-overlap-edge-reuse-and-q15.md:" in line
            assert "EDGE:((EDGE,0x63d2a1a2),*ROW)" in line, (ref,line)
    print(json.dumps({"image_sha256":SHA,"domain":"9R","denominator":58144,
                      "rows":{hex(va):size for va,size in ROWS.items()},
                      "incoming":{hex(va):[[hex(site),hex(caller)] for site,caller in edges]
                                  for va,edges in EDGES.items()},"checked_refs":refs},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["dbc5b7e5"])
```
