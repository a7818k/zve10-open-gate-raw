# E2390 — Unsigned lens calibration bracket search

The stock lens interpolation routine identified in E2371 calls the 50-byte
S9R helper at `0x63d0e3b2` from `0x63831298`. Two calls in the separate
lens routine at `0x63d0e454` also target that exact entry, at `0x63d0e47e`
and `0x63d0e4d8`. The verifier checks the three original BL encodings and
the corrected index's caller records.

The helper takes a pointer to aligned unsigned 32-bit keys in r0, their
count in r1 and an unsigned query in r2. The tested inputs are nonempty
nondecreasing tables of 1 to 129 keys. The helper returns a bracket index
in r0. When a midpoint is greater than the query it becomes the upper bound.
A midpoint smaller than the query becomes the lower bound. An equal
midpoint returns immediately. Once the bounds coincide or are adjacent,
the helper reads the upper key and returns the lower index if that upper
key is greater than or equal to the query, or the upper index otherwise.

With strictly increasing keys, an exact interior query returns the matching
index. An exact final key returns the preceding index for a table with two
or more entries. A query greater than the final key returns that key's index.
The result for a singleton is always zero. Duplicates can return a matching
midpoint without traversing to either end of its duplicate run. The verifier
checks both sides of the unsigned sign boundary and does not assume a
first-match rule for duplicates.

## Replay and grade

Each of two independent stock extractions completed 22,126 whole-entry
returns, including 14,860 duplicate-key cases. All 23 instructions executed.
The verifier checks both outcomes of the three conditional branches and both
arms of the final ITE. A recursive interval oracle predicts 101,426 ordered
table reads and all return indices. A separate insertion-point oracle checks
the strictly increasing tables. The original stack frame is the only writable
guest range. Every case checks restored SP, the native return PC, r4 through
r11, private canaries and unchanged input. There are no callees, modeled
services, instruction edits or fabricated return values.

Advance this one S9R row from DECOMPILED to SPEC_READY. E2371's two
DECOMPILED rows were counted in the first-parent merge `60ca6c9e` of
`357445a5`. The batch-15 rebuild preserved those two credits. The adjacent
parent's E7034 ledger only mentions this helper as a callee. No other
address-level credit was found at upstream `4c855a43` or in the changes of
15 open PR heads (#836 through #847 and #849 through #851). The existing
E2371 notes on the interpolation owner's tags remain separate. The grade
covers the search only. Empty, unsorted, unaligned, or larger tables and
physical lens calibration provenance remain outside this experiment.

## Reproduction

Save the Python fence as a local verifier. Run from the repository root with assertions enabled. The verifier pins the
16,674,456-byte ILCE-6400 v2.00 ORIL and the corrected 58,144-row SQLite index.
The stock ORIL is based at `0x635c6000` with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected index SHA-256 is
`14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.
The receipts record Unicorn 2.1.4 and Capstone 5.0.7.

```sh
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_A" "$INDEX" > "$RECEIPT_A"
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_B" "$INDEX" > "$RECEIPT_B"
cmp "$RECEIPT_A" "$RECEIPT_B"
```

Both receipt files have SHA-256
`26e3e22c006266331e881727efe6c7a6ad6775edf42878d285f15cfe48feeb3c`.

```python
"""Verify the original lens calibration bracket search and all local edges."""
from bisect import bisect_left
from collections import Counter
from hashlib import sha256
from itertools import combinations_with_replacement
import json
from pathlib import Path
from random import Random
import sqlite3
import struct
import sys

import capstone
import unicorn
from unicorn import arm_const as arm
from tools.research.avcam_leaf_specs import Index as FunctionIndex

BASE = 0x635c6000
ENTRY, END = 0x63d0e3b2, 0x63d0e3e4
STOCK = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
BL = {0x63831298: 0x63831254, 0x63d0e47e: 0x63d0e454, 0x63d0e4d8: 0x63d0e454}
TABLE, STACK, RETURN = 0x21000000, 0x21100000, 0x21200000
SP = STACK+0x800
R = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
U32 = (1 << 32) - 1


def oracle(keys, query):
    """Return the bracket and expected table access indexes."""
    def visit(low, high):
        if high-low <= 1:
            return (low if query <= keys[high] else high), [high]
        mid = (low+high)//2
        if query == keys[mid]:
            return mid, [mid]
        bracket, reads = visit(low, mid) if query < keys[mid] else visit(mid, high)
        return bracket, [mid, *reads]

    result, reads = visit(0, len(keys)-1)
    if len(set(keys)) == len(keys):
        insertion = bisect_left(keys, query)
        standing = (len(keys)-1 if insertion == len(keys) else
                    insertion if 0 < insertion < len(keys)-1 and keys[insertion] == query else
                    max(0, insertion-1))
        assert result == standing
    return result, reads


def corpus():
    small = (0, 2, 0x7fffffff, 0x80000000, U32)
    around_small = sorted({x+d for x in small for d in (-1,0,1) if 0 <= x+d <= U32})
    for n in range(1,9):
        for keys in combinations_with_replacement(small,n):
            for query in around_small:
                yield keys, query
    rng = Random(2390)
    for n in (9,17,32,63,64,127,128,129):
        for repeat in range(8):
            if repeat % 2:
                keys = tuple(sorted(rng.getrandbits(32) for _ in range(n)))
            else:
                bank = (0, *(rng.getrandbits(32) for _ in range(n//3)), U32)
                keys = tuple(sorted(rng.choice(bank) for _ in range(n)))
            probes = {0,U32,0x7fffffff,0x80000000}
            probes.update(key+d for key in keys for d in (-1,0,1) if 0 <= key+d <= U32)
            for query in sorted(probes):
                yield keys, query


def main(image_path, index_path):
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == STOCK
    db_path = Path(index_path).resolve()
    assert sha256(db_path.read_bytes()).hexdigest() == INDEX
    assert FunctionIndex(db_path).shard(ENTRY) == "9R"
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    body = image[ENTRY-BASE:END-BASE]
    all_pcs = {i.address for i in md.disasm(body,ENTRY)}
    with sqlite3.connect(db_path.as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select count(*) from function").fetchone() == (58144,)
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone() == (50,"code","prologue")
        assert db.execute("select value from meta where key='image_sha256'").fetchone() == (STOCK,)
        actual = dict(db.execute("select site_va,caller_va from call_edge where callee_va=?",(ENTRY,)))
        assert actual == BL
    for site in BL:
        op, = md.disasm(image[site-BASE:site-BASE+4],site)
        assert op.mnemonic == "bl" and int(op.op_str[1:],0) == ENTRY

    vm = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB)
    page = ENTRY & ~0xfff
    vm.mem_map(page,0x1000,unicorn.UC_PROT_READ|unicorn.UC_PROT_EXEC)
    vm.mem_write(page,image[page-BASE:page-BASE+0x1000])
    vm.mem_map(TABLE,0x1000,unicorn.UC_PROT_READ)
    vm.mem_map(STACK,0x1000,unicorn.UC_PROT_READ|unicorn.UC_PROT_WRITE)
    trace, reads = [], []
    length = 0

    def code(_vm, pc, size, _):
        assert pc in all_pcs and pc+size <= END
        trace.append(pc)

    def read(_vm, _access, va, size, _value, _):
        if STACK <= va < STACK+0x1000:
            assert SP-12 <= va and va+size <= SP
            return
        assert size==4 and (va-TABLE)%4==0 and TABLE<=va<=TABLE+4*(length-1)
        reads.append((va-TABLE)//4)

    def write(_vm, _access, va, size, _value, _):
        assert SP-12<=va and va+size<=SP

    vm.hook_add(unicorn.UC_HOOK_CODE,code)
    vm.hook_add(unicorn.UC_HOOK_MEM_READ,read)
    vm.hook_add(unicorn.UC_HOOK_MEM_WRITE,write)
    reached, edges = set(), Counter()
    digest = sha256()
    counts = Counter()
    stack = bytes([0x5a])*0x1000
    for keys,query in corpus():
        trace.clear()
        reads.clear()
        length = len(keys)
        packed = struct.pack(f"<{length}I",*keys)
        vm.mem_write(TABLE,packed)
        vm.mem_write(STACK,stack)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x13)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        for reg,value in zip(R,(TABLE,length,query,*(0x51410000+i for i in range(3,13)))):
            vm.reg_write(reg,value)
        vm.emu_start(ENTRY|1,RETURN,count=256)
        expected, expected_reads = oracle(keys,query)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and trace[-1]==0x63d0e3e2
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert all(vm.reg_read(R[i])==0x51410000+i for i in range(4,12))
        assert vm.reg_read(R[0])==expected and reads==expected_reads
        assert bytes(vm.mem_read(TABLE,len(packed)))==packed
        assert bytes(vm.mem_read(STACK,0x800-12))==stack[:0x800-12]
        assert bytes(vm.mem_read(SP,0x800))==stack[0x800:]
        reached.update(trace)
        edges.update(zip(trace,trace[1:]))
        counts["cases"]+=1
        counts["word_reads"]+=len(reads)
        counts["duplicate_key_cases"]+=int(len(set(keys))<length)
        digest.update(struct.pack("<4I",length,query,expected,len(reads)))
        digest.update(packed)
        digest.update(bytes(reads))
    wanted = {
        0x63d0e3c6:{0x63d0e3c8,0x63d0e3ce},
        0x63d0e3c8:{0x63d0e3ca,0x63d0e3e2},
        0x63d0e3d4:{0x63d0e3d6,0x63d0e3bc},
        0x63d0e3dc:{0x63d0e3de,0x63d0e3e0},
    }
    assert reached==all_pcs
    for pc,dest in wanted.items():
        assert {b for a,b in edges if a==pc}==dest, (hex(pc),edges)
    print(json.dumps({"image_sha256":STOCK,"index_sha256":INDEX,
                      "body_sha256":sha256(body).hexdigest(),"spec_sha256":digest.hexdigest(),
                      "entry":hex(ENTRY),"local_instructions":len(reached),
                      "capstone":capstone.__version__,"unicorn":unicorn.__version__,
                      "counts":dict(counts),
                      "conditional_edges":{f"{a:#x}->{b:#x}":edges[a,b] for a,ends in wanted.items() for b in sorted(ends)}},
                     indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
