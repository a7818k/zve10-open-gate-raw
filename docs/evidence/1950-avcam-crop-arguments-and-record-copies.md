# E1950 — Crop arguments, record selection and a 40-byte copy

Stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns all three exact owners to S9R. E1945 identifies the paired crop builder reached at `0x63cbb75c`. The three new owners are its immediate caller, that caller’s later record-transfer callee, and the transfer callee’s complete 40-byte copy helper. E1941 and E1945 retain their existing credits.

| Exact entry | Indexed bytes | Original provenance | Verified outcome | Grade |
| --- | ---: | --- | --- | --- |
| `0x63cbb6b0` | 276 | Direct BL at `0x63cbd942`; calls the E1945 builder at `0x63cbb75c` | 80 native adapter stops | LOCATED |
| `0x63cbebfa` | 136 | Direct BL at `0x63cbb766`; invokes the complete helper at `0x63cbec2a` and `0x63cbec36` | 96 native copy-sequence stops | LOCATED |
| `0x63cbe60c` | 38 | Those two BLs reach its exact entry | 24 independent native returns | SPEC_READY |

The pre-call interval `[0x63cbb722,0x63cbb75c)` takes the descriptor pointer in r0, state pointer in r4, incoming offset words in r8/r9 and extent words at live SP+0x88/+0x8c. The native accessor at `0x63cbb646` returns descriptor+0x20. The adapter takes two more offset words from that returned address+0x10/+0x14 and places all four offset words at live SP+0x50 in input order. It stages the extents at live SP+0x60. If W is the word pointer read from state+0x8c, the adapter puts W+0xdc and W+0x164 in r2/r3 and W+0x1d0 and W+0x500 in the first two stack argument slots. At the stop r0/r1 address the extent and offset arrays, respectively. The BL to the paired crop builder is the exclusive endpoint. The enclosing function’s earlier call and mode branches are outside the staged interval.

The later interval `[0x63cbec16,0x63cbec46)` uses destination base r4 and source base r5. The byte at source+0x634 selects the first source record. Zero selects +0x488, while nonzero selects +0x4b0. Either copies forty bytes to destination+0x20. The following transfers copy source+0x510 to destination+0x48 for forty bytes and source+0x500 to destination+0x70 for sixteen bytes. Fixtures distinguish zero, one, 0x80 and 0xff, and independently populate both first-record slots. Both 40-byte helper calls and the 16-byte helper run unmodified. The exclusive stop precedes the next field extraction. The entry’s earlier setup and later consumption remain outside this grade.

The complete `0x63cbe60c` helper takes disjoint 4-byte-aligned 40-byte destination and source buffers in r0/r1. Three original transfer calls or tails copy 8, 16 and 16 bytes from offsets 0, 8 and 24. The helper returns to incoming LR, restores SP and r4–r11, and finishes with r0/r1 at destination/source+24, respectively. The source and all surrounding destination bytes are preserved. The first two component helpers and the final tail run unmodified. Their unindexed starts receive no separate credit. The two LOCATED slices make no outer return claims, and field units inside the copied records remain unspecified.

## Reproduction

Use Python with Unicorn 2.1.4 and Capstone 5.0.7. The verifier allowlists instruction ranges and private RAM reads/writes. It tests exact byte coverage, output contents and canaries, native call paths and endpoints. The two stock extractions produce identical 200-case receipts, SHA-256 `a5957d997f4f43699cde176c5aec0fa3a962ef77c3527851076347a474b7d9ba`. The corrected index and scored-ledger check covers main `6cb5338c` and then-open owned #383, #381, #376, #374 and #371.

Save the two Python blocks below as `verify.py` and `membership.py` in the directory named by `PACKET`. To build a fresh index, run `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/round21-index` from the repository root. Set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 6cb5338c
```

### verify.py

```python
"""Replay a crop-call adapter and two crop-record copy contracts from stock ORIL."""
from hashlib import sha256
import json
from pathlib import Path
import random
from struct import pack, pack_into
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ADAPTER, ACCESSOR, CALL_EDGE = 0x63cbb722, 0x63cbb646, 0x63cbb75c
SELECT, SELECT_END, COPY, COPY_BEGIN = 0x63cbec16, 0x63cbec46, 0x63cbe60c, 0x63cbe5f0
STACK, STATE, DESC, RAM, DEST, RET = (0x10000000 + i * 4096 for i in range(6))
SP = STACK + 0x800
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    return image


def run(image, start, end, text, regs, fixtures, read_ranges, write_ranges):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    for page in sorted({a & ~4095 for a, _ in text} | {RET}):
        vm.mem_map(page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        if page != RET:
            vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (STACK, STATE, DESC, RAM, DEST):
        perm = uc.UC_PROT_READ
        if page in (STACK, DEST):
            perm |= uc.UC_PROT_WRITE
        vm.mem_map(page, 4096, perm)
        vm.mem_write(page, b"\xa5" * 4096)
    for address, data in fixtures:
        vm.mem_write(address, bytes(data))
    for i, reg in enumerate(REGS):
        vm.reg_write(reg, regs.get(i, 0x45670000 + i))
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_LR, RET | 1)
    trace, reads, writes = [], [], []

    def instruction(machine, address, size, _):
        assert any(lo <= address < address + size <= hi for lo, hi in text), hex(address)
        trace.append(address)

    def memory(machine, kind, address, size, value, _):
        targets, ranges = (reads, read_ranges) if kind == uc.UC_MEM_READ else (writes, write_ranges)
        assert any(lo <= address < address + size <= hi for lo, hi in ranges), (hex(address), size)
        targets.append((address, size))

    vm.hook_add(uc.UC_HOOK_CODE, instruction)
    vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(start | 1, end, count=120)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == end
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    return vm, trace, reads, writes


def words(*values):
    return pack(f"<{len(values)}I", *values)


def touched(accesses):
    return {address + i for address, size in accesses for i in range(size)}


def span(address, size):
    return set(range(address, address + size))


def check_copies(image, rng):
    stack = (SP-16, SP)
    for selector in (None, 0, 1, 0x80, 0xff):
        digest = sha256()
        for _ in range(24):
            source = rng.randbytes(0x635)
            if selector is None:
                start, end = COPY, RET
                regs = {0: DEST, 1: RAM}
                regions = ((RAM, 40, DEST),)
                code = ((COPY_BEGIN, 0x63cbe632),)
                extra_reads = set()
            else:
                start, end = SELECT, SELECT_END
                source = source[:-1] + bytes([selector])
                regs = {4: DEST, 5: RAM}
                regions = ((RAM + (0x4b0 if selector else 0x488), 40, DEST + 0x20),
                           (RAM + 0x510, 40, DEST + 0x48),
                           (RAM + 0x500, 16, DEST + 0x70))
                code = ((SELECT, SELECT_END), (COPY_BEGIN, 0x63cbe632))
                extra_reads = {RAM + 0x634}
            read_ranges = [(s, s+n) for s, n, _ in regions] + [stack]
            if selector is not None:
                read_ranges.append((RAM+0x634, RAM+0x635))
            vm, trace, reads, writes = run(image, start, end, code, regs, [(RAM, source)], read_ranges,
                                           [(t, t+n) for _, n, t in regions] + [stack])
            expected = bytearray(b"\xa5" * 4096)
            for s, n, t in regions:
                expected[t-DEST:t-DEST+n] = source[s-RAM:s-RAM+n]
            assert bytes(vm.mem_read(DEST, 4096)) == expected
            assert touched(reads) == extra_reads | span(SP-16,16) | set().union(
                *(span(s,n) for s,n,_ in regions))
            assert touched(writes) == span(SP-16,16) | set().union(*(span(t,n) for _,n,t in regions))
            assert trace.count(COPY) == (1 if selector is None else 2)
            s, n, t = regions[-1]
            assert vm.reg_read(REGS[0]) == t + (24 if selector is None else 0)
            assert vm.reg_read(REGS[1]) == s + (24 if selector is None else 0)
            assert vm.reg_read(REGS[3]) == int.from_bytes(source[s-RAM+n-4:s-RAM+n], "little")
            assert trace.count(0x63cbe5fa) == (2 if selector is None else 5)
            assert vm.reg_read(arm.UC_ARM_REG_LR) == (RET|1 if selector is None else 0x63cbec47)
            assert tuple(vm.reg_read(reg) for reg in REGS[4:]) == tuple(
                regs.get(i, 0x45670000+i) for i in range(4,13))
            digest.update(expected)
        yield {"selector": selector, "cases": 24, "output_sha256": digest.hexdigest()}


def check_adapter(image, rng):
    digest = sha256()
    for a in range(80):
        extent = [rng.randrange(1,8193) for _ in range(2)]
        offsets = [rng.randrange(4096) for _ in range(4)]
        work = RAM + 8*a
        state = bytearray(0x90)
        pack_into("<I", state, 0x8c, work)
        vm, trace, reads, writes = run(
            image, ADAPTER, CALL_EDGE, ((ADAPTER, CALL_EDGE), (ACCESSOR, ACCESSOR+4)),
            {0: DESC, 4: STATE, 8: offsets[0], 9: offsets[1]},
            [(STATE, state), (DESC+0x30, words(*offsets[2:])), (SP+0x88, words(*extent))],
            [(STATE+0x8c,STATE+0x90),(DESC+0x30,DESC+0x38),(SP+0x88,SP+0x90)],
            [(SP,SP+8),(SP+0x50,SP+0x68)])
        assert trace[0] == ADAPTER and trace[1:3] == [ACCESSOR, ACCESSOR+2]
        assert touched(reads) == span(STATE+0x8c,4)|span(DESC+0x30,8)|span(SP+0x88,8)
        assert touched(writes) == span(SP,8)|span(SP+0x50,24)
        assert tuple(vm.reg_read(reg) for reg in REGS[:4]) == (
            SP+0x60, SP+0x50, work+0xdc, work+0x164)
        assert vm.reg_read(arm.UC_ARM_REG_R6) == 0
        assert vm.reg_read(arm.UC_ARM_REG_LR) == 0x63cbb727
        assert bytes(vm.mem_read(SP,8)) == words(work+0x1d0,work+0x500)
        assert bytes(vm.mem_read(SP+0x50,24)) == words(*offsets,*extent)
        digest.update(words(*extent,*offsets,work))
    return {"cases": 80, "staged_value_sha256": digest.hexdigest()}


if __name__ == "__main__":
    image = stock(sys.argv[1])
    rng = random.Random(1949)
    print(json.dumps({"image_sha256": SHA, "crop_call_adapter": check_adapter(image,rng),
                      "record_copies": list(check_copies(image,rng))}, indent=2))
```

### membership.py

```python
"""Confirm exact S9R ownership, firmware call edges and scored-ledger absence."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, stock

ROWS = {0x63cbb6b0: 276, 0x63cbebfa: 136, 0x63cbe60c: 38}
EDGES = ((0x63cbd942,0x63cbd91c,0x63cbb6b0),
         (0x63cbb722,0x63cbb6b0,0x63cbb646),
         (0x63cbb75c,0x63cbb6b0,0x63cd0dce),
         (0x63cbb766,0x63cbb6b0,0x63cbebfa),
         (0x63cbec2a,0x63cbebfa,0x63cbe60c),
         (0x63cbec36,0x63cbebfa,0x63cbe60c),
         (0x63cbec42,0x63cbebfa,0x63cbe5fa),
         (0x63cbe612,0x63cbe60c,0x63cbe5f0),
         (0x63cbe61e,0x63cbe60c,0x63cbe5fa))


def main():
    image = stock(sys.argv[1])
    db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58_144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
    for va, size in ROWS.items():
        assert owners.get(va,"9R") == "9R"
        assert db.execute("select size, region, origins from function where va=?",(va,)).fetchall() == [
            (size,"code","prologue")]
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site, caller, target in EDGES:
        assert db.execute("select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
                          (site,caller,target)).fetchall() == [("bl",)]
        instruction, = decoder.disasm(image[site-BASE:site-BASE+4],site)
        assert (instruction.mnemonic,int(instruction.op_str[1:],0)) == ("bl",target)
    for ref in sys.argv[3:]:
        for path in ("docs/avcam-map/setting-functions.jsonl","docs/avcam-map/shards/S9R_residue.json"):
            text = subprocess.check_output(["git","show",f"{ref}:{path}"],text=True).lower()
            assert all(f"{va:08x}" not in text and str(va) not in text for va in ROWS), (ref,path)
    print(json.dumps({"image_sha256":SHA,"denominator":58144,"shard":"9R",
                      "rows":{hex(va):size for va,size in ROWS.items()},
                      "verified_bl_edges":[[hex(x) for x in row] for row in EDGES],
                      "checked_refs":sys.argv[3:]},indent=2))


if __name__ == "__main__":
    main()
```
