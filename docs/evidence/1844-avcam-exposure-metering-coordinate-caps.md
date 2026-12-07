# E1844 — Exposure-metering coordinate caps

The source is the 16,674,456-byte ILCE-6400 v2.00 ORIL at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The exact entry `0x63badcf4` is a 296-byte S9R prologue row in the 58,144-function index. An original EC format referenced by that caller names `Aspect`, `x_sta`, `x_end`, `y_sta` and `y_end`.

The replay starts inside the caller at `0x63badd6e`. Incoming r5 addresses two positive unsigned halfword image extents, width and height. Incoming r4 addresses a writable aligned record of four unsigned halfwords in x-start, y-start, x-end, y-end order. The replay supplies these live inputs at the slice boundary.

The original caller derives width−1 and height−1, then invokes native helper `0x63d91bc6` from `0x63badd76`, `0x63badd82`, `0x63badd8e` and `0x63badd9a` in x-start, x-end, y-start, y-end order. The replay checks the bound and coordinate address at each call and callee entry. Readback yields each coordinate capped at its axis extent minus one. The surrounding writable page retains its initial bytes. The caller reloads the coordinates and checks strict ordering on both axes. The replay observes the final branch and stops at the original continuation `0x63baddfe` before its first instruction. Earlier coordinate selection, rejected rectangles and downstream use remain open.

Of the 24 ordinary fixtures, eight preserve all four coordinates, four change x only, four change y only and eight change both. The cases cover exact equality to both axis caps, asymmetrical extents and positive rectangles after clipping. The verifier observes original instruction and read accesses, call operands and final memory. Both earlier leaf functions `0x63bad3fc` and `0x63d91bc6` lack exact index rows and remain uncredited. The named parent alone supports LOCATED for this interior computation.

## Reproduction

Run from the repository root with Python and Unicorn 2.1.4. The membership check also uses Capstone 5.0.7 and a corrected repository SQLite index enriched with xrefs. Optional ledger arguments are checked for overlapping exact addresses.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

The two independent 24-case receipts match SHA-256 `018b90dec74a68312602087b3de3f8a94d4114b20474ee95980e7f26923a7e64`. Membership was checked against 50 tracked and scratch ledger inputs.

### verify.py

```python
"""Replay the original EC metering coordinate slice using readback."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START, END, CLAMP = 0x63badd6e, 0x63baddfe, 0x63d91bc6
LIMIT_SITES = (0x63badd76, 0x63badd82, 0x63badd8e, 0x63badd9a)
LAST = (0x63badda4, 0x63badda6, 0x63badda8, 0x63baddaa, 0x63baddac)
SIZE, COORDS, SP = 0x10001000, 0x10002000, 0x10003800
PAGE = 4096


def replay(image, width, height, coords):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {START & -PAGE, CLAMP & -PAGE}:
        vm.mem_map(page, PAGE, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+PAGE])
    vm.mem_map(SIZE, PAGE, u.UC_PROT_READ)
    vm.mem_write(SIZE, pack("<2H", width, height))
    vm.mem_map(COORDS, PAGE, u.UC_PROT_READ | u.UC_PROT_WRITE)
    canary = b"\xa5" * (PAGE-8)
    vm.mem_write(COORDS, pack("<4H", *coords) + canary)
    for reg, value in ((arm.UC_ARM_REG_R4, COORDS), (arm.UC_ARM_REG_R5, SIZE),
                       (arm.UC_ARM_REG_SP, SP)):
        vm.reg_write(reg, value)

    pcs, calls, stops = [], [], []

    def instruction(cpu, pc, n, _):
        if pc == END:
            stops.append(pc)
            cpu.emu_stop()
            return
        assert START <= pc < pc+n <= 0x63baddae or CLAMP <= pc < pc+n <= CLAMP+10, hex(pc)
        pcs.append(pc)
        if pc == CLAMP or pc in LIMIT_SITES:
            calls.append((pc, cpu.reg_read(arm.UC_ARM_REG_R0), cpu.reg_read(arm.UC_ARM_REG_R1)-COORDS))

    def read(cpu, kind, address, width, value, _):
        assert width == 2 and address in (SIZE, SIZE+2, COORDS, COORDS+2, COORDS+4, COORDS+6)

    vm.hook_add(u.UC_HOOK_CODE, instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.emu_start(START | 1, 0, count=100)
    assert stops == [END] and tuple(pcs[-5:]) == LAST
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert vm.reg_read(arm.UC_ARM_REG_R4) == COORDS and vm.reg_read(arm.UC_ARM_REG_R5) == SIZE
    record = vm.mem_read(COORDS, PAGE)
    assert record[8:] == canary
    return unpack_from("<4H", record), calls


def main():
    if not __debug__:
        raise RuntimeError("Run without -O so replay assertions remain enabled")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    results, counts = [], Counter()
    for width, height in ((320, 240), (640, 480), (6000, 4000), (417, 283)):
        mx, my = width-1, height-1
        for coords in ((0, 0, 24, 23), (3, 15, mx, my), (5, 17, mx+7, my),
                       (7, 19, mx, my+11), (9, 21, mx+13, my+17), (mx-1, my-1, mx+1, my+1)):
            expected = tuple(min(value, bound) for value, bound in zip(coords, (mx, my, mx, my)))
            assert expected[0] < expected[2] and expected[1] < expected[3]
            actual, calls = replay(image, width, height, coords)
            expected_calls = [(pc, bound, offset)
                              for site, bound, offset in zip(LIMIT_SITES, (mx, mx, my, my), (0, 4, 2, 6))
                              for pc in (site, CLAMP)]
            assert actual == expected and calls == expected_calls
            x_changed = actual[::2] != coords[::2]
            y_changed = actual[1::2] != coords[1::2]
            counts["both" if x_changed and y_changed else "x" if x_changed else "y" if y_changed else "unchanged"] += 1
            results.append({"size": [width, height], "coordinates": coords, "readback": actual,
                            "observed_calls": [[hex(pc), bound, offset] for pc, bound, offset in calls]})
    assert counts == {"unchanged": 8, "x": 4, "y": 4, "both": 8}
    print(json.dumps({"image_sha256": SHA, "start": hex(START), "stop": hex(END),
                      "outcomes": counts, "cases": results}, indent=2))


if __name__ == "__main__":
    main()
```

### membership.py

```python
"""Verify exact row exclusions and the metering caller edges."""
import json
from pathlib import Path
import sqlite3
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from hashlib import sha256

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DATA = Path(sys.argv[1]).read_bytes()
assert len(DATA) == 16_674_456 and sha256(DATA).hexdigest() == SHA

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
from tools.research import avcam_shards
signals = avcam_shards._signals(db)
assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
rows = {0x63bad3fc:None,0x63d91bc6:None,0x63badcf4:296}
for va,size in rows.items():
    got = db.execute("SELECT size FROM function WHERE va=?",(va,)).fetchall()
    assert got == ([] if size is None else [(size,)])
d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
sites = {0x63badd76:0x63d91bc6,0x63badd82:0x63d91bc6,
         0x63badd8e:0x63d91bc6,0x63badd9a:0x63d91bc6}
for site, target in sites.items():
    (insn,) = d.disasm(DATA[site-BASE:site-BASE+4],site)
    assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
    assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall()==[(0x63badcf4,target,"bl")]
owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
assert owners.get(0x63badcf4,"9R")=="9R"
assert db.execute("SELECT region,origins FROM function WHERE va=?",(0x63badcf4,)).fetchall()==[("code","prologue")]
assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(0x63badcf4,0x63f7a2ef)).fetchone()
for ledger in sys.argv[3:]:
    raw = Path(ledger).read_text().lower()
    assert "63badcf4" not in raw and str(0x63badcf4) not in raw, ledger
print(json.dumps({"shard":"9R","overlap_files":len(sys.argv[3:]),"denominator":58144,"exact_row_sizes":{hex(va):n for va,n in rows.items()},
                  "verified_nominal_calls":{hex(site):hex(va) for site,va in sites.items()}},indent=2))
```
