# E2401 — Panorama sweep-end record producer

At integration commit base `2ed05404`, E7045 had already brought the `PanoramaSweepEnd` tag to SPEC_READY. The DECOMPILED tag grade in the original attribution describes the earlier `4c855a43` snapshot.

The caller at `0x63d3453c` constructs an 84-byte record on its own stack and passes it to the sweep-end routine at `0x638bae10`. E1937 verified the callee's admission logic, and E2149 reproduced both canonical report formats with prepared inputs. This replay executes the original caller from `0x63d345a4` through the record construction, the BL at `0x63d34678`, and the callee's first geometry or diagnostic handoff.

## Record inputs and outputs

The replay begins after the caller has acquired its two context pointers. It supplies those pointers in r4 and r6 and the stack space allocated by the earlier prologue. The original caller loads the prior halfword status at context +0x6fca. A status of 9 skips the construction. On the other tested paths, the original instructions load the pool base from the second context at +0x57b8. Four calls through `0x63d34518` execute the packaged predicate at `0x638d2a68`. The predicate reads the settings word at `0x64330a94 + 0x30`. A value of 1 clears the two optional plane descriptors; the tested values 0 and 2 populate both.

| Record offset | Native value |
| --- | --- |
| +0x00, +0x04 | Pool +0x180000 and size 0x1400 |
| +0x08, +0x0c | Pool +0x2a4000 and size 0x1000 when present |
| +0x10, +0x14 | Pool +0x184000 and size 0x120000 when present |
| +0x18, +0x1c | Pool +0x181400 and size 0x800 |
| +0x20 | Mode zero |
| +0x24, +0x25 | Low bytes of the two context words at +0x90 and +0x94 |
| +0x26, +0x28 | Halfword width and height from context +0x22 and +0x24 |
| +0x2c | Zero-extended prior halfword status |
| +0x30 through +0x33 | The four bytes 75, 50, 5 and 8 |
| +0x34, +0x38 | Two zero words |
| +0x3c through +0x50 | Three pointer/size pairs at offsets 0x181c00, 0x182000 and 0 from the pool base, with sizes 0x400, 0x2000 and 0x180000 |

All 84 bytes are checked at callee entry, including the untouched padding at +0x2a and +0x2b. With mode zero, 1920 × 1080 selects the early report. The stock call supplies status 1, the original source string and line 0x301. Changing either dimension admits the tested record. The callee writes the second byte of the primary plane prefix as a word at work +4 and the first byte at work +8. When the input status is 1 it reaches the end report with status 1. With status zero it reaches the original geometry callee at `0x638ba094`. The verifier checks all four register arguments, both plane pointers on the stack, and the local six-word descriptor copy. The replay uses a zero value for the later shared status gate at `0x6432da10 + 0xc`.

| Stop per extraction | Cases | Observation |
| --- | ---: | --- |
| `0x63d34692` | 72 | Status 9 skips the record and the call. |
| `0x638bb910` via `0x638bae7a` | 36 | Exact 1920 × 1080 reaches the early report. |
| `0x638bb910` via `0x638bb120` | 54 | Admitted dimensions and status 1 reach the end report. |
| `0x638ba094` | 54 | Admitted dimensions and status zero reach geometry with original arguments. |

The 216 cases vary two private pool bases, settings values 0/1/2, prior statuses 0/1/9, four dimension pairs and three selector pairs. The high-byte selector case checks the caller's narrowing stores. Each case has a 300-instruction cap. All guest execution uses the stock image. The earlier context acquisition, downstream geometry calculation, report delivery, enclosing return and actual camera output remain open.

## Attribution

Advance the 378-byte S9R index row at `0x63d3453c` from UNMAPPED to DECOMPILED. The E1937, E2056 and E2149 records identify its call site. Earlier ledger entries reference it as a caller or callee of other credited functions. The audit checked upstream `4c855a43`, topic `ada56e63`, and all 19 open PR heads through #855. Neither the predicate at `0x638d2a68` nor the branch at `0x63d34518` has a separate fixed-index row. The existing DECOMPILED grades of the sweep-end callee and its diagnostic tag are retained.

## Reproduction

Save the Python fence as `verify.py`. Set `IMAGE_A` and `IMAGE_B` to independent stock ILCE-6400 2.00 extractions and `INDEX` to the corrected 58,144-row SQLite index. Use Python with assertions enabled and Unicorn 2.1.4.

```sh
python -B verify.py "$IMAGE_A" "$INDEX" > receipt-a.json
python -B verify.py "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

The stock image is 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The index SHA-256 is `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. Both receipts have SHA-256 `c129b42c3db519edf1bb627038ce501f4b55573984bcbcc01f4bebf701fc704c`.

## Executable verifier

```python
"""Replay the stock sweep-end caller's geometry record and its first consumer."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
START, THUNK, FLAG, END = 0x63d345a4, 0x63d34518, 0x638d2a68, 0x638bae10
SKIP, REPORT, GEOMETRY = 0x63d34692, 0x638bb910, 0x638ba094
CTX, CAPTURE, STACK = 0x22000000, 0x23000000, 0x24000800
FLAG_SLOT, SETTINGS = 0x645a3998, 0x64330a94
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def expected_record(pool, with_planes, width, height, subtype, secondary, status):
    record = bytearray([0xa5] * 84)
    words = {
        0: pool + 0x180000, 4: 0x1400,
        8: pool + 0x2a4000 if with_planes else 0, 12: 0x1000 if with_planes else 0,
        16: pool + 0x184000 if with_planes else 0, 20: 0x120000 if with_planes else 0,
        24: pool + 0x181400, 28: 0x800, 32: 0, 44: status,
        52: 0, 56: 0, 60: pool + 0x181c00, 64: 0x400,
        68: pool + 0x182000, 72: 0x2000, 76: pool, 80: 0x180000,
    }
    for offset, value in words.items():
        pack_into("<I", record, offset, value)
    pack_into("<BBHH", record, 36, subtype & 255, secondary & 255, width, height)
    record[48:52] = bytes((75, 50, 5, 8))
    return bytes(record)


def main(image, index):
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    db = Path(index).resolve()
    assert sha256(db.read_bytes()).hexdigest() == INDEX_SHA
    with sqlite3.connect(db.as_uri() + "?immutable=1&mode=ro", uri=True) as conn:
        assert conn.execute("select size from function where va=0x63d3453c").fetchall() == [(378,)]
        assert conn.execute("select caller_va,callee_va from call_edge where site_va=0x63d34678").fetchall() == [(0x63d3453c, END)]
    def word(va):
        return unpack_from("<I", raw, va - BASE)[0]
    got = word(0x638d2a80) + 0x638d2a70
    assert got + word(0x638d2a84) == FLAG_SLOT and word(FLAG_SLOT) == SETTINGS
    latch = word(0x638bb178) + 0x638bb10a
    assert latch == 0x6432da10
    machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    code = ((START, 0x63d3467c), (THUNK, THUNK + 4), (FLAG, FLAG + 22), (END, 0x638bafb2),
            (0x638bb0fa, 0x638bb124))
    stops = (SKIP, GEOMETRY, REPORT)
    pages = {address & ~4095 for bounds in code for address in (bounds[0], bounds[1] - 1)}
    pages.update(address & ~4095 for address in stops)
    for page in pages:
        machine.mem_map(page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        machine.mem_write(page, raw[page - BASE:page - BASE + 4096])
    for address in (FLAG_SLOT, SETTINGS, latch):
        page = address & ~4095
        machine.mem_map(page, 4096, uc.UC_PROT_READ)
        machine.mem_write(page, raw[page - BASE:page - BASE + 4096])
    for page in (CTX, CTX + 0x6000, CAPTURE + 0x5000):
        machine.mem_map(page, 4096, uc.UC_PROT_READ)
    machine.mem_map(STACK & ~4095, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    for pool in (0x26000000, 0x28000000):
        machine.mem_map(pool + 0x180000, 4096, uc.UC_PROT_READ)
        machine.mem_map(pool + 0x181000, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    def on_instruction(cpu, pc, size, _):
        if pc in stops:
            cpu.emu_stop()
            return
        assert any(lo <= pc < pc + size <= hi for lo, hi in code), hex(pc)
        if pc == FLAG or pc == THUNK:
            calls.append(pc)
        if pc == END:
            assert cpu.reg_read(REGS[0]) == STACK + 0xa4
            calls.append(pc)
            assert bytes(cpu.mem_read(STACK + 0xa4, 84)) == expected

    def on_write(_cpu, _access, address, size, value, _):
        if STACK - 128 <= address < address + size <= STACK + 0xfc:
            return
        assert pool + 0x181400 <= address < address + size <= pool + 0x181409
        output_writes.append((address - pool - 0x181400, size, value))

    machine.hook_add(uc.UC_HOOK_MEM_WRITE, on_write)
    machine.hook_add(uc.UC_HOOK_CODE, on_instruction)
    initial = machine.context_save()
    outcomes, digest = Counter(), sha256()
    for pool, flag, status, dims, selectors in product(
        (0x26000000, 0x28000000), (0, 1, 2), (0, 1, 9),
        ((1920, 1080), (1920, 720), (1280, 1080), (10480, 4096)),
        ((0, 1), (2, 3), (0x102, 0x203)),
    ):
        width, height = dims
        subtype, secondary = selectors
        machine.context_restore(initial)
        machine.mem_write(STACK & ~4095, bytes([0xa5]) * 4096)
        machine.mem_write(CTX + 0x6fca, pack("<H", status))
        machine.mem_write(CTX + 0x22, pack("<HH", width, height))
        machine.mem_write(CTX + 0x90, pack("<II", subtype, secondary))
        machine.mem_write(CAPTURE + 0x57b8, pack("<I", pool))
        machine.mem_write(SETTINGS + 0x30, pack("<I", flag))
        machine.mem_write(latch + 12, pack("<I", 0))
        plane_prefix = bytes((width & 255, (height + secondary) & 255))
        machine.mem_write(pool + 0x180000, plane_prefix)
        machine.mem_write(pool + 0x181400, bytes([0x79]) * 16)
        machine.reg_write(arm.UC_ARM_REG_SP, STACK)
        machine.reg_write(REGS[4], CTX)
        machine.reg_write(REGS[6], CAPTURE)
        expected = expected_record(pool, flag != 1, width, height, subtype, secondary, status)
        calls, output_writes = [], []
        machine.emu_start(START | 1, 0, count=300)
        stop = machine.reg_read(arm.UC_ARM_REG_PC)
        if status == 9:
            kind, expected_stop = "skip", SKIP
        elif dims == (1920, 1080):
            kind, expected_stop = "early-report", REPORT
        elif status == 1:
            kind, expected_stop = "end-report", REPORT
        else:
            kind, expected_stop = "geometry", GEOMETRY
        assert stop == expected_stop, (dims, status, hex(stop))
        if kind == "skip":
            assert not calls and machine.reg_read(arm.UC_ARM_REG_SP) == STACK
            assert bytes(machine.mem_read(STACK + 0xa4, 84)) == bytes([0xa5]) * 84
        else:
            assert calls == [THUNK, FLAG] * 4 + [END]
            assert machine.reg_read(arm.UC_ARM_REG_SP) == STACK - 88
        if kind == "early-report":
            assert [machine.reg_read(r) for r in REGS[:4]] == [0x63f0899e, 1, 0x63f08903, 0x301]
            assert machine.reg_read(arm.UC_ARM_REG_LR) == 0x638bae7f
        if kind == "end-report":
            assert [machine.reg_read(r) for r in REGS[:2]] == [0x63f089c5, 1]
            assert machine.reg_read(arm.UC_ARM_REG_LR) == 0x638bb125
        if kind == "geometry":
            sp = STACK - 88
            assert [machine.reg_read(r) for r in REGS[:4]] == [
                pool + 0x180000, pool + 0x181400, subtype & 255, int((secondary & 255) == 3)]
            left, right = (pool + 0x2a4000, pool + 0x184000) if flag != 1 else (0, 0)
            assert bytes(machine.mem_read(sp, 12)) == pack("<III", sp + 0x1c, left, right)
            assert bytes(machine.mem_read(sp + 0x1c, 24)) == expected[60:84]
            assert machine.mem_read(sp + 0x34, 1)[0] == int(flag != 1)
        expected_writes = [(4, 4, plane_prefix[1]), (8, 1, plane_prefix[0])]
        assert output_writes == (expected_writes if kind in ("end-report", "geometry") else [])
        outcomes[kind] += 1
        digest.update(pack("<IIIIHHII", pool, flag, status, stop, width, height, subtype, secondary))
        digest.update(bytes(machine.mem_read(STACK + 0xa4, 84)))
        digest.update(bytes(machine.mem_read(pool + 0x181400, 16)))
    print(json.dumps(dict(image=IMAGE_SHA, index=INDEX_SHA, unicorn=uc.__version__,
                          cases=sum(outcomes.values()), stops=outcomes, case_sha256=digest.hexdigest()), indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
