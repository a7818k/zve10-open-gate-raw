# E2408 — Panorama composition initialization and scratch partition

The stock ILCE-6400 2.00 composition entry at `0x638bbf00` initializes shared panorama state and divides the supplied scratch span into three contiguous segments. [E1939](1939-avcam-panorama-auxiliary-record-geometry.md) identified the incoming call. [E2402](2402-avcam-panorama-composition-geometry.md) reached its first initializer with the original bridge and proved the 100/150 selection. This separate replay starts at the composition entry with prepared E2402-shaped inputs and executes both original initializer calls through the five segment registrations.

## State and segment arithmetic

The first initializer at `0x63d2a3a0` reaches the stock indexed setter through `0x638b9a70`. It writes the selected value, 100 or 150, as a halfword at panorama state +0x74. The wrapper returns zero and the composition entry proceeds to its next call at `0x638bbf2a`. The second wrapper at `0x638b9a94` enters `0x63d2a508` with the same state pointer and the admitted six-word descriptor. Both wrappers resolve the state through the packaged slot at `0x645a3620`.

Let `N` be the selected value, `A` and `B` the prepared unsigned halfwords at state +0x7a and +0x7c, and `P` and `L` the base and length from descriptor +0x10 and +0x14. The native instructions compute `S = 4 × (N + 3A − 1) + A + B`, `T = 12 × N`, and `C = P + L − S − T` for the admitted ranges. They register five entries in this order.

| Segment | Base | Length |
| --- | --- | --- |
| 0 | `P` | `C − P` |
| 3 | `C` | `S` |
| 4 | `C + S` | `T` |
| 1 | Descriptor +0x00 | Descriptor +0x04 |
| 2 | Descriptor +0x08 | Descriptor +0x0c |

The table contains six 12-byte entries. Each registration writes base, length and a second copy of the base to the selected entry. Slots 0, 3 and 4 cover the entire scratch span without gaps or overlap. With the packaged zero initialization flag, the native table accessor first clears all six entries and sets its flag to one. With the flag prepared as one, it skips the clear and preserves the unregistered sixth entry.

## Replay boundary and grade

Each stock extraction reaches the original next consumer at `0x638b9db8` in 128 cases, 64 cold and 64 warm. The fixtures cross two private pool bases, both validated selector values, and sixteen pairs of prepared halfwords. They use the three pointer/size relationships from the E2401/E2402 producer, including its 0x180000-byte scratch span. The replay checks the exact ordered writes, table contents, shared state and outgoing subrecord pointers. The machine contains original instruction bytes and supplies no callee returns. The scratch and image-plane pointers are metadata in this window. No payload bytes are accessed.

Each execution is capped at 400 instructions and stops at the first row-setup consumer entry. The sources and camera-level meaning of the two prepared halfwords, row setup itself, the complete composition return and image output remain open.

Advance only the exact 1,628-byte S9R composition row at `0x638bbf00` from UNMAPPED to DECOMPILED. The audit checked upstream `4c855a43`, topic `87dc0c93` and all 20 pinned open PR heads through #856. E7001 already credits the first initializer's indexed key `0x63d2a3a4`. PR #853 proposes DECOMPILED for the separate partition initializer at `0x63d2a508`. This replay proposes no additional grades for either dependency or any diagnostic tag.

## Reproduction

Save the Python fence as `verify.py`. Use Python with assertions enabled and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to independent stock ILCE-6400 2.00 extractions and `INDEX` to the corrected 58,144-row SQLite index.

```sh
python -B verify.py "$IMAGE_A" "$INDEX" > receipt-a.json
python -B verify.py "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

The two stock images are 16,674,456 bytes and have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The index SHA-256 is `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. Both receipts have SHA-256 `3d036206babb26267b6755c8e530cacc8692e4997a7a95bf76f1cb0b669c9a37`.

## Executable verifier

```python
"""Verify the stock panorama composition scratch partition before row setup."""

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


BASE = 0x635C6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
ENTRY, FIRST, SECOND, PARTITION, STOP = 0x638BBF00, 0x63D2A3A0, 0x638B9A94, 0x63D2A508, 0x638B9DB8
SLOT, CONTEXT = 0x645A3620, 0x6432D684
ONCE, TABLE = 0x6432D638, 0x6432D63C
STACK, INPUT = 0x24000800, 0x22000000
REG = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
CODE = ((ENTRY, 0x638BBF2E), (FIRST, 0x63D2A3B2), (0x638B9A70, 0x638B9A8A),
        (0x63D29B86, 0x63D29B90), (0x63D29BA8, 0x63D29BAC), (0x63D29C0E, 0x63D29C12),
        (SECOND, 0x638B9AAC), (PARTITION, 0x63D2A590), (0x63D29C28, 0x63D29C2C),
        (0x638B9048, 0x638B9068), (0x63D27C72, 0x63D27C96))


def page(address):
    return address & ~0xFFF


def case(raw, pool, special, geom_a, geom_b, warm):
    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    code_pages = {p for lo, hi in CODE for p in range(page(lo), page(hi - 1) + 1, 4096)}
    code_pages.add(page(STOP))
    for p in sorted(code_pages):
        cpu.mem_map(p, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        cpu.mem_write(p, raw[p - BASE:p - BASE + 4096])
    for p in (page(SLOT), page(CONTEXT), INPUT, page(STACK)):
        flags = uc.UC_PROT_READ if p in (page(SLOT), INPUT) else uc.UC_PROT_READ | uc.UC_PROT_WRITE
        cpu.mem_map(p, 4096, flags)
        if BASE <= p < BASE + len(raw):
            cpu.mem_write(p, raw[p - BASE:p - BASE + 4096])
    cpu.mem_write(page(STACK), b"\xa5" * 4096)
    prior_state = bytearray(b"\xa3" * 0x90)
    pack_into("<3H", prior_state, 0x74, 77, 32, 16)
    pack_into("<2H", prior_state, 0x7A, geom_a, geom_b)
    cpu.mem_write(CONTEXT, bytes(prior_state))
    if warm:
        cpu.mem_write(ONCE, pack("<I", 1))
    old_table = bytes(range(72))
    cpu.mem_write(TABLE, old_table)

    # Same three pointer/size pairs used by the E2401 and E2402 caller.
    descriptor = (pool + 0x181C00, 0x400, pool + 0x182000, 0x2000, pool, 0x180000)
    cpu.mem_write(INPUT, pack("<6I", *descriptor))
    cpu.mem_write(INPUT + 0x100, pack("<7H", 3, 1440, 960, 640, 480, 56, 40))
    cpu.mem_write(INPUT + 0x200, bytes((0xFF,)) + bytes(23) + bytes((special,)))
    cpu.mem_write(STACK, pack("<5I", 0, 0, 0, 0, INPUT + 0x200))
    cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
    for r, value in zip(REG, (pool + 0x180000, pool + 0x181400, INPUT, INPUT + 0x100)):
        cpu.reg_write(r, value)

    count = 150 if special else 100
    first_size = 4 * (count + 3 * geom_a - 1) + geom_a + geom_b
    second_size = 12 * count
    cut = pool + 0x180000 - first_size - second_size
    assert pool < cut < cut + first_size < pool + 0x180000
    requests = [(0, pool, cut - pool), (3, cut, first_size), (4, cut + first_size, second_size),
                (1, descriptor[0], descriptor[1]), (2, descriptor[2], descriptor[3])]
    expected_table = bytearray(old_table if warm else bytes(72))
    expected_writes = [(CONTEXT + 0x74, 2, count)]
    if not warm:
        expected_writes += [(TABLE + i, 4, 0) for i in range(0, 72, 4)]
        expected_writes.append((ONCE, 4, 1))
    for segment, start, length in requests:
        pack_into("<3I", expected_table, 12 * segment, start, length, start)
        expected_writes.extend((TABLE + 12 * segment + off, 4, value)
                               for off, value in ((0, start), (4, length), (8, start)))
    writes, visited, native_calls = [], [], []

    def regs():
        return tuple(cpu.reg_read(r) for r in REG[:4])

    def on_code(vm, pc, size, _):
        visited.append(pc)
        if pc == FIRST:
            assert regs()[0] == count
            native_calls.append(pc)
        if pc == 0x638BBF22:
            assert regs()[0] == 0
            assert bytes(vm.mem_read(CONTEXT + 0x74, 2)) == pack("<H", count)
        if pc == SECOND:
            assert regs()[0] == INPUT
            native_calls.append(pc)
        if pc == PARTITION:
            assert regs()[:2] == (CONTEXT, INPUT)
            native_calls.append(pc)
        if pc == 0x63D27C86:
            i = (len(writes) - (1 if warm else 20)) // 3
            assert 0 <= i < len(requests)
            assert regs() == (TABLE, *requests[i])
            native_calls.append(pc)
        if pc == STOP:
            assert regs()[:2] == (CONTEXT + 0x58, CONTEXT + 0x74)
            assert vm.reg_read(arm.UC_ARM_REG_LR) == 0x63D2A591
            assert vm.reg_read(arm.UC_ARM_REG_SP) == STACK - 0x118
            vm.emu_stop()
            return
        assert any(lo <= pc < pc + size <= hi for lo, hi in CODE), hex(pc)

    def on_write(_vm, _access, address, n, value, _):
        if page(address) == page(STACK):
            assert STACK - 0x128 <= address < address + n <= STACK
        else:
            assert address in (ONCE, CONTEXT + 0x74) or TABLE <= address < address + n <= TABLE + 72
            writes.append((address, n, value))

    cpu.hook_add(uc.UC_HOOK_CODE, on_code)
    cpu.hook_add(uc.UC_HOOK_MEM_WRITE, on_write)
    cpu.emu_start(ENTRY | 1, 0, count=400)
    assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP
    assert native_calls == [FIRST, SECOND, PARTITION] + [0x63D27C86] * 5
    assert bytes(cpu.mem_read(TABLE, 72)) == expected_table
    assert cpu.mem_read(ONCE, 4) == pack("<I", 1)
    pack_into("<H", prior_state, 0x74, count)
    assert bytes(cpu.mem_read(CONTEXT, 0x90)) == prior_state
    assert writes == expected_writes
    assert bytes(cpu.mem_read(INPUT, 24)) == pack("<6I", *descriptor)
    return (pool, special, geom_a, geom_b, warm, requests, writes, visited)


def run(image, index):
    assert __debug__
    assert uc.__version__ == "2.1.4"
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    idx = Path(index).resolve()
    assert sha256(idx.read_bytes()).hexdigest() == INDEX_SHA
    with sqlite3.connect(idx.as_uri() + "?immutable=1&mode=ro", uri=True) as db:
        assert db.execute("select count(*) from function").fetchone() == (58144,)
        assert db.execute("select size from function where va=?", (ENTRY,)).fetchall() == [(1628,)]
        for site, source, target in ((0x638BA1D6, 0x638BA094, ENTRY), (0x638BBF1E, ENTRY, FIRST),
                                     (0x638BBF2A, ENTRY, SECOND)):
            assert db.execute("select caller_va,callee_va from call_edge where site_va=?",
                              (site,)).fetchall() == [(source, target)]
    word = lambda p: unpack_from("<I", raw, p - BASE)[0]
    assert 0x638B9A7A + word(0x638B9A8C) + word(0x638B9A90) == SLOT
    assert 0x638B9AA0 + word(0x638B9AAC) + word(0x638B9AB0) == SLOT
    assert word(SLOT) == CONTEXT
    assert 0x638B9050 + word(0x638B9068) == ONCE
    assert 0x638B905C + word(0x638B906C) == 0x638B9068 + word(0x638B9070) == TABLE
    assert word(ONCE) == 0
    cases, digest = Counter(), sha256()
    for values in product((0x26000000, 0x28000000), (0, 1), (4, 8, 24, 128),
                          (0, 8, 480, 1080), (False, True)):
        record = case(raw, *values)
        cases["warm" if values[-1] else "packaged cold"] += 1
        digest.update(json.dumps(record, separators=(",", ":")).encode())
    print(json.dumps(dict(image=IMAGE_SHA, index=INDEX_SHA, unicorn=uc.__version__,
                          cases=cases, observations_sha256=digest.hexdigest()), indent=2))


if __name__ == "__main__":
    run(*sys.argv[1:])
```
