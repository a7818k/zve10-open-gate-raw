# E2429 — Three-point initialization in the metering history record

The original ILCE-6400 2.00 Thumb entry at `0x63d98146` initializes three embedded unsigned-halfword position records. It calls the same stock position constructor at `0x63763c50` for destination offsets `0x14`, `0x20`, and `0x28` in that order. Each call writes the original type-table pointer `0x644fa590` and zeros the halfword coordinates at point offsets +4 and +6. The packaged pointed-to type name identifies `Camera::FC::PositionBase<unsigned short>`. The original outer entry returns the destination pointer in r0. E2409 independently verified assignment of the same three point records and preservation of these type-table pointers.

The corrected index has one incoming BL at `0x63d981d6` in `0x63d981d2`. The latter wrapper is called by the original enclosing object initializer at `0x63d98de2`, which passes its object +4 and returns its original object pointer. The two other indexed calls at `0x63b00ade` and `0x63b00b70` derive record addresses `0x643b68ec` and `0x643b6b30` from original PC-relative literals and offsets. The replay starts each of those two caller slices at its address-producing load and stops after the genuine wrapper return. Direct calls and both wrapper entries also run through their own full native returns.

Each stock extraction passes 32 cases, including eight each at the initializer, immediate wrapper and enclosing object initializer, plus four per singleton caller slice. Two aligned private object placements and four prior storage patterns check exactly nine ordered stores and the complete 96-byte guarded record. The original restores SP and r4–r11. The longest path takes 54 instructions against a 100-instruction limit. The measured body calls the same straight-line point constructor three times. Its unconditional branch at `0x63d9815e` skips the first cleanup entry, and its normal epilogue precedes the second. The replay reaches all thirteen instructions in its admitted normal body, with the original epilogue returning at `0x63d9816e`. The remainder of the indexed span includes separate cleanup code. Cleanup, active bank choice and use of the initialized positions remain open.

Advance only the exact 86-byte S9R key `0x63d98146` from **UNMAPPED → SPEC_READY** for the complete constructor on valid writable storage. Upstream `2ed054042736695f1dce2ded0bd6491611523475` and topic `c8e3fd4b4935be097d2ffb7ea70b11501ce9f6e6` have no owning grade at the exact indexed key, native entry or Thumb form. E1948, E1955 and E2146 cite it as the exclusive end of a read range. E2409 cites the initialization path while crediting a different assignment key. The constructor dependency, wrappers and caller grades receive no additional credit.

The adjacent fixed keys `0x63d9819c` and `0x63d981ee` already have E7034 DECOMPILED records under native entries `0x63d98198` and `0x63d981ea`. Their cleanup work is outside this scope. The numerical and typed-copy keys `0x63d986f2`, `0x63d9873c` and `0x63d98314` already have SPEC_READY evidence in E2223, E2229 and E2232, respectively.

## Reproduction

Save the Python fence as `verify.py`. Run from the repository root with Python 3.15.2 with assertions, Unicorn 2.1.4, the corrected stock index and two independent ILCE-6400 2.00 extracts.

The corrected index can be rebuilt from the stock image using `python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"`. Set `INDEX` to the resulting `avcam_map.sqlite`.

```sh
PYTHONPATH=. python -B verify.py "$IMAGE_A" "$INDEX" > receipt-a.json
PYTHONPATH=. python -B verify.py "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

The two 16,674,456-byte originals have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The 58,144-row SQLite index has SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The matching receipts have SHA-256 `99c9ae83548bea07a1e6ff450b5288d27370ddff8b5cab0e60e32f90406422c9`.

## Executable verifier

```python
"""Verify the stock three-point metering history initialization."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import sys

from tools.research.avcam_leaf_specs import Index

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX_SHA = '14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd'
ENTRY, WRAPPER, OUTER, POINT = 0x63D98146, 0x63D981D2, 0x63D98DDC, 0x63763C50
SLOT, TABLE, TYPE_NAME = 0x645A2AEC, 0x644FA590, 0x63EEBD35
SP, PRIVATE, RETURN = 0x24000800, 0x22000100, 0x23000000
CASES = (
    (ENTRY, RETURN, 0),
    (WRAPPER, RETURN, 0),
    (OUTER, RETURN, 4),
    (0x63B00AD6, 0x63B00AE2, 0x643B68EC),
    (0x63B00B66, 0x63B00B74, 0x643B6B30),
)
ROUTES = (
    (0x63D981D6, WRAPPER, ENTRY), (0x63D98DE2, OUTER, WRAPPER),
    (0x63B00ADE, 0x63B00A38, WRAPPER), (0x63B00B70, 0x63B00A38, WRAPPER),
    (0x63D98154, ENTRY, POINT), (0x63D9815A, ENTRY, POINT), (0x63D98168, ENTRY, POINT),
)
CODE = (
    (ENTRY, 0x63D98160), (0x63D98164, 0x63D98170), (WRAPPER, 0x63D981DE),
    (OUTER, 0x63D98DEA), (POINT, 0x63763C64), (0x63B00AD6, 0x63B00AE2),
    (0x63B00B66, 0x63B00B74),
)
LITERALS = ((0x63763C64, 0x63763C6C), (0x63B00C34, 0x63B00C38),
            (0x63B00C58, 0x63B00C5C), (SLOT, SLOT + 4))
CALLEE_REGS = [getattr(a, f'UC_ARM_REG_R{i}') for i in range(4, 12)]


def page(address):
    return address & ~0xFFF


def exercise(raw, route, offset, fill):
    start, boundary, displacement = route
    pointer = PRIVATE + offset
    record = displacement if boundary != RETURN else pointer + displacement
    expected_return = pointer if boundary == RETURN else record
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    extents = (*CODE, *LITERALS)
    for p in {p for lo, hi in extents for p in range(page(lo), hi, 4096)}:
        executable = any(lo < p + 4096 and p < hi for lo, hi in CODE)
        perms = u.UC_PROT_READ | (u.UC_PROT_EXEC if executable else 0)
        vm.mem_map(p, 4096, perms)
        vm.mem_write(p, raw[p - BASE:p - BASE + 4096])
    vm.mem_map(page(record), 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(page(SP), 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    before = bytes((fill + (i // 8) * 7) & 255 for i in range(96))
    vm.mem_write(record - 8, before)
    vm.mem_write(page(SP), bytes([0xA5]) * 4096)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, RETURN | 1)
    vm.reg_write(a.UC_ARM_REG_R0, pointer)
    for index, reg in enumerate(CALLEE_REGS):
        vm.reg_write(reg, 0xD0000000 + index)
    positions = [record + off for off in (0x14, 0x20, 0x28)]
    expected = [(p + off, size, val) for p in positions for off, size, val in
                ((0, 4, TABLE), (4, 2, 0), (6, 2, 0))]
    writes, entries, pcs = [], [], []

    def code(_cpu, pc, width, _unused):
        assert any(lo <= pc and pc + width <= hi for lo, hi in CODE), hex(pc)
        pcs.append(pc)
        if pc == ENTRY:
            assert vm.reg_read(a.UC_ARM_REG_R0) == record
        if pc == POINT:
            entries.append(vm.reg_read(a.UC_ARM_REG_R0))

    def memory(_cpu, kind, address, width, value, _unused):
        if SP - 0x40 <= address < address + width <= SP:
            return
        if kind == u.UC_MEM_READ:
            assert any(lo <= address < address + width <= hi for lo, hi in LITERALS), hex(address)
        else:
            assert record <= address < address + width <= record + 72
            writes.append((address, width, value))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(start | 1, boundary, count=100)
    assert vm.reg_read(a.UC_ARM_REG_PC) == boundary
    assert vm.reg_read(a.UC_ARM_REG_R0) == expected_return
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert [vm.reg_read(reg) for reg in CALLEE_REGS] == [0xD0000000 + i for i in range(8)]
    assert entries == positions and writes == expected
    assert {pc for pc in pcs if ENTRY <= pc < ENTRY + 86} == {
        0x63D98146, 0x63D98148, 0x63D9814A, 0x63D9814E, 0x63D98152, 0x63D98154,
        0x63D98158, 0x63D9815A, 0x63D9815E, 0x63D98164, 0x63D98168, 0x63D9816C, 0x63D9816E,
    }
    wanted = bytearray(before)
    for p in positions:
        off = p - record + 8
        wanted[off:off+8] = pack('<I2H', TABLE, 0, 0)
    assert vm.mem_read(record - 8, 96) == wanted
    return (start, boundary, record, entries, pcs, writes, wanted.hex())


def main(image, index):
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    assert u.__version__ == '2.1.4'
    raw = Path(image).read_bytes()
    path = Path(index).resolve()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert sha256(path.read_bytes()).hexdigest() == INDEX_SHA

    def word(address):
        return unpack_from('<I', raw, address - BASE)[0]

    assert 0x63763C58 + word(0x63763C64) + word(0x63763C68) == SLOT
    assert word(SLOT) + 8 == TABLE
    assert word(word(TABLE - 4) + 4) == TYPE_NAME
    name = b'N6Camera2FC12PositionBaseItEE\0'
    assert raw[TYPE_NAME - BASE:TYPE_NAME - BASE + len(name)] == name
    assert 0x63B00ADC + word(0x63B00C34) + 0x1F8 == CASES[3][2]
    assert 0x63B00B6C + word(0x63B00C58) + 0x43C == CASES[4][2]
    with sqlite3.connect(path.as_uri() + '?immutable=1&mode=ro', uri=True) as db:
        assert db.execute('select count(*) from function').fetchone() == (58144,)
        assert db.execute('select size,region,origins from function where va=?', (ENTRY,)).fetchall() == [(86, 'code', 'prologue')]
        assert db.execute('select site_va,caller_va from call_edge where callee_va=?',
                          (ENTRY,)).fetchall() == [(0x63D981D6, WRAPPER)]
        for site, caller, target in ROUTES:
            assert db.execute('select caller_va,callee_va from call_edge where site_va=?',
                              (site,)).fetchall() == [(caller, target)]

    assert Index(path).shard(ENTRY) == "9R"
    digest, counts, maximum = sha256(), Counter(), 0
    for route in CASES:
        offsets = (0, 0x100) if route[1] == RETURN else (0,)
        for offset, fill in product(offsets, (0x11, 0x37, 0x55, 0xA5)):
            case = exercise(raw, route, offset, fill)
            counts[hex(route[0])] += 1
            maximum = max(maximum, len(case[4]))
            digest.update(json.dumps(case, separators=(',', ':')).encode())
    print(json.dumps(dict(image=IMAGE_SHA, index=INDEX_SHA, unicorn=u.__version__, routes=counts,
                          maximum_instructions=maximum, observations_sha256=digest.hexdigest()), indent=2))


if __name__ == '__main__':
    main(*sys.argv[1:])
```
