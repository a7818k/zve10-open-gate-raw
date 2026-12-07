# E2430 — Face and human-part rectangle initialization

Two original ILCE-6400 2.00 constructors initialize unsigned-halfword rectangles in typed photographic subject records. Stock PC-relative indirection and type information identify `Camera::FC::FaceBase` at fixed key `0x63b05224` and `Camera::FC::HumanPartImpl` at `0x63b05264`. Both first call the original `Camera::FC::HumanPart` base initializer, which writes its type-table address point at record +0. The derived constructors replace that word with their own original address points, then call the same `Camera::FC::FrameBase<unsigned short>` initializer at `0x63763b78`. That leaf writes the frame type word and four zero halfwords for its coordinate and extent fields.

| Fixed key | Indexed size | Derived address point | Frame offset | Other initialized fields |
| --- | ---: | --- | ---: | --- |
| `0x63b05224` | 64 | `0x645023a8` | `0x10` | Clears bytes +4, +5 and +8, halfword +6 and word +0xc. |
| `0x63b05264` | 58 | `0x645023f0` | `0x04` | The measured normal body only installs the base and derived type words and initializes the nested frame. |

Both return the destination pointer in r0. Their normal epilogues are at `0x63b0524e` and `0x63b05282`. The indexed sizes extend into adjacent cleanup or literal material. The two constructors preserve the bytes outside their documented fields.

The original wrapper at `0x63da83ac` calls the FaceBase initializer and then clears its outer byte at +0x1c. The two indexed calls into HumanPartImpl at `0x63b054e2` and `0x63dae166` initialize an embedded member at outer object +0x488 and a temporary record at caller SP+0x478. The replay starts each of those two caller slices at the original address calculation and stops at the instruction after the genuine return. Direct entry and the FaceBase wrapper also reach their full original returns.

Each stock extraction passes 40 cases across five entry routes, two aligned private placements and four prior storage patterns. The verifier checks the original base and derived type transitions, all ordered write addresses and widths, unchanged surrounding record bytes, SP and r4–r11. The native execution visits all 19 FaceBase or 13 HumanPartImpl normal-body instructions as applicable. The maximum is 45 instructions against a 100-instruction limit. Cleanup and the surrounding subject-selection pipelines remain open.

Advance both exact S9R keys from **UNMAPPED → SPEC_READY** for these complete, ordinary writable-record constructor contracts. The fixed keys, original BL targets and normalized Thumb forms carry no owning grade at upstream `2ed054042736695f1dce2ded0bd6491611523475` or topic `c8e3fd4b4935be097d2ffb7ea70b11501ce9f6e6`. E1866 reaches the FaceBase initializer while crediting its enclosing method. E6013 uses HumanPartImpl to prepare a fixture while grading its stated tag and separate ledger rows. The callers, base and frame leaves receive no additional credit. E2394's separately indexed explicit coordinate constructors and E2429's history initializer are different functions.

## Reproduction

Save the Python fence as `verify.py`. Run from the repository root with Python 3.15.2 with assertions, Unicorn 2.1.4, the corrected stock index and two independent ILCE-6400 2.00 extracts.

```sh
PYTHONPATH=. python -B verify.py "$IMAGE_A" "$INDEX" > receipt-a.json
PYTHONPATH=. python -B verify.py "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

The two 16,674,456-byte originals have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The 58,144-row SQLite index has SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The matching receipts have SHA-256 `d80ada2fe287d73febf9331da2fae36496d0f3647214f63f1358600d55299cf9`.

## Executable verifier

```python
"""Verify the original FaceBase and HumanPartImpl rectangle constructors."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from tools.research.avcam_leaf_specs import Index

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX_SHA = '14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd'
PART, FACE, IMPL, FRAME = 0x63B0520C, 0x63B05224, 0x63B05264, 0x63763B78
FACE_CALLER, IMPL_MEMBER, IMPL_STACK = 0x63DA83AC, 0x63B054DC, 0x63DAE162
SP, OBJ, RETURN = 0x24000400, 0x22000100, 0x23000000
CALLEE_REGS = [getattr(a, f'UC_ARM_REG_R{i}') for i in range(4, 12)]
# PC at each ADD, local literal pair, packaged indirection, table header and RTTI name.
TYPES = (
    (0x63B05214, 0x63B0521C, 0x645A7DAC, 0x645023C8, b'N6Camera2FC9HumanPartE'),
    (0x63B05238, 0x63B0525C, 0x645A7C78, 0x645023A0, b'N6Camera2FC8FaceBaseE'),
    (0x63B05276, 0x63B05290, 0x645A60E8, 0x645023E8, b'N6Camera2FC13HumanPartImplE'),
    (0x63763B80, 0x63763B90, 0x645A4370, 0x644FA518, b'N6Camera2FC9FrameBaseItEE'),
)
EDGES = (
    (0x63B05228, FACE, PART), (0x63B05248, FACE, FRAME), (0x63B05268, IMPL, PART),
    (0x63B0527C, IMPL, FRAME), (0x63DA83B0, FACE_CALLER, FACE),
    (0x63B054E2, 0x63B05480, IMPL), (0x63DAE166, 0x63DAE14C, IMPL),
)
CODE = (
    (PART, 0x63B0521A), (FACE, 0x63B05250), (IMPL, 0x63B05284), (FRAME, 0x63763B90),
    (FACE_CALLER, 0x63DA83BC), (IMPL_MEMBER, 0x63B054E6), (IMPL_STACK, 0x63DAE16A),
)
LITERALS = tuple((start, start + size) for _, p, slot, _, _ in TYPES
                 for start, size in ((p, 8), (slot, 4)))


def page(address):
    return address & ~0xFFF


def exercise(raw, route, offset, pattern):
    start, target, boundary = route
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for p in {p for lo, hi in (*CODE, *LITERALS) for p in range(page(lo), hi, 4096)}:
        flags = u.UC_PROT_READ | (u.UC_PROT_EXEC if any(lo < p + 4096 and p < hi for lo, hi in CODE) else 0)
        vm.mem_map(p, 4096, flags)
        vm.mem_write(p, raw[p - BASE:p - BASE + 4096])
    for p in (page(OBJ), page(SP)):
        vm.mem_map(p, 4096)
        vm.mem_write(p, b'\xA5' * 4096)
    stack = SP + offset
    base = OBJ + offset
    record = {IMPL_MEMBER: base + 0x488, IMPL_STACK: stack + 0x478}.get(start, base)
    before = bytes((pattern + i * 7) & 255 for i in range(56))
    vm.mem_write(record - 8, before)
    vm.reg_write(a.UC_ARM_REG_R0, base)
    vm.reg_write(a.UC_ARM_REG_SP, stack)
    vm.reg_write(a.UC_ARM_REG_LR, RETURN | 1)
    preserved = [0xD0000000 + i for i in range(8)]
    if start == IMPL_MEMBER:
        preserved[0] = base
        preserved[3] = record
    for reg, value in zip(CALLEE_REGS, preserved):
        vm.reg_write(reg, value)

    field = 0x10 if target == FACE else 4
    expected = [(record, 4, TYPES[0][3] + 8), (record, 4, TYPES[1 if target == FACE else 2][3] + 8)]
    if target == FACE:
        expected.extend((record + off, size, 0) for off, size in ((4, 1), (5, 1), (6, 2), (8, 1), (12, 4)))
    expected.append((record + field, 4, TYPES[3][3] + 8))
    expected.extend((record + field + off, 2, 0) for off in (4, 6, 8, 10))
    if start == FACE_CALLER:
        expected.append((record + 0x1C, 1, 0))

    writes, pcs, calls = [], [], []

    def code(_vm, address, width, _unused):
        assert any(lo <= address < address + width <= hi for lo, hi in CODE), hex(address)
        pcs.append(address)
        if address in (target, PART, FRAME):
            pointer = vm.reg_read(a.UC_ARM_REG_R0)
            assert pointer == record + (field if address == FRAME else 0)
            calls.append(address)

    def memory(_vm, kind, address, width, value, _unused):
        if stack - 0x40 <= address < address + width <= stack:
            return
        if kind == u.UC_MEM_READ:
            assert any(lo <= address < address + width <= hi for lo, hi in LITERALS), hex(address)
        else:
            assert record <= address < address + width <= record + 0x20, hex(address)
            writes.append((address, width, value))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(start | 1, boundary, count=100)
    assert vm.reg_read(a.UC_ARM_REG_PC) == boundary
    assert vm.reg_read(a.UC_ARM_REG_R0) == record
    assert vm.reg_read(a.UC_ARM_REG_SP) == stack
    assert [vm.reg_read(reg) for reg in CALLEE_REGS] == preserved
    assert calls == [target, PART, FRAME] and writes == expected
    assert (0x63B0524E if target == FACE else 0x63B05282) in pcs
    own_end, own_count = (0x63B05250, 19) if target == FACE else (0x63B05284, 13)
    owner_pcs = [pc for pc in pcs if target <= pc < own_end]
    assert len(set(owner_pcs)) == len(owner_pcs) == own_count
    final = bytearray(before)
    for address, width, value in expected:
        at = address - record + 8
        final[at:at+width] = value.to_bytes(width, 'little')
    assert vm.mem_read(record - 8, len(final)) == final
    return (start, record, pcs, writes, final.hex())


def main(image, index):
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    assert u.__version__ == '2.1.4'
    raw = Path(image).read_bytes()
    idx = Path(index).resolve()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert sha256(idx.read_bytes()).hexdigest() == INDEX_SHA

    def word(address):
        return unpack_from('<I', raw, address - BASE)[0]

    for pc, lit, slot, table, name in TYPES:
        assert pc + word(lit) + word(lit + 4) == slot
        assert word(slot) == table
        at = word(word(table + 4) + 4) - BASE
        assert raw[at:at+len(name)+1] == name + b'\0'
    with sqlite3.connect(idx.as_uri() + '?immutable=1&mode=ro', uri=True) as db:
        assert db.execute('select count(*) from function').fetchone() == (58144,)
        for key, size in ((FACE, 64), (IMPL, 58)):
            assert db.execute('select size,region,origins from function where va=?', (key,)).fetchall() == [(size, 'code', 'prologue')]
        for site, caller, target in EDGES:
            assert db.execute('select caller_va,callee_va from call_edge where site_va=?',
                              (site,)).fetchall() == [(caller, target)]

    owners = Index(idx)
    assert owners.shard(FACE) == owners.shard(IMPL) == "9R"
    routes = ((FACE, FACE, RETURN), (IMPL, IMPL, RETURN), (FACE_CALLER, FACE, RETURN),
              (IMPL_MEMBER, IMPL, 0x63B054E6), (IMPL_STACK, IMPL, 0x63DAE16A))
    counts, digest, maximum = Counter(), sha256(), 0
    for route, offset, pattern in product(routes, (0, 0x100), (0x11, 0x37, 0x55, 0xA5)):
        case = exercise(raw, route, offset, pattern)
        maximum = max(maximum, len(case[2]))
        counts[hex(route[0])] += 1
        digest.update(json.dumps(case, separators=(',', ':')).encode())
    print(json.dumps(dict(image=IMAGE_SHA, index=INDEX_SHA, unicorn=u.__version__, routes=counts,
                          maximum_instructions=maximum, observations_sha256=digest.hexdigest()), indent=2))


if __name__ == '__main__':
    main(*sys.argv[1:])
```
