# E2437 — Native caller for the ordinary AF overlap orientation modes

The stock ILCE-6400 2.00 AF rectangle routine at `0x63b0ce00` remains **DECOMPILED**. Both stock extracts verified original caller integration for selector values 0, 1 and 2. The remaining branch enters a diagnostic continuation before the common clipping call. The replay covers the known geometry modes.

## Original caller and numerical result

E2086 measured the three expansion modes at direct entry. This replay starts earlier at `0x63da4ff2` inside the original caller, with the rectangle pointer from the preceding virtual producer staged as an input. The original constructor-copy at `0x63b05890` installs the stock frame type word and copies the four halfwords to caller SP+0x28. The stock getter at `0x63d9cc44` dereferences the pointer at caller SP+0x50 and addresses that object's +8 field. The caller follows the descriptor pointer stored there and reads its selector byte at +4. The original BL at `0x63da5008` passes the typed rectangle, selector and prepared frame-configuration pointer to the expansion routine.

The oracle computes E2086's margins with integer division and forms the expanded half-open rectangle. Selector 0 extends both horizontal ends and the lower vertical end. Selectors 1 and 2 extend both vertical ends, with the extra horizontal margin to the right for 1 and to the left for 2. The oracle independently clips those intervals against the positive canvas bounds. It compares the pre-clip native temporary halfwords, typed output, nine ordered caller-frame stores and original return to `0x63da500c`. Both source fixtures and the surrounding bytes are preserved. The real producer of the prepared descriptor and the caller's earlier virtual method remain outside the experiment.

Each stock extraction passed **81 original caller paths**, 27 for each of the three selectors. Fixtures cross 640 × 480, 1440 × 960 and 6000 × 4000 canvases, near-edge, interior and far-edge placements, and three ordinary factor pairs. All input rectangles have positive dimensions and fit within their canvas. The maximum is 168 instructions against a 500-instruction cap.

## Remaining boundary and grade

The fixed 204-byte S9R key and native entry both equal `0x63b0ce00`. The sole indexed BL targets that address directly. The pinned upstream `2ed054042736695f1dce2ded0bd6491611523475` and photographic topic `078f8280ebeb94f199b91ebae2ce52f3c2780bbb` have no alternative exact-key, native-entry or Thumb-form ledger grade. E2086 grades the key DECOMPILED, with the manual credit recorded in E2155.

For every input selector beyond the three modeled cases, the original branch decision at `0x63b0ce38` enters `0x63b0ce88`, where the code prepares the diagnostic string and passes the selector as its operand. No separate rectangle formula appears on this path between the decision and the original diagnostic BL at `0x63b0ce96`. The flow includes two further calls before common clipping. The replay supplies only 0, 1 and 2 and leaves the descriptor producer's full mode domain and the diagnostic continuation unverified. Keep the existing grade and add no counter change.

## Reproduction

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. Run from the repository root. Use Python 3.15.2 with assertions, Unicorn 2.1.4 and both independent ILCE-6400 2.00 stock extracts.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > receipt-a.json
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

The two 16,674,456-byte originals have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-row SQLite index has SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The matching receipts have SHA-256 `d21e6cedee42441f31902732207bbc8041348ecb018b68cbcd0a7fe20bb474ce`.

## Executable verifier

```python
"""Verify the documented AF rectangle modes through their original caller."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack
import sys

from tools.research.avcam_leaf_specs import Index

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX_SHA = '14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd'
START, STOP, EXPAND, CLIP = 0x63DA4FF2, 0x63DA500C, 0x63B0CE00, 0x63DAC2C4
SOURCE, CONF, SP = 0x22000000, 0x22100000, 0x24000800
DEST = SP + 0x28
STATE, ORIENTATION = 0x22000100, 0x22000200
RANGES = ((START, STOP), (EXPAND, 0x63B0CE88), (0x63B0CEA2, 0x63B0CEB8),
          (CLIP, 0x63DAC304), (0x63DAC202, 0x63DAC292), (0x63B073E0, 0x63B07400),
          (0x63B05890, 0x63B058B0), (0x63D9CC44, 0x63D9CC4A),
          (0x63763B60, 0x63763B6E), (0x63763B78, 0x63763B90),
          (0x63763BC0, 0x63763BD8), (0x63B0A17C, 0x63B0A192))
LITERALS = (0x63B07400, 0x63B07404, 0x63B058B0, 0x63B058B4, 0x63763B70, 0x63763B74, 0x63763B90, 0x63763B94,
            0x63763BD8, 0x63763BDC, 0x645A72E8, 0x645A4370)
REG = [getattr(a, f'UC_ARM_REG_R{i}') for i in range(12)]
TYPE_WORD = 0x644FA520


def exercise(raw, shape, placement, orientation, factors):
    width, height = shape
    w, h = width // 4, height // 4
    x, y = ((0, 0), (width // 3, height // 3), (width - w, height - h))[placement]
    fx, fy = factors
    mx, my = w * fx // 16, h * fy // 16
    left, top, right, bottom = ((x - mx, y, x + w + mx, y + h + my),
                                (x, y - mx, x + w + my, y + h + mx),
                                (x - my, y - mx, x + w, y + h + mx))[orientation]
    expanded = (left, top, right - left, bottom - top)
    x1, y1 = max(0, left), max(0, top)
    expected = (x1, y1, min(right, width) - x1, min(bottom, height) - y1)

    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {p for lo, hi in RANGES for p in range(lo & ~4095, hi, 4096)}
    for p in sorted(pages | {v & ~4095 for v in LITERALS}):
        perms = u.UC_PROT_READ | (u.UC_PROT_EXEC if p in pages else 0)
        vm.mem_map(p, 4096, perms)
        vm.mem_write(p, raw[p - BASE:p - BASE + 4096])
    fixture = bytearray(b'\x92' * 4096)
    pack_into('<I4H', fixture, 0, TYPE_WORD, x, y, w, h)
    pack_into('<I', fixture, STATE - SOURCE + 8, ORIENTATION)
    fixture[ORIENTATION - SOURCE + 4] = orientation
    config = bytearray(b'\xC7' * 4096)
    pack_into('<2H', config, 0x10, width, height)
    pack_into('<2H', config, 0x1A2, fx, fy)
    stack = bytearray(b'\xA5' * 4096)
    pack_into('<I', stack, 0x850, STATE)
    for p, data, perms in ((SOURCE, fixture, 1), (CONF, config, 1), (SP & ~4095, stack, 3)):
        vm.mem_map(p, 4096, perms)
        vm.mem_write(p, bytes(data))
    for i, reg in enumerate(REG):
        vm.reg_write(reg, 0xAB000000 + i)
    vm.reg_write(a.UC_ARM_REG_R4, CONF)
    vm.reg_write(a.UC_ARM_REG_R0, SOURCE)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    pcs, reads, writes = [], [], []
    expected_writes = [(DEST, 4, TYPE_WORD)]
    for values in ((x, y, w, h), expected):
        expected_writes.extend((DEST + 4 + 2*i, 2, v) for i, v in enumerate(values))

    def code(_cpu, pc, n, _unused):
        assert any(lo <= pc and pc + n <= hi for lo, hi in RANGES), hex(pc)
        pcs.append(pc)
        if pc == EXPAND:
            assert tuple(vm.reg_read(reg) for reg in REG[:3]) == (DEST, orientation, CONF)
            assert vm.reg_read(a.UC_ARM_REG_LR) == STOP | 1
        if pc == CLIP:
            pointer = vm.reg_read(a.UC_ARM_REG_R0)
            assert unpack('<hhHH', vm.mem_read(pointer + 4, 8)) == expanded
            assert tuple(vm.reg_read(reg) for reg in REG[1:4]) == (*shape, DEST)

    permitted = {(v, 4) for v in LITERALS}
    permitted.update((SOURCE + off, 2) for off in (4, 6, 8, 10))
    permitted.update((CONF + off, 2) for off in (0x10, 0x12, 0x1A2, 0x1A4))
    permitted.update(((SP + 0x50, 4), (STATE + 8, 4), (ORIENTATION + 4, 1)))

    def memory(_cpu, kind, addr, n, value, _unused):
        if SP - 128 <= addr < addr + n <= SP:
            return
        if kind == u.UC_MEM_READ:
            assert (addr, n) in permitted or DEST <= addr < addr+n <= DEST + 12, (hex(addr), n)
            reads.append((addr, n))
        else:
            assert DEST <= addr < addr+n <= DEST + 12, hex(addr)
            writes.append((addr, n, value))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    def invalid(_cpu, kind, addr, n, value, _unused):
        print(hex(vm.reg_read(a.UC_ARM_REG_PC)), kind, hex(addr), n, value, file=sys.stderr)
        return False

    vm.hook_add(u.UC_HOOK_MEM_INVALID, invalid)
    vm.emu_start(START | 1, STOP, count=500)
    assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert vm.reg_read(a.UC_ARM_REG_R0) == DEST
    assert [vm.reg_read(reg) for reg in REG[4:]] == [CONF] + [0xAB000000 + i for i in range(5, 12)]
    assert writes == expected_writes
    assert vm.mem_read(SOURCE, 4096) == fixture and vm.mem_read(CONF, 4096) == config
    assert vm.mem_read(SP + 0x20, 0x18) == b'\xA5' * 8 + TYPE_WORD.to_bytes(4, 'little') + b''.join(
        v.to_bytes(2, 'little') for v in expected) + b'\xA5' * 4
    return (shape, placement, orientation, factors, expected, reads, writes, pcs)


def main(image, index):
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    assert u.__version__ == '2.1.4'
    raw = Path(image).read_bytes()
    idx = Path(index).resolve()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert sha256(idx.read_bytes()).hexdigest() == INDEX_SHA
    assert Index(idx).shard(EXPAND) == "9R"
    with sqlite3.connect(idx.as_uri() + '?immutable=1&mode=ro', uri=True) as db:
        assert db.execute('select count(*) from function').fetchone() == (58144,)
        assert db.execute('select size,region from function where va=?', (EXPAND,)).fetchall() == [(204, 'code')]
        assert db.execute('select site_va,caller_va from call_edge where callee_va=?',
                          (EXPAND,)).fetchall() == [(0x63DA5008, 0x63DA4EA0)]
    counts, digest, maximum = Counter(), sha256(), 0
    for args in product(((640, 480), (1440, 960), (6000, 4000)), range(3), range(3),
                        ((0, 0), (7, 5), (16, 12))):
        result = exercise(raw, *args)
        maximum = max(maximum, len(result[-1]))
        counts[args[2]] += 1
        digest.update(json.dumps(result, separators=(',', ':')).encode())
    print(json.dumps(dict(image=IMAGE_SHA, index=INDEX_SHA, unicorn=u.__version__, orientations=counts,
                          maximum_instructions=maximum, observations_sha256=digest.hexdigest()), indent=2))


if __name__ == '__main__':
    main(*sys.argv[1:])
```
