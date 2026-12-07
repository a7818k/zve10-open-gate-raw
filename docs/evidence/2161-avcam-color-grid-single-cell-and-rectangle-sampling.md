# E2161 — Original packed photographic grid sampling

The exact S9R Thumb entry `0x63d8d482` occupies 164 indexed bytes. Stock caller `0x63ac716e` invokes it at 19 indexed sites, including `0x63ac72e6`. That call takes x from an unsigned byte at caller record +0x1c and y from the low halfword of an unsigned value shifted right once. The caller passes its prepared record pointer in r2 and its local r5 value in r3. Membership also authenticates five further direct calls from `0x63d8d788`. No separate credit is taken for callers, the reduction child or any grid writer.

At the sampler entry, the pointer at `[r2]` leads through offset +0x19c to the radius record and its byte at +0x1f. A separate pointer at `[r2+8]` leads to the u16 width source at +0x5c and the four-byte-cell grid base at +0x60. The stride in cells is the floor of that halfword divided by two. The replay places both input pointers on the same prepared header, stages r3 as zero and supplies all data in private memory.

- Radius byte zero reads exactly cell (x,y). It centers the original lanes 2 and 0 by subtracting 128 and calculates the floor of the mean of original lanes 1 and 3.
- For a nonzero high nibble rx and low nibble ry, the native child at `0x63d8d3ae` accumulates the rectangle `[x-rx,x+rx) × [y-ry,y+ry)` in row-major order. It divides each centered lane sum by the cell count with signed truncation toward zero. It divides the combined unsigned lanes 1 and 3 by twice that count. Bounds on tested inputs guarantee a nonempty, fully contained rectangle.
- The return packs the low bytes of the centered lane 2 mean, centered lane 0 mean and unsigned mean from least to most significant, with a zero fourth byte. Each cell is read in byte-lane order 0, 1, 3, 2. The verifier checks every read PC, address and width, exact r0, restoration of SP and r4–r11 and grid canaries. Guest writes are confined to the private stack.

Proposed maturity is UNMAPPED → DECOMPILED. The admitted contract covers the zero-radius path and measured rectangles with both radii positive. Cases whose packed radius requests zero area in one axis remain outside this contract. The record's construction and downstream use of the returned lanes remain open.

## Reproduction

Use the scripts together with Python, Unicorn, Capstone and the corrected av-cam SQLite index. Both independent ILCE-6400 2.00 extracts must be 16,674,456 bytes with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, mapped at `0x635c6000`. Run from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each input yields 408 original returns, comprising 192 single-cell and 216 rectangle cases, with 158,592 original grid byte reads. Six radius pairs through (15,15) cover rectangular asymmetry, interior samples and contained neighborhoods meeting both lower and upper grid boundaries. Each run yields receipt SHA-256 `b10529bac8d1a9c19b7c729be76c1c6b4c24ab8795301b8d02b1cb903abd47e0`. Membership defaults to the merged `cec10191` baseline. The local review also passed the same checks with both explicit revisions `cec10191 016e3213` after the index argument.

### verify.py

```python
"""Replay an ordinary packed photographic grid sampler from the pinned ORIL image."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
ENTRY = 0x63d8d482
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STOP, OBJECT, HEADER, CONFIG, GRID, STACK = (0x100000 + i * 0x10000 for i in range(6))
CODE = ((ENTRY, 0x63d8d526), (0x63d8d32a, 0x63d8d33c),
        (0x63d8d39e, 0x63d8d482), (0x635d9b28, 0x635da022))
SAVED = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(4, 12)]


def stock(path):
    image = Path(path).read_bytes()
    assert len(image) == 16674456 and hashlib.sha256(image).hexdigest() == SHA
    return image


def replay(image, width, height, x, y, rx, ry, seed):
    assert 0 <= rx <= 15 and 0 <= ry <= 15
    if rx or ry:
        assert rx and ry and 0 <= x-rx < x+rx <= width and 0 <= y-ry < y+ry <= height
        coords = [(i, j) for j in range(y-ry, y+ry) for i in range(x-rx, x+rx)]
    else:
        assert 0 <= x < width and 0 <= y < height
        coords = [(x, y)]
    rows = [[tuple((seed * (13 + 2*k) + i * (19 + 6*k) +
                    j * (37 + 4*k) + i*j*(k+1)) & 255 for k in range(4))
             for i in range(width)] for j in range(height)]
    grid = bytes(b for row in rows for cell in row for b in cell)
    selected = [rows[j][i] for i, j in coords]
    n = len(selected)

    def centered(lane):
        total = sum(cell[lane] - 128 for cell in selected)
        return (abs(total) // n * (-1 if total < 0 else 1)) & 255

    expected = centered(2) | centered(0) << 8 | (
        sum(cell[1] + cell[3] for cell in selected) // (2*n)) << 16
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in sorted({a & ~4095 for lo, hi in CODE for a in range(lo, hi)}):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (STOP, OBJECT, HEADER, CONFIG, GRID, STACK):
        vm.mem_map(page, 0x4000 if page == GRID else 0x1000,
                   u.UC_PROT_ALL if page == STOP else u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(OBJECT, pack("<III", HEADER, 0, HEADER))
    vm.mem_write(HEADER+0x19c, pack("<I", CONFIG))
    vm.mem_write(HEADER+0x5c, pack("<H", 2*width + (seed & 1)))
    vm.mem_write(HEADER+0x60, pack("<I", GRID+32))
    vm.mem_write(CONFIG+31, bytes([rx*16+ry]))
    vm.mem_write(GRID, b"\xa5"*32 + grid + b"\x5a"*32)
    sp = STACK+0x800
    for i, value in enumerate((x, y, OBJECT, 0)):
        vm.reg_write(getattr(arm, f"UC_ARM_REG_R{i}"), value)
    for i, reg in enumerate(SAVED):
        vm.reg_write(reg, 0xb2c30000+i)
    vm.reg_write(arm.UC_ARM_REG_SP, sp)
    vm.reg_write(arm.UC_ARM_REG_LR, STOP|1)
    reads = []
    visits = []
    returns = []

    def code(machine, address, size, unused):
        if address == STOP:
            returns.append(address)
            machine.emu_stop()
            return
        assert any(lo <= address and address+size <= hi for lo, hi in CODE), hex(address)
        if address in (0x63d8d3ae, 0x63d8d4f0, 0x63d8d524):
            visits.append(address)

    def memory(machine, access, address, width, value, unused):
        pc = machine.reg_read(arm.UC_ARM_REG_PC)
        if access == u.UC_MEM_WRITE:
            assert sp-128 <= address and address+width <= sp
        elif GRID <= address < GRID+0x4000:
            reads.append((pc,address,width))
        else:
            assert (address,width) in {(OBJECT,4), (OBJECT+8,4), (HEADER+0x19c,4),
                                      (HEADER+0x5c,2), (HEADER+0x60,4), (CONFIG+31,1)} or (
                sp-128 <= address and address+width <= sp)

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(ENTRY|1, 0, count=100000)
    sites = ((0x63d8d408,0x63d8d412,0x63d8d418,0x63d8d42a) if rx else
             (0x63d8d4ae,0x63d8d4b2,0x63d8d4b6,0x63d8d4c2))
    assert reads == [(pc, GRID+32+4*(i+j*width)+lane, 1)
                     for i,j in coords for pc,lane in zip(sites,(0,1,3,2))]
    assert visits == ([0x63d8d4f0,0x63d8d3ae] if rx else []) + [0x63d8d524]
    assert returns == [STOP] and vm.reg_read(arm.UC_ARM_REG_SP) == sp
    assert [vm.reg_read(reg) for reg in SAVED] == [0xb2c30000+i for i in range(len(SAVED))]
    assert vm.reg_read(arm.UC_ARM_REG_R0) == expected
    assert vm.mem_read(GRID, len(grid)+64) == b"\xa5"*32 + grid + b"\x5a"*32
    return expected, len(reads)


def main(path):
    image = stock(path)
    cases = [(w,h,x,y,0,0,seed) for w,h in ((3,5),(7,4))
             for x,y in ((0,0),(w-1,h-1),(1,2)) for seed in range(32)]
    for rx,ry in [(1,1),(2,1),(1,3),(4,2),(7,5),(15,15)]:
        w,h = 2*rx+5, 2*ry+4
        cases.extend((w,h,x,y,rx,ry,seed) for x,y in
                     ((rx,ry),(w-rx,h-ry),(rx+2,ry+1)) for seed in range(12))
    results = [replay(image, *case) for case in cases]
    print(json.dumps({"sha256": SHA, "entry": hex(ENTRY), "single": 192, "rectangle": 216,
                      "grid_reads": sum(r[1] for r in results), "results": results},
                     sort_keys=True, separators=(",",":")))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions are required")
    main(*sys.argv[1:])
```

### membership.py

```python
"""Authenticate the corrected S9R index row and its original incoming calls."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SHA, stock

PRIMARY = tuple(int(s,16) for s in (
    '63ac72e6 63ac7334 63ac73bc 63ac7406 63ac74f6 63ac756e 63ac760c 63ac77d8 '
    '63ac783c 63ac78b8 63ac7a2a 63ac7c82 63ac7cd2 63ac7d58 63ac7da0 63ac7e2c '
    '63ac7e76 63ac7ef8 63ac7f4a').split())
OTHERS = ((0x63d8d7b0,0x63d8d788),(0x63d8d812,0x63d8d788),
          (0x63d8d8b4,0x63d8d788),(0x63d8d964,0x63d8d788),(0x63d8da1e,0x63d8d788))
PRIVATE = ((0x63d8d49a,0x63d8d39e),(0x63d8d4a6,0x63d8d3a8),
           (0x63d8d4ba,0x63d8d32a),(0x63d8d4c6,0x63d8d32a),(0x63d8d4f0,0x63d8d3ae),
           (0x63d8d3c0,0x63d8d3a8),(0x63d8d3c8,0x63d8d39e),
           (0x63d8d424,0x63d8d32a),(0x63d8d42e,0x63d8d32a),
           (0x63d8d44c,0x635d9da0),(0x63d8d458,0x635d9da0),(0x63d8d464,0x635d9b28))


def main(path,index,*refs):
    image = stock(path)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(pc):
        insn = next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic, insn.op_str

    incoming = tuple((site,0x63ac716e) for site in PRIMARY) + OTHERS
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals['meta']['image_sha256'] == SHA and len(signals['functions']) == 58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,'9R') == '9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(ENTRY,)).fetchall()==[
            (164,'code','prologue')]
        assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                          (ENTRY,)).fetchall() == [(a,b,'bl') for a,b in incoming]
    for site,target in tuple((a,ENTRY) for a,_ in incoming) + PRIVATE:
        assert op(site) == ('bl',f'#{target:#x}')
    for a,expected in {
        0x63ac72d0:('ldrb.w','sl, [r6, #0x1c]'),
        0x63ac72d4:('mov','r2, r4'), 0x63ac72d6:('mov','r3, r5'),
        0x63ac72d8:('lsrs','r7, r1, #1'), 0x63ac72de:('uxth','r7, r7'),
        0x63ac72e0:('mov','r1, r7'), 0x63ac72e4:('mov','r0, sl'),
    }.items():
        assert op(a) == expected
    refs = refs or ('cec10191',)
    for ref in refs:
        lookup = subprocess.run(['git','grep','-in',f'{ENTRY:x}',ref,'--','docs','research'],
                                capture_output=True,text=True)
        assert lookup.returncode == 1 and not lookup.stdout,(ref,lookup.stdout,lookup.stderr)
    print(json.dumps(dict(sha256=SHA, va=hex(ENTRY), index_size=164, shard='S9R',
                          indexed_incoming=len(incoming), private_bl=len(PRIVATE), refs=refs),
                     sort_keys=True))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions are required")
    main(*sys.argv[1:])
```
