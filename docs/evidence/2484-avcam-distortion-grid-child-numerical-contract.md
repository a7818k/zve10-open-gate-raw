# E2484 — Numerical contract for the distortion grid child

The 878-byte distortion child at `0x638851b0` earns **DECOMPILED → SPEC_READY** for its local numerical behavior with valid optical inputs and positive divisors. Both stock extraction paths reproduced the results. Earlier replays established the ordinary coefficient-pair interpolation and the shared mode‑4/5 coefficient. The tests below distinguish the two auxiliary export formats, independently vary the center signs and counter increments, and verify a case where the quadratic correction changes a stored cell. The 1,120-byte parent retains DECOMPILED. Its call setup and continuation are covered, and its complete entry-to-return behavior remains open.

## Ordinary export and cell arithmetic

For modes 0, 1, 2, 3, 6 and 7, the active auxiliary gate writes the X center first, the Y center second and the interpolated X coefficient third. The halfword at `+0x2e2` retains its sentinel. The mode‑4/5 export in [E2483](2483-avcam-auxiliary-distortion-outputs-and-counter-centers.md) also updates that halfword. The ordinary fixtures use an interior knot, different X/Y coefficients, asymmetric centers and four combinations of sign flags. Clearing the child enable byte returns to the caller with both complete planes and auxiliary state preserved.

Per extract the ordinary supplement verifies 96 returns, including 48 enabled grids and 7,776 ordered halfword stores. Every enabled fixture compares both planes to the full independently calculated model. A second calculation removes only the square term from the cell equation. On the unsigned halfword at the selected Y cell, the full model predicts 65,419 and the linear version predicts 65,418 for the clear sign flags. The native output matches the full model. This distinguishes the square term at the stored output. The positive-divisor evidence makes no claim that valid physical coefficients drive the signed cell product through a low-word wrap.

## Signs, folds and exact counter thresholds

In the second matrix the original center helper reads the byte at `0x6431677c`. Bit `0x40` negates the Y result and `0x80` negates X after clamping, division and the axis shift. The four combinations were checked at the helper return and again in the exported centers and plane cells. Selectors 0, 1 and 2 give the same centers for the checked frame inputs. The fixtures include both sides of each positive and negative clamp boundary.

The top-nibble counter exponent takes the values 0, 1, 4, 8 and 15. The selector‑7 fixture places the two counters on opposite sides of the reset threshold after the increment. At exponent zero the X counter writes and retains 983,040, exactly 8E for that axis. Y writes 1,310,721, one above its own 8E, before writing zero. These ordered stores distinguish a strict greater-than test from greater-than-or-equal.

Each extraction reproduced 1,248 returns, 202,176 grid stores and 6,432 state stores in this matrix. Across [E2466](2466-avcam-ordinary-lens-distortion-coefficient-grid.md), [E2481](2481-avcam-optical-mode-selection-and-grid-publication.md), E2483 and the two supplements here, the observed child instruction addresses cover all 308 instructions in its 862 executable bytes. The index span is 878 bytes. The receipts distinguish full instruction coverage from the particular numeric inputs exercised.

## Scope and accounting

The corrected index has one incoming direct call to this child. The row at upstream `2ed05404` and topic `622fb13a` has the existing [E7027 DECOMPILED grade](../avcam-map/linked-v3-decompiled-functions-2.jsonl#L582). This record credits that child once. [E2482](2482-avcam-optical-calibration-writer-field-readback.md) identifies the in-memory sources of the mode and positive divisor. Physical lens identification and calibration-record provenance remain open.

## Reproduction

Run from the repository root with assertion-enabled Python and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Each has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use a temporary directory named by `PACKET`. Save the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in `PACKET`. The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Save the fences as `ordinary_export.py` and `optical_coverage.py`. Use Capstone 5.0.7 with the coverage checker. Place `lens_grid.py` (E2481) and `active_grid.py` (E2483) in the same directory. Generate the E2466, E2481 and E2483 receipt pairs before the combined check. For the commands below name the respective files `ordinary-grid-{a,b}.json`, `grid-{a,b}.json` and `centers-{a,b}.json`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/ordinary_export.py" "$IMAGE_A" "$INDEX" > "$PACKET/export-a.json"
python -B "$PACKET/ordinary_export.py" "$IMAGE_B" "$INDEX" > "$PACKET/export-b.json"
cmp "$PACKET/export-a.json" "$PACKET/export-b.json"
```

The paired receipts have SHA-256 `8d9aecf47e49d34b313a63b56f9849d5f7f80d8512dfdfbae88f3235f02dc3c3`.

```sh
python -B "$PACKET/active_grid.py" "$IMAGE_A" "$INDEX" signs > "$PACKET/signs-a.json"
python -B "$PACKET/active_grid.py" "$IMAGE_B" "$INDEX" signs > "$PACKET/signs-b.json"
cmp "$PACKET/signs-a.json" "$PACKET/signs-b.json"
```

The paired receipts have SHA-256 `8a9031ffdec44a07b31040d078b579f7815690b1346678baf72010f72b255414`.

```sh
python -B "$PACKET/optical_coverage.py" "$IMAGE_A" "$PACKET/ordinary-grid-a.json" "$PACKET/grid-a.json" "$PACKET/centers-a.json" "$PACKET/signs-a.json" "$PACKET/export-a.json" > "$PACKET/coverage-a.json"
python -B "$PACKET/optical_coverage.py" "$IMAGE_B" "$PACKET/ordinary-grid-b.json" "$PACKET/grid-b.json" "$PACKET/centers-b.json" "$PACKET/signs-b.json" "$PACKET/export-b.json" > "$PACKET/coverage-b.json"
cmp "$PACKET/coverage-a.json" "$PACKET/coverage-b.json"
```

## ordinary_export.py

```python
"""Replay the ordinary stock alternate coefficient-grid call."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

from lens_grid import BASE, KEY, CALL, STOP, START, SP, DATA, P, Q, REG
from lens_grid import CODE, STOCK_READS, model, trunc

AUX = 0x64314504

def verify(image_path, index_path):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    assert u.__version__ == '2.1.4'
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256

    def stock(addr, size):
        assert BASE <= addr <= addr+size <= BASE+len(image)
        return image[addr-BASE:addr-BASE+size]

    digest = verify_index(index_path)
    with sqlite3.connect(Path(index_path).resolve().as_uri()+'?mode=ro', uri=True) as db:
        for address, size in ((KEY, 878), (0x63885560, 1120)):
            assert db.execute('select size,region,origins from function where va=?', (address,)).fetchall() == [(size, 'code', 'prologue')]
        assert db.execute('select site_va,caller_va,kind from call_edge where callee_va=?', (KEY,)).fetchall() == [(CALL, 0x63885560, 'bl')]

    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    executable = {addr & ~4095 for lo, hi in CODE for addr in range(lo, hi)}
    readonly = {0x645a5000, 0x645aa000, 0x64316000, 0x64315000, 0x64314000}
    for page in sorted(executable | readonly):
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in executable else 0) | (u.UC_PROT_WRITE if page == AUX & ~4095 else 0))
        vm.mem_write(page, stock(page, 4096))
    vm.mem_map(SP & ~4095, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
    assert stock(0x64316794, 6) == bytes(6)
    vm.mem_write(0x64316794, pack("<HH", 640, 480))
    pcs, stores, reads, entry = [], [], set(), []

    def step(_, pc, width, __):
        assert pc not in (0x63885294, 0x63885008)
        assert any(lo <= pc and pc+width <= hi for lo, hi in CODE), hex(pc)
        pcs.append(pc)
        if pc == CALL:
            assert [vm.reg_read(reg) for reg in REG[:4]] == [SP+0x30,SP+0xa4,SP+0x80,P]
            assert bytes(vm.mem_read(SP,4)) == pack('<I',Q)
            assert bytes(vm.mem_read(SP+0xa4, 36)) == pack('<9i', *xs)
            assert bytes(vm.mem_read(SP+0x80, 36)) == pack('<9i', *ys)
            entry[:] = [vm.reg_read(reg) for reg in REG[4:12]]

    def access(_, kind, addr, width, value, __):
        reading = kind == u.UC_MEM_READ
        if SP-0x120 <= addr and addr+width <= SP+0xcc:
            return
        if not reading and width == 4 and addr in (AUX+0x2e4, AUX+0x2e8, AUX+0x2ec):
            assert not stores
            exports.append((addr-AUX, value & 0xffffffff))
        elif DATA <= addr and addr+width <= DATA+0x100:
            assert reading, hex(addr)
        elif any(dst <= addr and addr+width <= dst+242 for dst in (P,Q)):
            assert width == 2, hex(addr)
            if not reading:
                stores.append((addr,value & 65535))
        elif reading and (addr,width) in STOCK_READS:
            reads.add((addr,width))
        else:
            raise AssertionError((kind,hex(addr),width))

    vm.hook_add(u.UC_HOOK_CODE, step)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    result = sha256()
    coverage, cases, nonzero, longest = set(), 0, 0, 0
    witnesses = []
    for enabled, gate, mode, sign in product((False, True), (0,1), (0,1,2,3,6,7), (0,0x40,0x80,0xc0)):
        dx, dy, cx, cy, sx, sy, query, polarity, scale = 48, 36, 480, -231, 0, 0, 701, 1, 4096
        exports = []
        def put(addr, fmt, *values):
            vm.mem_write(addr, pack('<'+fmt,*values))

        vm.mem_write(SP-0x120, bytes(0x1ec))
        vm.mem_write(DATA, bytes(4096))
        put(0x64316798, "H", scale)
        put(0x64315b98, 'I', mode)
        put(0x6431677c, 'B', sign)
        aux_initial = bytearray([0x59])*0x330
        aux_initial[0xf2] = gate
        vm.mem_write(AUX, bytes(aux_initial))
        put(SP+0x33, 'B', int(enabled))
        put(SP+0x3c, 'B', 3)
        put(SP+0x40, 'I', DATA)
        put(SP+0x48, 'I', DATA+0x20)
        put(SP+0x54, 'HH', dx*8, dy*8)
        put(SP+0x68, 'BB', sy,sx)
        put(SP+0x6c, 'H', query)
        # +0x48/+0x4c center inputs are Q8 before the caller-selected shift.
        put(SP+0x78, 'ii', cy << (8-sx), cx << (8-sy))
        put(DATA, 'BBB', 4,8,13)
        put(DATA+0x6c, 'I', DATA+0x80)
        pairs = [(polarity*x, -polarity*y) for x,y in
                 [(7500000,4200000),(12500000,7600000),(6100000,13900000)]]
        for i,pair in enumerate(pairs):
            put(DATA+0x80+8*i,'ii',*pair)
        knots = [512,1024,1664]
        if query < knots[0]:
            kx,ky = pairs[0]
        elif query >= knots[-1]:
            kx,ky = pairs[-1]
        else:
            i = int(query >= knots[1])
            span = knots[i+1]-knots[i]
            weight = ((query-knots[i])*65536+span//2)//span
            kx,ky = [lo+trunc((hi-lo)*weight,65536) for lo,hi in zip(pairs[i],pairs[i+1])]
        if scale not in (0,4096):
            kx,ky = kx*scale >> 12, ky*scale >> 12
        # Parent applies shifts to the grid spacings before its divide-by-eight.
        xs = [i*(dx << sy) for i in range(-4,5)]
        ys = [i*(dy << sx) for i in range(-4,5)]
        # Child uses r1 for X, r2 for Y; its shifts follow the same axes.
        assert all(0 < 320+x < 640 for x in xs)
        assert all(0 < 240+y < 480 for y in ys)
        prior = [(-129, -120)] * 81
        initial = [bytearray(b'\x11\x00'*121) for _ in (P,Q)]
        for i, pair in enumerate(prior):
            row,col = divmod(i,9)
            offset = 24+22*row+2*col
            for buf,value in zip(initial,pair):
                buf[offset:offset+2] = pack('<h',value)
        for dst,buf in zip((P,Q),initial):
            vm.mem_write(dst,bytes(buf))
        cx = -cx if sign & 0x80 else cx
        cy = -cy if sign & 0x40 else cy
        expected = model(xs,ys,cx,cy,kx,ky,sx,sy,prior)
        linear = model(xs,ys,cx,cy,kx,ky,sx,sy,prior,squared=False)
        different = sum(a!=b for a,b in zip(expected,linear)) if enabled else 0
        if not enabled:
            expected = []
        before = bytes(vm.mem_read(DATA,0x100))
        for reg in REG:
            vm.reg_write(reg, 0)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.reg_write(REG[5], P)
        vm.reg_write(REG[6], Q)
        vm.reg_write(REG[8], dy*8)
        pcs.clear()
        stores.clear()
        vm.emu_start(START | 1, STOP, count=20000)
        assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(reg) for reg in REG[4:12]] == entry
        assert pcs.count(KEY) == pcs.count(CALL) == 1
        assert len(stores) == len(expected), (len(stores),len(expected))
        assert stores == expected, (dx,dy,sx,sy,query,polarity,scale,
                                    next(((a,b) for a,b in zip(stores,expected) if a!=b),None))
        assert bytes(vm.mem_read(DATA,0x100)) == before
        expected_exports = list(zip((0x2e4,0x2e8,0x2ec), (n & 0xffffffff for n in (cx,cy,kx)))) if gate and enabled else []
        assert exports == expected_exports
        for offset, value in expected_exports:
            aux_initial[offset:offset+4] = pack('<I', value)
        assert vm.mem_read(AUX,len(aux_initial)) == aux_initial
        witnesses.append(dict(mode=mode, sign=sign, gate=gate, enabled=enabled,
                              exports=exports, square_sensitive_stores=different, grid_stores=len(stores)))
        for dst,buf in zip((P,Q),initial):
            for address,value in expected:
                if dst <= address < dst+242:
                    buf[address-dst:address-dst+2] = pack('<H',value)
            assert bytes(vm.mem_read(dst,242)) == buf
            result.update(buf)
        coverage.update(pc for pc in pcs if KEY <= pc < 0x6388550e)
        cases += 1
        nonzero += sum(value != old % 65536 for (_,value),old in zip(stores,(v for pair in prior for v in pair)))
        longest = max(longest,len(pcs))
    assert reads <= STOCK_READS
    assert any(r["square_sensitive_stores"] > 0 for r in witnesses)
    return dict(cases=cases, witnesses=witnesses, stores=sum(r["grid_stores"] for r in witnesses), changed_cells=nonzero,
                longest=longest, child_pcs=sorted(map(hex,coverage)),
                index_sha256=digest, image_sha256=IMAGE_SHA256,
                reads=sorted((hex(addr),width) for addr,width in reads),
                stock_extent_sha256=sha256(stock(KEY,878)).hexdigest(),
                output_sha256=result.hexdigest(), new_grade_moves=0)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    print(json.dumps(verify(*sys.argv[1:]), indent=2))
```

## optical_coverage.py

```python
"""Check the exact stock child body against independently reproduced case receipts."""
from hashlib import sha256
import json
from pathlib import Path
import sys

import capstone
from index_identity import IMAGE_SHA256


def verify(image, receipts):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    assert capstone.__version__ == '5.0.7'
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    start, end, base = 0x638851b0, 0x6388550e, 0x635c6000
    body = raw[start-base:end-base]
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    expected = {i.address for i in decoder.disasm(body, start)}
    assert len(expected) == 308
    union = set()
    hashes = []
    counts = [432,480,2688,1248,96]
    assert len(receipts) == len(counts)
    for path, count in zip(receipts,counts):
        data = Path(path).read_bytes()
        doc = json.loads(data)
        assert doc['cases'] == count and doc['image_sha256'] == IMAGE_SHA256
        assert doc['index_sha256'] == 'e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1'
        assert doc['stock_extent_sha256'] == sha256(raw[start-base:start-base+878]).hexdigest()
        union.update(int(a,16) for a in doc['child_pcs'])
        hashes.append(sha256(data).hexdigest())
    assert union == expected
    return dict(instructions=len(union), body_bytes=len(body), index_bytes=878, receipts=hashes)


if __name__ == '__main__':
    print(json.dumps(verify(sys.argv[1], sys.argv[2:]), indent=2))
```
