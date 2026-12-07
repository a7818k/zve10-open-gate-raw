# E2481 — Optical mode selection and grid publication

The original distortion caller at `0x638856fc` passes two nine-coordinate arrays to the child at `0x638851b0`. Modes 4 and 5 both select the coefficient rule in [E2480](2480-avcam-distortion-coefficient-integer-scaling.md). A replay beginning at `0x6388563e` with the earlier caller frame prepared verified **480 native child returns per stock extract**. An independent model predicted all **77,760 ordered halfword stores**. Of these, 35,506 changed a seeded cell. Both complete 242-byte output planes, the original call arguments and coordinate arrays, SP and restored callee-saved registers matched on return to `0x63885700`.

## Selecting the numerical inputs

The child reads the 32-bit mode, copies six bytes from the optical record and takes the first little-endian halfword as its positive divisor. Distinct trailing halfwords check the copy order and field selection. A nonzero direct optical input supplies F. When it is zero, the getter reads a selector and computes F as follows.

| Selector | Effective optical input |
| --- | --- |
| 0 | Multiply the unsigned source halfword by 16, divide by 10 with truncation, then narrow to 16 bits. Source values 40,959, 40,960 and 40,961 produce 65,534, 0 and 1. |
| 1 | Use the primary halfword if nonzero, otherwise use the backup. Multiply the chosen halfword by 16 and retain the low 16 bits. A primary of 4,096 produces zero even with a nonzero backup. |
| Other | Return zero. The grid fixtures use selector 2 for this route. |

A preliminary model omitted selector 0's final narrowing. The stock `UXTH` at `0x63892980` applies to both selector paths. Checks at the original arithmetic entry distinguish a zero product after narrowing from selection of the backup.

## Publishing the grid

Both axes use the same coefficient for modes 4 and 5. The center helper clips each prepared signed center to its axis limit, divides 36,200 times that clipped coordinate by 1,977 times the divisor with truncation toward zero, then applies the axis shift. The grid model uses the [E2466 cell equations](2466-avcam-ordinary-lens-distortion-coefficient-grid.md). Each row contains nine X/Y pairs. The X store precedes the Y store. The verifier compares every address and value, padding surrounding the active cells, and the complete two coordinate arrays at the original BL. Matched mode‑4 and mode‑5 fixtures produced identical grids. The longest observed run took 9,792 instructions under a cap of 20,000.

The hashed image supplies code, literals and pointers. Mode, positive divisor, scale, direct or fallback inputs, centers, limits and initial planes are private fixtures. The measured route uses the clear auxiliary-export gate. The parent starts after its prologue. A packaged calibration record tied to a particular physical lens remains open.

## Reproduction

Run from the repository root with assertion-enabled Python and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Each has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use a temporary directory named by `PACKET`. Save the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in `PACKET`. The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Save the Python fence as `lens_grid.py`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/lens_grid.py" "$IMAGE_A" "$INDEX" > "$PACKET/grid-a.json"
python -B "$PACKET/lens_grid.py" "$IMAGE_B" "$INDEX" > "$PACKET/grid-b.json"
cmp "$PACKET/grid-a.json" "$PACKET/grid-b.json"
```

The paired receipts have SHA-256 `bcd53c152ff649a64aaf0355b69e386a10f4b28e5f9efb13fb79bfc2ee383934`.

## lens_grid.py

```python
"""Replay the stock optical caller with private mode 4/5 inputs."""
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

BASE = 0x635c6000
KEY, CALL, STOP = 0x638851b0, 0x638856fc, 0x63885700
START, SP, DATA = 0x6388563e, 0x25000800, 0x25001000
P, Q = DATA+0x400, DATA+0x600
STOCK_READS = {(address, 4) for address in (
    0x638823a4, 0x63885198, 0x6388519c, 0x63885510, 0x63885514,
    0x63887eb0, 0x63887eb4, 0x63887eb8, 0x6388fc08, 0x64315b98,
    0x6431676c, 0x64316974, 0x645a5de4, 0x645aae60)}
STOCK_READS |= {(0x643145f6, 1), (0x6431677c, 1),
                (0x64316794, 2), (0x64316796, 2), (0x64316798, 2)}
CODE = [(START, STOP), (KEY, 0x6388550e), (0x63884f78, KEY),
        (0x6388fc00, 0x6388fc06), (0x6388239c, 0x638823a2),
        (0x63887e78, 0x63887eae), (0x63d1ccb6, 0x63d1cd08),
        (0x63ac30c0, 0x63ac30f4), (0x63d1b0d6, 0x63d1b13c),
        (0x635d9da0, 0x635da022)]
CODE += [(0x63890c20,0x63890c30), (0x63ab8098,0x63ab8150),
         (0x6389295c,0x63892988), (0x63890d4c,0x63890d62),
         (0x635d9b28,0x635d9d7a), (0x635d9d84,0x635d9da0),
         (0x63ac4100,0x63ac412c), (0x63ac4160,0x63ac4192),
         (0x63ac4510,0x63ac4834)]
EXTRA_READS = {(p,4) for p in (0x63890c30,0x64316170,0x63892988,
               0x6389298c,0x63890d64,0x63890d68,0x645aba84,0x63890d6c)}
EXTRA_READS |= {(0x6431679a,2),(0x64316174,1),(0x64316175,1),(0x6448d758,1),
                (0x6441a432,2),(0x643169e8,2),(0x643161a8,2)}
REG = [getattr(a, f'UC_ARM_REG_R{i}') for i in range(13)]


def signed(word):
    return (word + 2**31) % 2**32 - 2**31


def trunc(n, d):
    return (abs(n)//d) * (-1 if n < 0 else 1)


def model(xs, ys, cx, cy, kx, ky, sx, sy, prior, *, squared=True):
    def axis(k, center, shift):
        divisor = 1 << (2*(shift+16))
        def adjust(delta):
            term = k*center*delta
            bias = divisor//2-1 if term > 0 else 0
            return (term+bias)//divisor

        return k*center**2//divisor, adjust

    bx, tx = axis(kx, cx, sy)
    by, ty = axis(ky, cy, sx)
    stores = []
    for row, y in enumerate(ys):
        for col, x in enumerate(xs):
            old_x, old_y = prior[row*9+col]
            dx, dy = x-old_x, y-old_y
            t = ty(dy)
            f = t + ((t*t >> 16) if squared else 0)
            dx += signed(dx*(f+trunc(by, 2))) >> 16
            dy += signed(dy*(f+by)) >> 16
            t = tx(dx)
            f = t + ((t*t >> 16) if squared else 0)
            dx += signed(dx*(f+bx)) >> 16
            dy += signed((dy+cy)*(f+trunc(bx, 2))) >> 16
            offset = 24+22*row+2*col
            stores.extend(((P+offset, x-dx), (Q+offset, (y & 65535)-dy)))
    return [(addr, value & 65535) for addr, value in stores]


def verify(image_path, index_path):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    assert u.__version__ == "2.1.4"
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

    code = CODE
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    executable = {addr & ~4095 for lo, hi in code for addr in range(lo, hi)}
    readonly = {0x645a5000, 0x645aa000, 0x64316000, 0x64315000, 0x64314000, 0x6448d000, 0x6441a000, 0x645ab000}
    for page in sorted(executable | readonly):
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in executable else 0))
        vm.mem_write(page, stock(page, 4096))
    vm.mem_map(SP & ~4095, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
    assert stock(0x64316794, 6) == bytes(6)
    vm.mem_write(0x64316794, pack("<HH", 640, 480))
    pcs, stores, reads, entry = [], [], set(), []
    details = []
    runtime = {}

    def step(_, pc, width, __):
        assert pc not in (0x638851da, 0x6388531e, 0x63885008)
        if pc == 0x6388529a:
            assert bytes(vm.mem_read(SP-0xb8+0x74,6)) == runtime[0x64316170]
        if pc == 0x638852a8:
            assert vm.reg_read(REG[6]) == focal
            assert vm.reg_read(REG[9]) == divisor
        if pc == 0x638852f4:
            assert signed(vm.reg_read(REG[4])) == kx
        if pc == 0x63885346:
            assert signed(vm.reg_read(REG[6])) == ky
            assert bytes(vm.mem_read(SP-0xb8+0x88,8)) == pack('<ii',cy,cx)
        assert any(lo <= pc and pc+width <= hi for lo, hi in code), hex(pc)
        pcs.append(pc)
        if pc == CALL:
            assert [vm.reg_read(reg) for reg in REG[:4]] == [SP+0x30,SP+0xa4,SP+0x80,P]
            assert bytes(vm.mem_read(SP,4)) == pack('<I',Q)
            assert bytes(vm.mem_read(SP+0xa4, 36)) == pack('<9i', *xs)
            assert bytes(vm.mem_read(SP+0x80, 36)) == pack('<9i', *ys)
            entry[:] = [vm.reg_read(reg) for reg in REG[4:12]]

    def access(_, kind, addr, width, value, __):
        reading = kind == u.UC_MEM_READ
        if SP-0x180 <= addr and addr+width <= SP+0xcc:
            return
        if DATA <= addr and addr+width <= DATA+0x100:
            assert reading, hex(addr)
        elif any(dst <= addr and addr+width <= dst+242 for dst in (P,Q)):
            assert width == 2, hex(addr)
            if not reading:
                stores.append((addr,value & 65535))
        elif reading and (addr,width) in STOCK_READS | EXTRA_READS:
            reads.add((addr,width))
        else:
            raise AssertionError((kind,hex(addr),width))

    vm.hook_add(u.UC_HOOK_CODE, step)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    result = sha256()
    coverage, cases, nonzero, longest = set(), 0, 0, 0
    scenarios = [
        (200, 17, 0, 0, 0), (200, 256, 0, 0, 0),
        (16, 2000, 0, 0, 0), (1, 65535, 0, 0, 0),
        (0, 127, 0, 250, 0), (0, 127, 1, 80, 90),
        (0, 127, 1, 0, 90), (0, 127, 2, 0, 0),
        (0, 127, 0, 40959, 0), (0, 127, 0, 40960, 0), (0, 127, 0, 40961, 0),
        (0, 127, 0, 65535, 0), (0, 127, 1, 4096, 90), (0, 127, 1, 0, 4097),
        (0, 127, 1, 4095, 90), (0, 127, 1, 4097, 90), (0, 127, 1, 65535, 90),
        (0, 127, 1, 0, 65535), (1, 32, 0, 0, 0), (1, 18, 0, 0, 0),
    ]
    for mode, (direct,divisor,selector,source,backup), scale, (sx,sy), (x,y) in product(
        (4,5), scenarios, (0,3072,4096), ((0,0),(1,2)), ((180,-120),(-700,800))
    ):
        assert 1 <= divisor <= 65535
        def put(addr, fmt, *values):
            vm.mem_write(addr, pack('<'+fmt,*values))

        dx, dy = 12, 9
        vm.mem_write(SP-0x180, bytes(0x24c))
        vm.mem_write(DATA, bytes(4096))
        runtime = {
            0x64315b98: pack('<I',mode), 0x64316170: pack('<HHH',divisor,0x1234,0xabcd),
            0x64316798: pack('<HH',scale,direct), 0x6448d758: pack('<B',selector),
            0x6441a432: pack('<H',source if selector == 0 else 0),
            0x643169e8: pack('<H',source if selector == 1 else 0),
            0x643161a8: pack('<H',backup),
        }
        for address, payload in runtime.items():
            assert stock(address,len(payload)) == bytes(len(payload)), hex(address)
            vm.mem_write(address,payload)
        put(SP+0x33, 'B', 1)
        put(SP+0x54, 'HH', dx*8, dy*8)
        put(SP+0x68, 'BB', sy,sx)
        put(SP+0x72, 'hh', y,x)
        focal = direct or (((source*16//10) & 65535) if selector == 0 else
                           ((source or backup)*16 & 65535) if selector == 1 else 0)
        quotient = focal*6250//divisor
        raw = min(0x7fffffff, (1<<48)//quotient**2) if quotient else 0
        kx = ky = signed(raw if scale in (0,4096) else raw*scale >> 12)
        cx = trunc(36200*max(-480,min(480,x)),1977*divisor) << sy
        cy = trunc(36200*max(-640,min(640,y)),1977*divisor) << sx
        # Parent applies shifts to the grid spacings before its divide-by-eight.
        xs = [i*(dx << sy) for i in range(-4,5)]
        ys = [i*(dy << sx) for i in range(-4,5)]
        # Child uses r1 for X, r2 for Y; its shifts follow the same axes.
        assert all(0 < 320+x < 640 for x in xs)
        assert all(0 < 240+y < 480 for y in ys)
        prior = [(17-3*row+col, 17+2*row-4*col)
                 for row,col in product(range(9), repeat=2)]
        initial = [bytearray(b'\x11\x00'*121) for _ in (P,Q)]
        for i, pair in enumerate(prior):
            row,col = divmod(i,9)
            offset = 24+22*row+2*col
            for buf,value in zip(initial,pair):
                buf[offset:offset+2] = pack('<h',value)
        for dst,buf in zip((P,Q),initial):
            vm.mem_write(dst,bytes(buf))
        expected = model(xs,ys,cx,cy,kx,ky,sx,sy,prior)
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
        assert stores == expected, (mode,sx,sy,direct,divisor,selector,scale,
                                    next(((a,b) for a,b in zip(stores,expected) if a!=b),None))
        assert bytes(vm.mem_read(DATA,0x100)) == before
        for dst,buf in zip((P,Q),initial):
            for address,value in expected:
                if dst <= address < dst+242:
                    buf[address-dst:address-dst+2] = pack('<H',value)
            assert bytes(vm.mem_read(dst,242)) == buf
            result.update(buf)
        coverage.update(pc for pc in pcs if KEY <= pc < 0x6388550e)
        details.append(dict(mode=mode, direct=direct, divisor=divisor, selector=selector,
                            source=source, backup=backup, focal=focal, quotient=quotient,
                            coefficient=kx, scale=scale, shifts=[sy,sx], centers=[cx,cy],
                            center_inputs=[x,y], instructions=len(pcs),
                            grid_sha256=sha256(bytes(vm.mem_read(P,242))+bytes(vm.mem_read(Q,242))).hexdigest()))
        cases += 1
        nonzero += sum(value != old % 65536 for (_,value),old in zip(stores,(v for pair in prior for v in pair)))
        longest = max(longest,len(pcs))
    half = len(details) // 2
    for mode4, mode5 in zip(details[:half], details[half:]):
        assert mode4['mode'] == 4 and mode5['mode'] == 5
        assert mode4['grid_sha256'] == mode5['grid_sha256']
        assert mode4['centers'] == mode5['centers'] and mode4['coefficient'] == mode5['coefficient']
    assert EXTRA_READS <= reads
    return dict(cases_detail=details, cases=cases, stores=cases*162, changed_cells=nonzero,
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
