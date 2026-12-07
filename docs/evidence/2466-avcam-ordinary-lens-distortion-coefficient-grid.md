# E2466 — Ordinary lens distortion coefficient grid

The stock ILCE-6400 v2.00 lens-grid generator at `0x63885560` constructs two nine-element coordinate sequences and calls `0x638851b0` to update the two 9 × 9 distortion planes. The replay starts inside the generator at `0x6388563e` with its earlier frame and two grid buffers prepared. It executes the original call at `0x638856fc` and stops on return to `0x63885700`. Across 432 calls per extract, an independent numerical model predicts all 69,984 ordered halfword stores. E2448, E2455 and E2456 cover other coordinate or coefficient operations at their own call sites.

## Input and coordinate preparation

Frame byte +0x31 is clear. The parent scales the X and Y spacings by their respective exponents, divides by eight with signed truncation, and builds the centered coordinate sequences. At the BL the verifier checks both complete sequences, the control pointer at SP+0x30, X at SP+0xa4, Y at SP+0x80, and the two destination pointers in r3 and the first stack argument.

The child gate at control +3 is set. The stock getter at `0x6388fc00` returns a pointer. Its word at offset +8 is zero for this image, which selects the ordinary path at `0x638851da`. The control supplies a u8 knot array at +0x10, its count at +0x0c, and a u16 Q7 phase at +0x3c. The object at +0x18 points from its +0x4c field to signed 32-bit X/Y coefficient pairs. At the ends of the knot range the child selects the first or last pair. In the interior it rounds the Q16 weight to nearest with positive half ties upward and interpolates each signed coefficient, truncating the weighted difference toward zero. A u16 scale of 0 or 4096 uses that result directly. The other tested scale, 3072, multiplies it before an arithmetic shift right by 12.

On the reset path, X takes its signed center from control +0x4c, its exponent from +0x38 and its clamp limit from `0x64316796`. Y uses +0x48, +0x39 and `0x64316794`. The limits are unsigned halfwords shifted left by eight. The helper clamps the signed center to those limits and shifts it by the corresponding exponent relative to eight. In guest memory the test supplies an X limit of 480 and Y limit of 640. The tested centers fit those limits and both sign flags are clear. The independent fixture displays coordinates as offsets from (320, 240) inside a 640 × 480 frame. Physical coordinate units and the source of packaged lens coefficients remain open.

## Cell arithmetic

For each axis let K be the signed coefficient, C the shifted center, S the exponent and D = 2^(2 × (S+16)). From the stock instructions, B = floor(K × C² / D). For an offset d, let N = K × C × d, and T(d) = floor((N + bias) / D), where bias is D/2 − 1 for N > 0 and zero otherwise. Then F(d) = T(d) + floor(T(d)² / 65536).

For grid coordinates x and y, start with dx = x − current signed X cell and dy = y − current signed Y cell. Let M(v, f) be the arithmetic right shift by 16 of the signed low 32 bits of v × f. Let half(v) truncate toward zero.

1. With f = F_y(dy), compute dx1 = dx + M(dx, f + half(B_y)) and dy1 = dy + M(dy, f + B_y).
2. With g = F_x(dx1), write the low halfwords of x − dx1 − M(dx1, g + B_x) and y − dy1 − M(dy1 + C_y, g + half(B_x)), in that order.

The planes use byte offset 24 and a 22-byte row stride. The test compares each destination address and value, both complete 242-byte buffers, the coefficient inputs, SP and the child's callee-saved registers. The observed outputs distinguish a nonzero positive offset bias. The finer bias distinction, exact half-tie rule, low-word wrap and square correction come from the instructions. The fixtures have no exact Q16 interpolation half tie, and every squared T term shifts to zero.

## Observations and grade

Each extract produced 37,838 stores that changed a seeded cell. The 432 paths visited 238 distinct child instruction addresses. The longest took 9,114 instructions under a 20,000-instruction cap. The SHA-256 of the concatenated destination buffers is `20b853f843b1875ea4f378b4a57d8a27b6a83969de8491707953fda50c7eceef`. Earlier failed model comparisons identified the reset center limits, center factor, positive bias and final Y center contribution.

At both `2ed05404` and `44766014`, the exact 878-byte key `0x638851b0` has the same E7027 record in `linked-v3-decompiled-functions-2.jsonl`. Its grade remains **DECOMPILED**. The mode-4/5 route, active center clipping, full parent entry and packaged lens-file provenance remain open.

## Reproduction

Save the Python fence as `lens_grid.py` under a temporary directory named by `PACKET`. Save `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) alongside it. Use Python with assertions and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Both images contain 16,674,456 bytes and have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The loader maps them at `0x635c6000`. The verifier checks the corrected index's logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/lens_grid.py" "$IMAGE_A" "$INDEX" > "$PACKET/lens_grid-a.json"
python -B "$PACKET/lens_grid.py" "$IMAGE_B" "$INDEX" > "$PACKET/lens_grid-b.json"
cmp "$PACKET/lens_grid-a.json" "$PACKET/lens_grid-b.json"
```

The two JSON receipts have SHA-256 `e27f3c23eb2a77bb4789488df427d581de68b88a4c7b1b5025c4bb98f36018b3`.

## lens_grid.py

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
REG = [getattr(a, f'UC_ARM_REG_R{i}') for i in range(13)]


def signed(word):
    return (word + 2**31) % 2**32 - 2**31


def trunc(n, d):
    return (abs(n)//d) * (-1 if n < 0 else 1)


def model(xs, ys, cx, cy, kx, ky, sx, sy, prior):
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
            f = t + (t*t >> 16)
            dx += signed(dx*(f+trunc(by, 2))) >> 16
            dy += signed(dy*(f+by)) >> 16
            t = tx(dx)
            f = t + (t*t >> 16)
            dx += signed(dx*(f+bx)) >> 16
            dy += signed((dy+cy)*(f+trunc(bx, 2))) >> 16
            offset = 24+22*row+2*col
            stores.extend(((P+offset, x-dx), (Q+offset, (y & 65535)-dy)))
    return [(addr, value & 65535) for addr, value in stores]


def verify(image_path, index_path):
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
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in executable else 0))
        vm.mem_write(page, stock(page, 4096))
    vm.mem_map(SP & ~4095, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
    assert stock(0x64316794, 6) == bytes(6)
    vm.mem_write(0x64316794, pack("<HH", 640, 480))
    pcs, stores, reads, entry = [], [], set(), []

    def step(_, pc, width, __):
        assert pc not in (0x63885294, 0x63885276, 0x63885008, 0x638850ec)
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
        if DATA <= addr and addr+width <= DATA+0x100:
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
    for (dx,dy), (cx,cy), (sx,sy), query, polarity, scale in product(
        [(12,9),(19,19)], [(31,23),(-28,12),(21,-24)], [(0,0),(1,2)],
        [1,512,701,1111,1664,3000], [-1,1], [0,3072,4096]
    ):
        def put(addr, fmt, *values):
            vm.mem_write(addr, pack('<'+fmt,*values))

        vm.mem_write(SP-0x120, bytes(0x1ec))
        vm.mem_write(DATA, bytes(4096))
        put(0x64316798, "H", scale)
        put(SP+0x33, 'B', 1)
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
        assert stores == expected, (dx,dy,sx,sy,query,polarity,scale,
                                    next(((a,b) for a,b in zip(stores,expected) if a!=b),None))
        assert bytes(vm.mem_read(DATA,0x100)) == before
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
    assert reads == STOCK_READS
    return dict(cases=cases, stores=cases*162, changed_cells=nonzero,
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
