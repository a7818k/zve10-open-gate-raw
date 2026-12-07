# E2483 — Auxiliary distortion outputs and counter-driven centers

In modes 4 and 5 the auxiliary gate at output offset `+0xf2` controls four numerical stores before the grid loop. The original code writes signed X center, signed Y center and the scaled coefficient as words at `+0x2e4`, `+0x2e8` and `+0x2ec`, then the effective optical input shifted right by four as a halfword at `+0x2e2`. When the gate is clear, the same grid is produced and those fields retain their original bytes.

The center helper selects bits 24–27 of the control word. Selector 0 uses the frame centers. Selectors 3 and 4 use signed record halfwords at offsets `+0x0c` and `+0x0e`, multiplied by 256 or −256. Selectors 5, 6 and 7 drive Y, X or both axes from counters. The unselected axis on those routes is zero. Selector 8 exercises the default zero-center case.

For an active axis let E be 256 times its unsigned axis limit. The Y counter is at `+0x320` and the X counter at `+0x324`. The counter first increases by two raised to the exponent in the top nibble. A value above 8E then resets to zero. Below 4E the unscaled center is (counter − 2E)/2. At or above 4E it is (6E − counter)/2. Both divisions truncate toward zero. The first matrix uses exponent 4, meaning an increment of 16, and clear final sign flags. [E2484](2484-avcam-distortion-grid-child-numerical-contract.md) tests their effects separately.

Both extraction paths passed 2,688 original child returns each with positive divisors. The model matched all 435,456 ordered grid stores, all 7,296 ordered auxiliary-state stores, both complete planes and the 816-byte auxiliary window including preserved sentinels. Switching the auxiliary gate left the grid identical in all 1,344 matched pairs. The longest case took 9,666 instructions under a 20,000 cap. Coordinates, source state and calibration remain fixtures.

## Reproduction

Run from the repository root with assertion-enabled Python and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Each has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use a temporary directory named by `PACKET`. Save the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in `PACKET`. The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Save the Python fence as `active_grid.py` beside `lens_grid.py` from [E2481](2481-avcam-optical-mode-selection-and-grid-publication.md).

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/active_grid.py" "$IMAGE_A" "$INDEX" centers > "$PACKET/centers-a.json"
python -B "$PACKET/active_grid.py" "$IMAGE_B" "$INDEX" centers > "$PACKET/centers-b.json"
cmp "$PACKET/centers-a.json" "$PACKET/centers-b.json"
```

The paired receipts have SHA-256 `ce296702d4f3e65847dbc1a278e1a34951590cd3e2bfc896f71225c9199b7636`.

## active_grid.py

```python
"""Replay the E2483 and E2484 stock photographic active-center matrices."""
import argparse
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index
from lens_grid import P, Q, model, signed, trunc

BASE = 0x635c6000
KEY, CALL, STOP = 0x638851b0, 0x638856fc, 0x63885700
START, SP, DATA = 0x6388563e, 0x25000800, 0x25001000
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
FLAGS = 0x6431677c
AUX, CONFIG = 0x64314504, 0x64316974
COUNT_Y, COUNT_X = AUX+0x320, AUX+0x324
WRITES = {(AUX+0x2e2,2), (AUX+0x2e4,4), (AUX+0x2e8,4),
          (AUX+0x2ec,4), (COUNT_Y,4), (COUNT_X,4)}
CODE += [(0x63887dd4,0x63887df4), (0x63887e00,0x63887e20)]
EXTRA_READS |= {(x,4) for x in (0x638851a0,0x638851a4,0x638851a8,0x638851ac,
                              0x63887df4,0x63887df8,0x63887e20,0x63887e24)}
EXTRA_READS |= {(CONFIG+12,2),(CONFIG+14,2)} | {(x,1) for x in range(0x63884fc6,0x63884fcb)}
REG = [getattr(a, f'UC_ARM_REG_R{i}') for i in range(13)]


def center_cases():
    scenarios = [(200,17,0,0,0), (0,127,1,80,90), (200,256,0,0,0)]
    for mode, focal_input, scale, shifts, coords, center_mode, enabled, position in product(
        (4,5), scenarios, (3072,4096), ((0,0),(1,2)), ((180,-120),(-700,800)),
        (0,3,4,5,6,7,8), (0,1), (2,4,6,8),
    ):
        seeds = (position*480*256, position*640*256)
        yield mode, focal_input, scale, shifts, coords, center_mode, enabled, position, 0, 4, seeds


def sign_cases():
    # Input tuples carry both seed counters explicitly, so mixed boundary
    # crossings remain visible in the receipts.
    edge_x, edge_y = 480*256, 640*256
    direct_cases = [(selector, 0, (sign*(480+delta), -sign*(640+delta)), (0,0))
                    for selector, sign, delta in product((0,1,2), (-1,1), (-1,0,1))]
    counter_cases = []
    for selector, exponent, multiple in product((5,6,7), (0,1,4,8,15), (2,4,6,8)):
        increment = 1 << exponent
        counter_cases.append((selector, exponent, (123,-123),
                              (multiple*edge_x-increment, multiple*edge_y+1-increment)))
    fixtures = direct_cases + counter_cases
    direct, divisor, selector, source, backup, scale, enabled = 200, 17, 0, 0, 0, 4096, 1
    for mode, flags, shifts, (center_mode, exponent, coords, seeds) in product(
        (4,5), (0,0x40,0x80,0xc0), ((0,0),(1,2)), fixtures
    ):
        yield mode, (direct,divisor,selector,source,backup), scale, shifts, coords, center_mode, enabled, None, flags, exponent, seeds


SUITES = {"centers": center_cases, "signs": sign_cases}


def verify(image_path, index_path, suite="centers"):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    signs = suite == "signs"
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
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in executable else 0) | (u.UC_PROT_WRITE if page == AUX & ~4095 else 0))
        vm.mem_write(page, stock(page, 4096))
    vm.mem_map(SP & ~4095, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
    assert stock(0x64316794, 6) == bytes(6)
    vm.mem_write(0x64316794, pack("<HH", 640, 480))
    pcs, stores, reads, entry = [], [], set(), []
    details, state_writes = [], []
    runtime = {}

    def step(_, pc, width, __):
        assert pc != 0x638851da
        if pc == 0x6388529a:
            assert bytes(vm.mem_read(SP-0xb8+0x74,6)) == runtime[0x64316170]
        if pc == 0x638852a8:
            assert vm.reg_read(REG[6]) == focal
            assert vm.reg_read(REG[9]) == divisor
        if pc == 0x638852f4:
            assert signed(vm.reg_read(REG[4])) == kx
        if signs and pc == 0x63884fb4:
            assert vm.reg_read(REG[3]) == center_mode
        if signs and pc in (0x638850f6, 0x63885102):
            limit, coordinate = (640, raw_y) if pc == 0x638850f6 else (480, raw_x)
            assert [signed(vm.reg_read(reg)) for reg in REG[:3]] == [coordinate, limit, -limit]
        if signs and pc == 0x63885314:
            assert bytes(vm.mem_read(SP-0xb8+0x88,8)) == pack('<ii',cy,cx)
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
        elif (addr,width) in WRITES and not reading:
            state_writes.append((addr,width,value & ((1 << (8*width))-1)))
        elif reading and (addr,width) in STOCK_READS | EXTRA_READS | {(COUNT_X,4),(COUNT_Y,4)}:
            reads.add((addr,width))
        else:
            raise AssertionError((kind,hex(addr),width))

    vm.hook_add(u.UC_HOOK_CODE, step)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    result = sha256()
    coverage, cases, nonzero, longest = set(), 0, 0, 0
    for (mode, (direct,divisor,selector,source,backup), scale, (sx,sy), (x,y),
         center_mode, enabled, position, flags, exponent, (seed_x,seed_y)) in SUITES[suite]():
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
            CONFIG: pack('<I', (center_mode << 24) | (exponent << 28)),
            CONFIG+12: pack('<hh', y,x), AUX+0xf2: bytes([enabled]),
            0x643161a8: pack('<H',backup),
        }
        if signs:
            runtime[FLAGS] = bytes([flags])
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
        initial_state = bytearray(b'\xa5'*0x330)
        initial_state[0xf2] = enabled
        expected_state = initial_state[:]
        expected_writes = []
        def expect(addr, width, value):
            value %= 1 << (width*8)
            offset = addr-AUX
            expected_state[offset:offset+width] = value.to_bytes(width,'little')
            expected_writes.append((addr,width,value))

        def center_axis(coord, limit, counter, seed, active, shift, sign_bit):
            offset = counter-AUX
            for buf in (initial_state,expected_state):
                buf[offset:offset+4] = pack('<I', seed)
            if active:
                next_value = seed+(1 << exponent)
                expect(counter,4,next_value)
                if next_value > limit*2048:
                    next_value = 0
                    expect(counter,4,0)
                edge = limit*256
                folded = (next_value-2*edge if next_value < 4*edge
                          else 6*edge-next_value)
                coord = trunc(folded,2)
            elif center_mode in (3,4):
                coord *= 256 if center_mode == 3 else -256
            elif center_mode > 2:
                coord = 0
            center = trunc(36200*max(-limit,min(limit,coord)),1977*divisor) << shift
            return coord, -center if flags & sign_bit else center

        raw_y, cy = center_axis(y,640,COUNT_Y,seed_y,center_mode in (5,7),sx,0x40)
        raw_x, cx = center_axis(x,480,COUNT_X,seed_x,center_mode in (6,7),sy,0x80)
        if enabled:
            expect(AUX+0x2e4,4,cx)
            expect(AUX+0x2e8,4,cy)
            expect(AUX+0x2ec,4,kx)
            expect(AUX+0x2e2,2,focal >> 4)
        vm.mem_write(AUX,bytes(initial_state))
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
        state_writes.clear()
        pcs.clear()
        stores.clear()
        vm.emu_start(START | 1, STOP, count=20000)
        assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(reg) for reg in REG[4:12]] == entry
        assert pcs.count(KEY) == pcs.count(CALL) == 1
        if signs:
            assert all(pcs.count(pc) == 1 for pc in
                       (0x63884fb4,0x638850f6,0x63885102,0x63885314,0x63885346,0x6388550a))
            assert (0x6388517c in pcs) == bool(flags & 0x40)
            assert (0x63885186 in pcs) == bool(flags & 0x80)
            assert (0x638850d4 in pcs) == (center_mode <= 2)
        assert (0x6388531e in pcs) == bool(enabled)
        assert state_writes == expected_writes, (center_mode, state_writes, expected_writes)
        assert bytes(vm.mem_read(AUX,len(expected_state))) == expected_state
        assert all(bytes(vm.mem_read(addr,len(payload))) == payload for addr,payload in runtime.items())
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
        detail = dict(mode=mode, direct=direct, divisor=divisor, selector=selector,
                      source=source, backup=backup, focal=focal, quotient=quotient,
                      coefficient=kx, scale=scale, shifts=[sy,sx], centers=[cx,cy],
                      center_inputs=[x,y], center_mode=center_mode)
        if signs:
            detail.update(flags=flags, exponent=exponent, seed_counters=[seed_x,seed_y],
                          unclipped=[raw_x,raw_y])
        else:
            detail.update(enabled=enabled, position=position)
        detail.update(state_writes=state_writes[:], instructions=len(pcs),
                      grid_sha256=sha256(bytes(vm.mem_read(P,242))+bytes(vm.mem_read(Q,242))).hexdigest())
        details.append(detail)
        cases += 1
        nonzero += sum(value != old % 65536 for (_,value),old in zip(stores,(v for pair in prior for v in pair)))
        longest = max(longest,len(pcs))
    half = len(details) // 2
    for mode4, mode5 in zip(details[:half], details[half:]):
        assert mode4['mode'] == 4 and mode5['mode'] == 5
        assert mode4['grid_sha256'] == mode5['grid_sha256']
        assert mode4['centers'] == mode5['centers'] and mode4['coefficient'] == mode5['coefficient']
    assert WRITES == {(addr,width) for case in details for addr,width,_ in case["state_writes"]}
    return dict(cases_detail=details, cases=cases, stores=cases*162, changed_cells=nonzero,
                longest=longest, child_pcs=sorted(map(hex,coverage)),
                index_sha256=digest, image_sha256=IMAGE_SHA256,
                reads=sorted((hex(addr),width) for addr,width in reads),
                stock_extent_sha256=sha256(stock(KEY,878)).hexdigest(),
                output_sha256=result.hexdigest(), new_grade_moves=0)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", metavar="IMAGE")
    parser.add_argument("index", metavar="INDEX")
    parser.add_argument("suite", nargs="?", choices=SUITES, default="centers")
    args = parser.parse_args()
    print(json.dumps(verify(args.image, args.index, args.suite), indent=2))
```
