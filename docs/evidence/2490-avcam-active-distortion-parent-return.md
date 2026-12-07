# E2490 — Active distortion output from the original lens parent

With staged optical tables, the stock lens parent builds an enabled coefficient record, computes the interior grid, extends its border and returns two nonzero planes. Both stock extractions reproduced 36 returns from three input profiles, two entry sites, two configuration-word sources and three override values. Twelve cases per extract activated the numerical child. Each active case matched all 162 ordered interior halfword stores and every final byte in both planes. The disabled controls returned zero planes.

## Enable and coefficient production

On mode 0, the configuration reader selects the nonzero word at `0x64316974` or the fallback at `0x6431676c`. With a nonzero primary word the verifier places a conflicting nibble in the fallback word. Holding the other optical inputs fixed, a nibble value of 1 in bits 27–24 of the selected word enables the child. Value 2 disables it. With zero in the nibble, the prepared selector-zero case obtains a clear feature bit from the packaged record. The verifier checks the initializer's zero store, the producer's store at `0x638877d6` to record `+3` and the child branch that consumes it. Both a direct parent entry and the original incoming BL return with R0 zero, SP restored and R4–R11 preserved.

The fixture uses request extents 640 × 480, knots 2 and 8, a positive divisor of 17 and three sets of nonzero centers, spacing and coefficients. The focal input gives a Q16 fraction of 32,768 on this interior interval. For the first profile the stock interpolator produces X/Y coefficients 6,291,456 and 7,340,032. The two other profiles change both axes and include descending coefficient ordinates. Each run compares the produced coefficients, centers and shifts at the start of cell evaluation.

## Plane outputs

The parent clears both initially different destination planes before the active child produces their interiors. The first two postprocessing calls preserve the modelled planes on this route. For each border destination, reading the four successive inward values as a, b, c and d, the border rule is the signed halfword saturation of `4*(a+c-b) - 2*b - d`. The stock code computes the sides first. Each corner then uses four diagonal interior cells. [E2498](2498-avcam-optical-grid-border-extrapolation.md) verifies all eight call sites. All three active profiles finish with 55 nonzero halfwords per plane. The verifier compares the complete 36-byte descriptor and four-byte metadata output in addition to the plane bytes. [E2484](2484-avcam-distortion-grid-child-numerical-contract.md) supplies the child-local cell contract, and [E2485](2485-avcam-lens-distortion-parent-fallback-return.md) covers the disabled parent route.

All positive calibration values and active optical flags are staged. This proves an uninterrupted active return for the selected ordinary mode. The unoverridden feature selector, mode-4/5 enable input, alternate seed generation and physical calibration provenance remain outside this proof. The 1,120-byte parent retains DECOMPILED and the child receives no additional credit.

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extractions. Each image contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image base is `0x635c6000`. Set `PACKET` to a temporary directory. Save the Python fence as `lens_active.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Use the published `lens_grid.py` from [E2481](2481-avcam-optical-mode-selection-and-grid-publication.md).

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/lens_active.py" "$IMAGE_A" "$INDEX" > "$PACKET/active-a.json"
python -B "$PACKET/lens_active.py" "$IMAGE_B" "$INDEX" > "$PACKET/active-b.json"
cmp "$PACKET/active-a.json" "$PACKET/active-b.json"
```

Both receipts have SHA-256 `00d31326ef19e357ffb403176722571894ba29a65536661a466e85ddf44254e1`.

## lens_active.py

```python
"""Bounded stock entry replay with a fail-closed call and memory audit."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys
from itertools import product

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index
from lens_grid import BASE, CODE, REG, model, signed, trunc, P as ORACLE_P, Q as ORACLE_Q

ENTRY, SP, STOP = 0x63885560, 0x25003000, 0x25000000
PRIVATE = 0x25000000
ARG, REC, THIRD, OUT, META, P, Q = (
    PRIVATE + n for n in (0x4000, 0x4800, 0x5000, 0x5800, 0x6000, 0x6800, 0x7000)
)
RANGES = CODE + [(ENTRY, 0x638859b4), (0x63d1b3a4, 0x63d1b3ec),
                 (0x63d1ad94, 0x63d1ae20), (0x638873f4, 0x63887cbe)]
RANGES += [(0x63897a74,0x63897a82), (0x63890cd0,0x63890cde),
           (0x6388c284,0x6388c292), (0x63887ebc,0x63887ef2), (0x63890820,0x6389082a)]
RANGES += [(0x638907a8,0x638907bc), (0x63890790,0x638907a4), (0x63887cbe,0x63887cc4)]
RANGES += [(0x63892990,0x63892998), (0x6389299c,0x638929a4)]
RANGES += [(0x638907d8,0x638907ec), (0x638907f0,0x63890804), (0x63890880,0x63890888)]
RANGES += [(0x63d1ae20,0x63d1ae3c), (0x63ab877c,0x63ab888c), (0x63dba0c0,0x63dba0c8),
           (0x63d1aa1c,0x63d1ab2c), (0x63d1ac52,0x63d1ad94), (0x63885518,0x63885556)]
RANGES += [(0x63887248,0x638873f4), (0x63d1a9fe,0x63d1aa1c), (0x63884f58,0x63884f78)]
RANGES += [(0x63881f1c,0x63882132), (0x63890ae8,0x63890af6)]
RANGES += [(0x63887d30,0x63887d48), (0x63d1b0d6,0x63d1b13c)]
MODE = 0
RUNTIME = {
    0x64315b98: pack('<I', MODE),
    0x64316170: pack('<HHH', 17, 0x1234, 0xabcd),
    0x64314ff0: pack("<ii", 400*256, 300*256),
    0x64316794: pack('<HHHH', 640, 480, 4096, 200),
}


INCOMING_BL = 0x6388e24a

def run(image, geometry, from_caller, override, primary, centers, coefficients):
    sx, sy, packed, offset = geometry
    start = INCOMING_BL if from_caller else ENTRY
    end = INCOMING_BL+4 if from_caller else STOP
    ranges = RANGES + [(INCOMING_BL, INCOMING_BL+4)]
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(image)+4095)&~4095, u.UC_PROT_READ)
    vm.mem_write(BASE, image)
    for lo, hi in ranges:
        first = lo & ~4095
        vm.mem_protect(first, ((hi+4095)&~4095)-first, u.UC_PROT_READ | u.UC_PROT_EXEC)
    runtime = RUNTIME | {0x6431676c: pack("<I", (override << 24) | 4)}
    cy, cx = centers
    runtime[0x64314ff0] = pack("<ii", cy*256, cx*256)
    if primary:
        runtime[0x64316974] = runtime[0x6431676c]
        runtime[0x6431676c] = pack("<I", ((2 if override == 1 else 1) << 24) | 4)
    for addr, data in runtime.items():
        assert bytes(vm.mem_read(addr, len(data))) == bytes(len(data))
        vm.mem_write(addr, data)
    vm.mem_protect(0x64314000, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_protect(0x6448d000, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_protect(0x64316000, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(PRIVATE, 0x8000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(ARG, pack("<IIII", ARG+0x100, ARG+0x140, ARG+0x200, ARG+0x400))
    vm.mem_write(ARG+0x100, pack("<HHhh", 64, 56, -68, 34))
    vm.mem_write(ARG+0x140, pack("<HHhh", *geometry))
    for table in (ARG+0x200, ARG+0x400):
        vm.mem_write(table, bytes((0, 0, 2, 0)) + pack("<I", ARG+0x600))
        vm.mem_write(table+8, bytes((2, 2)))
    vm.mem_write(ARG+0x600, bytes((2, 8)))
    vm.mem_write(ARG+0x44c, pack("<I", ARG+0x640))
    vm.mem_write(ARG+0x640, pack("<4i", *coefficients))
    vm.mem_write(OUT, pack('<II', P, Q))
    vm.mem_write(P, b"\x35"*242)
    vm.mem_write(Q, b"\x97"*242)
    vm.mem_write(OUT+8, b"\xa5"*28)
    vm.mem_write(META, b"\x5a"*4)
    vm.mem_write(SP, pack('<II', OUT, META))
    vm.mem_write(REC+0x14, pack('<H', 640))
    vm.mem_write(REC+0x28, pack('<H', 480))
    for reg, value in zip(REG, (ARG, REC, THIRD, 0) + tuple(range(4, 13))):
        vm.reg_write(reg, value)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
    pcs, reads, writes, child_entry = [], set(), [], []
    gate = []
    stages = {}
    child_stores = []
    enable_stores = []
    divisions = set()
    boundary = None

    def stop(reason, address, width):
        nonlocal boundary
        boundary = dict(reason=reason, address=hex(address), width=width,
                        pc=hex(vm.reg_read(a.UC_ARM_REG_PC)),
                        args=[hex(vm.reg_read(reg)) for reg in REG[:4]])
        vm.emu_stop()

    def step(_, pc, width, __):
        if not any(lo <= pc and pc+width <= hi for lo, hi in ranges):
            stop('unreviewed code', pc, width)
            return
        if pc == 0x63d1b0d6:
            ptr, count, focal = [vm.reg_read(reg) for reg in REG[:3]]
            if ptr != ARG+0x600 or count != 2 or focal != 640:
                stop('unverified interpolation record', ptr, count)
                return
        pcs.append(pc)
        if 0x63887710 <= pc <= 0x63887874 or pc in (0x63892994, 0x63887ec6, 0x63887ece, 0x63887e82, 0x63887e8a):
            gate.append([hex(pc), *[hex(vm.reg_read(reg)) for reg in REG]])

        if pc in (0x638855ce, 0x638851b0, 0x63885700, 0x63885710, 0x6388571c, 0x63885726, 0x6388572e):
            stages[hex(pc)] = [bytes(vm.mem_read(dst,242)).hex() for dst in (P,Q)]
        if pc == 0x63885346:
            stages["math"] = [vm.reg_read(REG[i]) for i in (4,6,7,8)] + list(unpack("<ii",vm.mem_read(vm.reg_read(a.UC_ARM_REG_SP)+0x88,8)))
        if pc == 0x638851b0:
            record, xs, ys, dest = (vm.reg_read(reg) for reg in REG[:4])
            child_entry.append(dict(
                enable=bytes(vm.mem_read(record+3, 1))[0],
                xs=list(unpack('<9i', vm.mem_read(xs, 36))),
                ys=list(unpack('<9i', vm.mem_read(ys, 36))),
                destinations=[dest, unpack('<I', vm.mem_read(SP-0xf0, 4))[0]],
            ))
        if pc in (0x635d9b28, 0x635d9da0):
            divisor = signed(vm.reg_read(REG[1]))
            divisions.add((pc, divisor))
            if divisor <= 0:
                stop('division precondition', pc, width)

    def access(_, kind, addr, width, value, __):
        if kind == u.UC_MEM_WRITE:
            pc = vm.reg_read(a.UC_ARM_REG_PC)
            if addr == SP-0xbd:
                enable_stores.append((pc, width, value))
            if 0x638851b0 <= pc < 0x6388550e and any(dst <= addr < dst+242 for dst in (P,Q)):
                assert width == 2
                child_stores.append((addr, value & 65535))

            if (vm.reg_read(a.UC_ARM_REG_PC),addr,width,value) in {
                (0x638874d4,0x64314533,1,0), (0x638875fe,0x6448d64d,1,0),
                (0x638878c2,0x64314539,1,1), (0x63887932,0x6431453d,1,0),
                (0x63887ae2,0x64314538,1,7),
                (0x63890aec,0x64316058,2,0), (0x63890af0,0x6431605a,2,0),
            }:
                writes.append((addr,width,value))
                return
            if PRIVATE <= addr and addr+width <= PRIVATE+0x8000:
                writes.append((addr,width,value))
                return
        elif (PRIVATE <= addr and addr+width <= PRIVATE+0x8000 or
              BASE <= addr and addr+width <= BASE+len(image)):
            if addr >= BASE:
                reads.add((addr,width))
            return
        stop(f'out-of-scope access kind={kind} value={value}', addr, width)

    def invalid(_, kind, addr, width, value, __):
        stop('unavailable fetch or access', addr, width)
        return False

    vm.hook_add(u.UC_HOOK_CODE, step)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, invalid)
    try:
        vm.emu_start(start | 1, end, count=90000)
    except u.UcError:
        if boundary is None:
            raise
    if boundary is None and vm.reg_read(a.UC_ARM_REG_PC) != end:
        stop("instruction limit", vm.reg_read(a.UC_ARM_REG_PC), 0)
    if boundary is not None:
        return dict(boundary=boundary, gate=gate, tail=[hex(pc) for pc in pcs[-24:]], lr=hex(vm.reg_read(a.UC_ARM_REG_LR)), child_entry=child_entry, record=bytes(vm.mem_read(SP-0xc0, 80)).hex())
    assert vm.reg_read(a.UC_ARM_REG_PC) == end
    assert pcs[0] == start and pcs.count(ENTRY) == 1
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert [vm.reg_read(reg) for reg in REG[4:12]] == list(range(4,12))
    assert vm.reg_read(REG[0]) == 0
    enabled = int(override == 1)
    xs = [i*(sx//8) for i in range(-4,5)]
    ys = [i*(sy//8) for i in range(-4,5)]
    assert child_entry == [dict(enable=enabled, xs=xs, ys=ys, destinations=[P,Q])]
    assert pcs.count(0x638873f4) == pcs.count(0x638877d6) == 1
    assert 0x63887874 not in pcs
    assert enable_stores == [(0x63d1b3b0,1,0), (0x638877d6,1,enabled)]
    assert (0x638851ca in pcs) == bool(enabled)
    assert stages["0x638851b0"] == [bytes(242).hex()]*2
    expected_planes = {P: bytearray(242), Q: bytearray(242)}
    expected_stores = []
    if enabled:
        # Focal 640/128 = 5, midway between knots 2 and 8.
        fraction = (640-2*128)*65536//((8-2)*128)
        ax, ay, bx, by = coefficients
        kx = ax + trunc((bx-ax)*fraction,65536)
        ky = ay + trunc((by-ay)*fraction,65536)
        # Ordinary child uses the fixed-point center words at +0x48/+0x4c.

        assert stages["math"] == [kx,ky,0,0,cy,cx]
        for addr, value in model(xs,ys,cx,cy,kx,ky,0,0,[(0,0)]*81):
            dest = P if addr < ORACLE_Q else Q
            cell = addr - (ORACLE_P if dest == P else ORACLE_Q)
            expected_planes[dest][cell:cell+2] = pack("<H",value)
            expected_stores.append((dest+cell,value))
        assert all(any(plane) for plane in expected_planes.values())
    assert child_stores == expected_stores, (len(child_stores), len(expected_stores), [(a,b) for a,b in zip(child_stores,expected_stores) if a != b][:5])
    expected = [plane.hex() for plane in expected_planes.values()]
    for pc in (0x63885700,0x63885710,0x6388571c):
        assert stages[hex(pc)] == expected, hex(pc)
    def extend_border(plane):
        cells = list(unpack("<121h", plane))
        def extrapolate(row, col, dr, dc):
            a,b,c,d = [cells[(row+dr*i)*11+col+dc*i] for i in range(1,5)]
            cells[row*11+col] = min(32767,max(-32768,4*(a+c-b)-2*b-d))
        for i in range(1,10):
            extrapolate(0,i,1,0)
            extrapolate(10,i,-1,0)
            extrapolate(i,0,0,1)
            extrapolate(i,10,0,-1)
        for row, dr in ((0,1),(10,-1)):
            for col, dc in ((0,1),(10,-1)):
                extrapolate(row,col,dr,dc)
        return pack("<121h",*cells).hex()
    expected = [extend_border(plane) for plane in expected_planes.values()]
    for pc in (0x63885726,0x6388572e):
        assert stages[hex(pc)] == expected, hex(pc)
    assert [bytes(vm.mem_read(dst,242)).hex() for dst in (P,Q)] == expected
    assert bytes(vm.mem_read(OUT,36)) == pack("<IIhBBIIHHIIHH",
        P,Q,packed,0,0,0,0,offset,0,1,2,sx,sy)
    assert bytes(vm.mem_read(META,4)) == bytes(4)
    return dict(override=override, primary=primary, centers=centers, coefficients=coefficients, enable_stores=enable_stores, child_stores=child_stores, expected_planes=expected, divisions=sorted(divisions), stages=stages, record=bytes(vm.mem_read(SP-0xc0, 80)).hex(), gate=gate, child_entry=child_entry, output_record=bytes(vm.mem_read(OUT,36)).hex(),
                metadata=bytes(vm.mem_read(META,4)).hex(), geometry=geometry, start=hex(start), returned_to=hex(end),
                instructions=len(pcs), tail=[hex(pc) for pc in pcs[-12:]],
                parent_pcs=sorted({hex(pc) for pc in pcs if ENTRY <= pc < 0x638859b4}),
                stock_reads=sorted((hex(addr),size) for addr,size in reads),
                writes=writes, planes=[bytes(vm.mem_read(dst,242)).hex() for dst in (P,Q)])


def verify(image_path, index_path):
    if not __debug__ or u.__version__ != '2.1.4':
        raise RuntimeError("Run with Python assertions enabled and Unicorn 2.1.4")
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    identity = verify_index(index_path)
    with sqlite3.connect(Path(index_path).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select size,region,origins from function where va=?', (ENTRY,)).fetchall() == [(1120, 'code', 'prologue')]
        assert db.execute('select site_va,caller_va,kind from call_edge where callee_va=?', (ENTRY,)).fetchall() == [(0x6388e24a, 0x6388e1b4, 'bl')]

        producer = 0x638873f4
        assert db.execute('select size,region,origins from function where va=?', (producer,)).fetchall() == [(2692,'code','prologue')]
        assert db.execute('select site_va,caller_va,kind from call_edge where callee_va=? order by site_va', (producer,)).fetchall() == [(0x638855ca,ENTRY,'bl'), (0x63885bb0,0x63885b80,'bl')]

    profiles = [
        ((96, 72, -120, 180), (400, 300), (0x400000, 0x500000, 0x800000, 0x900000)),
        ((95, 73, 321, 46), (320, 420), (0x600000, 0x700000, 0x400000, 0x500000)),
        ((160, 112, -15, 17), (410, 275), (0x500000, 0x400000, 0x900000, 0x600000)),
    ]
    cases = [run(image, geometry, bl, override, primary, centers, coefficients)
             for geometry, centers, coefficients in profiles
             for bl, override, primary in product((False, True), (0, 1, 2), (False, True))]
    assert all("boundary" not in case for case in cases), cases
    fields = {0x6431676c:4, 0x64316974:4, 0x6431698c:4,
              0x64314ff0:8, 0x64316170:6, 0x64316794:8, 0x64315b98:4}
    stock_fields = {hex(addr): image[addr-BASE:addr-BASE+width].hex()
                    for addr,width in fields.items()}
    assert all(not any(bytes.fromhex(value)) for value in stock_fields.values())
    return dict(image_sha256=IMAGE_SHA256, index_sha256=identity,
                unicorn=u.__version__, stock_fields=stock_fields, cases=cases)


if __name__ == '__main__':
    print(json.dumps(verify(*sys.argv[1:]), sort_keys=True, indent=2))
```
