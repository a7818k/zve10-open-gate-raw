# E2493 — Lens-grid selection with the coefficient override cleared

With the override nibble held at zero, the ordinary and mode-4/5 lens paths use different inputs to enable the same grid child. Both stock extracts reproduced 14 cases starting at the parent entry or its original caller BL. The ordinary cases end after the parent returns. The mode-4/5 cases end after the child returns to `0x63885700`.

| Mode | Feature bit 0 | Request | Separate global byte | Child result | Endpoint |
| --- | ---: | ---: | ---: | --- | --- |
| 0 | 0 | 2 | 0 | Disabled, zero cell stores | Parent return |
| 0 | 1 | 0 | 0 | Disabled, zero cell stores | Parent return |
| 0 | 1 | 2 | 0 | Enabled, 162 cell stores | Parent return |
| 4 or 5 | 1 | 2 | 0 | Disabled, zero cell stores | Child return |
| 4 or 5 | 1 | 2 | 1 | Enabled, 162 cell stores | Child return |

In mode zero the stock code reads the feature byte at offset 3 in the optical source object. Its packaged pointer slot resolves to `0x6441b1b8`. Setting bit zero admits the selector dispatch. In the measured selector-zero path the request word value 2 enables the child and value 0 disables it. The enabled route produces coefficients 6,291,456 and 7,340,032. With staged centers X=300 and Y=400, the independent model predicts the ordered child stores, border extension and 55 nonzero values in each final plane. The six ordinary cases verify return value zero, stack and callee-saved registers, descriptor and metadata.

Modes 4 and 5 take a different feature test and read a separate global byte. For the staged direct focal value of 20 and positive divisor of 17, the enabled branch computes quotient 7,352 and coefficient 5,207,494 on both axes. Both centers resolve to zero in this fixture. The full model predicts 81 zero halfword stores per plane on enable, while the disabled child writes no cells. The instrumentation distinguishes these cases even though their final plane values agree.

The packaged feature byte and separate mode gate are zero. The test supplies their active values, the request and a positive calibration divisor. [E2482](2482-avcam-optical-calibration-writer-field-readback.md) identifies the in-memory mode and divisor sources. [E2490](2490-avcam-active-distortion-parent-return.md) covers the ordinary override case. Post-child processing in modes 4 and 5 and calibration from an identified lens remain open. No additional child or parent credit is booked.

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extractions. Each image contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image base is `0x635c6000`. Set `PACKET` to a temporary directory. Save the Python fence as `lens_feature.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Use the published `lens_grid.py` from [E2481](2481-avcam-optical-mode-selection-and-grid-publication.md).

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/lens_feature.py" "$IMAGE_A" "$INDEX" > "$PACKET/feature-a.json"
python -B "$PACKET/lens_feature.py" "$IMAGE_B" "$INDEX" > "$PACKET/feature-b.json"
cmp "$PACKET/feature-a.json" "$PACKET/feature-b.json"
```

Both receipts have SHA-256 `219350fadf5ef87fc0e906adcf13f92c69f5a7774efc1968b2b9fd3d0a781cdb`.

## lens_feature.py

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
RANGES += [(0x63d1d628,0x63d1d62c), (0x63892948,0x6389295c)]
MODE = 0
RUNTIME = {
    0x64315b98: pack('<I', MODE),
    0x64316170: pack('<HHH', 17, 0x1234, 0xabcd),
    0x64314ff0: pack("<ii", 400*256, 300*256),
    0x64316794: pack('<HHHH', 640, 480, 4096, 200),
}


INCOMING_BL = 0x6388e24a

def run(image, geometry, from_caller, feature, request, mode, global_gate):
    sx, sy, packed, offset = geometry
    start = INCOMING_BL if from_caller else ENTRY
    end = INCOMING_BL+4 if from_caller else STOP
    if mode in (4, 5):
        end = 0x63885700
    ranges = RANGES + [(INCOMING_BL, INCOMING_BL+4)]
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(image)+4095)&~4095, u.UC_PROT_READ)
    vm.mem_write(BASE, image)
    for lo, hi in ranges:
        first = lo & ~4095
        vm.mem_protect(first, ((hi+4095)&~4095)-first, u.UC_PROT_READ | u.UC_PROT_EXEC)
    runtime = RUNTIME | {
        0x6431676c: pack("<I", 4),
        0x64315b98: pack("<I", mode),
        0x6441b1bb: bytes([feature]),
        0x6448d755: bytes([global_gate]),
        0x64316794: pack("<HHHH", 640, 480, 4096, 20 if mode else 200),
    }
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
    vm.mem_write(ARG+0x640, pack("<4i", 0x400000, 0x500000, 0x800000, 0x900000))
    vm.mem_write(OUT, pack('<II', P, Q))
    vm.mem_write(P, b"\x35"*242)
    vm.mem_write(Q, b"\x97"*242)
    vm.mem_write(OUT+8, b"\xa5"*28)
    vm.mem_write(META, b"\x5a"*4)
    vm.mem_write(SP, pack('<II', OUT, META))
    vm.mem_write(REC+8, pack("<I", request))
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
                (0x638874d4,0x64314533,1,request), (0x638875fe,0x6448d64d,1,0),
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
    if mode == 0:
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(reg) for reg in REG[4:12]] == list(range(4,12))
        assert vm.reg_read(REG[0]) == 0
    enabled = int(feature & 1 and request == 2 and (mode == 0 or global_gate))
    xs = [i*(sx//8) for i in range(-4,5)]
    ys = [i*(sy//8) for i in range(-4,5)]
    assert child_entry == [dict(enable=enabled, xs=xs, ys=ys, destinations=[P,Q])], (mode, global_gate, gate[-20:])
    store_pc = 0x638877d6 if mode == 0 else 0x63887874
    assert pcs.count(0x638873f4) == pcs.count(store_pc) == 1
    assert enable_stores == [(0x63d1b3b0,1,0), (store_pc,1,enabled)]
    if mode == 0:
        assert (0x6441b1bb, 1) in reads
        assert (0x638877a8 in pcs) == bool(feature & 1)
        assert (0x63887c70 in pcs) == bool(enabled)
    else:
        assert (0x6448d755, 1) in reads
        assert pcs.count(0x63887810) == pcs.count(0x63887868) == 1
    assert (0x638851ca in pcs) == bool(enabled)
    assert stages["0x638851b0"] == [bytes(242).hex()]*2
    expected_planes = {P: bytearray(242), Q: bytearray(242)}
    expected_stores = []
    if enabled:
        # Focal 640/128 = 5, midway between knots 2 and 8.
        fraction = (640-2*128)*65536//((8-2)*128)
        kx = 0x400000 + trunc((0x800000-0x400000)*fraction,65536)
        ky = 0x500000 + trunc((0x900000-0x500000)*fraction,65536)
        # Ordinary child uses the fixed-point center words at +0x48/+0x4c.
        cx, cy = 300, 400
        if mode in (4, 5):
            divisor = 17
            quotient = 20 * 6250 // divisor
            assert quotient > 0
            kx = ky = min(0x7fffffff, (1 << 48) // quotient**2)
            cx = cy = 0
        assert stages["math"] == [kx,ky,0,0,cy,cx], (mode,stages["math"],bytes(vm.mem_read(SP-0xc0, 80)).hex())
        for addr, value in model(xs,ys,cx,cy,kx,ky,0,0,[(0,0)]*81):
            dest = P if addr < ORACLE_Q else Q
            cell = addr - (ORACLE_P if dest == P else ORACLE_Q)
            expected_planes[dest][cell:cell+2] = pack("<H",value)
            expected_stores.append((dest+cell,value))
        if mode == 0:
            assert all(any(plane) for plane in expected_planes.values())
    assert child_stores == expected_stores, (len(child_stores), len(expected_stores), [(a,b) for a,b in zip(child_stores,expected_stores) if a != b][:5])
    expected = [plane.hex() for plane in expected_planes.values()]
    for pc in ((0x63885700,0x63885710,0x6388571c) if mode == 0 else ()):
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
    if mode == 0:
        expected = [extend_border(plane) for plane in expected_planes.values()]
        for pc in (0x63885726,0x6388572e):
            assert stages[hex(pc)] == expected, hex(pc)
        assert bytes(vm.mem_read(OUT,36)) == pack("<IIhBBIIHHIIHH",
            P,Q,packed,0,0,0,0,offset,0,1,2,sx,sy)
        assert bytes(vm.mem_read(META,4)) == bytes(4)
    assert [bytes(vm.mem_read(dst,242)).hex() for dst in (P,Q)] == expected
    return dict(staged_fields={hex(addr): data.hex() for addr, data in runtime.items()},
                parent_return_verified=mode == 0, feature=feature, request=request, mode=mode, global_gate=global_gate, enable_stores=enable_stores, child_stores=child_stores, expected_planes=expected, divisions=sorted(divisions), stages=stages, record=bytes(vm.mem_read(SP-0xc0, 80)).hex(), gate=gate, child_entry=child_entry, output_record=bytes(vm.mem_read(OUT,36)).hex(),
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

    cases = [run(image, (96,72,-120,180), bl, feature, request, mode, global_gate)
             for bl, (feature, request, mode, global_gate) in product((False, True), [(0,2,0,0),(1,0,0,0),(1,2,0,0),(1,2,4,0),(1,2,4,1),(1,2,5,0),(1,2,5,1)])]
    assert all("boundary" not in case for case in cases), [c for c in cases if "boundary" in c][:1]
    fields = {0x6431676c:4, 0x64316974:4, 0x6431698c:4,
              0x6441b1bb:1, 0x6448d755:1, 0x64314ff0:8, 0x64316170:6, 0x64316794:8, 0x64315b98:4}
    stock_fields = {hex(addr): image[addr-BASE:addr-BASE+width].hex()
                    for addr,width in fields.items()}
    assert all(not any(bytes.fromhex(value)) for value in stock_fields.values())
    return dict(image_sha256=IMAGE_SHA256, index_sha256=identity,
                unicorn=u.__version__, stock_fields=stock_fields, cases=cases)


if __name__ == '__main__':
    print(json.dumps(verify(*sys.argv[1:]), sort_keys=True, indent=2))
```
