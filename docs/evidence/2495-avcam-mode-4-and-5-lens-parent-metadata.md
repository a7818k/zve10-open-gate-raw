# E2495 — Mode-4/5 lens parent return and optical metadata

Two separate stock ILCE-6400 v2.00 extracts reproduce 64 cases each. Each matrix covers both modes (4/5), separate enable byte 0/1, two geometries, four signed-byte source pairs, and both start sites: parent entry `0x63885560` and original caller BL `0x6388e24a`. The latter returns to `0x6388e24e`; the direct entry returns to the private sentinel `0x25000000`. Every audited return matches a fresh hook-free run in endpoint, R0, SP, R4–R11, descriptor, private metadata pair, published global pair, both complete planes, and surrounding guards.

| Geometry | Width | Height | Packed signed halfword | Signed geometry offset |
| --- | ---: | ---: | ---: | ---: |
| A | 96 | 72 | -120 | 180 |
| B | 160 | 112 | 321 | -17 |

On both modes, the selector at `0x63885928`–`0x63885932` reaches the BL `0x6388594c → 0x6388213c` after grid postprocessing and descriptor publication. The request-2 fixture produces a zero return from gate call `0x63882156 → 0x63d1b3ec`, then `0x6388215c` reads unsigned byte `record+0x3a` (zero). The flag selected at `0x63882300` routes both calls (`0x6388230e`, `0x63882314`) to `0x63887d30`. Its signed byte load at `0x63887d38` reads `0x6431697c`; when that byte is zero, the signed load at `0x63887d42` reads `0x64316774`. The audit checks both read sequences and both selector returns. The helper adds the record byte to each selected value, clears negative sums at `0x63882318`/`0x6388231e`, then narrows to 16 bits.

| Signed primary | Signed fallback | Reads per call | X and Y output |
| ---: | ---: | --- | ---: |
| 0 | 0 | Primary, fallback | 0 |
| -17 | 29 | Primary | 0 |
| 0 | 29 | Primary, fallback | 29 |
| 127 | -31 | Primary | 127 |

The ordered halfword stores are Y at private metadata `+2` (`0x63882326`), then X at `+0` (`0x63882328`). The fixtures share the same source values for both outputs. At `0x63885958`, the parent takes its null optional-record branch and calls `0x63890ae8`. Its halfword stores write zero at `0x64316058` and `0x6431605a`, including cases where both private outputs are positive.

The parent produces a complete 36-byte descriptor at `0x63885872`–`0x638858bc`. It retains the plane pointers; `+8` holds the packed signed halfword, `+0x14` retains the raw 16 bits of the signed offset, `+0x0a/+0x0b/+0x0c/+0x10/+0x16` are zero, `+0x18/+0x1c` contain words 1/2, and `+0x20/+0x22` contain the unsigned width/height halfwords.

The validator checks both 242-byte planes from their distinct initial sentinels through clearing, grid-child entry and return, postprocessing, independently modelled signed-saturating border extension, and parent return. With the mode byte enabled, the original quotient at `0x638852b4` is 7,352 for focal 20 and positive divisor 17. Both coefficients are 5,207,494 and the staged centers both zero. The imported E2481 model predicts 162 ordered zero halfword stores, 81 per plane. With the mode byte disabled the child emits zero cell stores. Final planes contain 121 zero halfwords each. Eight-byte guards flank each plane, descriptor, and metadata area. The audited run rejects any write that intersects those guards.

The source bytes, geometry and calibration records are private fixtures. Identified lens provenance, nonzero mode-4/5 centers, alternate coefficient and cache publication paths, optional copying, and other metadata-helper branches remain open.

## Fixed-row dispositions

Zero incremental dashboard credit. The E2450 index gives exact code/prologue rows for the 1,120-byte parent and 620-byte helper. Both occur as E7020 DECOMPILED in shard 9R at topic `f02101221d636146ec168cd0bd8f99c79bcd43c6` and upstream `2ed054042736695f1dce2ded0bd6491611523475`. The helper has one indexed incoming edge from `0x6388594c`; its ledger body hash is `521163b51a1e5ce408af1aa00033d4143a8914e5fbc2541f9e5d2b4a021305d0`. Its 620-byte stock span hashes to `bcc0eee602ac15461df7c761a1b21dc20df8f408e7c30774d76dacc13b135c14`. The signed-byte selector `0x63887d30` and separate publisher `0x63890ae8` have indexed incoming BLs and no exact function rows. The alternate helper `0x63881f1c` remains E7027 DECOMPILED and is excluded from all measured runs. No exact fixed row qualifies for an upgrade in this packet.

## Reproduction

Save the Python fence from [E2481](2481-avcam-optical-mode-selection-and-grid-publication.md) as `lens_grid.py` and the second Python fence from [E2450](2450-avcam-makernote-parent-field-windows.md) as `index_identity.py`. Place both alongside `optical_metadata.py` in `PACKET`. The replay includes the adapted [E2493](2493-avcam-lens-feature-gates-without-override.md) harness directly, with its published source digest in the receipt for provenance. It retains the 90,000-instruction bound, code and memory checks, and positive division checks. Unexpected boundaries include the PC, address, width, and argument registers.

Use Python with assertions and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separately extracted 16,674,456-byte stock ILCE-6400 v2.00 images. Their SHA-256 is `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` and load base is `0x635c6000`. Set `INDEX` to the corrected E2450 SQLite index with logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Build it when needed using `python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"` and set `INDEX="$PACKET/index/avcam_map.sqlite"`.

```sh
test "$(realpath "$IMAGE_A")" != "$(realpath "$IMAGE_B")"
python -B "$PACKET/optical_metadata.py" "$IMAGE_A" "$INDEX" > "$PACKET/a.json"
python -B "$PACKET/optical_metadata.py" "$IMAGE_B" "$INDEX" > "$PACKET/b.json"
cmp "$PACKET/a.json" "$PACKET/b.json"
```

The two expanded receipts are byte-identical and each hashes to SHA-256 `646689057f81b83cdf89439929ab0ce242d2c2f27ad097f48b18ca9b7d1a696a`. All case fields from the original E2495 receipts (SHA-256 `d08283e01bb84296a272eb1fdbe3c8a4549bd786babc3403bece050e3d4af8ad`) agree with the expanded replay. The receipts contain fixture values and trace metadata. The stock images stay local.

## optical_metadata.py

```python
"""E2495 positive optical metadata replay, adapted from the published E2493 harness."""

from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index
from lens_grid import BASE, CODE, REG, model, signed, trunc, P as ORACLE_P, Q as ORACLE_Q

PACKET = Path(__file__).resolve().parent
DEPENDENCIES = {
    "lens_feature.py": "db2f8d9f0a20f5eb7fcf2ce631d6eed2a18b38a9f6f1b033d7058432390748a2",
    "lens_grid.py": "f2b01807fe12ca3ede069342bf17ff55683800aa239d7e52637cef0e60100b83",
    "index_identity.py": "5572709f7a6c673db60787681579adf58ace6425d321e7fd1cf4a7269464a505",
}
PRIMARY = 0x6431697C
FALLBACK = 0x64316774
HELPER = 0x6388213C
PUBLISHED = 0x64316058
GUARD = b"\xe7" * 8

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
RANGES += [(0x63890ae8, 0x63890af6)]
RANGES += [(0x63887d30,0x63887d48), (0x63d1b0d6,0x63d1b13c)]
RANGES += [(0x63d1d628,0x63d1d62c), (0x63892948,0x6389295c)]
RANGES += [(0x6388213c, 0x6388238c), (0x63d1b3ec, 0x63d1b512),
           (0x638928f8, 0x63892910)]
MODE = 0
RUNTIME = {
    0x64315b98: pack('<I', MODE),
    0x64316170: pack('<HHH', 17, 0x1234, 0xabcd),
    0x64314ff0: pack("<ii", 400*256, 300*256),
    0x64316794: pack('<HHHH', 640, 480, 4096, 200),
}


INCOMING_BL = 0x6388e24a

def run(image, geometry, from_caller, feature, request, mode, global_gate,
        primary, fallback, control=False):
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
    runtime = RUNTIME | {
        0x6431676c: pack("<I", 4),
        0x64315b98: pack("<I", mode),
        PRIMARY: pack("<b", primary),
        FALLBACK: pack("<b", fallback),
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
    for dst, length in ((P, 242), (Q, 242), (META, 4), (OUT, 36)):
        vm.mem_write(dst - len(GUARD), GUARD)
        vm.mem_write(dst + length, GUARD)
    vm.mem_write(META, b"\x5a"*4)
    vm.mem_write(SP, pack('<II', OUT, META))
    vm.mem_write(REC+8, pack("<I", request))
    vm.mem_write(REC+0x14, pack('<H', 640))
    vm.mem_write(REC+0x28, pack('<H', 480))
    for reg, value in zip(REG, (ARG, REC, THIRD, 0) + tuple(range(4, 13))):
        vm.reg_write(reg, value)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
    def outputs():
        return dict(
            pc=vm.reg_read(a.UC_ARM_REG_PC), sp=vm.reg_read(a.UC_ARM_REG_SP),
            registers=[vm.reg_read(REG[i]) for i in (0, *range(4, 12))],
            descriptor=bytes(vm.mem_read(OUT, 36)).hex(),
            metadata=bytes(vm.mem_read(META, 4)).hex(),
            published=bytes(vm.mem_read(PUBLISHED, 4)).hex(),
            planes=[bytes(vm.mem_read(dst, 242)).hex() for dst in (P, Q)],
            guards=[bytes(vm.mem_read(address, len(GUARD))).hex()
                    for dst, size in ((P, 242), (Q, 242), (META, 4), (OUT, 36))
                    for address in (dst - len(GUARD), dst + size)],
        )

    if control:
        vm.emu_start(start | 1, end, count=90000)
        return outputs()

    quotient_samples = []
    selected = []
    record_reads = []
    source_reads = []
    metadata_stores = []
    publication = []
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
        if pc == 0x638852b4:
            quotient_samples.append(vm.reg_read(REG[0]))
        if pc == HELPER:
            selected.append(vm.reg_read(REG[0]))
        if pc in (0x6388215a, 0x63882300, 0x63887d46):
            selected.append(signed(vm.reg_read(REG[3 if pc == 0x63882300 else 0])))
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
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        if kind == u.UC_MEM_READ and pc == 0x6388215c:
            record_reads.append((addr, width, bytes(vm.mem_read(addr, width)).hex()))
        if kind == u.UC_MEM_READ and pc in (0x63887d38, 0x63887d42):
            source_reads.append((pc, addr, width, bytes(vm.mem_read(addr, width)).hex()))
        if kind == u.UC_MEM_WRITE:
            for dst, size in ((P, 242), (Q, 242), (META, 4), (OUT, 36)):
                if addr < dst + size + len(GUARD) and addr + width > dst - len(GUARD):
                    if not dst <= addr < addr + width <= dst + size:
                        stop("output guard write", addr, width)
                        return
            if addr < META + 4 and addr + width > META:
                metadata_stores.append((pc, addr, width, value))
            if addr < PUBLISHED + 4 and addr + width > PUBLISHED:
                publication.append((pc, addr, width, value))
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
    if mode in (4, 5):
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
    if mode in (4, 5):
        expected = [extend_border(plane) for plane in expected_planes.values()]
        for pc in (0x63885726,0x6388572e):
            assert stages[hex(pc)] == expected, hex(pc)
        assert bytes(vm.mem_read(OUT,36)) == pack("<IIhBBIIHHIIHH",
            P,Q,packed,0,0,0,0,offset & 65535,0,1,2,sx,sy)
        assert quotient_samples == ([7352] if enabled else []), (quotient_samples, enabled)
        level = max(0, primary or fallback)
        expected_reads = [(0x63887d38, PRIMARY, 1, pack("<b", primary).hex())]
        if primary == 0:
            expected_reads.append((0x63887d42, FALLBACK, 1, pack("<b", fallback).hex()))
        assert source_reads == expected_reads * 2
        assert len(selected) == 5, selected
        assert selected[1:] == [0, 0, primary or fallback, primary or fallback], selected
        assert record_reads == [(selected[0] + 0x3a, 1, "00")]
        route = (0x63885928, 0x6388594c, HELPER, 0x63882156, 0x6388215c,
                 0x6388230e, 0x63882314, 0x63882326, 0x63882328,
                 0x63885958, 0x63890ae8)
        route_trace = [pc for pc in pcs if pc in route]
        assert route_trace == list(route)
        assert not {0x6388593a, 0x63882162, 0x63882302, 0x63885978}.intersection(pcs)
        assert metadata_stores == [
            (0x63882326, META + 2, 2, level), (0x63882328, META, 2, level)]
        assert publication == [
            (0x63890aec, PUBLISHED, 2, 0), (0x63890af0, PUBLISHED + 2, 2, 0)]
        result = outputs()
        assert result["metadata"] == pack("<HH", level, level).hex()
        assert result["published"] == "00000000"
        assert result["guards"] == [GUARD.hex()] * 8
        assert result == run(image, geometry, from_caller, feature, request,
                             mode, global_gate, primary, fallback, control=True)
        assert stages["0x638855ce"] == [(b"\x35"*242).hex(), (b"\x97"*242).hex()]
    assert [bytes(vm.mem_read(dst,242)).hex() for dst in (P,Q)] == expected
    return dict(staged_fields={hex(addr): data.hex() for addr, data in runtime.items()},
                parent_return_verified=True, hook_free_match=True,
                outputs=result, primary=primary, fallback=fallback, control_flow=route_trace,
                mode_quotient=quotient_samples, helper_selection=selected,
                source_reads=source_reads, record_reads=record_reads, metadata_stores=metadata_stores,
                publication=publication, feature=feature, request=request, mode=mode, global_gate=global_gate, enable_stores=enable_stores, child_stores=child_stores, expected_planes=expected, divisions=sorted(divisions), stages=stages, record=bytes(vm.mem_read(SP-0xc0, 80)).hex(), gate=gate, child_entry=child_entry, output_record=bytes(vm.mem_read(OUT,36)).hex(),
                metadata=bytes(vm.mem_read(META,4)).hex(), geometry=geometry, start=hex(start), returned_to=hex(end),
                instructions=len(pcs), tail=[hex(pc) for pc in pcs[-12:]],
                parent_pcs=sorted({hex(pc) for pc in pcs if ENTRY <= pc < 0x638859b4}),
                stock_reads=sorted((hex(addr),size) for addr,size in reads),
                write_count=len(writes), write_trace_sha256=sha256(json.dumps(writes).encode()).hexdigest(), planes=[bytes(vm.mem_read(dst,242)).hex() for dst in (P,Q)])


def verify(image_path, index_path):
    for name in ("lens_grid.py", "index_identity.py"):
        source = (PACKET / name).read_text(encoding="utf-8")
        assert sha256(source.encode()).hexdigest() == DEPENDENCIES[name], name
    unicorn = u.__version__
    assert unicorn == "2.1.4"
    image = Path(image_path).read_bytes()
    image_digest = sha256(image).hexdigest()
    assert len(image) == 16674456 and image_digest == IMAGE_SHA256
    index_digest = verify_index(index_path)
    with sqlite3.connect(Path(index_path).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for target, size, edges in (
            (ENTRY, 1120, [(0x6388e24a, 0x6388e1b4, "bl")]),
            (HELPER, 620, [(0x6388594c, ENTRY, "bl")]),
            (0x638873f4, 2692, [(0x638855ca, ENTRY, "bl"), (0x63885bb0, 0x63885b80, "bl")]),
        ):
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (target,)).fetchall() == [
                (size, "code", "prologue")]
            assert db.execute(
                "SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                (target,),
            ).fetchall() == edges
        for leaf, edges in (
            (0x63887d30, [(0x638820a8, 0x63881f1c, "bl"), (0x638820ae, 0x63881f1c, "bl"),
                          (0x6388230e, HELPER, "bl"), (0x63882314, HELPER, "bl")]),
            (0x63890ae8, [(0x63885958, ENTRY, "bl"), (0x6388597c, ENTRY, "bl")]),
        ):
            assert db.execute("SELECT va FROM function WHERE va=?", (leaf,)).fetchall() == []
            assert db.execute(
                "SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                (leaf,),
            ).fetchall() == edges
    helper_span = sha256(image[HELPER - BASE:HELPER - BASE + 620]).hexdigest()
    assert helper_span == "bcc0eee602ac15461df7c761a1b21dc20df8f408e7c30774d76dacc13b135c14"

    cases = []
    for caller, mode, enable, (primary, fallback), geometry in product(
        (False, True), (4, 5), (0, 1), ((0, 0), (-17, 29), (0, 29), (127, -31)),
        ((96, 72, -120, 180), (160, 112, 321, -17)),
    ):
        case = run(image, geometry, caller, 1, 2, mode, enable, primary, fallback)
        assert "boundary" not in case, case
        cases.append(case)
    stock_fields = {}
    for key, hex_value in cases[0]["staged_fields"].items():
        address = int(key, 16) - BASE
        stock_fields[key] = image[address:address + len(hex_value) // 2].hex()
    for address in (0x64316974, 0x6431698c):
        stock_fields[hex(address)] = image[address - BASE:address - BASE + 4].hex()
    assert all(not any(bytes.fromhex(value)) for value in stock_fields.values())
    return dict(image_sha256=image_digest, index_sha256=index_digest, unicorn=unicorn,
                helper_indexed_span_sha256=helper_span, harness_sha256=DEPENDENCIES,
                stock_fields=stock_fields, cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    print(json.dumps(verify(*sys.argv[1:]), sort_keys=True, indent=2))
```
