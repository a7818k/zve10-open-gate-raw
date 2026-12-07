# E2485 — Lens-distortion fallback from the original call to both grid outputs

The stock lens routine at `0x63885560` clears two 11 × 11 halfword planes when its coefficient producer selects the disabled fallback. Each stock extraction reproduced 12 returns. Six runs started at the parent entry. Six started at its original BL at `0x6388e24a` with prepared register and stack arguments and returned to `0x6388e24e`. All returned zero, restored the stack pointer and preserved R4–R11.

The first argument points to four local table records. Its first geometry record is a decoy with spacings 64 and 56. The second supplies the two spacings and two additional halfwords used by the output descriptor. The request supplies extents 640 × 480. The two destination planes start with different nonzero sentinels. Both planes, the complete 36-byte output descriptor and the four-byte metadata output are compared after every return.

The fallback at `0x63885610` calls the original fill routine. The subsequent BL at `0x638856fc` passes the disabled child nine coordinates per axis, from −4 to +4 times the corresponding spacing divided by eight with integer truncation. For example, spacings 95 and 71 produce steps 11 and 8. The verifier checks the two coordinate arrays at the child entry. At the final return, each plane has received 102 zero stores covering all 242 bytes. The parent copies both bytes of the signed fixture halfword at source offset 4 and the adjacent halfword at offset 6 into the descriptor. Six distinct records, including positive and negative values at offset 4, distinguish those outputs from the decoy. The two final metadata halfwords are zero in all twelve cases.

The test stages optical state word 4 at `0x6431676c`, mode zero and a positive divisor of 127. The disabled child bypasses division. These settings and the two geometry records are explicit fixtures. The direct-BL cases start after the enclosing caller prepared its arguments. The numerical case with nonzero distortion still needs a continuous witness through the parent's coefficient producer, active grids and final transforms. This record leaves the indexed 1,120-byte parent at its [E7020 DECOMPILED grade](../avcam-map/linked-decompiled-functions-4.jsonl#L671) and the child at its [E2484 grade](2484-avcam-distortion-grid-child-numerical-contract.md).

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extractions. Each image contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image base is `0x635c6000`. Set `PACKET` to a temporary directory. Save the Python fence as `lens_parent.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. [E2481](2481-avcam-optical-mode-selection-and-grid-publication.md) supplies `lens_grid.py`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/lens_parent.py" "$IMAGE_A" "$INDEX" > "$PACKET/parent-a.json"
python -B "$PACKET/lens_parent.py" "$IMAGE_B" "$INDEX" > "$PACKET/parent-b.json"
cmp "$PACKET/parent-a.json" "$PACKET/parent-b.json"
```

Both receipts have SHA-256 `203f4f4c495ca068835a8bf763812935c03c9faa52d135f56014aa5231a8960d`.

## lens_parent.py

```python
"""Bounded stock entry replay with a fail-closed call and memory audit."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index
from lens_grid import BASE, CODE, REG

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
RANGES += [(0x63887d30,0x63887d48)]
MODE = 0
RUNTIME = {
    0x6431676c: pack("<I", 4),
    0x64315b98: pack('<I', MODE),
    0x64316170: pack('<HHH', 127, 0x1234, 0xabcd),
    0x64316794: pack('<HHHH', 640, 480, 4096, 200),
}


INCOMING_BL = 0x6388e24a

def run(image, geometry, from_caller):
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
    for addr, data in RUNTIME.items():
        assert bytes(vm.mem_read(addr, len(data))) == bytes(len(data))
        vm.mem_write(addr, data)
    vm.mem_protect(0x64314000, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_protect(0x6448d000, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_protect(0x64316000, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(PRIVATE, 0x8000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(ARG, pack("<IIII", ARG+0x100, ARG+0x140, ARG+0x200, ARG+0x400))
    vm.mem_write(ARG+0x100, pack("<HHhh", 64, 56, -68, 34))
    vm.mem_write(ARG+0x140, pack("<HHhh", *geometry))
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
        pcs.append(pc)
        if pc == 0x638851b0:
            record, xs, ys, dest = (vm.reg_read(reg) for reg in REG[:4])
            child_entry.append(dict(
                enable=bytes(vm.mem_read(record+3, 1))[0],
                xs=list(unpack('<9i', vm.mem_read(xs, 36))),
                ys=list(unpack('<9i', vm.mem_read(ys, 36))),
                destinations=[dest, unpack('<I', vm.mem_read(SP-0xf0, 4))[0]],
            ))
        # This fixture skips all division helpers.
        assert pc not in (0x635d9b28, 0x635d9da0, 0x63ac4100, 0x63ac4160)

    def access(_, kind, addr, width, value, __):
        if kind == u.UC_MEM_WRITE:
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
        vm.emu_start(start | 1, end, count=10000)
    except u.UcError:
        if boundary is None:
            raise
    assert boundary is None, boundary
    assert vm.reg_read(a.UC_ARM_REG_PC) == end
    assert pcs[0] == start and pcs.count(ENTRY) == 1
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert [vm.reg_read(reg) for reg in REG[4:12]] == list(range(4,12))
    assert vm.reg_read(REG[0]) == 0
    # Fallback reset clears every halfword, including the 11x11 border.
    assert [bytes(vm.mem_read(dst, 242)) for dst in (P,Q)] == [bytes(242)]*2
    for dst in (P,Q):
        plane_writes = [(addr,width,value) for addr,width,value in writes
                        if dst <= addr < dst+242]
        assert len(plane_writes) == 102 and all(value == 0 for _,_,value in plane_writes)
        assert {byte for addr,width,_ in plane_writes for byte in range(addr,addr+width)} == set(range(dst,dst+242))
    assert pcs.count(0x638856fc) == pcs.count(0x63885508) == 1
    assert 0x638851ca not in pcs
    # The disabled distortion child sees parent-generated eighth spacings.
    assert child_entry == [dict(enable=0, xs=[(sx//8)*i for i in range(-4,5)],
                                ys=[(sy//8)*i for i in range(-4,5)], destinations=[P,Q])]
    # Copy scalar fields from the prepared secondary record. The selected
    # flags give type=2 and ordinary-grid=1. The published offsets are zero.
    expected = pack('<4BIIHHIIHH', packed & 255, (packed >> 8) & 255, 0, 0, 0, 0, offset & 65535, 0, 1, 2, sx, sy)
    assert bytes(vm.mem_read(OUT, 8)) == pack('<II', P,Q)
    assert bytes(vm.mem_read(OUT+8, len(expected))) == expected
    assert bytes(vm.mem_read(META, 4)) == bytes(4)
    return dict(child_entry=child_entry, output_record=bytes(vm.mem_read(OUT,36)).hex(),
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

    fixtures = [(96, 72, -120, 180), (97, 73, 321, 46), (95, 71, -240, 76),
                (127, 79, -15, 17), (160, 112, 256, 280), (192, 136, -270, 411)]
    return dict(image_sha256=IMAGE_SHA256, index_sha256=identity,
                cases=[run(image, geometry, bl) for geometry in fixtures for bl in (False, True)])


if __name__ == '__main__':
    print(json.dumps(verify(*sys.argv[1:]), sort_keys=True, indent=2))
```
