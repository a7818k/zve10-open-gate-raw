# E2498 — Optical-grid border extrapolation from four signed samples

The eight original border calls all load four signed halfwords and enter the same 28-byte scalar at `0x63884f58`. In order from the border inward, write their values as a, b, c and d. The stock return is `clamp(4a − 6b + 4c − d, −32768, 32767)`, sign-extended to 32 bits. The caller stores its low halfword. For signed 16-bit samples the unclamped result lies between −491,513 and 491,512, so no intermediate 32-bit wrap affects this optical calculation. Directed tests give −32,769, −32,768 and −32,767 at the lower end and 32,766, 32,767 and 32,768 at the upper end.

The return at `0x63884f72` follows a stock signed clamp call at `0x63884f6c`. The word after the return supplies its signed lower bound. The four Thumb instructions before the indexed PUSH are part of the scalar. All eight indexed incoming BLs target the first of those instructions. The corrected fixed key `0x63884f60` is a 592-byte index interval. Its native scalar occupies only `[0x63884f58, 0x63884f74)`, SHA-256 `8ad4224f7c7dc497ce87d99a4d9abe8abd22779d931b601df68583c7457a6136`. The interval also contains a separate entry at `0x63884f78` with two other incoming calls. This evidence earns one **UNMAPPED → SPEC_READY** for the scalar associated with the indexed PUSH.

## Original border calls

Beginning at `0x63d1ac52` with the descriptor's mode word set to two, the stock parent visits nine positions on each of four sides, then all four corners, in each 11 by 11 signed-halfword plane. The sides read the four interior samples along the inward normal. The corners read the four interior samples along the inward diagonal. The host model independently predicts all four incoming register values, the unclamped word presented to the stock clamp, the scalar return and the destination of every halfword store. Thirteen paired grids give 1,040 original calls per extraction. Uniform, alternating-extreme, patterned and seeded mixed planes check both saturation and interior outputs. Each run compares two complete guarded pages at return, SP and R4–R11.

Separately, 637 direct cases execute all 12 scalar instructions. There are 244 low saturations, 247 high saturations and 146 in-range cases. Both the direct and whole-grid corpora repeat on fresh emulators with instrumentation disabled. Earlier [E2456](2456-avcam-optical-grid-bilinear-and-quadratic-sampling.md) credits two different samplers. [E2490](2490-avcam-active-distortion-parent-return.md) gives parent-level optical results. The E7020 row at `0x63d1ac54` lists the scalar only as a callee. Upstream `2ed05404` and topic `41880b50` contain no earlier grade for the scalar's key or native entry. This record supplies one scalar credit. Physical lens calibration remains outside these prepared numerical fixtures. [Border caller ledger](../avcam-map/linked-v2-functions-1.jsonl#L1893)

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to the av-cam.bin files from two separate extractions. The stock ILCE-6400 v2.00 ORIL image has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Its base is `0x635c6000`. Use Python with assertions and Unicorn 2.1.4. Save the Python fence as `lens_border_scalar.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in a temporary directory named by `PACKET`. Use Capstone 5.0.7.

From the repository root, build the index with `python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"`. The expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/lens_border_scalar.py" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-a.json"
python -B "$PACKET/lens_border_scalar.py" "$IMAGE_B" "$INDEX" > "$PACKET/receipt-b.json"
cmp "$PACKET/receipt-a.json" "$PACKET/receipt-b.json"
```

Both receipts have SHA-256 `49a0afa01959b2f426b2bc41fc647adbb4eb0e8d93b9c68a0d20e6b71db01465`.

## lens_border_scalar.py

```python
"""Verify the optical four-sample border scalar and all eight stock call sites."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random
from struct import pack, unpack
import json
import sqlite3
import sys

import unicorn as u
from unicorn import arm_const as a
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from index_identity import IMAGE_SHA256, INDEX_SHA256, verify_index

BASE = 0x635c6000
NATIVE, KEY, END, SIBLING = 0x63884f58, 0x63884f60, 0x63884f74, 0x63884f78
PARENT, PARENT_END = 0x63d1ac52, 0x63d1ad94
CLAMP, CLAMP_END = 0x63d1ccb6, 0x63d1ccd0
SITES = (0x63d1aca8, 0x63d1acd6, 0x63d1acf0, 0x63d1ad06,
         0x63d1ad2c, 0x63d1ad44, 0x63d1ad60, 0x63d1ad7e)
STACK, DESC, P, Q, RETURN = range(0x23000000, 0x23005000, 0x1000)
SP = STACK + 0x800
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def extrapolate(samples):
    raw = sum(coefficient * value for coefficient, value in zip((4, -6, 4, -1), samples))
    return raw, min(32767, max(-32768, raw))


def grid_witness(plane, address):
    grid = plane.copy()
    events = []
    def visit(site, row, col, dr, dc):
        values = tuple(grid[11*(row+t*dr)+col+t*dc] for t in (1, 2, 3, 4))
        raw, value = extrapolate(values)
        grid[row*11+col] = value
        events.append((SITES[site], values, raw, value, address + 2*(11*row+col)))
    for i in range(1, 10):
        visit(0, 0, i, 1, 0)
        visit(1, 10, i, -1, 0)
        visit(2, i, 0, 0, 1)
        visit(3, i, 10, 0, -1)
    for site, (r, c, dr, dc) in enumerate(((0,0,1,1),(0,10,1,-1),(10,0,-1,1),(10,10,-1,-1)), 4):
        visit(site, r, c, dr, dc)
    return grid, events


def execute(image, args, expected_calls, plane_pairs, observe):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    ranges = ((NATIVE, END), (PARENT, PARENT_END), (CLAMP, CLAMP_END))
    for page in sorted({lo & ~4095 for lo, _ in ranges}):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4*4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(DESC+8, pack("<I", 2))
    pages = []
    for address, original, expected in plane_pairs:
        initial = bytearray(b"\xa5"*4096)
        initial[32:274] = pack("<121h", *original)
        vm.mem_write(address-32, bytes(initial))
        initial[32:274] = pack("<121h", *expected)
        pages.append((address-32, bytes(initial)))
    for reg, value in zip(REG, args):
        vm.reg_write(reg, value & 0xffffffff)
    saved = [0x51440000+i for i in range(8)]
    for reg, value in zip(REG[4:12], saved):
        vm.reg_write(reg, value)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, RETURN | 1)
    calls, exits, stores = [], [], []
    visited = set()
    def trace(_, pc, size, __):
        assert any(lo <= pc and pc+size <= hi for lo,hi in ranges), hex(pc)
        visited.add(pc)
        if pc == NATIVE:
            site, values, _, _, _ = expected_calls[len(calls)]
            assert tuple(vm.reg_read(r) for r in REG[:4]) == tuple(v & 0xffffffff for v in values)
            assert vm.reg_read(a.UC_ARM_REG_LR) == ((site+4 if plane_pairs else RETURN) | 1)
            calls.append(site)
        if pc == CLAMP:
            raw = expected_calls[len(calls)-1][2]
            assert tuple(vm.reg_read(r) for r in REG[:3]) == (raw & 0xffffffff, 32767, 0xffff8000)
        if pc == END-2:
            value = expected_calls[len(exits)][3]
            assert vm.reg_read(REG[0]) == value & 0xffffffff
            exits.append(value)
    def write(_, kind, addr, size, value, __):
        if STACK <= addr and addr+size <= SP:
            return
        assert plane_pairs and size == 2
        expected = expected_calls[len(stores)]
        assert addr == expected[4] and value & 65535 == expected[3] & 65535
        stores.append((addr, value))
    if observe:
        vm.hook_add(u.UC_HOOK_CODE, trace)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start((PARENT if plane_pairs else NATIVE) | 1, RETURN, count=9000 if plane_pairs else 50)
    assert vm.reg_read(a.UC_ARM_REG_PC) == RETURN and vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert [vm.reg_read(r) for r in REG[4:12]] == saved
    assert vm.mem_read(DESC+8,4) == pack("<I",2)
    if observe:
        assert len(calls) == len(exits) == len(expected_calls)
        assert len(stores) == (len(calls) if plane_pairs else 0)
    if plane_pairs:
        assert all(vm.mem_read(addr,4096) == expected for addr, expected in pages)
    else:
        assert vm.reg_read(REG[0]) == expected_calls[0][3] & 0xffffffff
    return visited


def main(image_path, index):
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert verify_index(index) == INDEX_SHA256
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size,region from function where va between ? and ?',
                          (NATIVE,SIBLING)).fetchall() == [(KEY,592,"code")]
        assert [x[0] for x in db.execute('select site_va from call_edge where callee_va=? order by site_va',
                                        (NATIVE,))] == list(SITES)
        assert db.execute('select count(*) from call_edge where callee_va=?',(SIBLING,)).fetchone()[0] == 2
    body=image[NATIVE-BASE:END-BASE]
    decoded = {i.address for i in Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(body,NATIVE)}
    assert len(decoded)==12 and unpack("<i", image[END-BASE:SIBLING-BASE])==(-32768,)
    tuples=set(product((-32768,-1,0,1,32767),repeat=4))
    # Four times the first sample minus the fourth brackets both saturation endpoints.
    for left in (-8192,8192):
        for last in range(-2,4):
            tuples.add((left,0,0,last))
    visited, branches = set(), Counter()
    direct_hash=sha256()
    for values in sorted(tuples):
        raw,value=extrapolate(values)
        expected=[(None,values,raw,value,None)]
        branches['low' if raw < -32768 else 'high' if raw > 32767 else 'in_range']+=1
        visited |= execute(image,values,expected,[],True)
        execute(image,values,expected,[],False)
        direct_hash.update(pack('<4hih',*values,raw,value))
    assert visited.intersection(decoded)==decoded
    rng=Random(2498)
    grids=[[0]*121,[-32768]*121,[32767]*121,
           [(-32768,32767)[i%2] for i in range(121)],
           [((i*97+53) % 1201)-600 for i in range(121)]]
    grids += [[rng.randint(-32768,32767) for _ in range(121)] for _ in range(8)]
    cases=[]
    for i,first in enumerate(grids):
        second=grids[(i+3)%len(grids)]
        p,q=P+32,Q+32
        final_p,events_p=grid_witness(first,p)
        final_q,events_q=grid_witness(second,q)
        expected=events_p+events_q
        pairs=[(p,first,final_p),(q,second,final_q)]
        for observed in (True,False):
            execute(image,(DESC,p,q),expected,pairs,observed)
        cases.append(dict(original_calls=len(expected), plane_sha256=sha256(
            pack('<242h',*(final_p+final_q))).hexdigest()))
    print(json.dumps(dict(image=IMAGE_SHA256, index=INDEX_SHA256, native=hex(NATIVE),
                          key=hex(KEY), indexed_bytes=592, native_bytes=len(body),
                          native_sha256=sha256(body).hexdigest(), reached_instructions=len(decoded),
                          direct_cases=len(tuples), direct_sha256=direct_hash.hexdigest(),
                          clamp_branches=branches, cases=cases), indent=2))


if __name__ == "__main__":
    if not __debug__ or u.__version__ != "2.1.4":
        raise RuntimeError("Run with assertions enabled and Unicorn 2.1.4")
    main(*sys.argv[1:])
```
