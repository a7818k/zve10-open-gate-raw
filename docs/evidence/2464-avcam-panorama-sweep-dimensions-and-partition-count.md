# E2464 — Sweep-end dimensions, composition rectangle and initial row count

This evidence adds zero dashboard credit. This connects the E2401 caller suffix and E2402 bridge to the E2408 count store in one original-code replay. E2411 consumed already prepared geometry halfwords after this boundary. E2416 used a separate prepared list count, selected row, and configuration width and height in the parallel-stitch route. Neither establishes that the sweep-end dimensions produce those fields.

## Observed provenance

- At `0x63d3461c..0x63d3462c`, the suffix of `0x63d3453c` copies context halfwords at +0x22 and +0x24 into the sweep-end record at +0x26 and +0x28. The replay checks those bytes at the original call to `0x638bae10`. The two positive input sizes are 3840 × 2160 and 4096 × 2304. They vary independently of the prepared work geometry.
- At the original composition handoff, the seven halfwords are `(counter1 − counter0, total_width, total_height, width, height, origin_x + extension_x, origin_y + extension_y)`. The first pair comes from header bytes 0 and 1. The other fields come from the work record at offsets +0x22/+0x24, +0x0a/+0x0c and +0x16/+0x18 plus +0x1e/+0x20, respectively. All three rectangles have positive dimensions and satisfy origin plus extension plus extent at or below the prepared total, which is at or below the caller's respective input dimension. The independent model checks those fixture bounds and the entire native geometry record. The rectangle bounds are fixture conditions. This replay does not establish a native general-purpose containment check.
- The secondary selector's low byte equals 3 on the special route. The sweep-end code supplies the resulting Boolean to the bridge, which stores it as configuration byte 24. Composition selects 100 or 150 at `0x638bbf14..0x638bbf1e` and passes it through the original initializer and wrapper. The indexed setter writes exactly one halfword at `0x6432d684 + 0x74` from `0x63d29ba8`. The neighboring eight bytes retain their sentinels. The initializer returns zero at the original continuation `0x638bbf22`, ahead of the partition call.
- The model checks counter differences 0, 3 and 5, distinct local extents and shifted origins. These values establish the bridge's subtraction and addition. The experiment leaves physical row spacing, the producers of the prepared work fields, and the relation between E2411's adjacent state dimensions and E2416's list fields open.

Each extract verifies 864 uninterrupted producer-to-store paths with no injected callee returns, plus 12 bridge rejection controls carried forward from E2402. The replay begins with prepared registers and stack at `0x63d345a4`. It includes optional-plane metadata and normalized configuration controls, caps each case at 450 instructions, and checks original instructions against explicit execution ranges. Pixel processing and the complete function return remain outside the boundary.

## Grade

At upstream `2ed05404`, the exact caller key has no prior fixed-row credit in the E2413 integration audit. Topic `231c0c75` already credits that same key as DECOMPILED under E2401, the bridge under E2402, and the composition entry under E2408. The 144-byte indexed setter `0x63d29b86` is DECOMPILED under E7027 on both pins. This replay uses only its selector-zero case. The confirmed call chain does not support a separate fixed-row promotion or an upgrade to those existing grades.


## Reproduction

Save the Python fence as `replay2464.py` under a temporary directory named by `PACKET`. Save `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in the same directory. Run from the repository root with assertions, Unicorn 2.1.4 and Capstone 5.0.7. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Each is 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected stock index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2464.py" "$IMAGE_A" "$INDEX" > "$PACKET/2464-a.json"
python -B "$PACKET/replay2464.py" "$IMAGE_B" "$INDEX" > "$PACKET/2464-b.json"
cmp "$PACKET/2464-a.json" "$PACKET/2464-b.json"
shasum -a 256 "$PACKET/2464-a.json"
```

The two replay receipts have SHA-256 `4037ad8b5d49bdf856706a18d6fbe116610c40d1465a17ef87930c78082eda70`.

## replay2464.py

```python
"""Bounded original-code replay of the panorama geometry and configuration bridge."""

from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

from index_identity import verify_index

import unicorn as uc
from unicorn import arm_const as arm


BASE = 0x635C6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STATE, SLOT, RESUME = 0x6432D684, 0x645A3620, 0x638BBF22
CALLER, SWEEP, BRIDGE, COMPOSE, INITIALIZER = 0x63D345A4, 0x638BAE10, 0x638BA094, 0x638BBF00, 0x63D2A3A0
PREDICATE_THUNK, PREDICATE = 0x63D34518, 0x638D2A68
GOT, CONFIG, SETTINGS = 0x645A4FA0, 0x6448F9C0, 0x64330A94
STACK, CTX, CAP = 0x24000800, 0x22000000, 0x23000000
RETURN = 0x25000000
REGS = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
FLAG_WORDS = ((0, 0), (0, 1), (1, 1), (1, 0))
RANGES = ((CALLER, 0x63D3467C), (PREDICATE_THUNK, PREDICATE_THUNK + 4),
          (PREDICATE, PREDICATE + 22), (SWEEP, 0x638BAFB2),
          (BRIDGE, 0x638BA1E8), (COMPOSE, RESUME), (INITIALIZER, 0x63D2A3B2),
          (0x638B9A70, 0x638B9A8A), (0x63D29B86, 0x63D29B90),
          (0x63D29BA8, 0x63D29BAC), (0x63D29C0E, 0x63D29C12))
GEOMETRY_FIELDS = (0x0A, 0x0C, 0x16, 0x18, 0x1E, 0x20, 0x22, 0x24)
CONFIG_FIELDS = ((0, 0x58, 1), (1, 0x59, 1), (2, 0x5C, 4),
                 (6, 0x60, 1), (7, 0x61, 1), (8, 0x62, 1), (9, 0x63, 1),
                 (10, 0x64, 2), (12, 0x66, 1), (13, 0x68, 2),
                 (15, 0x6A, 2), (17, 0x6C, 1), (18, 0x6D, 1), (19, 0x6E, 2))
CONFIG_READ_ORDER = (0, 4, 1, 5, 3, 2, 6, 10, 7, 8, 9, 11, 12, 13, 14, 16, 15, 17, 20, 18, 19)
# The widths, height, origins and extensions stay inside ordinary photo bounds.
SCENES = (
    ((0, 3), (320, 240, 16, 8, 4, 2, 1280, 720), (640, 480, 2, 320, 240)),
    ((3, 3), (640, 480, 40, 32, 16, 8, 1440, 960), (1280, 720, 1, 640, 480)),
    ((2, 7), (1920, 1080, 80, 64, 24, 16, 3840, 2160), (3840, 2160, 3, 1920, 1080)),
)
# Runtime configuration fixtures. The third choice preserves the package's zero record.
PACKED = (
    bytes.fromhex("ff07443322110e104b320a01050501280402032001"),
    bytes.fromhex("0101a4b3c2d10f114c332d02060602180303044002"),
    bytes(21),
)


def page(va):
    return va & ~0xFFF


def replay(raw, pool, scene, config, setting, selector, special, route, dims):
    machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    pages = {p for start, end in RANGES for p in range(page(start), page(end - 1) + 1, 4096)}
    pages.update(page(x) for x in (INITIALIZER, RETURN, GOT, CONFIG, SETTINGS, 0x645A3998, SLOT))
    for p in sorted(pages):
        flags = uc.UC_PROT_READ
        if p not in {page(x) for x in (GOT, CONFIG, SETTINGS, 0x645A3998)}:
            flags |= uc.UC_PROT_EXEC
        machine.mem_map(p, 4096, flags)
        if BASE <= p < BASE + len(raw):
            machine.mem_write(p, raw[p - BASE:p - BASE + 4096])

    first, second = pool + 0x2A4000, pool + 0x184000
    header, work = pool + 0x180000, pool + 0x181400
    for addr in (CTX + 0x22, CTX + 0x6FCA, CAP + 0x57B8, header, first,
                 second + 0x10A298):
        machine.mem_map(page(addr), 4096, uc.UC_PROT_READ)
    for addr in (work, STACK, STATE):
        machine.mem_map(page(addr), 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    machine.mem_write(page(STACK), b"\xa5" * 4096)
    machine.mem_write(SETTINGS + 0x30, pack("<I", setting))
    if config != PACKED[-1]:
        machine.mem_write(CONFIG, config)
    pair, fields, optional = scene
    w, h, x, y, dx, dy, tw, th = fields
    assert 0 < w <= w + x + dx <= tw <= dims[0]
    assert 0 < h <= h + y + dy <= th <= dims[1]
    machine.mem_write(STATE + 0x74, b"\xa5" * 10)
    count_writes = []
    machine.mem_write(header, bytes(pair))
    machine.mem_write(first, pack("<2H", *optional[3:]))
    machine.mem_write(second + 0x10A298, pack("<2HB", *optional[:3]))
    work_fixture = bytearray(0x40)
    for off, value in zip(GEOMETRY_FIELDS, fields):
        pack_into("<H", work_fixture, off, value)
    machine.mem_write(work, bytes(work_fixture))
    machine.reg_write(arm.UC_ARM_REG_SP, STACK)
    machine.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)

    with_planes = setting != 1
    expected_work = bytearray(work_fixture)
    if route == "producer":
        start, incoming_sp = CALLER, STACK - 88
        machine.mem_write(CTX + 0x6FCA, pack("<H", 0))
        machine.mem_write(CTX + 0x22, pack("<HH", *dims))
        machine.mem_write(CTX + 0x90, pack("<II", selector, 3 if special else 1))
        machine.mem_write(CAP + 0x57B8, pack("<I", pool))
        machine.reg_write(REGS[4], CTX)
        machine.reg_write(REGS[6], CAP)
        descriptor = incoming_sp + 0x1C
        planes = (first, second) if with_planes else (0, 0)
        pack_into("<I", expected_work, 4, pair[1])
        expected_work[8] = pair[0]
    else:
        start, incoming_sp = BRIDGE, STACK
        descriptor = STACK + 0x100
        planes = (first, 0) if route == "first-only" else (0, second) if route == "second-only" else (0, 0)
        machine.mem_write(STACK, pack("<3I", descriptor, *planes))
        for reg, value in zip(REGS, (header, work, selector, special)):
            machine.reg_write(reg, value)

    frame = incoming_sp - 0xB0
    arm_sp = lambda: machine.reg_read(arm.UC_ARM_REG_SP)
    registers = lambda: tuple(machine.reg_read(r) for r in REGS[:4])
    events, config_reads, field_reads, writes, work_writes = [], [], [], [], []
    traced = sha256()
    case_result = None
    in_bridge = False

    def code(cpu, pc, size, _):
        nonlocal case_result, in_bridge
        traced.update(pack("<IB", pc, size))
        if pc == SWEEP:
            assert bytes(cpu.mem_read(registers()[0] + 0x26, 4)) == pack("<2H", *dims)
        if pc == BRIDGE:
            events.append(pc)
            assert registers() == (header, work, selector, special)
            assert arm_sp() == incoming_sp
            assert bytes(cpu.mem_read(incoming_sp, 12)) == pack("<3I", descriptor, *planes)
            if route == "producer":
                assert bytes(cpu.mem_read(descriptor, 24)) == pack(
                    "<6I", pool + 0x181C00, 0x400, pool + 0x182000, 0x2000, pool, 0x180000)
            in_bridge = True
        if pc == COMPOSE:
            events.append(pc)
            in_bridge = False
            w, h, x0, y0, dx, dy, total_w, total_h = fields
            geom = (pair[1] - pair[0], total_w, total_h, w, h, x0 + dx, y0 + dy)
            normalized = bytearray(b"\xa5" * 0x19)
            for src, dst, n in CONFIG_FIELDS:
                normalized[dst - 0x58:dst - 0x58 + n] = config[src:src + n]
            normalized[-1] = special
            assert arm_sp() == frame and registers() == (header, work, descriptor, frame + 0x74)
            outs = (frame + 0x8C, frame + 0x18, first, second) if with_planes else (0, 0, 0, 0)
            assert bytes(cpu.mem_read(frame, 20)) == pack("<5I", *outs, frame + 0x58)
            assert bytes(cpu.mem_read(frame + 0x58, 0x19)) == normalized
            assert bytes(cpu.mem_read(frame + 0x74, 14)) == pack("<7H", *geom)
            assert bytes(cpu.mem_read(frame + 0x84, 8)) == pack("<2I", *FLAG_WORDS[selector])
            assert bytes(cpu.mem_read(frame + 0x8C, 10)) == (
                pack("<5H", *optional) if with_planes else b"\xa5" * 10)
            expected_writes = (
                [(0x8C + 2 * j, 2, val) for j, val in enumerate(optional)] if with_planes else [])
            expected_writes += [(0x84, 4, FLAG_WORDS[selector][0]), (0x88, 4, FLAG_WORDS[selector][1])]
            expected_writes += [(dst, n, int.from_bytes(config[src:src + n], "little"))
                                for src, dst, n in CONFIG_FIELDS]
            expected_writes += [(0x70, 1, special)]
            expected_writes += [(off, 2, geom[pos]) for off, pos in (
                (0x7A, 3), (0x7C, 4), (0x7E, 5), (0x80, 6), (0x78, 2), (0x76, 1), (0x74, 0))]
            expected_writes += [(0x10, 4, frame + 0x58)]
            expected_writes += [(4 * i, 4, value) for i, value in enumerate(outs)]
            assert writes == expected_writes, (writes, expected_writes)
            assert config_reads == list(CONFIG_READ_ORDER)
            assert sorted(field_reads) == sorted(
                [(work + off, 2) for off in GEOMETRY_FIELDS] + [(header, 1), (header + 1, 1)])
            case_result = (geom, normalized.hex())
        if pc == INITIALIZER:
            events.append(pc)
            assert registers()[0] == (150 if special else 100)
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == 0x638BBF23
            assert arm_sp() == frame - 0xF0
        if pc == RESUME:
            events.append(pc)
            assert registers()[0] == 0 and arm_sp() == frame - 0xF0
            count = 100 + 50 * special
            assert count_writes == [(0x63D29BA8, STATE + 0x74, 2, count)]
            assert bytes(cpu.mem_read(STATE + 0x74, 10)) == pack("<H", count) + b"\xa5" * 8
            cpu.emu_stop()
            return
        if pc == RETURN:
            events.append(pc)
            assert registers()[0] == 1 and arm_sp() == incoming_sp
            assert not config_reads and not field_reads
            assert not writes
            cpu.emu_stop()
            return
        assert any(lo <= pc < pc + size <= hi for lo, hi in RANGES), hex(pc)

    def memory(_cpu, access, addr, n, value, _):
        if access == uc.UC_MEM_READ and in_bridge:
            if CONFIG <= addr < CONFIG + len(config):
                assert n == 1
                config_reads.append(addr - CONFIG)
            if addr in (header, header + 1) or work <= addr < work + 0x40:
                field_reads.append((addr, n))
        if access == uc.UC_MEM_WRITE:
            if page(addr) == page(STACK):
                assert STACK - 0x300 <= addr < addr + n <= STACK + 0xFC
                if in_bridge and frame <= addr < frame + 0x98:
                    writes.append((addr - frame, n, value & ((1 << (8 * n)) - 1)))
            elif addr == STATE + 0x74:
                count_writes.append((_cpu.reg_read(arm.UC_ARM_REG_PC), addr, n, value))
            else:
                assert route == "producer" and work <= addr < addr + n <= work + 9
                work_writes.append((addr - work, n, value))

    machine.hook_add(uc.UC_HOOK_CODE, code)
    machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    machine.emu_start(start | 1, 0, count=450)
    expected = [BRIDGE, COMPOSE, INITIALIZER, RESUME] if route == "producer" else [BRIDGE, RETURN]
    assert events == expected and machine.reg_read(arm.UC_ARM_REG_PC) == expected[-1]
    assert bytes(machine.mem_read(work, len(work_fixture))) == expected_work
    assert work_writes == ([(4, 4, pair[1]), (8, 1, pair[0])] if route == "producer" else [])
    return [hex(events[-1]), dims, case_result, count_writes, traced.hexdigest()]


def main(image, index):
    raw = Path(image).read_bytes()
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert uc.__version__ == "2.1.4"
    idx = Path(index).resolve()
    index_sha = verify_index(idx)
    with sqlite3.connect(idx.as_uri() + "?immutable=1&mode=ro", uri=True) as db:
        assert db.execute("select count(*) from function").fetchone() == (58144,)
        assert db.execute("select size from function where va=?", (BRIDGE,)).fetchall() == [(360,)]
        for site, caller, callee in ((0x638BAFAE, SWEEP, BRIDGE), (0x638BA1D6, BRIDGE, COMPOSE)):
            assert db.execute("select caller_va,callee_va from call_edge where site_va=?",
                              (site,)).fetchall() == [(caller, callee)]
    stock = lambda va, n: raw[va - BASE:va - BASE + n]
    word = lambda va: int.from_bytes(stock(va, 4), "little")
    assert 0x638BA0A2 + word(0x638BA1F4) + word(0x638BA1F8) == GOT
    assert word(GOT) == CONFIG and stock(CONFIG, 21) == bytes(21)
    counts, digest = Counter(), sha256()
    for pool, scene, cfg, setting, selector, special, dims in product(
            (0x26000000, 0x28000000), SCENES, PACKED, (0, 1, 2), range(4), (0, 1), ((3840, 2160), (4096, 2304))):
        result = replay(raw, pool, scene, cfg, setting, selector, special, "producer", dims)
        counts["producer_to_count_store_return"] += 1
        digest.update(json.dumps(result, separators=(",", ":")).encode())
    for selector, route in product(range(4), ("first-only", "second-only", "selector-invalid")):
        mode = selector if route != "selector-invalid" else selector + 4
        result = replay(raw, 0x26000000, SCENES[0], PACKED[0], 1, mode, 0, route, (3840, 2160))
        counts[route] += 1
        digest.update(json.dumps(result, separators=(",", ":")).encode())
    print(json.dumps({"image": IMAGE_SHA, "index_logical_sha256": index_sha, "unicorn": uc.__version__,
                      "cases": counts, "observations_sha256": digest.hexdigest()}, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
