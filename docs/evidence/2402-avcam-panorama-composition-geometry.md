# E2402 — Panorama packed configuration and geometry bridge

The stock ILCE-6400 v2.00 panorama sweep-end producer reaches the original bridge at `0x638ba094`. The bridge converts a 21-byte packed runtime configuration into an aligned local record, combines it with prepared geometry and optional image-plane metadata, and calls the original composition entry at `0x638bbf00`. The composition entry selects its first initializer argument from a byte written by the bridge.

[E1939](1939-avcam-panorama-auxiliary-record-geometry.md) established LOCATED evidence for this bridge with separate entry and geometry windows. [E2401](2401-avcam-panorama-sweep-end-record-producer.md) verified the incoming handoff from the sweep-end producer. This replay connects those windows through the previously unverified configuration conversion and executes the original composition entry to its first initializer call.

## Native record conversion

The instructions at `0x638ba10c`–`0x638ba18f` load the pointer through the original slot at `0x645a4fa0`, which points to `0x6448f9c0` in the stock extract. They read 21 individual bytes and make the following aligned stores. Offsets in the destination column are relative to the local configuration base at bridge SP+0x58.

| Packed source | Destination | Width in bytes |
| --- | --- | --- |
| 0, 1 | 0, 1 | 1 each |
| 2–5 | 4 | 4 |
| 6–9 | 8–11 | 1 each |
| 10–11 | 12 | 2 |
| 12 | 14 | 1 |
| 13–14 | 16 | 2 |
| 15–16 | 18 | 2 |
| 17, 18 | 20, 21 | 1 each |
| 19–20 | 22 | 2 |
| Incoming r3 low byte | 24 | 1 |

Multi-byte fields are little-endian. Destination offsets 2, 3 and 15 retain their prior values. The package contains a zero-initialized record at that address. Two additional private fixtures populate the record with distinct byte patterns. The verifier retains the stock pointer and supplies those fixture bytes at the original target. Runtime ownership and the production meaning of individual packed fields remain open.

The original BL at `0x638ba1d6` supplies the normalized record as its fifth stack word. The replay also checks both selector words, all seven geometry halfwords, the optional five halfwords, the four other outgoing stack words, and the ordered local stores. The geometry checks cover the header counter difference, two prepared dimensions, two local dimensions, and the two sums of origins with their respective extensions. At `0x638bbf1e`, the original composition entry passes 150 if local configuration byte 24 equals 1 and 100 if it equals 0. The stock caller derives that byte from the secondary selector equaling 3.

## Scope and attribution

Each extract independently completes 432 uninterrupted paths from `0x63d345a4` through the sweep-end producer and geometry bridge to the first composition initializer at `0x63d2a3a0`. Cases cross two private pool bases, three prepared geometry records, three packed configurations, predicate values 0/1/2, all four admitted selector values, and two secondary selectors. Another 12 direct-entry controls verify native status 1 returns for either singly supplied optional plane and for selector values 4–7 with neither plane. Those returns perform no configuration or geometry reads and write no outgoing local fields.

The replay uses prepared work geometry and optional plane metadata, with one untouched packaged configuration control. It verifies the native configuration conversion, geometry and first composition call argument. The initializer, valid-path return values, the full composition routine and image output remain open. Every case is capped at 400 instructions and stops at the first initializer entry or the caller-return sentinel. No callee return is supplied by the verifier.

Advance only the 360-byte fixed S9R index row at `0x638ba094` to DECOMPILED. The index identifies both the incoming `0x638bafae` and outgoing `0x638ba1d6` BL edges. The ledger search found no matching row at upstream `4c855a43`, topic `a953a719`, and all 19 pinned open PR heads through #855. E1939 remains prior evidence for the split geometry and selector observations. No promotion is proposed for the composition entry or diagnostic tags.

## Reproduction

Save the Python fence below as `verify.py`. Use Python with assertions enabled and Unicorn 2.1.4. Set the two image paths to independent stock ILCE-6400 2.00 extractions and the index path to the corrected 58,144-row SQLite index. The standalone verifier accepts only the hashes below.

```sh
python -B verify.py "$IMAGE_A" "$INDEX" > receipt-a.json
python -B verify.py "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

- Image, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
- Index SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.
- Both independent receipts SHA-256 `b3ec6f5d1ed7287313ee17c382458c5c8670584248d3915dba5fbe098728c33d`.
- Verifier SHA-256 `b7d6575ad9a9011fd8a199e656bae0cf488006c7dc9cfa194f811e3f37761fc2`.

## Executable verifier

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

import unicorn as uc
from unicorn import arm_const as arm


BASE = 0x635C6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
CALLER, SWEEP, BRIDGE, COMPOSE, INITIALIZER = 0x63D345A4, 0x638BAE10, 0x638BA094, 0x638BBF00, 0x63D2A3A0
PREDICATE_THUNK, PREDICATE = 0x63D34518, 0x638D2A68
GOT, CONFIG, SETTINGS = 0x645A4FA0, 0x6448F9C0, 0x64330A94
STACK, CTX, CAP = 0x24000800, 0x22000000, 0x23000000
RETURN = 0x25000000
REGS = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
FLAG_WORDS = ((0, 0), (0, 1), (1, 1), (1, 0))
RANGES = ((CALLER, 0x63D3467C), (PREDICATE_THUNK, PREDICATE_THUNK + 4),
          (PREDICATE, PREDICATE + 22), (SWEEP, 0x638BAFB2),
          (BRIDGE, 0x638BA1E8), (COMPOSE, 0x638BBF22))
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


def replay(raw, pool, scene, config, setting, selector, special, route):
    machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    pages = {p for start, end in RANGES for p in range(page(start), page(end - 1) + 1, 4096)}
    pages.update(page(x) for x in (INITIALIZER, RETURN, GOT, CONFIG, SETTINGS, 0x645A3998))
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
    for addr in (work, STACK):
        machine.mem_map(page(addr), 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    machine.mem_write(page(STACK), b"\xa5" * 4096)
    machine.mem_write(SETTINGS + 0x30, pack("<I", setting))
    if config != PACKED[-1]:
        machine.mem_write(CONFIG, config)
    pair, fields, optional = scene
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
        machine.mem_write(CTX + 0x22, pack("<HH", *fields[-2:]))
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
            else:
                assert route == "producer" and work <= addr < addr + n <= work + 9
                work_writes.append((addr - work, n, value))

    machine.hook_add(uc.UC_HOOK_CODE, code)
    machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    machine.emu_start(start | 1, 0, count=400)
    expected = [BRIDGE, COMPOSE, INITIALIZER] if route == "producer" else [BRIDGE, RETURN]
    assert events == expected and machine.reg_read(arm.UC_ARM_REG_PC) == expected[-1]
    assert bytes(machine.mem_read(work, len(work_fixture))) == expected_work
    assert work_writes == ([(4, 4, pair[1]), (8, 1, pair[0])] if route == "producer" else [])
    return [hex(events[-1]), case_result, traced.hexdigest()]


def main(image, index):
    raw = Path(image).read_bytes()
    assert __debug__ and len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert uc.__version__ == "2.1.4"
    idx = Path(index).resolve()
    assert sha256(idx.read_bytes()).hexdigest() == INDEX_SHA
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
    for pool, scene, cfg, setting, selector, special in product(
            (0x26000000, 0x28000000), SCENES, PACKED, (0, 1, 2), range(4), (0, 1)):
        result = replay(raw, pool, scene, cfg, setting, selector, special, "producer")
        counts["producer_to_stock_initializer"] += 1
        digest.update(json.dumps(result, separators=(",", ":")).encode())
    for selector, route in product(range(4), ("first-only", "second-only", "selector-invalid")):
        mode = selector if route != "selector-invalid" else selector + 4
        result = replay(raw, 0x26000000, SCENES[0], PACKED[0], 1, mode, 0, route)
        counts[route] += 1
        digest.update(json.dumps(result, separators=(",", ":")).encode())
    print(json.dumps({"image": IMAGE_SHA, "index": INDEX_SHA, "unicorn": uc.__version__,
                      "cases": counts, "observations_sha256": digest.hexdigest()}, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
