# E0768 — Zoom, focus, exposure and capture handlers

2026-11-28. The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at `0x635c6000`. All addresses below are guest virtual addresses. All input messages, initial settings and stacks used for execution are constructed fixtures.

Two offline passes reproduced the same ordered accesses, stores and stop registers for 1,056 cases. The trials varied request byte +8 across 0, 1, 2, 3 and 255, independently varied multi-byte values, and seeded counters with 0, 123 and 255. Each run used the raw +4 Thumb handler from [E0767](0767-avcam-imaging-handler-stores.md) with an isolated message and settings memory. Clear-log returns and the first logger call were traced separately. In 0x40e7 and 0x4115, post-logger argument setup was checked in disassembly only. The 11 prefixes before a further call retain `LOCATED` maturity.

Several handlers print the same MovieAFSesibility label while writing different destinations. The S1B entries identify stores by address and width. A copied word described as a pointer in the log remains an uninterpreted word at this boundary. These runs do not establish enum meanings, checker or transport semantics, or effects beyond the handler.

| Review slice | Command IDs |
| --- | --- |
| Locate lens correction handler prefixes before shared recomputation | `0x40a1`, `0x40a2`, `0x40a3`, `0x40ab`, `0x40c7` |
| Locate object tracking and touch selection handler prefixes | `0x40a6`, `0x40bc`, `0x40cd` |
| Map shot transition command handlers | `0x40bf`, `0x40c0`, `0x40c1`, `0x40cf` |
| Map capture and recording settings | `0x40ad`, `0x40ae`, `0x40b0`, `0x40b2`, `0x40b3`, `0x40cc`, `0x40fd`, `0x4108`, `0x4134` |
| Map framing, angle and stabilization settings | `0x40af`, `0x40b5`, `0x40de`, `0x4114` |
| Map exposure and iris mode settings | `0x40a8`, `0x40ac`, `0x40b7`, `0x40be`, `0x410f`, `0x4115`, `0x4116`, `0x4137` |
| Map shutter limits and capture level settings | `0x40ce`, `0x40ed`, `0x40ee`, `0x40ef`, `0x4104` |
| Map strobe and external video light settings | `0x40a5`, `0x40f9`, `0x40fa` |
| Map direct zoom and ring drive settings | `0x40b9`, `0x40c9`, `0x40cb`, `0x40dc`, `0x40dd`, `0x40e7`, `0x4103` |
| Map zoom assist range, mode and cancel settings | `0x4111`, `0x4112`, `0x4113` |
| Map focus position and lens control settings | `0x40a7`, `0x40a9`, `0x40e9`, `0x4107`, `0x4117`, `0x411f`, `0x4124`, `0x4136` |
| Map movie autofocus and focus area settings | `0x40e4`, `0x40e5`, `0x40e6`, `0x4121`, `0x4128` |
| Map facial detection and tracking settings | `0x40b6`, `0x40f5`, `0x411a`, `0x4126`, `0x4127`, `0x4129`, `0x412a`, `0x412e` |
| Map eye autofocus and detection target settings | `0x4133`, `0x4135`, `0x4138`, `0x4139`, `0x413a` |
| Map white balance and underwater mode settings | `0x40ca`, `0x40d0`, `0x4131`, `0x4132` |
| Map picture control and optical filter settings | `0x40f0`, `0x40f1`, `0x40f4`, `0x40f7`, `0x4106`, `0x410b` |

## Reproduce mixed-width and conditional stores

This example runs the original ILCE-6400 2.00 `av-cam.bin` handlers for
`0x4104` and `0x412E` in a bounded Thumb fixture. Obtain the original
extracted image locally and pass its path as the single argument. The
example depends on Python, Capstone 5.0.7 and Unicorn 2.1.4. The source
image and any firmware extracts stay local.

`0x4104` loads seven individual bytes and assembles the second and third
fields in little-endian order. Its stores at `0x63BDBB52`,
`0x63BDBB6C` and `0x63BDBB7A` write a zero-extended byte, a 32-bit
value and a 16-bit value. `0x412E` compares the previous mode with the
supplied byte and with 2. Only a changed previous mode other than 2
increments the counter. The increment wraps modulo 256. The mode
store at `0x63BDB428` runs in all three cases.

The fixture supplies an aligned message pointer, a scratch stack and
only the state bytes needed by these two entry points. The firmware log
bit is clear. The test verifies original raw table rows, executed bytes,
byte-read order, write PCs, widths and values, and the return value
`r0=1`. Direct handler entry skips the table checker. Handler stores do
not establish wire validation, real state initialization or later imaging
effects.

Save as `check_avcam_imaging.py` and run
`python check_avcam_imaging.py PATH_TO_EXTRACTED_AV_CAM_BIN`.

```python
import hashlib
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
    UC_MEM_READ, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE,
    Uc,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP,
)

BASE = 0x635C6000
TABLE = 0x645773C8
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
GOT_LOG, LOG_CONTROL = 0x645A6BE0, 0x643334E8
PAYLOAD, STACK, RETURN = 0x10000000, 0x10002000, 0x10003000
COUNTER, MODE = 0x64408209, 0x64408403
THUMB = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
IMAGE = Path(sys.argv[1]).read_bytes()


def check(condition, message):
    if not condition:
        raise ValueError(message)


check(len(IMAGE) == 16674456 and hashlib.sha256(IMAGE).hexdigest() == DIGEST,
      "Image does not match the pinned ILCE-6400 2.00 ORIL image")
rows = {}
for offset in range(TABLE - BASE, TABLE - BASE + 285 * 16, 16):
    cid, handler, flag, checker = struct.unpack_from("<IIII", IMAGE, offset)
    check(cid not in rows, f"Duplicate command ID {cid:#x}")
    rows[cid] = (handler, flag, checker)


def replay(cid, entry, end, payload, initial, loads, reads, stores):
    handler, flag, checker = rows[cid]
    check(handler == (entry | 1) and flag in (0, 1) and checker & 1,
          f"Raw command row changed for {cid:#x}")
    machine = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    code = entry & ~0xFFF
    machine.mem_map(code, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    machine.mem_write(code, IMAGE[code - BASE:code - BASE + 0x1000])
    machine.mem_map(GOT_LOG & ~0xFFF, 0x1000, UC_PROT_READ)
    raw = IMAGE[GOT_LOG - BASE:GOT_LOG - BASE + 4]
    check(int.from_bytes(raw, "little") == LOG_CONTROL, "Logger GOT entry changed")
    machine.mem_write(GOT_LOG, raw)
    machine.mem_map(LOG_CONTROL & ~0xFFF, 0x1000, UC_PROT_READ)
    machine.mem_write(LOG_CONTROL + 0x32, b"\x00")
    machine.mem_map(PAYLOAD, 0x1000, UC_PROT_READ)
    machine.mem_write(PAYLOAD, payload)
    machine.mem_map(STACK, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    machine.mem_map(0x64407000, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
    for address, value in initial.items():
        machine.mem_write(address, bytes([value]))

    actual_loads, actual_reads, actual_stores = [], [], []
    faults = []

    def reject(engine, message):
        faults.append(message)
        engine.emu_stop()

    def instruction(engine, pc, size, _):
        if not entry <= pc < end:
            reject(engine, f"Unexpected instruction PC {pc:#x}")
            return
        decoded = list(THUMB.disasm(IMAGE[pc - BASE:pc - BASE + size], pc))
        if len(decoded) != 1 or decoded[0].mnemonic in {
            "bl", "blx", "svc", "hvc", "smc", "bkpt", "wfi", "wfe",
        }:
            reject(engine, f"Unexpected instruction at {pc:#x}")

    def access(engine, direction, address, size, value, _):
        pc = engine.reg_read(UC_ARM_REG_PC)
        limit = address + size
        if STACK <= address < limit <= STACK + 0x1000:
            return
        if direction == UC_MEM_READ:
            if PAYLOAD <= address < limit <= PAYLOAD + len(payload):
                actual_loads.append((address - PAYLOAD, size))
                return
            if address in initial and size == 1:
                actual_reads.append(address)
                return
            if ((address, size) in {(GOT_LOG, 4), (LOG_CONTROL + 0x32, 1)}
                    or end <= address < limit <= end + 0x30):
                return
        elif 0x64407000 <= address < limit <= 0x64409000:
            actual_stores.append((pc, address, size, value & ((1 << (size * 8)) - 1)))
            return
        reject(engine, f"Unexpected access at pc={pc:#x}, address={address:#x}")

    machine.reg_write(UC_ARM_REG_SP, STACK + 0x800)
    machine.reg_write(UC_ARM_REG_LR, RETURN | 1)
    machine.reg_write(UC_ARM_REG_R0, PAYLOAD)
    machine.hook_add(UC_HOOK_CODE, instruction)
    machine.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    machine.emu_start(entry | 1, RETURN, count=72)
    check(not faults, faults)
    check(machine.reg_read(UC_ARM_REG_PC) == RETURN, "No bounded return")
    check(machine.reg_read(UC_ARM_REG_R0) == 1, "Unexpected handler result")
    check(actual_loads == [(offset, 1) for offset in loads], actual_loads)
    check(actual_reads == reads, actual_reads)
    check(actual_stores == stores, actual_stores)


for field_bytes in ("138091a2b3c4d5", "02f42310fe985a"):
    fields = bytes.fromhex(field_bytes)
    replay(0x4104, 0x63BDBB48, 0x63BDBB96, bytes(8) + fields, {},
           [8, 10, 9, 11, 12, 13, 14], [], [
        (0x63BDBB52, 0x64407F2C, 4, fields[0]),
        (0x63BDBB6C, 0x64407F30, 4, int.from_bytes(fields[1:5], "little")),
        (0x63BDBB7A, 0x64407F34, 2, int.from_bytes(fields[5:7], "little")),
    ])

for old_mode, new_mode, increment in ((1, 3, True), (3, 3, False), (2, 3, False)):
    before = {MODE: old_mode, COUNTER: 0xFF}
    stores = [(0x63BDB41E, COUNTER, 1, 0)] if increment else []
    stores.append((0x63BDB428, MODE, 1, new_mode))
    replay(0x412E, 0x63BDB400, 0x63BDB446, bytes(8) + bytes([new_mode]), before,
           [8, 8], [MODE, COUNTER] if increment else [MODE], stores)

print("PASS: 5 original handler runs")
```
