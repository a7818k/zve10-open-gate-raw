# E1846 — Additional timecode report formats and callers

[E1845](1845-avcam-shared-timecode-report-fields.md) verifies the plain shared TCUB/RG frame, second, minute, and
hour formats at one original call family. Four distinct formats with
a dash after `[TCUB][RG]` have now been resolved in the same pinned
ILCE-6400 v2.00 image. A separate nearby call family uses the original
plain formats with a different operand base. Reusing the plain strings
adds call-site evidence without increasing distinct format coverage.

| Field | Dash format VA | Dash call VA | Byte from SP | Plain format VA | Additional plain call VA | Byte from r4 |
| --- | --- | --- | --- | --- | --- | --- |
| frame | 0x63ed1b4f | 0x636f4e54 | +0x14 | 0x63ed182e | 0x636f4344 | +0x18 |
| second | 0x63ed1b69 | 0x636f4e60 | +0x15 | 0x63ed1846 | 0x636f434e | +0x19 |
| minute | 0x63ed1b83 | 0x636f4e6c | +0x16 | 0x63ed185e | 0x636f4358 | +0x1a |
| hour | 0x63ed1b9d | 0x636f4e78 | +0x17 | 0x63ed1876 | 0x636f4362 | +0x1b |

All eight original sites pass the exact string in r0 and the zero-
extended byte for its hexadecimal substitution in r1. The portable
verifier starts each case at the literal-pointer load and stops at
0x63c154f4 before any reporter instruction. It checks the exact
instruction sequence, mode-bearing return address, two permitted read
addresses and widths, and both argument registers. Three fixtures
supply distinct bytes at the four positions in two cases and all zero
bytes in the third. The seeded registers and bytes establish local
routing only. The producers, encoding, and timecode progression lie
outside the tested windows.

Together with E1845 the eight distinct shared strings establish
8/74 TCUB and 8/39 RG indexed formats. There are two format families
and three observed call families. Keep both ledger grades at LOCATED
with no new weighted credit or function attribution. STOP (E1841) and
the separate E1822 formats are outside this coverage.

Run `python verify.py /path/to/av-cam.bin` with Python 3.15.2 and
Unicorn 2.1.4. The verifier is portable and requires no index.
The stock input SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The two 24-case receipts matched byte for byte with SHA-256
`7125bdddc0351a6989efec7295608159d12f06b5542992554d5a9f50917f5e67`.

### verify.py

```python
"""Check the original nominal video timecode report arguments."""
import hashlib
import json
from pathlib import Path
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RECORD = 0x10000000
STOP = 0x63C154F4
# start, call, literal VA, format VA, byte offset, field, source kind
SITES = (
    (0x636F4E4C, 0x636F4E54, 0x636F4E9C, 0x63ED1B4F, 0x14, "frame ", "stack"),
    (0x636F4E58, 0x636F4E60, 0x636F4EA0, 0x63ED1B69, 0x15, "second", "stack"),
    (0x636F4E64, 0x636F4E6C, 0x636F4EA4, 0x63ED1B83, 0x16, "minute", "stack"),
    (0x636F4E70, 0x636F4E78, 0x636F4EA8, 0x63ED1B9D, 0x17, "hour  ", "stack"),
    (0x636F433E, 0x636F4344, 0x636F4380, 0x63ED182E, 0x18, "frame ", "r4"),
    (0x636F4348, 0x636F434E, 0x636F4384, 0x63ED1846, 0x19, "second", "r4"),
    (0x636F4352, 0x636F4358, 0x636F4388, 0x63ED185E, 0x1A, "minute", "r4"),
    (0x636F435C, 0x636F4362, 0x636F438C, 0x63ED1876, 0x1B, "hour  ", "r4"),
)
FIXTURES = ((14, 29, 53, 21), (8, 35, 46, 17), (0, 0, 0, 0))


def verify(image):
    if not __debug__:
        raise RuntimeError("Run without -O to retain replay assertions.")
    assert hashlib.sha256(image).hexdigest() == DIGEST
    rows = []
    for start, call, literal, fmt, offset, name, source in SITES:
        prefix, first, source_reg = ("- ", 0x14, UC_ARM_REG_SP) if source == "stack" else ("", 0x18, UC_ARM_REG_R4)
        expected = f"[TCUB][RG]{prefix}tc {name} :%x".encode() + b"\0"
        assert image[fmt-BASE:fmt-BASE+len(expected)] == expected
        for fields in FIXTURES:
            vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            for page in {start & ~4095, STOP & ~4095}:
                vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
                vm.mem_write(page, image[page-BASE:page-BASE+4096])
            vm.mem_map(RECORD, 4096, UC_PROT_READ)
            vm.mem_write(RECORD, bytes(first) + bytes(fields))
            vm.reg_write(source_reg, RECORD)
            pcs, reads = [], []

            def code(cpu, pc, width, _):
                pcs.append(pc)
                if pc == STOP:
                    cpu.emu_stop()
                else:
                    assert start <= pc < pc + width <= call + 4

            def read(cpu, kind, addr, width, value, _):
                assert (addr, width) in {(literal, 4), (RECORD+offset, 1)}
                reads.append((addr, width))

            vm.hook_add(UC_HOOK_CODE, code)
            vm.hook_add(UC_HOOK_MEM_READ, read)
            vm.emu_start(start | 1, 0, count=8)
            assert pcs == [start, start+2, call-2, call, STOP]
            assert reads == [(literal, 4), (RECORD+offset, 1)]
            assert vm.reg_read(UC_ARM_REG_LR) == (call+4) | 1
            assert vm.reg_read(UC_ARM_REG_R0) == fmt
            operand = vm.reg_read(UC_ARM_REG_R1)
            assert operand == fields[offset-first]
            rows.append({"call": hex(call), "format": hex(fmt),
                         "source": source, "offset": hex(offset),
                         "fixture": fields, "operand": operand})
    return {"image_sha256": DIGEST, "stop": hex(STOP), "cases": rows}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```
