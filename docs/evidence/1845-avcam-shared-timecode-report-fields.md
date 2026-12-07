# E1845 — Shared timecode report fields

Four stock ILCE-6400 v2.00 report formats carry both bracketed labels
`[TCUB][RG]`. The adjacent original Thumb windows load one unsigned
timecode byte through r6, form the format pointer using a PC-relative
literal, and call 0x63c154f4 with the format in r0 and the zero-extended
byte in r1.

| Printed field | Window start | Call | Format | Record offset |
| --- | --- | --- | --- | --- |
| tc frame | 0x636f4c78 | 0x636f4c7e | 0x63ed182e | 0x0c |
| tc second | 0x636f4c82 | 0x636f4c88 | 0x63ed1846 | 0x0d |
| tc minute | 0x636f4c8c | 0x636f4c92 | 0x63ed185e | 0x0e |
| tc hour | 0x636f4c96 | 0x636f4c9c | 0x63ed1876 | 0x0f |

The Phase 0 index supplies the first and third references at these
exact windows. The second and fourth are independently resolved from
the original literal loads at 0x636f4c82 and 0x636f4c96. The index groups
the surrounding code at 0x636f4c18, a candidate function boundary
outside the replay. Numeric operands are raw hexadecimal substitutions.
The field names come from the format text. This study establishes
neither how the record was produced nor any interpretation of its
encoding, frame rate, clock, or valid operating range.

The verifier starts at each three-instruction preparation and stops on
entry to the original reporting callee, before its first instruction.
It checks the exact four-byte literal and one-byte record access, the
execution path, return address, and both argument registers. Three
synthetic timecode records yield 12 bounded cases. The first two
distinguish all four byte positions and the third uses all zeros.

S9R has both rows UNMAPPED on main at 75134c4 and the latest comparison
branch at c757754. The four distinct shared formats support LOCATED
for TCUB (4 of 74) and RG (4 of 39), if the ledger credits a partial
tag from one exact ordinary report group. Count the four formats once
as evidence. No ownership claims apply to the other formats. E1822
uses distinct tags and report sites. E1841 covers the distinct STOP
format. The apparent CF patch size fields occur on failed dimension
checks and were excluded. PBX remains held for lack of exact reference.

Run `python verify.py /path/to/av-cam.bin` with Python 3.15.2 and Unicorn
2.1.4. The original stock image SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The verifier uses the stock flat image and requires no index or other
repository files. Two receipts matched with SHA-256
`fe4b3905f54c552e9e711adf91df032071172d23da0364c0830ef00075496841`.

### verify.py

```python
"""Check the original nominal video timecode report arguments."""
import hashlib
import json
from pathlib import Path
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R6, UC_ARM_REG_LR

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RECORD = 0x10000000
STOP = 0x63C154F4
SITES = (
    (0x636F4C78, 0x636F4C7E, 0x636F4CEC, 0x63ED182E, 0x0C, "frame "),
    (0x636F4C82, 0x636F4C88, 0x636F4CF0, 0x63ED1846, 0x0D, "second"),
    (0x636F4C8C, 0x636F4C92, 0x636F4CF4, 0x63ED185E, 0x0E, "minute"),
    (0x636F4C96, 0x636F4C9C, 0x636F4CF8, 0x63ED1876, 0x0F, "hour  "),
)
FIXTURES = ((14, 29, 53, 21), (8, 35, 46, 17), (0, 0, 0, 0))


def verify(image):
    assert hashlib.sha256(image).hexdigest() == DIGEST
    rows = []
    for start, call, literal, fmt, offset, name in SITES:
        expected = f"[TCUB][RG]tc {name} :%x".encode() + b"\0"
        assert image[fmt-BASE:fmt-BASE+len(expected)] == expected
        for fields in FIXTURES:
            vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            for page in {start & ~4095, STOP & ~4095}:
                vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
                vm.mem_write(page, image[page-BASE:page-BASE+4096])
            vm.mem_map(RECORD, 4096, UC_PROT_READ)
            vm.mem_write(RECORD, bytes(12) + bytes(fields))
            vm.reg_write(UC_ARM_REG_R6, RECORD)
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
            assert pcs == [start, start+2, start+4, call, STOP]
            assert reads == [(literal, 4), (RECORD+offset, 1)]
            assert vm.reg_read(UC_ARM_REG_LR) == (call+4) | 1
            assert vm.reg_read(UC_ARM_REG_R0) == fmt
            operand = vm.reg_read(UC_ARM_REG_R1)
            assert operand == fields[offset-12]
            rows.append({"call": hex(call), "format": hex(fmt), "offset": hex(offset),
                         "fixture": fields, "operand": operand})
    return {"image_sha256": DIGEST, "stop": hex(STOP), "cases": rows}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```
