# E2070 — YDET normalization count-source boundary and local zero tests

E1838 verified the 40-word normalization and 32-byte conversion in an
interior slice of the original YDET routine. The corrected index contains
the 892-byte S9R owner at `0x63bc6200` with its native reference to
`YDET/EC_YDET.cpp`. This follow-up starts at the true entry and stops at
the first count-provider call. The enclosing function stays `LOCATED`.

The native prologue allocates its frame, zeros 40 u32 words at frame
`+0x24`, and initializes the mode word at `+0xc8`, halfword `+0xcc`,
and two bytes `+0xce/+0xcf` to 0, `0x300`, 0 and 0. At the original
call `0x63bc624a` the first four registers carry the supplied record
pointer and the frame addresses `+0x24/+0xcc/+0xc8`. The two additional
stack arguments are pointers to `+0xcf` and `+0xce`. The replay checks
these addresses, all 160 zeroed bytes and exact initialization at the
callee entry `0x63dc6f80` without running that entry. In the stock
instructions the wrapper tails to `0x63bedd04`. The producer's
actual count values and returned flags remain unverified. After that
call, the parent reads `+0xcf` at `0x63bc625c` and bypasses the
normalization when the byte is zero. These observations leave the
normalization's producer-to-return path open.

The first continuation calls to `0x63bc5fcc` and `0x63bc5bd8` are
already attributed by E1848/E1852 and E1838. The next pure arithmetic
leaves are zero tests at `0x63dbf540` (u32) and `0x63dbf558` (u8).
The parent calls the word leaf four times and the byte leaf once,
each with count 40. The parent complements bit 0 of each result
before storing the corresponding flag. In private records each leaf
returned 1 for 40 zeros and 0 on the first nonzero value. Scenarios
cover every position with 1, the high bit, and the width maximum,
plus position 40 outside the declared record span. The replay checks
the exact prefix read addresses and widths, absence of writes, restored
SP and native return. Neither leaf has an exact denominator row.
The packet proposes no new function grades or extra count.

Two independent stock ILCE-6400 v2.00 extractions match 16,674,456
bytes at base `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Each receipt has four source-boundary cases and 248 native leaf
returns. Receipt SHA-256
`6e21eeacbe8b3214de7909d8353ca8003b1ecf7c3d44219e42632845abebcd1f`.
No device source or continuation service executes.

From the repository root, use Python with Capstone 5.0.7 and Unicorn
2.1.4. Set `PACKET` to the supplied scripts' directory, `IMAGE_A`
and `IMAGE_B` to the stock extractions, and `INDEX_DIR` to a fresh
output directory.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite"
python "$PACKET/verify.py" "$IMAGE_A" > "$PACKET/receipt.json"
python "$PACKET/verify.py" "$IMAGE_B" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
```

### verify.py

```python
"""Verify the native YDET count-source boundary and two pure continuation leaves."""
import json
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, PRODUCER = 0x63bc6200, 0x63dc6f80
ZERO_WORDS, ZERO_BYTES = 0x63dbf540, 0x63dbf558
STACK, RECORD, END = 0x13000000, 0x13002000, 0x13003000
SP = STACK+0x1000
REGS = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)


def machine(image, pages):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(RECORD, 4096, u.UC_PROT_READ)
    vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(STACK, b"\xa5"*8192)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, END|1)
    return vm


def producer_boundary(image, selector):
    vm = machine(image, (0x63bc6000, 0x63ab8000, 0x63dc6000))
    for reg, value in zip(REGS, (selector, 64, RECORD, 0x1234)):
        vm.reg_write(reg, value)
    vm.mem_write(SP, pack("<III", RECORD+0x400, RECORD+0x404, 0x32e))
    seen = []

    def step(cpu, pc, size, _):
        seen.append(pc)
        if pc == PRODUCER:
            cpu.emu_stop()
        else:
            assert ENTRY <= pc < pc+size <= 0x63bc624e or 0x63ab877c <= pc < pc+size <= 0x63ab88c0, hex(pc)

    def write(cpu, kind, address, size, value, _):
        assert SP-0xf8 <= address < address+size <= SP

    vm.hook_add(u.UC_HOOK_CODE, step)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(ENTRY|1, END, count=2000)
    assert seen[-2:] == [0x63bc624a, PRODUCER]
    frame = vm.reg_read(a.UC_ARM_REG_SP)
    assert frame == SP-0xf8
    assert tuple(vm.reg_read(r) for r in REGS) == (RECORD, frame+0x24, frame+0xcc, frame+0xc8)
    assert unpack("<II", vm.mem_read(frame, 8)) == (frame+0xcf, frame+0xce)
    assert vm.mem_read(frame+0x24, 160) == bytes(160)
    assert vm.mem_read(frame+0xc8, 8) == pack("<IHBB", 0, 0x300, 0, 0)
    return {"selector": selector, "count_words_zeroed": 40, "stop": hex(PRODUCER)}


def scan(image, width, nonzero, value):
    entry = ZERO_WORDS if width == 4 else ZERO_BYTES
    vm = machine(image, (0x63dbf000,))
    data = bytearray(width*41)
    if nonzero is not None:
        data[nonzero*width:(nonzero+1)*width] = value.to_bytes(width, "little")
    vm.mem_write(RECORD, bytes(data))
    vm.reg_write(REGS[0], RECORD)
    vm.reg_write(REGS[1], 40)
    reads = []
    seen = []

    def step(cpu, pc, size, _):
        seen.append(pc)
        assert entry <= pc < pc+size <= entry+(24 if width == 4 else 22), hex(pc)

    def read(cpu, kind, address, size, value, _):
        reads.append((address, size))

    def write(cpu, kind, address, size, value, _):
        raise AssertionError(f"unexpected store {address:#x}")

    vm.hook_add(u.UC_HOOK_CODE, step)
    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(entry|1, END, count=300)
    good = nonzero is None or nonzero == 40
    assert vm.reg_read(a.UC_ARM_REG_PC) == END
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert vm.reg_read(REGS[0]) == int(good)
    assert reads == [(RECORD+i*width, width) for i in range(40 if good else nonzero+1)]
    return [width, nonzero, value, int(good), len(reads)]


def verify(image):
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    bounds = [producer_boundary(image, selector) for selector in (0, 1, 2, 3)]
    rows = []
    for width in (1, 4):
        rows.append(scan(image, width, None, 0))
        for nonzero in range(41):
            for value in (1, 1 << (8*width-1), (1 << (8*width))-1):
                rows.append(scan(image, width, nonzero, value))
    return {"image_sha256": SHA, "source_boundaries": bounds, "scan_cases": len(rows),
            "scans_sha256": sha256(json.dumps(rows).encode()).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Validate YDET's count-source edge, verified leaves and denominator membership."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, ENTRY, PRODUCER, SHA, ZERO_BYTES, ZERO_WORDS


def verify(image, index):
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    edges = (
        (0x63bc624a, "bl", PRODUCER), (0x63dc6f88, "b.w", 0x63bedd04),
        (0x63bc6392, "bl", 0x63bc5fcc), (0x63bc63a8, "bl", 0x63bc5bd8),
        (0x63bc63b0, "bl", ZERO_WORDS), (0x63bc63c2, "bl", ZERO_WORDS),
        (0x63bc63d4, "bl", ZERO_WORDS), (0x63bc63e4, "bl", ZERO_WORDS),
        (0x63bc63f4, "bl", ZERO_BYTES),
    )
    for pc, mnemonic, target in edges:
        insn = next(decoder.disasm(image[pc-BASE:pc-BASE+4], pc))
        assert (insn.mnemonic, insn.op_str) == (mnemonic, f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert db.execute("SELECT size FROM function WHERE va=?", (ENTRY,)).fetchall() == [(892,)]
        assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=0x63f7a9a2").fetchall() == [(ENTRY, 0x63bc62e8)]
        for address in (ZERO_WORDS, ZERO_BYTES):
            assert not db.execute("SELECT 1 FROM function WHERE va=?", (address,)).fetchall()
    return {"owner": hex(ENTRY), "indexed_size": 892, "unindexed_leaves": [hex(ZERO_WORDS), hex(ZERO_BYTES)]}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes(), sys.argv[2]), indent=2))
```
