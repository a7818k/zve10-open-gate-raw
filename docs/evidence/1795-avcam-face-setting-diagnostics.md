# E1795 — Face detection and face-priority diagnostic comparisons

The three S2C tags are distinct single-format strings in the ILCE-6400
2.00 `av-cam.bin` loaded at `0x635c6000`. The 16,674,456-byte image
has SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
[E1777](1777-avcam-compound-imaging-and-lens-correction.md) established the ordinary setting entries and original
checker calls. The table records the original format addresses and operands
of those checkers.

| Tag | Setting | Row | Checker | Current byte | Format | Name |
| --- | --- | --- | --- | --- | --- | --- |
| `face_det_on_internal` | `0x40f5` | `0x64578178` | `0x63bda4c4` | `0x644083d6` | `0x63f8244f` | `0x63f8598f` |
| `face_det_on_fc_internal` | `0x411a` | `0x64578188` | `0x63bda510` | `0x644083d7` | `0x63f82490` | `0x63f86421` |
| `face_priority_tracking_mode` | `0x40b6` | `0x64577d98` | `0x63bd9184` | `0x64408402` | `0x63f80b47` | `0x63f85886` |

Each original format is `FW: LiroSeq ParamCheckErr@%s[<tag>] cur:%d req:%d`.
Replay begins at original caller `0x63be0d42`; its `blx r3` at
`0x63be0d46` reaches the row's checker. The replay supplies a private
copy of the exact 16-byte row and varies only its marker at offset 9,
which is zero in all three original rows. The original helper at
`0x63be0c7c` returns the context base `0x64407c40`. Every checker
returns to `0x63be0d48` without reading the two value bytes unless the
marker is exactly 1.

With marker 1, all three read unsigned bytes at request offset 8 and at
the current address listed above. All normalize the current byte with
`current != 0`. The two internal face-detection checks use
`request != 0`; face-priority tracking uses `request == 1`. Equal
normalized values return to the caller. Both mismatch directions
tail-branch to `0x6393ff0c` with `(r0,r1,r2,r3)` equal to the original
format pointer, checker-name pointer, normalized current and normalized
request. The two ordered numeric pairs are `(0,1)` and `(1,0)`;
noncanonical bytes such as 2 and 255 never appear in the diagnostic.

Each checker was exercised with the Cartesian product of current and
requested bytes `0, 1, 2, 127, 128, 255` and marker bytes `0, 1, 2, 255`.
The 432 runs include 10 logger stops per internal face-detection tag
and 26 for the priority-tracking tag. Every other run stops on normal
return. The verifier checks the original call path and permitted reads
and stack writes. It stops before executing the logger or the caller's
next instruction, so reports no formatting, setting update, downstream
face detection or persistent state changes. Marker 1 is an offline
fixture and gives no evidence about hardware use of this path.

Run the standalone verifier with Python 3.15.2 and Unicorn 2.1.4.
The verifier needs only the supplied image and produces a deterministic
JSON receipt.

```sh
python verify.py --image /path/to/av-cam.bin --out face-check-receipt.json
```

Each tag supports DECOMPILED maturity for its exact diagnostic contract.
Command, function and broad FACE-family credit are outside this record.

### verify.py

```python
"""Replay three original face-setting checker call boundaries."""
from argparse import ArgumentParser
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import unpack_from

from unicorn import (
    Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_HOOK_CODE,
    UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
)
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R5,
    UC_ARM_REG_LR, UC_ARM_REG_SP,
)

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CALLER, RETURN, LOGGER = 0x63BE0D42, 0x63BE0D48, 0x6393FF0C
CONTEXT, GET_CONTEXT = 0x64407C40, 0x63BE0C7C
REQUEST, STACK, ROW_FIXTURE = 0x10000000, 0x10001000, 0x10002000
ROWS = (
    ("face_det_on_internal", 0x40F5, 0x64578178, 0x63BDA4C4, 0x63BDA4FE, 0x796, 0x63F8244F, 0x63F8598F, False),
    ("face_det_on_fc_internal", 0x411A, 0x64578188, 0x63BDA510, 0x63BDA54A, 0x797, 0x63F82490, 0x63F86421, False),
    ("face_priority_tracking_mode", 0x40B6, 0x64577D98, 0x63BD9184, 0x63BD91C0, 0x7C2, 0x63F80B47, 0x63F85886, True),
)


def cstring(image, address):
    return image[address-BASE:image.index(b"\0", address-BASE)].decode("ascii")


def verify_row(image, row, tag, cid, entry, fmt, name):
    assert unpack_from("<I", row)[0] == cid and row[9] == 0
    assert unpack_from("<I", row, 12)[0] == entry | 1
    assert cstring(image, fmt) == f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d"
    assert cstring(image, name).startswith("CheckSet")


def run(image, row, entry, end, offset, current, requested, marker):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    address = CONTEXT + offset
    for page in {entry & ~4095, CALLER & ~4095, LOGGER & ~4095}:
        vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in {REQUEST, STACK, ROW_FIXTURE, address & ~4095}:
        vm.mem_map(page, 4096)
    row_copy = bytearray(row)
    row_copy[9] = marker
    vm.mem_write(ROW_FIXTURE, bytes(row_copy))
    vm.mem_write(REQUEST + 8, bytes([requested]))
    vm.mem_write(address, bytes([current]))
    for reg, value in ((UC_ARM_REG_R0, REQUEST), (UC_ARM_REG_R5, ROW_FIXTURE),
                       (UC_ARM_REG_SP, STACK + 2048)):
        vm.reg_write(reg, value)
    trace, reads, writes = [], [], []

    def code(cpu, pc, size, _):
        trace.append(pc)
        if pc in (RETURN, LOGGER):
            if pc == LOGGER:
                assert cpu.reg_read(UC_ARM_REG_LR) == RETURN | 1
            cpu.emu_stop()
        else:
            assert any(lo <= pc and pc + size <= hi for lo, hi in (
                (CALLER, RETURN), (entry, end), (GET_CONTEXT, GET_CONTEXT+6)
            )), hex(pc)

    def read(cpu, kind, addr, size, value, _):
        assert any(lo <= addr and addr+size <= hi for lo, hi in (
            (ROW_FIXTURE+9, ROW_FIXTURE+10), (ROW_FIXTURE+12, ROW_FIXTURE+16),
            (REQUEST+8, REQUEST+9), (address, address+1), (STACK+2032, STACK+2048),
            (GET_CONTEXT+8, GET_CONTEXT+12), (end+(end%4 and 2), end+(end%4 and 2)+16),
        )), (hex(addr), size)
        reads.append((addr, size))

    def write(cpu, kind, addr, size, value, _):
        assert STACK+2032 <= addr and addr+size <= STACK+2048
        writes.append((addr, size))

    vm.hook_add(UC_HOOK_CODE, code)
    vm.hook_add(UC_HOOK_MEM_READ, read)
    vm.hook_add(UC_HOOK_MEM_WRITE, write)
    vm.emu_start(CALLER | 1, 0, count=40)
    assert trace[:4] == [CALLER, CALLER+2, CALLER+4, entry] and GET_CONTEXT in trace
    assert writes == [(STACK+2032+i, 4) for i in range(0, 16, 4)]
    assert vm.reg_read(UC_ARM_REG_SP) == STACK + 2048
    assert [r for r in reads if r[0] in (REQUEST+8, address)] == (
        [(REQUEST+8, 1), (address, 1)] if marker == 1 else []
    )
    registers = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
    return trace[-1], [vm.reg_read(reg) for reg in registers], trace


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    image = args.image.read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    receipt = {"image_sha256": SHA, "tags": {}}
    values = (0, 1, 2, 127, 128, 255)
    for tag, cid, row_va, entry, end, offset, fmt, name, equals_one in ROWS:
        row = image[row_va-BASE:row_va-BASE+16]
        verify_row(image, row, tag, cid, entry, fmt, name)
        results = []
        for current, requested, marker in product(values, values, (0, 1, 2, 255)):
            stop, regs, trace = run(image, row, entry, end, offset, current, requested, marker)
            cur = int(current != 0)
            req = int(requested == 1) if equals_one else int(requested != 0)
            if marker == 1 and cur != req:
                assert stop == LOGGER and regs == [fmt, name, cur, req], (tag, stop, regs)
            else:
                assert stop == RETURN and regs[0] == CONTEXT, (tag, stop, regs)
            results.append([current, requested, marker, stop, regs, trace])
        receipt["tags"][tag] = dict(setting=cid, row=row_va, existing_marker=row[9],
                                    caller=CALLER+4, entry=entry, current=CONTEXT+offset,
                                    format_address=fmt, format=cstring(image, fmt), name=cstring(image, name),
                                    cases=results)
    args.out.write_text(json.dumps(receipt, separators=(",", ":"))+"\n")
    print("Verified", sum(len(item["cases"]) for item in receipt["tags"].values()), "checker cases")


if __name__ == "__main__":
    main()
```
