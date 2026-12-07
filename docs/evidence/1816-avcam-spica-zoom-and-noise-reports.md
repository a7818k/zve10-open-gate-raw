# E1816 — SPICA zoom and noise report arguments

This packet uses the packaged ILCE-6400 2.00 `av-cam.bin`,
16,674,456 bytes at `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The kernel vocabulary belongs to the debayer and detail paths mapped
under the imaging pipeline. The new claim is limited to two normal
YC reports of computed values at original reporter entry
`0x6393ff0c`.

| Function | Window start | Logger BL | Original format |
| --- | --- | --- | --- |
| `0x63992540` | `0x63992584` | `0x639925b0` | `0x63f296fe` — `YC: SA SPICA TapStep:%d, Zoom:%f, ZoomTH:%f, [Zoom]%d/%d` |
| `0x63993c14` | `0x63993d7e` | `0x63993db8` | `0x63f297af` — `YC: SA SPICA [Vol]zoom:%f, noiseY:%f, noiseC:%f, [Zoom]%d/%d` |

The two literal loads and PC adds resolve the formats in the actual
instruction paths. Neither format has an automatic cross-reference
in the corrected Phase 0 index. The raw bracket counts and indexed
inventory agree: Zoom occurs in both formats and Vol occurs only
in the second.

## TapStep and threshold

For finite binary32 values supplied at the original compare, the
window selects TapStep 1 when `s13 < s14`, otherwise 2.
The reporting gate is the exact word value 11 already held in `r3`
by the surrounding code. When enabled, `r0` is the format, `r1`
is TapStep and `r2/r3` contain the binary64 widening of `s13`
(Zoom). The first aligned binary64 stack slot holds the widening
of `s14` (ZoomTH). Original incoming `r1/r2` are saved as the
two raw words at stack offsets `+8/+0xc`. The fixture varies the
live gate, floats and word pair independently. The entry is after
the original reads of the gate and calculation of the zoom values.
Twelve of 60 cases reach the reporter. The other cases stop at
`0x639925b4` before any report stack writes.

## Zoom and noise volume

The second window reads the gate byte at `[r3+0x11]`. The original
converts the incoming unsigned word in `r0` to binary32 and multiplies
it in binary32 by incoming `s17`. The report is gated by exact
value 11. At the logger `r0` holds the format and `r2/r3` hold
the binary64 widening of incoming `s18` (zoom). The two initial
aligned binary64 stack slots hold the widening of incoming
`s16` (noiseY) and of the binary32 product (noiseC). The
original then passes the raw words at `[r4+0x768]` and
`[r4+0x76c]` in stack slots `+0x10/+0x14`.
Forty-eight of 240 cases reach the reporter. Other gate values
stop at `0x63993dbc` without reading the two raw words or writing
the report stack.

The bounded windows disclose exact diagnostic arguments. The
source calculations before entry, reporter formatting, tap
application, physical noise levels and output frames remain
outside the replay. No command maturity changes are proposed.
Both S9R tags support DECOMPILED for these local report contracts.

## Reproduction

Run with Python 3.15.2 and Unicorn 2.1.4.

```sh
python verify.py /path/to/av-cam.bin > receipt.json
python verify.py /path/to/av-cam.bin > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

The verifier pins the image, checks exact allowed data reads,
guest stack stores, branch or reporter boundaries and raw argument
bits. The two receipts are byte-identical with SHA-256
`60d3c28fdcb8182df7784d46f8222cacf151e081392cbce3fd5ff8db0eadc49d`.

### verify.py

```python
"""Verify original YC SPICA zoom and noise report operands."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
from sys import argv

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER, STACK, RECORD, CONTEXT = 0x6393ff0c, 0x10000000, 0x10001000, 0x10002000
SP = STACK + 0x800
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def f32(value):
    return unpack("<f", pack("<f", value))[0]


def bits(value):
    return unpack("<I", pack("<f", value))[0]


def double_words(value):
    return unpack("<II", pack("<d", f32(value)))


def replay(image, start, call, skip, registers, fields, reads, width, active):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {start & ~4095, *(address & ~4095 for address, _ in reads if address >= BASE),
                 LOGGER & ~4095}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    stack_initial = b"\xa5" * 24
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(SP, stack_initial)
    for page in {address & ~4095 for address, _ in fields}:
        vm.mem_map(page, 4096, u.UC_PROT_READ)
    for address, data in fields:
        vm.mem_write(address, data)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
    vm.reg_write(arm.UC_ARM_REG_FPSCR, 0)
    for register, value in registers:
        vm.reg_write(register, value)
    stop = LOGGER if active else skip
    pcs, seen_reads, written = [], [], []

    def code(cpu, pc, size, _):
        pcs.append(pc)
        if pc == stop:
            cpu.emu_stop()
        else:
            assert start <= pc and pc+size <= call+4, hex(pc)

    def read(cpu, kind, address, size, value, _):
        assert (address, size) in reads
        seen_reads.append((address, size))

    def write(cpu, kind, address, size, value, _):
        assert active and SP <= address < address+size <= SP+width
        written.extend(range(address, address+size))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(start|1, 0, count=64)
    assert pcs[-1] == stop and seen_reads == reads
    assert sorted(written) == (list(range(SP, SP+width)) if active else [])
    if active:
        assert pcs[-2] == call and vm.reg_read(arm.UC_ARM_REG_LR) == (call+4)|1
    registers = [vm.reg_read(reg) for reg in R[:4]]
    stack = bytes(vm.mem_read(SP,24))
    assert stack[width if active else 0:] == stack_initial[width if active else 0:]
    return registers, stack, stop


def tap_cases(image):
    result = []
    for gate, zoom, threshold, pair in product(
            (0,10,11,12,255), (0.75,1.25,2.9), (1.25,2.9), ((1600,800),(3120,2191))):
        a, b = pair
        active = gate == 11
        registers = ((R[1],a),(R[2],b),(R[3],gate),
                     (arm.UC_ARM_REG_S13,bits(zoom)),(arm.UC_ARM_REG_S14,bits(threshold)))
        r, stack, stop = replay(image,0x63992584,0x639925b0,0x639925b4,registers,(),
                                [(0x63992644,4)] if active else [],16,active)
        if active:
            assert r == [0x63f296fe,1 if zoom < threshold else 2,*double_words(zoom)]
            assert stack[:16] == pack("<dII",f32(threshold),a,b)
        result.append(dict(gate=gate,zoom=bits(zoom),threshold=bits(threshold),pair=pair,
                           stop=stop,registers=r,stack=stack.hex()))
    return result


def noise_cases(image):
    result = []
    for gate, zoom, noise_y, count, scale, pair in product(
            (0,10,11,12,255), (1.1,2.4), (0.25,0.9), (0,7,29), (0.125,0.3),
            ((1536,768),(2992,2151))):
        a, b = pair
        active = gate == 11
        registers = ((R[0],count),(R[3],CONTEXT),(R[4],RECORD),
                     (arm.UC_ARM_REG_S16,bits(noise_y)),(arm.UC_ARM_REG_S17,bits(scale)),
                     (arm.UC_ARM_REG_S18,bits(zoom)))
        fields = ((CONTEXT+0x11,bytes([gate])),(RECORD+0x768,pack("<2I",a,b)))
        reads = [(CONTEXT+0x11,1)]
        if active:
            reads += [(0x63994054,4),(RECORD+0x768,4),(RECORD+0x76c,4)]
        r, stack, stop = replay(image,0x63993d7e,0x63993db8,0x63993dbc,registers,fields,reads,24,active)
        if active:
            assert r[0] == 0x63f297af and r[2:] == list(double_words(zoom))
            assert stack == pack("<ddII",f32(noise_y),f32(f32(count)*f32(scale)),a,b)
        result.append(dict(gate=gate,zoom=bits(zoom),noise_y=bits(noise_y),count=count,scale=bits(scale),
                           pair=pair,stop=stop,registers=r,stack=stack.hex()))
    return result


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image = Path(argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    for addr, text in (
        (0x63f296fe,b"YC: SA SPICA TapStep:%d, Zoom:%f, ZoomTH:%f, [Zoom]%d/%d"),
        (0x63f297af,b"YC: SA SPICA [Vol]zoom:%f, noiseY:%f, noiseC:%f, [Zoom]%d/%d"),
    ):
        assert image[addr-BASE:addr-BASE+len(text)+1] == text+b"\0"
    assert image.count(b"[Zoom]") == 2 and image.count(b"[Vol]") == 1
    tap, noise = tap_cases(image), noise_cases(image)
    print(json.dumps(dict(source_sha256=SHA,tap=tap,noise=noise),separators=(",",":")))
```
