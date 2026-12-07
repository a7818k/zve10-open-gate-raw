# E1787 — VPH display stride and reverse traversal

The packaged ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
`0x635C6000` with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E0711 provides the AIF aperture context. The QEMU VPH renderer treats
`AIF(2)+0x48` as a signed 16-bit pitch. The original CPU code programs
a pair of independently updated halfwords in that word and its
`AIF(3)` counterpart.

Two original display paths call Thumb `0x63A47DF8` at
`0x63A48A3A` and `0x63A48AE0`, passing 1 and 0 respectively.
Inside it, `0x63A47F2C–0x63A47F64` calculates the byte deltas.
Let B be the unsigned halfword at record `+0x04` times the byte loaded
at `0x64496ABE` by `0x63A47EFA`. Let N be the byte at
`0x64496ABD` read at `0x63A47F34`. With record `+0x20` zero,
the routine computes `r8 = N×B` and `r7 = (N−1)×B`. With
`+0x20` nonzero, it negates both and adds
`(u16(record+0x0E)−1)×B` to the stored starting address at
`sp+0x0C`. Arithmetic is modulo 2³².

The runs enter the arithmetic with the byte multiplier in `r6`,
then enter the corresponding original caller slice with `r8/r7`
preserved. Each caller passes mode 2 or 3 and these two deltas to
`0x63D77AAC`. The helper's compare precedes the indexed prologue at
`0x63D77AAE`. Only mode 3 selects the second register.

| Mode | Original call | Register | Read and write PCs, in order |
| --- | --- | --- | --- |
| 2 | `0x63A47FFA` | `0xF3441348` | `0x63A2369C / A2 / B0 / B6` |
| 3 | `0x63A48028` | `0xF34413C8` | `0x63A236E4 / EA / F8 / FE` |

The first word read-modify-write replaces the low halfword with the
low 16 bits of `r8`, preserving the existing upper half. The second
replaces the high halfword with the low 16 bits of `r7`, preserving
the newly written lower half. Both writes are 32-bit. The other bank
retains its seed. The original caller separately submits `sb=(N−1)×B`
without negating it even on the reverse branch. Its programming
destination is outside this replay.

For B=1280 and N=2, forward produces `0x05000A00`. Reverse with
480 rows moves origin `0x80500000` to `0x80595B00` and produces
`0xFB00F600`. With B=131076 and N=3, the programmed value
`0x0008000C` distinguishes truncation from saturation. N=1 and
one reverse row give `0x0000FB00` with the original address preserved.

The resolved semantics are the firmware's byte arithmetic and
programmed words. The source and supported range of N, physical
interpretation of the upper halfword and fetched/displayed pixels
remain open. The page remains LOCATED. The exact function entry
`0x63A47DF8` qualifies as LOCATED for this partial contract.
The pre-prologue helper address `0x63D77AAC` and the inner four
word accessors have no proposed function credit.

## Reproduction

Save the Python block below as `verify.py`. Run `python verify.py path/to/av-cam.bin` with Unicorn 2.1.4. The
standalone verifier checks the image hash and instruction bounds,
then replays eight CPU-only cases. It checks the arithmetic registers,
the address update, the exact ordered memory accesses and the untouched
register in the other bank. The CPU executes bounded slices and stops
at the declared boundaries. There is no VPH device or scanout.


## Dashboard attribution

The indexed function at `0x63a47df8` is an 832-byte prologue candidate. The fixed Phase 0 assignment places it in **9R**. Its new `LOCATED` count belongs to that shard. The register page belongs to **2E** and retains its previous `LOCATED` maturity.


```python
"""Replay original VPH OSD pitch arithmetic and the paired register update."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R4, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_SB, UC_ARM_REG_SP

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RAM, MMIO, FACTOR = 0x10000000, 0xF3441000, 0x64496ABD
FIRST, SECOND = 0xF3441348, 0xF34413C8


def require(actual, expected):
    if actual != expected:
        raise ValueError(f"Observed {actual!r}, expected {expected!r}")


def replay(image, selector, reverse, pitch_halfwords, pixel_bytes, step, rows, line_origin):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    call, end = (0x63A47FF4, 0x63A47FFE) if selector == 2 else (0x63A48022, 0x63A4802C)
    spans = [(0x63A47F2C, 0x63A47F64), (call, end), (0x63D77AAC, 0x63D77AD4),
             (0x63A23698, 0x63A236BA), (0x63A236E0, 0x63A236EE), (0x63A236F4, 0x63A23702)]
    for page in {lo & ~0xFFF for lo, _ in spans} | {0x63A48000}:
        cpu.mem_map(page, 0x1000)
        cpu.mem_write(page, image[page-BASE:page-BASE+0x1000])
    for page in (RAM, MMIO, FACTOR & ~0xFFF):
        cpu.mem_map(page, 0x1000)
    sp = RAM + 0x800
    for reg, value in ((UC_ARM_REG_SP, sp), (UC_ARM_REG_R4, RAM), (UC_ARM_REG_R6, pixel_bytes)):
        cpu.reg_write(reg, value)
    for addr, data in ((FACTOR, bytes([step])), (RAM+4, pack("<H", pitch_halfwords)),
                       (RAM+0xE, pack("<H", rows)), (RAM+0x20, pack("<I", reverse)),
                       (sp+0xC, pack("<I", line_origin)), (FIRST, pack("<I", 0xBEEFD00D)),
                       (SECOND, pack("<I", 0xA51A3113))):
        cpu.mem_write(addr, data)
    accesses = []

    def instruction(machine, pc, width, _):
        if not any(lo <= pc < pc+width <= hi for lo, hi in spans):
            raise ValueError(f"Outside declared slice at {pc:#x}")

    def access(machine, kind, address, width, value, _):
        if MMIO <= address < MMIO+0x1000:
            writing = kind == UC_MEM_WRITE
            data = value if writing else int.from_bytes(machine.mem_read(address, width), "little")
            accesses.append((machine.reg_read(UC_ARM_REG_PC), writing, address, width, data))

    cpu.hook_add(UC_HOOK_CODE, instruction)
    cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    cpu.emu_start(0x63A47F2D, 0x63A47F64, count=32)
    require(cpu.reg_read(UC_ARM_REG_PC), 0x63A47F64)
    pitch = pitch_halfwords * pixel_bytes
    low, high = pitch * step, pitch * (step - 1)
    origin = line_origin
    if reverse:
        low, high = -low, -high
        origin = (origin + pitch * (rows - 1)) & 0xFFFFFFFF
    require(unpack("<I", cpu.mem_read(sp+0xC, 4))[0], origin)
    require(cpu.reg_read(UC_ARM_REG_SB), (pitch * (step-1)) & 0xFFFFFFFF)
    require(cpu.reg_read(UC_ARM_REG_R8), low & 0xFFFFFFFF)
    require(cpu.reg_read(UC_ARM_REG_R7), high & 0xFFFFFFFF)
    require(accesses, [])

    cpu.emu_start(call | 1, end, count=36)
    require(cpu.reg_read(UC_ARM_REG_PC), end)
    reg, initial, sites = ((FIRST, 0xBEEFD00D, (0x63A2369C, 0x63A236A2, 0x63A236B0, 0x63A236B6))
                           if selector == 2 else
                           (SECOND, 0xA51A3113, (0x63A236E4, 0x63A236EA, 0x63A236F8, 0x63A236FE)))
    partial = (initial & 0xFFFF0000) | (low & 0xFFFF)
    final = ((high & 0xFFFF) << 16) | (low & 0xFFFF)
    require(accesses, [(pc, bool(i & 1), reg, 4, value) for i, (pc, value) in
                       enumerate(zip(sites, (initial, partial, partial, final)))])
    other = SECOND if selector == 2 else FIRST
    require(unpack("<I", cpu.mem_read(other, 4))[0], 0xA51A3113 if selector == 2 else 0xBEEFD00D)
    print(f"mode={selector} reverse={reverse} pitch={pitch} factor={step} "
          f"origin={origin:#010x} {reg:#010x}={final:#010x}")


if __name__ == "__main__":
    image = Path(sys.argv[1]).read_bytes()
    require(sha256(image).hexdigest(), DIGEST)
    for mode in (2, 3):
        for reverse in (0, 1):
            replay(image, mode, reverse, 640, 2, 2, 480, 0x80500000)
        replay(image, mode, 0, 0x8001, 4, 3, 7, 0x80500000)
        replay(image, mode, 1, 320, 4, 1, 1, 0x80500000)
```
