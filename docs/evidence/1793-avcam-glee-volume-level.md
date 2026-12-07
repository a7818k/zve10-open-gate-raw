# E1793 — GleeOutput volume-level selection

The packaged ILCE-6400 v2.00 `av-cam.bin` is ORIL v4 at
`0x635C6000`, 16,674,456 bytes, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

[E0784](0784-avcam-2f-glee-audio-driver-located.md) identifies the [AVIO] Glee audio family from the original
strings and cross-references. It lists `SetVolume` among the
GleeOutput names, places its referencing functions in
`0x63622850–0x63623124`, and lists the helper's indexed prologue
at `0x63620E74`. The runtime evidence here starts at the exact
setter entry `0x63622B24`, reached by `BL` at `0x6362220A`.
Its original `SetVolume` error format lives at `0x63E9A085`.
These name and address anchors connect the replay to E0784's
static family attribution.

At entry, `r0` is the object and `r1` points to the requested byte.
`0x63622B28–0x63622B30` caps the unsigned request at 15. Original
helper `0x63C119C8` reads byte `+0x20` from the object referenced
by `[object+4]`. The setter computes the mode for `0x63620E70` as
follows.

| State | Mode |
| --- | --- |
| Referenced byte is nonzero | 2 |
| Referenced byte is zero and bit 2 of the word at object `+8` is set | 1 |
| Referenced byte is zero, bit 2 is clear and bit 0 is set | 0 |
| Otherwise | 2 |

The helper writes the capped byte at `0x6445CF55` before branching.
Modes 0 and 1 load the byte at `0x6445CF45+level` or
`0x6445CDC4+level`, respectively, and pass it to the call at
`0x63620E94`. Mode 2 skips that call and reaches `0x63620EC6`
with `r2=level` and `r3=2`. The later setter store at
`0x63622BA8` saves the capped level at object `+0x10` when those
calls return through the setter. The replay stops at the respective
helper calls, while that object byte still holds its initial value.

Run `python verify.py path/to/av-cam.bin` with Unicorn 2.1.4. Six
bounded fixtures distinguish the mode-bit priority, both tables,
override, zero and the level-15 cap. The tables use synthetic,
distinct byte sequences to identify the selected index. Factory
gain coefficients, physical channel selection, the downstream
callback and audible effects remain open.

E0784's five tag promotions account for the family attribution.
This replay supports one partial LOCATED function at the setter
entry. The helper enters at `0x63620E70`, four bytes before its
indexed prologue. There is no separate helper, tag, or page credit.

### verify.py

```python
"""Bounded replay of original GleeOutput volume preparation."""
from hashlib import sha256
from pathlib import Path
from struct import pack
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_SP

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RAM, RETURN = 0x10000000, 0x10001000
LEVEL = 0x6445CF55
TABLES = (0x6445CF45, 0x6445CDC4)
ENTRY, GET, APPLY = 0x63622B24, 0x63C119C8, 0x63620E70


def equal(actual, expected):
    if actual != expected:
        raise ValueError(f"Observed {actual!r}; expected {expected!r}")


def replay(image, requested, flag, routes, expected_mode):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    spans = [(ENTRY, 0x63622BAE), (GET, 0x63C119CE), (APPLY, 0x63620ECC)]
    for page in {a & ~0xFFF for a, _ in spans}:
        cpu.mem_map(page, 0x1000)
        cpu.mem_write(page, image[page-BASE:page-BASE+0x1000])
    cpu.mem_map(RAM, 0x1000)
    cpu.mem_map(LEVEL & ~0xFFF, 0x1000)
    cpu.mem_write(RAM+4, pack("<II", RAM+0x100, routes))
    cpu.mem_write(RAM+0x120, bytes([flag]))
    cpu.mem_write(RAM+0x200, bytes([requested]))
    cpu.mem_write(RAM+0x10, b"\xa5")
    cpu.mem_write(LEVEL, b"\xbd")
    for table, values in zip(TABLES, (bytes(range(16)), bytes(range(16, 32)))):
        cpu.mem_write(table, values)

    def bound(machine, pc, width, _):
        if not any(a <= pc < pc+width <= b for a, b in spans):
            raise ValueError(f"Outside original slices: {pc:#x}")

    cpu.hook_add(UC_HOOK_CODE, bound)
    for reg, value in ((UC_ARM_REG_R0, RAM), (UC_ARM_REG_R1, RAM+0x200),
                       (UC_ARM_REG_SP, RAM+0x900), (UC_ARM_REG_LR, RETURN|1)):
        cpu.reg_write(reg, value)
    cpu.emu_start(ENTRY|1, APPLY, count=45)
    equal(cpu.reg_read(UC_ARM_REG_PC), APPLY)
    level = min(requested, 15)
    equal((cpu.reg_read(UC_ARM_REG_R0), cpu.reg_read(UC_ARM_REG_R1)), (level, expected_mode))
    equal(bytes(cpu.mem_read(LEVEL, 1)), b"\xbd")
    stop = 0x63620E94 if expected_mode < 2 else 0x63620EC6
    cpu.emu_start(APPLY|1, stop, count=30)
    equal(cpu.reg_read(UC_ARM_REG_PC), stop)
    equal(bytes(cpu.mem_read(LEVEL, 1)), bytes([level]))
    equal(bytes(cpu.mem_read(RAM+0x10, 1)), b"\xa5")
    if expected_mode < 2:
        equal(cpu.reg_read(UC_ARM_REG_R0), level + 16*expected_mode)
    else:
        equal((cpu.reg_read(UC_ARM_REG_R2), cpu.reg_read(UC_ARM_REG_R3)), (level, 2))
    print(f"request={requested} flag={flag} routes={routes} level={level} mode={expected_mode} stop={stop:#010x}")


if __name__ == "__main__":
    image = Path(sys.argv[1]).read_bytes()
    equal(sha256(image).hexdigest(), DIGEST)
    for fixture in ((0, 0, 1, 0), (7, 0, 4, 1), (15, 0, 5, 1), (8, 0, 0, 2),
                    (6, 1, 5, 2), (16, 0, 1, 0)):
        replay(image, *fixture)
```
