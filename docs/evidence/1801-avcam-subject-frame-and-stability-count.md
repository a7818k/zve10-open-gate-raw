# E1801 — Subject-frame geometry and stabilization count

The input is the packaged ILCE-6400 v2.00 ORIL image, 16,674,456
bytes at `0x635C6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Both tags are UNMAPPED in S9R. Each proposal is limited to one
of four indexed original formats.

| Tag | Format and current coverage | Original producer |
| --- | --- | --- |
| `DRT` | `[DRT] target frame %d/%d/%d/%d.` at `0x63F71365`, 1/4 formats | The original method at `0x63B14F14` copies the fourth argument to r7. The null branch at `0x63B14F50` enters `0x63B14FFA`; it halves two object u16 values at `+0x30/+0x32` using unsigned shifts and writes them to `+0x20/+0x22`. It writes 24 to the following two halfwords. The original call at `0x63B1502E` passes these four resulting values to the logger as words after the format pointer on stack. |
| `CompFace` | `[CompFace] Stabilization mode (%d th time/%d)` at `0x63F6F8E1`, 1/4 formats | Original `0x63B0501C` is called by `0x63D9C2A2`. When its call at `0x63B05034` returns zero, the method increments its u8 count at `+0x15` with wrap and compares it unsigned against its u8 limit at `+0x14`. Counts at or below the limit reach `0x63B0507E` and pass the updated count and limit as words after the format pointer. Counts above the limit take the distinct branch at `0x63B0504A`. |

For DRT the replay starts at the original null test, then observes
the fallback field writes and logger entry. An odd input verifies
the downward truncation. The result supplies a fallback target frame
in the local object. The coordinate unit, upstream inputs, non-null
path and downstream targeting remain open.

For CompFace the replay starts after the zero-return test and
observes the count increment, inclusive limit, wrapping and
alternate branch. The above-limit case stops at the first
instruction of the other branch, before its callback. The return
source and meaning of the upstream measurement are outside the
slice. Neither logger body is executed.

These are partial LOCATED tag proposals. The other DRT formats name
timeout, target face and a human-body detection count. The other
CompFace formats name initialization, no detected body and expiry.
They receive no behavior credit. The separately studied
ScanlessDisabled tag is excluded. AF-map allocation or interrupt
messages and AFNR start/stop labels are outside the subject-state
cohort.

Run `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4.
It checks input identity, executes bounded original instruction
spans, and verifies ordered state writes, exact logger call and
arguments, and full original formats. The seven cases produce
receipt SHA-256
`2ac441dd0dd9938e9b5ecca344a48a74c8141acad2d5b6bc129ce8e8d18fadee`.

### verify.py

```python
"""Replay two original subject-state diagnostic slices."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R4, UC_ARM_REG_R7, UC_ARM_REG_SP

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OBJECT, STACK = 0x10000000, 0x10001000
LOGGER = 0x63DAC866


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual, expected))


def run(image, spans, fields, stops, writes, extra=()):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in {page for lo, hi in spans for page in range(lo & ~0xFFF, (hi+0xFFF) & ~0xFFF, 0x1000)} | {pc & ~0xFFF for pc in stops}:
        cpu.mem_map(page, 0x1000)
        cpu.mem_write(page, image[page-BASE:page-BASE+0x1000])
    for page in (OBJECT, STACK):
        cpu.mem_map(page, 0x1000)
    for offset, data in fields:
        cpu.mem_write(OBJECT+offset, data)
    for reg, value in [(UC_ARM_REG_R4, OBJECT), (UC_ARM_REG_SP, STACK+0x800), *extra]:
        cpu.reg_write(reg, value)
    observed, reached = [], []

    def instruction(machine, pc, width, _):
        if pc in stops:
            reached.append(pc)
            machine.emu_stop()
        elif not any(lo <= pc < pc+width <= hi for lo, hi in spans):
            raise AssertionError(f"Outside slice at {pc:#x}")

    def write(machine, _, addr, width, value, __):
        if not STACK <= addr < addr+width <= STACK+0x1000:
            observed.append((addr-OBJECT, width, value))

    cpu.hook_add(UC_HOOK_CODE, instruction)
    cpu.hook_add(UC_HOOK_MEM_WRITE, write)
    cpu.emu_start(spans[0][0] | 1, 0, count=40)
    expect(len(reached), 1)
    expect(observed, writes)
    return cpu, reached[0]


def report(cpu, image, call, fmt, text, channel, line, operands):
    expect(cpu.reg_read(UC_ARM_REG_LR), (call+4)|1)
    expect(tuple(cpu.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)),
           (1, channel, line))
    expected = (fmt, *operands)
    expect(unpack(f"<{len(expected)}I", cpu.mem_read(STACK+0x800, 4*len(expected))), expected)
    expect(image[fmt-BASE:].split(b"\0",1)[0], text)
    return [hex(call), hex(fmt), *operands]


def main(image):
    drt, face = [], []
    for x, y in ((640, 480), (1023, 719), (0, 1)):
        words = [x//2, y//2, 24, 24]
        cpu, pc = run(image, [(0x63B14F4E,0x63B14F52), (0x63B14FFA,0x63B15032)],
                      [(0x30,pack("<HH",x,y))], [LOGGER],
                      [(0x20+2*i,2,w) for i,w in enumerate(words)], [(UC_ARM_REG_R7,0)])
        expect(pc, LOGGER)
        drt.append([x,y,report(cpu,image,0x63B1502E,0x63F71365,b"[DRT] target frame %d/%d/%d/%d.",0x17,0xC2,words)])
    for previous, limit in ((0,3),(2,3),(3,3),(255,3)):
        count = (previous+1)&255
        bound = 0x63B0504A if count > limit else LOGGER
        cpu, pc = run(image, [(0x63B0503C,0x63B0504A),(0x63B0506A,0x63B05082)],
                      [(0x14,bytes([limit,previous]))], [LOGGER,0x63B0504A],
                      [(0x15,1,count)])
        expect(pc, bound)
        face.append([previous,limit,
                     report(cpu,image,0x63B0507E,0x63F6F8E1,b"[CompFace] Stabilization mode (%d th time/%d)",0xF,0xD5,[count,limit])
                     if pc == LOGGER else [hex(pc)]])
    return {"image_sha256":DIGEST,"DRT":drt,"CompFace":face}


if __name__ == "__main__":
    image = Path(sys.argv[1]).read_bytes()
    expect(sha256(image).hexdigest(), DIGEST)
    print(json.dumps(main(image),indent=2))
```
