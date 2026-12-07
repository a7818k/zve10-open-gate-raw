# E1786 — Secondary CamPig selection and image timing registers

The input is the packaged ILCE-6400 v2.00 `av-cam.bin`, ORIL v4
(16,674,456 bytes, base `0x635C6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`).
The three secondary pages have direct, instance-specific original
instruction evidence. Kagander's parallel mapping records the three pages at `LOCATED` maturity. This record adds an independently executed selection write and diagnostic read replays. [PR #202](https://github.com/ivica00/bionz-x-research/pull/202)

| Page | Original instruction and observed result | Boundary |
| --- | --- | --- |
| `0xF3100000` | In the original input callback at `0x6375BBF0`, the `[ctx+0x20] == 1` path with low two bits of `0xF312003C` clear reaches the two front-end stores. Calls at `0x6375BC46` and `0x6375BC5A` write 32-bit `+0x38` via `0x63CC3B76`, selecting `0xF3000000` and `0xF3100000` respectively. The low contribution is `max(1-u32(ctx+0x24),0)` for the primary and `max(1-u32(ctx+0x28),0)` for the secondary. Both add the same terms `r6 << 8` and `r5 << 16` with 32-bit wrapping. The earlier call at `0x6375BC14` provides `r6` from bit 8 of primary `+0x38`. | Replay enters the two-store slice with those incoming values supplied. The full callback, event cadence, producer at `0x63D67532` and physical meaning of the selection bits remain outside the replay. |
| `0xF3102000` | Original AIF W1/W2 diagnostics choose `0xF3102400/0xF3102480` for AIF1 and `0xF3002400/0xF3002480` for AIF0. Each reads 32-bit words at channel offsets `+0x00/+0x04/+0x10/+0x24/+0x2C` via PCs `0x63756FA8/FAA/FAC/FB2/FB4` and `0x63756FD2/FD4/FD6/FDC/FDE`, respectively. The logging arguments contain enable bit 0, run bit 31, and the three full words labelled `cuAdrs`, `size`, and `loop`. Formats resolve to `0x63EE93D6` and `0x63EE9410`. | Diagnostic reads establish channel identity and the values passed to the logger. Programming, units, transfer progress and physical addresses beyond the read values are outside the replay. |
| `0xF3121000` | Original IIF SGC1 diagnostics at `0x63756D24–0x63756D4A` select `0xF3121200` for IIF1 and `0xF3120200` for IIF0. Word loads at `0x63756D2E/D30/D32/D34/D3A` read offsets `+0/+0x10/+0x10/+0x18/+0x20`. The last two words are logged as `hqvq` and `hvcyc` respectively (format at `0x63EE9135`). Packaged constructor call `0x6375B8A6` passes `0xF3121000` for the second object; `0x6375B72A` passes `0xF3120000` for the first. | The tested slice starts at the SGC1 selector. The enclosing diagnostic at `0x63756CB8` has setup stores including `0x63756CCA` to `0xF3121214`. No effect of those stores is assumed. The original secondary timing writer and a complete start/update contract remain open. |

E0568 supplies the original primary write at `0x63CC2D2C` to
`0xF3120220`. In the package replay, the operands 839 and 1429
encode `0x03470595`, matching E0568. These are encoded SGC cycle
counts. Active, cropped or delivered pixel dimensions require separate
evidence. E0723 uses a camera-capture file of SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`.
Its writer and no-change-gate PCs apply to that input. In the packaged
file, for example, `0x63CD46F8` is a comparison.

## Reproduction

Save the Python block below as `verify.py`. Run the verifier with Python and Unicorn 2.1.4 against
the extracted file. The verifier is standalone and needs only the
original input. It checks the full hash, bounds execution to the named
instruction slices and verifies exact word access order, address,
width and value. Diagnostic slices stop at the original logger call
and compare the format plus register and stack arguments. Synthetic
memory words make the selected bank, field shifts and per-path values
observable. No device, DMA, clocks or interrupts are attached.

```sh
python verify.py path/to/av-cam.bin
```

The 10 cases are W1, W2 and SGC1 diagnostics for both instances,
three contrasting two-front-end selections, and the primary cycle
word writer. The successful receipt ends with primary
`0x63CC2D2C → 0xF3120220 = 0x03470595`. Keep the paired
`0xF3003000/0xF3103000` table leads and broader page contracts open.


```python
"""Replay original camera input slices in isolated Unicorn pages."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
    UC_ARM_REG_R6, UC_ARM_REG_SP,
)

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RAM = 0x10000000
FRONT = (0xF3000000, 0xF3100000)
REGISTERS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def require(actual, expected):
    if actual != expected:
        raise ValueError(f"Observed {actual!r}, expected {expected!r}")


def run(image, start, stop, spans, registers, words, expected):
    machine = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in {lo & ~0xFFF for lo, _ in spans} | ({0x63757000} if 0x63756F9E <= start <= 0x63756FC8 else set()):
        machine.mem_map(page, 0x1000)
        machine.mem_write(page, image[page-BASE:page-BASE+0x1000])
    machine.mem_map(RAM, 0x1000)
    pages = {address & ~0xFFF for address in words if address >= 0xF0000000}
    for page in pages:
        machine.mem_map(page, 0x1000)
    sp = RAM + 0x800
    machine.reg_write(UC_ARM_REG_SP, sp)
    for register, value in registers.items():
        machine.reg_write(register, value)
    for address, value in words.items():
        machine.mem_write(address, pack("<I", value))
    observed = []

    def step(uc, pc, width, _):
        if not any(lo <= pc < pc + width <= hi for lo, hi in spans):
            raise ValueError(f"Outside allowed slice at {pc:#x}")

    def access(uc, kind, address, width, value, _):
        if address & ~0xFFF in pages:
            direction = "write" if kind == UC_MEM_WRITE else "read"
            data = value if kind == UC_MEM_WRITE else int.from_bytes(uc.mem_read(address, width), "little")
            observed.append((uc.reg_read(UC_ARM_REG_PC), direction, address, width, data))

    machine.hook_add(UC_HOOK_CODE, step)
    machine.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    machine.emu_start(start | 1, stop, count=80)
    require(machine.reg_read(UC_ARM_REG_PC), stop)
    require(observed, expected)
    print(f"{start:#010x}..{stop:#010x}", [(hex(pc), op, hex(addr), n, hex(v)) for pc, op, addr, n, v in observed])
    return machine, unpack("<3I", machine.mem_read(sp, 12))


def diagnostic(image, start, stop, instance, words, expected, format_string, args, stack):
    machine, stack_words = run(image, start, stop, [(start, stop)], {UC_ARM_REG_R4: instance},
                               words, expected)
    require(stack_words, stack)
    fmt, *logged = [machine.reg_read(reg) for reg in REGISTERS]
    require(tuple(logged), args)
    require(image[fmt-BASE:].split(b"\0", 1)[0], format_string)


def main(image):
    for instance, front in enumerate(FRONT):
        for label, start, stop, channel, sites in [
            (b"W1", 0x63756F9E, 0x63756FC4, 0x400, (0x63756FA8, 0x63756FAA, 0x63756FAC, 0x63756FB2, 0x63756FB4)),
            (b"W2", 0x63756FC8, 0x63756FF0, 0x480, (0x63756FD2, 0x63756FD4, 0x63756FD6, 0x63756FDC, 0x63756FDE)),
        ]:
            base = front + 0x2000 + channel
            en, active = (0xF1, 0x71) if instance == 0 else (0xFE, 0x80000023)
            fields = dict(zip((0, 4, 0x10, 0x24, 0x2C),
                              (en, active, 0x12340000 + channel, 0x400 + instance, 6)))
            diagnostic(image, start, stop, instance, {base + k: v for k, v in fields.items()},
                       [(pc, "read", base + k, 4, v) for pc, (k, v) in zip(sites, fields.items())],
                       b"FW: AIF%d " + label + b" en:%d,run:%d,cuAdrs:%08x,size:%08x,loop:%04x",
                       (instance, en & 1, active >> 31), (fields[0x10], fields[0x24], fields[0x2C]))
        base = 0xF3120200 + instance * 0x1000
        cyc = (839 << 16) | (1429 + instance)
        fields = {0: 1, 0x10: (0x34 << 16) | instance, 0x18: 0x00650045, 0x20: cyc}
        diagnostic(image, 0x63756D24, 0x63756D4A, instance, {base + k: v for k, v in fields.items()},
                   [(pc, "read", base + k, 4, fields[k]) for pc, k in
                    zip((0x63756D2E, 0x63756D30, 0x63756D32, 0x63756D34, 0x63756D3A),
                        (0, 0x10, 0x10, 0x18, 0x20))],
                   b"FW: IIF%d SGC1 act:%d,start:%d,status:%d,hqvq:%08x,hvcyc:%08x",
                   (instance, 1, instance), (0x34, 0x00650045, cyc))

    a, b = FRONT
    for first, second, shared, incoming in [(0, 1, 1, 0), (2, 0, 0, 1), (0, 0, 1, 1)]:
        run(image, 0x6375BC34, 0x6375BC5E, [(0x6375BC34, 0x6375BC5E), (0x63CC3B6E, 0x63CC3B7A)],
            {UC_ARM_REG_R4: RAM, UC_ARM_REG_R5: shared, UC_ARM_REG_R6: incoming},
            {RAM + 0x24: first, RAM + 0x28: second, a + 0x38: 0, b + 0x38: 0},
            [(0x63CC3B76, "write", base + 0x38, 4, int(count == 0) | incoming << 8 | shared << 16)
             for base, count in zip(FRONT, (first, second))])

    run(image, 0x63CC2D28, 0x63CC2D30, [(0x63CC2D28, 0x63CC2D30)],
        {UC_ARM_REG_R0: 0xF3120000, UC_ARM_REG_R1: 1429, UC_ARM_REG_R2: 839},
        {0xF3120220: 0}, [(0x63CC2D2C, "write", 0xF3120220, 4, 0x03470595)])


if __name__ == "__main__":
    original = Path(sys.argv[1]).read_bytes()
    require(sha256(original).hexdigest(), DIGEST)
    main(original)
```
