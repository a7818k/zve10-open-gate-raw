# E0770 — Five white-balance parameter diagnostics

2026-11-28. The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at `0x635c6000`. All addresses below are guest virtual addresses. All input messages, initial settings and stacks used for execution are constructed fixtures.

Command 0x400c has a multi-field setter described in [E0767](0767-avcam-imaging-handler-stores.md). Its paired checker also tests independent fields. Each of the five tags below has one indexed format string in S9R. For each tag, the original comparisons and both branches establish exactly when that format reaches the logger and how its operands are formed. This evidence applies to the named diagnostics. Units, white-balance calculation, color rendering, and the remaining fields in the checker are outside the mapped slice.

A 36-case replay covers equality, isolated changes on either side, and disabled gates. A separate trace also tested all-ones operands with the correct load and extension for each side. Reproduction requires the original image and the stated Python packages.

## CheckSetWBMode comparison replay

The original ILCE-6400 2.00 row at 0x64577448 is
`(0x400c, 0x63bdef89, 1, 0x63bd68c5)` in little-endian order.
The checker first calls the original context getter at 0x63be0c7c, whose
PC-relative load returns 0x64407c40. Comparisons run only for r1=1.
Each matching comparison skips its corresponding diagnostic.

| Tag | Compare PC | Current address and load | Request offset and load | Format pointer |
| --- | --- | --- | --- | --- |
| wb_mode | 0x63bd68da | 0x64408264, u32 | 0x08, u8 | 0x63f7d3d2 |
| wb_adjust_LB | 0x63bd68f2 | 0x64408268, s8 | 0x09, s8 | 0x63f7d406 |
| wb_adjust_CC | 0x63bd690a | 0x64408269, s8 | 0x0a, s8 | 0x63f7d43f |
| wb_color_temp | 0x63bd695c | 0x64408270, u8 | 0x0f, u8 | 0x63f7d4fa |
| wb_daylight_level | 0x63bd6974 | 0x64408271, s8 | 0x10, s8 | 0x63f7d534 |

Use Python 3.15.2 with Unicorn 2.1.4. Supply the extracted ILCE-6400
2.00 av-cam.bin (16,674,456 bytes). Capstone 5.0.7 was used to inspect the
original loads, comparisons and equality branches.

```sh
python - /path/to/av-cam.bin <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from sys import argv
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_ERR_FETCH_UNMAPPED, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP)

image = Path(argv[1]).read_bytes()
assert sha256(image).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, entry, helper, logger = 0x635c6000, 0x63bd68c4, 0x63be0c7c, 0x6393ff0c
p, stack, ret, ctx = 0x1000000, 0x2000000, 0x3000000, 0x64407c40
assert unpack_from("<4I", image, 0x64577448-base) == (0x400c, 0x63bdef89, 1, entry | 1)
fields = (
    ("wb_mode", 0x63bd68da, 0x64408264, 4, 8, False, 0x63f7d3d2),
    ("wb_adjust_LB", 0x63bd68f2, 0x64408268, 1, 9, True, 0x63f7d406),
    ("wb_adjust_CC", 0x63bd690a, 0x64408269, 1, 10, True, 0x63f7d43f),
    ("wb_color_temp", 0x63bd695c, 0x64408270, 1, 15, False, 0x63f7d4fa),
    ("wb_daylight_level", 0x63bd6974, 0x64408271, 1, 16, True, 0x63f7d534),
)
compares = sorted([f[1] for f in fields] + [0x63bd6928, 0x63bd6946])
regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

def string(pointer):
    start = pointer - base
    assert 0 <= start < len(image)
    return image[start:image.index(b"\0", start)].decode("ascii")

def run(gate, changes):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for address in (entry & ~0xfff, helper & ~0xfff):
        cpu.mem_map(address, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(address, image[address-base:address-base+0x1000])
    cpu.mem_map(ctx & ~0xfff, 0x2000, UC_PROT_READ)
    cpu.mem_map(p, 0x1000, UC_PROT_READ)
    cpu.mem_map(stack, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    for address, count in changes:
        cpu.mem_write(address, (0xfe).to_bytes(count, "little"))
    for reg, value in ((regs[0], p), (regs[1], gate),
                       (UC_ARM_REG_SP, stack+0x800), (UC_ARM_REG_LR, ret | 1)):
        cpu.reg_write(reg, value)
    visited = []
    def trace(uc, pc, size, _):
        assert (entry <= pc and pc + size <= 0x63bd698a) or (
            helper <= pc and pc + size <= 0x63be0c82), hex(pc)
        if pc in compares:
            visited.append(pc)
    cpu.hook_add(UC_HOOK_CODE, trace)
    try:
        cpu.emu_start(entry | 1, 0, count=100)
    except UcError as error:
        assert error.errno == UC_ERR_FETCH_UNMAPPED, str(error)
    else:
        raise AssertionError("Expected the return or logger fetch boundary")
    return cpu.reg_read(UC_ARM_REG_PC), tuple(cpu.reg_read(r) for r in regs), visited

stop, operands, visited = run(1, [])
assert (stop, operands[0], visited) == (ret, ctx, compares)
for tag, compare, current, width, offset, signed, fmt in fields:
    assert string(fmt) == f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d"
    value = 0xfffffffe if signed else 0xfe
    changes = ((current, width), (p+offset, 1))
    for side, change in enumerate(changes):
        for gate in (0, 2):
            stop, operands, visited = run(gate, [change])
            assert (stop, operands[0], visited) == (ret, ctx, [])
        stop, operands, visited = run(1, [change])
        assert (stop, operands[:2]) == (logger, (fmt, 0x63f85606))
        assert string(operands[1]) == "CheckSetWBMode"
        assert operands[2:] == ((value, 0) if side == 0 else (0, value))
        assert visited == [pc for pc in compares if pc <= compare]
    assert run(1, changes)[::2] == (ret, compares)
    print(f"{tag} PASS, one-sided logger operand {value:#010x}")
PY
```

The code uses read-only request and current-state fixtures, a private
stack and two original executable pages. A byte of 0xfe reaches the logger
as 0x000000fe for unsigned loads and 0xfffffffe for signed loads. The
logger and synthetic return sentinel are unmapped instruction-fetch
boundaries. Daylight level uses a tail branch to that logger. The two
intervening signed halfword comparisons remain equal throughout these
trials and carry no diagnostic credit here. The replay covers the
checker-local behavior. Dispatcher acceptance, logging implementation
and physical camera behavior remain open.
