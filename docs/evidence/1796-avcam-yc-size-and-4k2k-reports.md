# E1796 — YC size and 4K2K diagnostic fields

Source is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin` at base
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The original Thumb instructions were replayed offline with Python 3.15.2
and Unicorn 2.1.4. All observation stops use original instruction
addresses. The verifier supplies private memory for declared fixtures,
checks the instruction path and every data read through Unicorn hooks and rejects guest writes. Run with Python assertions enabled.

### APL_SIZE

Original function `0x63753948` has a gated group of 13
`YC: [APL_SIZE] <label> = 0x%x ` reports. It reads a byte at
`0x644124f0` and skips the group to `0x63753d8e` unless bit
`0x10` is set. The enabled path starts at `0x63753cf0`.
Each row in the table identifies the original format, the call to
`0x6393ff0c` and the raw word forwarded in `r1`.

| Label | Format VA | Call PC | Word source |
| --- | --- | --- | --- |
| BASE_TAR_SIZE | `0x63ee89c4` | `0x63753cfa` | `[r7+r8]` |
| BASE_MC__SIZE | `0x63ee89e9` | `0x63753d06` | `[r6+0x04]` |
| BASE_FMT_SIZE | `0x63ee8a0e` | `0x63753d12` | `[r6+0x08]` |
| BASE_MBL_SIZE | `0x63ee8a33` | `0x63753d1e` | `[r6+0x0c]` |
| BASE_REF_TANZ | `0x63ee8a58` | `0x63753d2a` | `[r6+0x10]` |
| SMAL_REF_SIZE | `0x63ee8a7d` | `0x63753d36` | `[r6+0x14]` |
| COPY_SRC_SIZE | `0x63ee8aa2` | `0x63753d42` | `[r6+0x18]` |
| REF_ROT_LEFT_ | `0x63ee8ac7` | `0x63753d4e` | `[r6+0x1c]` |
| REF_ROT_RIGHT | `0x63ee8aec` | `0x63753d5a` | `[r6+0x20]` |
| MV__TANZ_ADDR | `0x63ee8b11` | `0x63753d66` | `[r6+0x24]` |
| SRC_SHFT_XPOS | `0x63ee8b36` | `0x63753d72` | `[r6+0x28]` |
| SRC_SHFT_YPOS | `0x63ee8b5b` | `0x63753d7e` | `[r6+0x2c]` |
| LGR_DL_SIZE__ | `0x63ee8b80` | `0x63753d8a` | `[r6+0x30]` |

Two independently labeled word sets, including high-bit values, were
combined with flag bytes `0,4,16,255`. The four enabled cases each
reach all 13 calls with exact raw operands. The replay captures the
logger entry and then resumes at its saved return PC with unchanged
guest state until the final call. This is a sequence of bounded
diagnostic call sites, with the record construction, formatting and
logger effects outside the replay. Labels alone do not identify units,
whether a size encodes dimensions, or what produces rotation and shift.

### APL_UPDT and APL_PARM

The only `APL_UPDT` format at `0x63ee8dad` is
`YC: [APL_UPDT] BL_4K2K_FLAG(%d) = 0x%x `. The window in original
function `0x63754e34` starts at `0x63754ee2`, checks bit `0x04`
of the same byte at `0x644124f0` and goes directly to
`0x63754f0e` when clear. With the bit set, the call PC
`0x63754efc` forwards the selector from `r4` to `r1`
and the zero-extended byte `[0x6445dfba+r4]` to `r2`.
Both gates were exercised across selector values 0 and 1 and
flag-byte values 0, 1, 128 and 255. Replay starts after earlier
operations and does not establish the rules that select or write the
4K2K flag.

The selected `APL_PARM` format at `0x63ee8710` is
`YC: [APL_PARM] BL_4K2K_FLAG = 0x%x `. A bounded block inside
`0x637534cc` starts at `0x63753624`. Its call at `0x63753630`
reports the same byte table, indexed by `u32[sp+0x24]`, in `r1`.
The eight selector/flag cases verify this single adjacent format.
Earlier activity, other reports in the tag, allocation and release
are outside the slice.

### Reproduction

Use the standalone verifier with the supplied firmware and Unicorn.

```sh
python verify.py --image /path/to/av-cam.bin --out yc-picture-receipt.json
```

Two replays produce byte-identical receipts. SHA-256 is
`b859792df83f23a6b29144d566490413c441ffbcee83c98eaaa06cb5eac6f639`.
The results support DECOMPILED for the reporting contracts of APL_SIZE
and APL_UPDT, and LOCATED for APL_PARM. APL_REF and APL_TAR are
held because their ordinary reporting leads center on index and valid
table bookkeeping rather than the selected size and 4K2K parameters.

### verify.py

```python
"""Replay selected ordinary YC picture-parameter diagnostic slices."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import pack

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R4, UC_ARM_REG_R6,
    UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_LR, UC_ARM_REG_SP,
)

if not __debug__:
    raise RuntimeError("Run the verifier with assertions enabled")

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER, FLAGS, FOUR_K = 0x6393ff0c, 0x644124f0, 0x6445dfba
RECORD, STACK = 0x10000000, 0x10001000
SIZE_NAMES = (
    "BASE_TAR_SIZE", "BASE_MC__SIZE", "BASE_FMT_SIZE", "BASE_MBL_SIZE", "BASE_REF_TANZ",
    "SMAL_REF_SIZE", "COPY_SRC_SIZE", "REF_ROT_LEFT_", "REF_ROT_RIGHT", "MV__TANZ_ADDR",
    "SRC_SHFT_XPOS", "SRC_SHFT_YPOS", "LGR_DL_SIZE__",
)


def run(image, start, end, literals, fixture, regs, expected):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    code = {start & ~4095, literals[0] & ~4095, LOGGER & ~4095}
    for page in code:
        vm.mem_map(page, 4096)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in {addr & ~4095 for addr, _ in fixture}:
        assert page not in code
        vm.mem_map(page, 4096)
    for addr, data in fixture:
        vm.mem_write(addr, data)
    for reg, value in regs:
        vm.reg_write(reg, value)
    readable = [(addr, addr+len(data)) for addr, data in fixture] + [literals]
    reports, reads = [], []
    pc = start
    for _ in range(len(expected)+1):
        boundary = []

        def instruction(cpu, addr, size, user):
            if addr in (LOGGER, end):
                boundary.append(addr)
                cpu.emu_stop()
            else:
                assert start <= addr and addr+size <= end, hex(addr)

        def read(cpu, kind, addr, size, value, user):
            assert any(lo <= addr and addr+size <= hi for lo, hi in readable), (hex(addr), size)
            reads.append((addr, size))

        def write(cpu, kind, addr, size, value, user):
            raise AssertionError((hex(addr), size, value))

        hooks = [vm.hook_add(flag, handler) for flag, handler in (
            (UC_HOOK_CODE, instruction), (UC_HOOK_MEM_READ, read), (UC_HOOK_MEM_WRITE, write)
        )]
        vm.emu_start(pc | 1, 0, count=24)
        for hook in hooks:
            vm.hook_del(hook)
        assert len(boundary) == 1
        if boundary == [LOGGER]:
            assert vm.reg_read(UC_ARM_REG_LR) & 1
        if boundary == [end]:
            break
        pc = vm.reg_read(UC_ARM_REG_LR) & ~1
        site, *args = expected[len(reports)]
        actual = tuple(vm.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)[:len(args)])
        assert (pc-4, *actual) == (site, *args)
        reports.append((site, *actual))
        if pc == end:
            assert reports == expected
            return dict(reports=reports, reads=reads, stop=LOGGER)
        # Deliberate post-report continuation with no logger execution.
    assert boundary == [end] and reports == expected
    return dict(reports=reports, reads=reads, stop=end)


def string(image, addr):
    return image[addr-BASE:image.index(b"\0", addr-BASE)].decode("ascii")


def main():
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--image", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    image = args.image.read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    result = dict(image_sha256=SHA, reports={key: [] for key in ("APL_SIZE", "APL_UPDT", "APL_PARM")})
    size_formats = [0x63ee89c4+0x25*i for i in range(13)]
    for addr, name in zip(size_formats, SIZE_NAMES, strict=True):
        assert string(image, addr) == f"YC: [APL_SIZE] {name} = 0x%x "
    for gate in (0, 4, 0x10, 0xff):
        for seed in (0, 0x80000000):
            words = [seed+17*i for i in range(13)]
            expected = [(0x63753cfa+12*i, addr, words[i]) for i, addr in enumerate(size_formats)] if gate & 16 else []
            receipt = run(image, 0x63753cde, 0x63753d8e, (0x63754300, 0x63754338),
                          [(FLAGS, bytes([gate])), (RECORD, pack("<13I", *words))],
                          [(UC_ARM_REG_R6, RECORD), (UC_ARM_REG_R7, RECORD-12), (UC_ARM_REG_R8, 12)], expected)
            result["reports"]["APL_SIZE"].append(dict(gate=gate, seed=seed, **receipt))
    assert string(image, 0x63ee8dad) == "YC: [APL_UPDT] BL_4K2K_FLAG(%d) = 0x%x "
    assert string(image, 0x63ee8710) == "YC: [APL_PARM] BL_4K2K_FLAG = 0x%x "
    for core in (0, 1):
        for value in (0, 1, 0x80, 0xff):
            for gate in (0, 4):
                data = [(FLAGS, bytes([gate])), (FOUR_K+core, bytes([value]))]
                expected = [(0x63754efc, 0x63ee8dad, core, value)] if gate else []
                receipt = run(image, 0x63754ee2, 0x63754f0e if not gate else 0x63754f00,
                              (0x63754f30, 0x63754f3c), data, [(UC_ARM_REG_R4, core)], expected)
                result["reports"]["APL_UPDT"].append(dict(core=core, value=value, gate=gate, **receipt))
            receipt = run(image, 0x63753624, 0x63753634, (0x63753694, 0x6375369c),
                          [(STACK+0x24, pack("<I", core)), (FOUR_K+core, bytes([value]))],
                          [(UC_ARM_REG_SP, STACK)], [(0x63753630, 0x63ee8710, value)])
            result["reports"]["APL_PARM"].append(dict(core=core, value=value, **receipt))
    args.out.write_text(json.dumps(result, separators=(",", ":"))+"\n")
    print({tag: len(cases) for tag, cases in result["reports"].items()})


if __name__ == "__main__":
    main()
```
