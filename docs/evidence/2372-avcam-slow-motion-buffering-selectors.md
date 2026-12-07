# E2372 — Slow-motion buffering selectors and reports

- **Date:** 2026-11-30

**Grade: OFFLINE / DECOMPILED.** Three of three indexed 9R Buffering strings have original-code report and formatting evidence. The enclosing dispatcher is bounded at its next callee. The proposal covers the tag only.

Both local ILCE-6400 2.00 updater extractions are 16,674,456 bytes and hash to `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The verifier uses original Thumb bytes at base `0x635c6000` and records the Unicorn version. The two input paths provide repeatability for one stock build.

At `0x638f6b6a`, the dispatcher loads the record pointer from owner +0x08. The byte at record +0x686 supplies bits 6:2 to the TBH at `0x638f6b7a`. Case 16 lands at `0x638f70dc`. The gate is the byte at +0x48. The report labels supply the field names below. The wider record type and physical units of its enum values remain open.

| Stock condition | Actual field load | Report address and call site | Selector at next call |
|---|---|---|---|
| Gate nonzero, raw-size word differs from 1 | +0x4c at `0x638f70e2` | SYNC_RAW_OUTPUT_SIZE, `0x63f13acb` via `0x638f70f8` | `0x21` |
| Gate nonzero, raw size 1, frame-rate word differs from 1 | +0x60 at `0x638f70e8` | 4K IMAGE_FRAME_RATE, `0x63f13a88` via `0x638f70f8` | `0x21` |
| Gate nonzero, both words 1 | Both loads | No report | `0x21` |
| Gate zero, rate 1, 2, 3, 4 respectively | +0x60 at `0x638f7100` | No report | `0x26`, `0x25`, `0x2b`, `0x2c` |
| Gate zero, other rate | +0x60 at `0x638f7100` | DFE IMAGE_FRAME_RATE, `0x63f13b12` via `0x638f711c` | `0x26` |

Read traces verify that the raw-size failure short-circuits the frame-rate load and that the zero-gate branch skips raw size. The neighboring case 17 starts at `0x638f7128`. With a nonzero gate and raw size 1, it skips the report and frame-rate load and supplies `0x28`.

The shared BL at `0x638f72d4` reaches `0x638f6984`. At its entry, r0 carries the selector, r1 preserves the dispatcher's fourth register argument, r2 carries the first stack argument's low byte, and r3 carries the record byte at +0x18. The three stack words hold the stock table value `0x63913405`, the second stack argument's low byte, and the sixth stack argument. The outer BL at `0x638fad70` has a direct stack restore and return immediately after the dispatcher call. The enclosing return value and the behavior of the downstream callee remain open.

The 20 fixtures include 14 reports and six quiet paths. Each report runs the original logger at `0x6393ff0c`, including signed decimal formatting of bounded 32-bit fixtures, and checks the NUL-terminated text and length at output entry `0x6393f794`. The verifier stops before output, then independently replays the post-report suffix with the captured dispatcher callee-saved registers and SP reinstated. A sentinel in r0 verifies the suffix overwrites it. Quiet cases reach the handoff in one run. Reads of the input record are observed and assignments to it are prohibited by its mapping. The real logger return, output transport, and downstream behavior were outside the replay.

The single S9R `Buffering` tag advances from LOCATED to DECOMPILED. Both `fa7efbe8` and `5af7c019` were checked for the three format addresses, dispatcher entry, and outer caller in the mapped ledgers. The matches are confined to the existing tag note. This proposal adds no function-inventory credit.

## Reproduction

Use Python assertions and Unicorn 2.1.4. Both independently extracted copies are the same ILCE-6400 v2.00 build. Each stock ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the Python fence as `verify.py` in a separate `PACKET` directory. Set `IMAGE_A` and `IMAGE_B` to the stock files and run from the repository root.

```sh
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

The identical receipts have SHA-256 `adaeda95c5707502d77f61a14e30348a7d9983deb8213820283f6fd56fab72fd`.

### verify.py

```python
"""Replay stock Buffering enum reports and the downstream argument handoff."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys
import unicorn
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
CHECK,WRITE,BOUNDARY=0x63754e9c,0x63754ece,0x63754ed0
START,SKIP,CONT=0x63754ee2,0x63754f0e,0x63754f00
TABLE,FLAG,GATE=0x63ee8e34,0x6445dfba,0x644124f0
LOGGER, OUTPUT = 0x6393ff0c, 0x6393f794
STACK,SP=0x13000000,0x13003c00
CODE=(0x63753000,0x63754000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,
      0x63abd000,0x63abe000,0x63abf000,0x63ac1000,0x63ac2000,0x63ac3000,0x63ac4000,
      0x635d8000,0x635d9000)
DATA=(0x63ee8000,0x63dd2000,0x63e39000,0x63e3a000,0x63ed8000,0x643a9000,
      0x64166000,0x643aa000,0x6455e000)
MUTABLE=((0x64166578,0x64166eb8),(0x643aa2c0,0x643aa2f6),(0x6455e6d4,0x6455e6dc),
         (0x6455e73c,0x6455e740))


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image



from unicorn.arm_const import UC_ARM_REG_R3

ENTRY, HANDOFF = 0x638f6b30, 0x638f6984
OWNER, RECORD = 0x13100000, 0x13101000
FORMATS = {0x63f13a88: '4KSuperSlowMotion[Buffering] error: IMAGE_FRAME_RATE',
           0x63f13acb: '4KSuperSlowMotion[Buffering] error: SYNC_RAW_OUTPUT_SIZE',
           0x63f13b12: 'DFE SuperSlowMotion[Buffering] error: IMAGE_FRAME_RATE'}
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
DISPATCH = (0x638f6000, 0x638f7000)
PAGES = tuple(p for p in CODE if p not in (0x63753000, 0x63754000))
RANGES = ((ENTRY, 0x638f6b7e), (0x638f70dc, 0x638f710c),
          (0x638f7110, 0x638f7134), (0x638f715e, 0x638f7162), (0x638f7164, 0x638f716c),
          (0x638f72a2, 0x638f72aa), (0x638f72be, 0x638f72c4),
          (0x638f72d4, 0x638f72d8))


def replay(image, flag, raw, rate, expected, fmt, dispatch=16):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in (*DISPATCH, *PAGES, *DATA, 0x63f13000, 0x645a3000):
        writable = any(page == lo & ~4095 for lo, _ in MUTABLE)
        vm.mem_map(page, 4096, 1 | (4 if page in (*DISPATCH, *PAGES) else 0) | (2 if writable else 0))
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 0x4000, 3)
    vm.mem_map(OWNER, 8192, 1)
    vm.mem_write(OWNER + 8, pack('<I', RECORD))
    vm.mem_write(RECORD + 0x686, bytes([0x81 | dispatch << 2]))
    vm.mem_write(RECORD + 0x18, b'\xba')
    vm.mem_write(RECORD + 0x48, bytes([flag]))
    vm.mem_write(RECORD + 0x4c, pack('<I', raw))
    vm.mem_write(RECORD + 0x60, pack('<I', rate))
    vm.mem_write(SP, pack('<6I', 0x93, 0x96, 0x98, 0x99, 1, 0xabba))
    for reg, value in zip(REGS, (OWNER, 0x1234, 0x5678, 0x9876)):
        vm.reg_write(reg, value)
    vm.reg_write(UC_ARM_REG_SP, SP)
    reads, trace, logs = [], [], []
    formatting = False
    result = {}
    preserved = {}
    value = raw if fmt == 0x63f13acb else rate
    signed = value if value < 2**31 else value - 2**32
    expected_text = f'FW: {FORMATS[fmt]}={signed} (enum)' if fmt else None

    def read(cpu, kind, address, size, value, _):
        reads.append([hex(address), size])

    def write(cpu, kind, address, size, value, _):
        assert STACK <= address <= SP - size or (
            formatting and any(lo <= address <= hi - size for lo, hi in MUTABLE))

    def instruction(cpu, pc, size, _):
        nonlocal formatting
        trace.append(pc)
        if pc == HANDOFF:
            assert cpu.reg_read(UC_ARM_REG_LR) == 0x638f72d9
            args = [cpu.reg_read(reg) for reg in REGS]
            assert args == [expected, 0x9876, 0x93, 0xba], args
            sp = cpu.reg_read(UC_ARM_REG_SP)
            assert bytes(cpu.mem_read(sp, 12)) == pack('<III', 0x63913405, 0x96, 0xabba)
            result['handoff'] = args
            result['stack_words'] = [0x63913405, 0x96, 0xabba]
            cpu.emu_stop()
        elif pc == LOGGER:
            assert not formatting and fmt
            assert [cpu.reg_read(reg) for reg in REGS[:2]] == [fmt, value]
            lr = cpu.reg_read(UC_ARM_REG_LR)
            assert lr == (0x638f7121 if not flag else 0x638f70fd)
            logs.append([hex(fmt), value, hex(lr)])
            for reg in (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7):
                preserved[reg] = cpu.reg_read(reg)
            formatting = True
        elif pc == OUTPUT:
            channel, ptr, length = [cpu.reg_read(reg) for reg in REGS[:3]]
            assert channel == 1 and length == len(expected_text)
            assert bytes(cpu.mem_read(ptr, length + 1)) == expected_text.encode() + b'\0'
            result['formatted'] = expected_text
            cpu.emu_stop()
        else:
            assert (formatting and pc & ~4095 in PAGES) or any(
                lo <= pc < pc + size <= hi for lo, hi in RANGES), hex(pc)

    vm.hook_add(UC_HOOK_MEM_READ, read, begin=OWNER, end=RECORD + 4095)
    vm.hook_add(UC_HOOK_MEM_WRITE, write)
    vm.hook_add(UC_HOOK_CODE, instruction)
    vm.emu_start(ENTRY | 1, 0, count=120000)
    assert 0x638f6b7a in trace
    assert (0x638f70dc if dispatch == 16 else 0x638f7128) in trace
    if fmt:
        assert trace[-1] == OUTPUT and len(logs) == 1
        assert 0x6393ff30 in trace
        # Independently stage the enclosing stack at the post-report suffix.
        # The output transport and logger epilogue were outside the first run.
        formatting = False
        vm.reg_write(UC_ARM_REG_SP, SP - 0x50)
        vm.reg_write(UC_ARM_REG_R0, 0xdeadbeef)
        for reg, value in preserved.items():
            vm.reg_write(reg, value)
        vm.emu_start(int(logs[0][2], 16), 0, count=32)
    assert trace[-1] == HANDOFF
    assert bool(logs) == bool(fmt)
    offsets = [(OWNER + 8, 4), (RECORD + 0x686, 1), (RECORD + 0x48, 1)]
    if flag:
        offsets.append((RECORD + 0x4c, 4))
    if dispatch == 16 and (not flag or raw == 1):
        offsets.append((RECORD + 0x60, 4))
    offsets.extend(((OWNER + 8, 4), (RECORD + 0x18, 1)))
    assert reads == [[hex(addr), size] for addr, size in offsets], reads
    return {'dispatch': dispatch, 'flag': flag, 'raw': raw, 'rate': rate, 'reads': reads,
            'logs': logs, 'staged_suffix': bool(fmt), **result}


def main(path):
    image = stock(path)
    cases = [replay(image, 0x80, 1, 1, 0x21, None),
             replay(image, 0x80, 1, 0xffffffff, 0x28, None, dispatch=17)]
    for value in (0, 2, 0x80000000, 0x7fffffff, 0xffffffff):
        cases.extend((replay(image, 1, value, 0xffffffff, 0x21, 0x63f13acb),
                      replay(image, 1, 1, value, 0x21, 0x63f13a88)))
        if value not in (1, 2, 3, 4):
            cases.append(replay(image, 0, 0xffffffff, value, 0x26, 0x63f13b12))
    for rate, selector in enumerate((0x26, 0x25, 0x2b, 0x2c), 1):
        cases.append(replay(image, 0, 0xffffffff, rate, selector, None))
    print(json.dumps({'sha256': SHA, 'unicorn': unicorn.__version__, 'cases': cases}, indent=2))


if __name__ == '__main__':
    main(sys.argv[1])
```
