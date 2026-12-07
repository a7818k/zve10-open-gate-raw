# E1794 — Scanless autofocus mode and threshold decisions

This packet uses the packaged ILCE-6400 v2.00 ORIL image at `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The denominator and maturity rules follow [E0759](0759-avcam-phase0-index-shards-and-research-map.md).

| Exact Thumb entry | Indexed size | Proposed maturity | Observed scope |
| --- | ---: | --- | --- |
| `0x635cb240` | 2,144 | LOCATED | Request selectors 2 and 4 reach the bounded branches below. |
| `0x63816ba0` | 108 | DECOMPILED | Scanless threshold enable, upper bound, lower bound, and bypass. |
| `0x6383a1c8` | 72 | DECOMPILED | Classifies original group, signed level and group-1 submode. |
| `0x63d03cac` | 18 | DECOMPILED | Returns one exactly when the classifier returns three. |
| `0x63d100e2` | 44 | DECOMPILED | Returns one when the signed level is greater than one. |

All five are exact prologue rows in shard 9R. Sizes are index metadata. The bounded instruction traces establish the executed limits. The proposed function credit is limited to these five original entries. The only tag proposed is `ScanlessDisabled` in shard 9R at DECOMPILED, with both indexed strings and their caller-side predicates witnessed. Additional calls and branch coverage add no entries. Under the current maturity weights the batch adds at most about 0.00137 percentage points from the five functions and 0.01203 points from the tag if every item starts UNMAPPED.

## Threshold and request selector 4

With signed level greater than one, group 1 maps submodes 4 and 5 to classes 1 and 3. Group 2 maps to class 2. The other classifier branches return zero. The classifier, class-3 predicate and signed level gate each matched 112 original invocations.

The original threshold gate uses bit 4 of the byte at `0x6442fa48+0x7b`, with class 3 bypassing the threshold even when the bit is set. When the gate applies, both signed 32-bit operands must satisfy `x <= max` and `y >= min`. The original reads two unsigned byte fields at config +0xbb and +0xba. The upper bound is twice +0xbb, or 256 when the field is zero. The lower bound is 256 times +0xba, or 2,000 when zero. Bypass returns one. The enumeration covers the values just below, exactly at and just above both cutoffs.

The direct threshold function matched 576 returns. The replay repeats those 576 cases through request selector 4 at request +0x3c, with x and y at +0x24 and +0x28. The original BL at `0x635cb33c` targets the veneer `0x63d035e8`, whose original B.W reaches the callee. At `0x635cb340` the threshold return matches the standalone oracle. At `0x635cb980` the internal r5 equals two for pass or zero for fail. The replay stops before the call at that address and its subsequent possible normalization of r5. This measurement is the local decision, before the final focus result.

## Mode selector and diagnostic tag

The request selector-2 slice starts with entry r0=1 and a staged request whose +0x3c equals 2. The initialized-once word at `0x64204104` is seeded to 1. The trace byte at `0x64490559+0xde` has bit 4 clear, with bit 6 tested both ways, and +0xec is zero. This fixes the earlier clock and trace paths.

- If configuration +0x7b bit 5 is clear, the original asks the producer at `0x637bc81c`. Its returned mode is compared to 4. A mismatch takes the first rejection with r0=3 and r2=0 at `0x6379d5d8`.
- If the first rejection was bypassed and configuration +0x77 is nonzero, the original calls that producer again at a different site. Mode 4 takes the second rejection with r0=3 and r2=18 at the same boundary.
- The other tested routes reach `0x6380d328`. The replay stops at that call entrance.

When trace bit 6 is set on a rejection, the original passes `0x63ef9a8a` or `0x63ef9ab8` to the logger at `0x6393ff0c`. The replay checks the exact NUL-terminated format and native LR at each boundary, then advances to that LR without executing the logger. The focus producer is intercepted at both calls, with independent fixture returns from the set 1, 3, 4 and 5. Neither producer behavior nor availability of every pair in stock operation is established. Mode 4 is identified as AF-A by both message branches.

The Cartesian matrix has 128 executions. It includes 64 first-getter injections, 40 second-getter injections and eight executions reaching both calls, covering four distinct two-getter pairs with trace on and off. The second call can return a different value from the first. The matrix reports 48 first rejections, 10 second rejections, 70 continuation stops and 29 format observations. Counts retain repeated effective paths when one of the two mode fixtures is unused. The 29 observations cover the tag's two indexed format instances.

## Reproduction

With the matching image and Unicorn 2.1.4, run `python replay.py /path/to/av-cam.bin > receipt.json`. Two runs produce identical JSON with SHA-256 `8e2f58ca8ee0bd9c2a526f153f02bd2c4b42652d7aa9483c62ed213d4e1df3f8`. Python assertions must be enabled.

The firmware image is read-only to the guest. Only pages intersecting the listed original Thumb ranges are executable, and every executed instruction is checked against those narrower ranges. The request and stack are non-executable. Native writes are limited to the 256-byte stack window below entry SP. The host seeds the fixture bytes through Unicorn before a run. The code hook stops before the designated executable boundary, and an expected execute-protection fault records a stop at a non-executable boundary. Other faults or an absent stop within 180 instructions fail the sample. Prepublication guard controls removed the classifier entry from the allowlist and narrowed the permitted stack range. They failed at classifier instruction `0x6383a1c8` and native store `0x302ff8`, respectively. There are no hardware or camera accesses.

Rebuild the index with `python -m tools.research.avcam_indexer build /path/to/av-cam.bin --out artifacts/analysis/af-index`. Verify that the five addresses and sizes in the table exist in the `function` table and attribute to 9R through `_signals`, `_own_domains` and `_propagate` in `tools.research.avcam_shards`. The direct AF caller is the BL at `0x637fb908`. The class-3 predicate calls the exact classifier at `0x63d03cae`. The classifier calls the signed gate at `0x6383a1f4`. The threshold enable helper calls the predicate at `0x63816686`. The threshold itself is reached through the veneer above. Capstone 5.0.7 Thumb decoding checks these exact sites. Query `string_tag` for `ScanlessDisabled` to check that the only two indexed string addresses are the ones observed above.

### replay.py

```python
"""Replay the ILCE-6400 2.00 scanless AF decisions with ordinary focus records."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack
import json
import sys

from unicorn import (
    Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_INVALID,
    UC_ERR_FETCH_PROT, UC_HOOK_MEM_WRITE, UC_MEM_FETCH_PROT, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R5, UC_ARM_REG_SP,
)

BASE = 0x635c6000
IMAGE = Path(sys.argv[1]).read_bytes()
assert len(IMAGE) == 16_674_456
assert sha256(IMAGE).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
HOST = 0x300000
SP = HOST + 0x3000
END = HOST + 0x80
REQUEST = HOST + 0x400
AF = 0x635cb240
THRESHOLD = 0x63816ba0
CLASSIFIER = 0x6383a1c8
PREDICATE = 0x63d03cac
SECOND_MODE = 0x63d100e2
CONFIG = 0x6442fa48
TRACE = 0x64490559
CLASS = 0x6453964c
STATE = 0x642fe7dc
regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
CODE = (
    (0x635cb240,0x635cb264), (0x635cb338,0x635cb360),
    (0x635cb378,0x635cb386), (0x635cb3a0,0x635cb3ae),
    (0x635cb3c4,0x635cb3fc), (0x635cb400,0x635cb410),
    (0x635cb8dc,0x635cb8e0), (0x635cb9f0,0x635cba0c),
    (0x63816678,0x63816696), (0x63816ba0,0x63816be6),
    (0x6383a1c8,0x6383a20a), (0x63856a8c,0x63856a98),
    (0x63856c14,0x63856c20), (0x638604f8,0x63860500),
    (0x63860568,0x6386057c), (0x63d035e8,0x63d035ec),
    (0x63d03cac,0x63d03cbe), (0x63d100e2,0x63d100f2),
)
cpu.mem_map(BASE, (len(IMAGE) + 4095) & ~4095, UC_PROT_READ)
cpu.mem_write(BASE, IMAGE)
for page in sorted({p for lo,hi in CODE
                    for p in range(lo & ~4095, (hi + 4095) & ~4095, 4096)}):
    cpu.mem_protect(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
cpu.mem_map(HOST, 4096, UC_PROT_READ)  # Request and non-executable LR sentinel.
cpu.mem_map(SP - 4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
initial = cpu.context_save()
counts = Counter()


def word(address, value):
    cpu.mem_write(address, pack('<I', value))


def byte(address, value):
    cpu.mem_write(address, bytes([value]))


def start(*args):
    cpu.context_restore(initial)
    cpu.reg_write(UC_ARM_REG_SP, SP)
    cpu.reg_write(UC_ARM_REG_LR, END | 1)
    for register, value in zip(regs, args):
        cpu.reg_write(register, value)


def observe_instruction(uc, address, size, unused):
    if address == stop_at:
        reached.append(address)
        uc.emu_stop()
    else:
        assert any(lo <= address and address + size <= hi for lo,hi in CODE), (
            "unexpected instruction", hex(address), size, hex(stop_at))


def observe_access_fault(uc, kind, address, size, value, unused):
    if kind == UC_MEM_FETCH_PROT and address == stop_at:
        reached.append(address)
    else:
        failures.append((kind, hex(address), size, hex(uc.reg_read(UC_ARM_REG_PC))))
    return False


def guard_write(uc, kind, address, size, value, unused):
    assert SP - 0x100 <= address and address + size <= SP, (
        "unexpected native write", hex(address), size, hex(uc.reg_read(UC_ARM_REG_PC)))


stop_at = 0
reached = []
failures = []
cpu.hook_add(UC_HOOK_CODE, observe_instruction)
cpu.hook_add(UC_HOOK_MEM_INVALID, observe_access_fault)
cpu.hook_add(UC_HOOK_MEM_WRITE, guard_write)


def step(address, stop):
    global stop_at
    stop_at = stop
    reached.clear()
    failures.clear()
    try:
        cpu.emu_start(address | 1, 0, count=180)
    except UcError as error:
        assert error.errno == UC_ERR_FETCH_PROT and not failures and reached == [stop], (
            hex(address), hex(stop), error, failures)
    assert reached == [stop] and cpu.reg_read(UC_ARM_REG_PC) == stop, (
        "missing exact stop", hex(address), hex(stop), reached)


def returning(address, *args):
    start(*args)
    step(address, END)
    assert cpu.reg_read(UC_ARM_REG_SP) == SP
    counts[hex(address)] += 1
    return cpu.reg_read(regs[0])


# CFG compares signed s32 levels; these focus fixtures use nonnegative values.
for group, level, submode in product(range(4), range(4), range(7)):
    word(CLASS, group)
    word(STATE, level)
    word(STATE + 0x10, submode)
    result = 0
    if level > 1 and group == 1:
        result = {4: 1, 5: 3}.get(submode, 0)
    if level > 1 and group == 2:
        result = 2
    assert returning(CLASSIFIER) == result
    assert returning(PREDICATE) == int(result == 3)
    assert returning(SECOND_MODE) == int(level > 1)

# All three calls below run the original nested classifiers and getters.
for group, level, submode, flags, cap, floor in product(
    (1, 2), (1, 2), (4, 5), (0, 0x10), (0, 7), (0, 9)
):
    word(CLASS, group)
    word(STATE, level)
    word(STATE + 0x10, submode)
    byte(CONFIG + 0x7b, flags)
    byte(CONFIG + 0xbb, cap)
    byte(CONFIG + 0xba, floor)
    # Config fields are u8. The original compares the signed s32 x/y operands.
    maximum = 2 * cap if cap else 256
    minimum = 256 * floor if floor else 2000
    enabled = bool(flags & 0x10) and (group, level, submode) != (1, 2, 5)
    for x, y in product(range(maximum-1, maximum+2), range(minimum-1, minimum+2)):
        expected = int(not enabled or (x <= maximum and y >= minimum))
        assert returning(THRESHOLD, x, y) == expected
        word(REQUEST + 0x3c, 4)
        word(REQUEST + 0x24, x)
        word(REQUEST + 0x28, y)
        start(1, REQUEST, 0, 0)
        step(AF, 0x635cb340)
        assert cpu.reg_read(regs[0]) == expected
        step(0x635cb340, 0x635cb980)
        assert cpu.reg_read(UC_ARM_REG_R5) == 2 * expected
        counts["request_branch_4"] += 1

# The unresolved focus-mode producer returns a fixture selector. The logger
# boundary is observed for tracing enabled. Resumption skips only that call.
for allow, disable, first_mode, second_mode, trace in product(
    (0, 1), (0, 1), (1, 3, 4, 5), (1, 3, 4, 5), (0, 0x40)
):
    word(REQUEST + 0x3c, 2)
    word(0x64204104, 1)  # Initialized once flag, skip unrelated clock conversion.
    byte(CONFIG + 0x7b, 0x20 if allow else 0)
    byte(CONFIG + 0x77, disable)
    byte(TRACE + 0xde, trace)
    byte(TRACE + 0xec, 0)
    start(1, REQUEST, 0, 0)
    address = AF
    if not allow:
        counts["first_getter_fixtures"] += 1
        step(address, 0x637bc81c)
        address = cpu.reg_read(UC_ARM_REG_LR) & ~1
        assert address == 0x635cb3d0
        cpu.reg_write(regs[0], first_mode)
    first = not allow and first_mode != 4
    if not first and disable:
        counts["second_getter_fixtures"] += 1
        if not allow:
            counts["two_getter_cases"] += 1
        step(address, 0x637bc81c)
        address = cpu.reg_read(UC_ARM_REG_LR) & ~1
        assert address == 0x635cb3f2
        cpu.reg_write(regs[0], second_mode)
    second = not first and disable and second_mode == 4
    if first or second:
        if trace:
            step(address, 0x6393ff0c)
            fmt = cpu.reg_read(regs[0])
            wanted = (0x63ef9a8a, b'LC: [ScanlessDisabled] FOCUS MODE is not AF-A') if first else (
                0x63ef9ab8, b'LC: [ScanlessDisabled] FOCUS MODE is AF-A.')
            assert fmt == wanted[0] and bytes(cpu.mem_read(fmt, len(wanted[1])+1)) == wanted[1]+b'\0'
            address = cpu.reg_read(UC_ARM_REG_LR) & ~1
            assert address == (0x635cb3e6 if first else 0x635cb408)
            counts["format_observations"] += 1
        step(address, 0x6379d5d8)
        counts["first_reject" if first else "second_reject"] += 1
        assert cpu.reg_read(regs[0]) == 3
        assert cpu.reg_read(regs[2]) == (0 if first else 18)
    else:
        step(address, 0x6380d328)
        counts["continue_boundary"] += 1
    counts["request_branch_2"] += 1
assert counts == {
    "0x63816ba0": 576, "0x6383a1c8": 112, "0x63d03cac": 112, "0x63d100e2": 112,
    "request_branch_4": 576, "request_branch_2": 128, "format_observations": 29,
    "first_getter_fixtures": 64, "second_getter_fixtures": 40, "two_getter_cases": 8,
    "first_reject": 48, "second_reject": 10, "continue_boundary": 70,
}
print(json.dumps({"image_sha256":sha256(IMAGE).hexdigest(), "counts":dict(counts)}, sort_keys=True))
```
