# E2633 — Q13 photographic color powers and packed halfwords

The stock photographic caller at `0x63ae5ce8` passes two color lanes through the packing wrapper, a selector-enabled converter, and two nested binary64 power routines. With staged calibration, every unsigned Q13 exponent in the interval [0, 16] produces the independently predicted rounded and capped 16-bit value in each output position.

| Fixed key | Indexed size | Native extent, end exclusive | Observed behavior |
| --- | ---: | --- | --- |
| `0x635da09e` | 580 bytes | `[0x635da098, 0x635da2c0)` | Converts both lanes and returns the packed word through the photographic caller. |
| `0x63ab45d8` | 640 bytes | `[0x63ab45d8, 0x63ab4856)` | Returns the stock binary64 power through both original converter calls. |
| `0x635d67b8` | 2,864 bytes | `[0x635d67b8, 0x635d72bc)` | Computes the finite base-two power observed at the continuation of its outer caller. |

The converter enters six bytes before its fixed key. The two power extents end before alignment or literal data. E2529 credits the packing wrapper on the parallel photographic branch, E2533 credits the inverse lookup, and [E2629](2629-avcam-binary64-division-in-photographic-color-powers.md) credits the divider. Earlier ledger hits for the outer power are caller references, and the inner power is also named as the caller of the separately indexed exponent scaler. The fixed keys, native entries, Thumb aliases and extent identities across `3f861ca7`, `72a561c6` and `6f37988d` establish three distinct UNMAPPED → DECOMPILED transitions here.

## Numerical result

The sweep sets the first lane to `k` and the second to `131072 − k`, for every integer `k` from zero through 131,072. Each position therefore takes every individual lane value. For each lane the oracle bounds `2^(k/8192)` with directed integer arithmetic. Thirteen integer square roots and outward-rounded products enclose the fractional power at 192-bit precision. Both interval endpoints give the same nearest-even binary64 encoding and the same halfword after adding one half, rounding down and capping at 65,535.

| Stock encoding relative to nearest-even | Distinct inputs | First input k | Stock bits | Nearest-even bits |
| --- | ---: | ---: | --- | --- |
| One step below | 6,591 | 116 | `0x3ff0286685c9e058` | `0x3ff0286685c9e059` |
| Exact | 118,098 | 0 | `0x3ff0000000000000` | `0x3ff0000000000000` |
| One step above | 6,384 | 144 | `0x3ff032363d42b028` | `0x3ff032363d42b027` |

The first example in each row packs to 1. Across the complete sweep, every final packed word agrees with the independent halfword calculation. Calls directly into both power routines reproduce the exact stock bits observed through the converter. The full output digest across complementary pairs is `b48bbc9d9056e11ca3c712ae1af0ddc909ad7860fa3671d5966890332d2e037f`.

## Execution boundary

Each extraction ran 131,073 caller windows with tracing and 131,073 hook-free windows. The trace checks both sets of power operands and both returns. For each distinct input, separate hook-free runs also start at the outer and inner power entries. The checker verifies the caller continuation, SP, r4–r11, stack guards and the staged calibration bytes with a 20,000-instruction bound per execution. The caller starts at its original BL with prepared inputs. The tested input pairs lie on the complementary diagonal. Arbitrary calibration, other lane pairings, general-purpose power inputs and exceptional results, VFP register preservation and physical color rendition remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_lanes; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_lanes.py` | `e1d0e5efd2816fa389e78b3701141fd08f19cc39afba6ff05ae8ce5a8f81c913` |

## color_lanes.py

```python
"""Measure the finite Q13 color power and packed result using exact rational bounds."""
from collections import Counter
import hashlib
from math import isqrt
from pathlib import Path
import sqlite3
import struct
import sys
import json

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
CALL, WRAPPER, CONVERTER = 0x63ae5ce8, 0x63d90366, 0x635da098
POWER, KERNEL = 0x63ab45d8, 0x635d67b8
CALLS = (0x635da234, 0x635da276)
PAGES = (0x635d6000, 0x635d7000, 0x635d9000, 0x635da000, 0x63ab4000,
         0x63ac3000, 0x63ac4000, 0x63ae5000, 0x63d8d000, 0x63d90000)
SLOT = 0x645a3cb4
STACK, CAL, STOP = 0x12000000, 0x12001000, 0x13000000
SP = STACK + 2048
Q13 = 8192
LIMIT = 16 * Q13
UNIT = 1 << 192
HIDDEN = 1 << 52
FILL = bytes([0xab]) * 4096
REG = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
SAVED = tuple(0x17330000 + i for i in range(4, 12))


def interval_table():
    """Enclose 2^(k/8192), k=0..8191, using directed integer rounding."""
    lower = upper = 2*UNIT
    for _ in range(13):
        lower = isqrt(lower * UNIT)
        radicand = upper * UNIT
        root = isqrt(radicand)
        upper = root + (root*root != radicand)
    lo = hi = UNIT
    table = []
    for _ in range(Q13):
        table.append((lo, hi))
        lo = lo * lower // UNIT
        hi = (hi * upper + UNIT - 1) // UNIT
    return table


def rounded_significand(endpoint):
    whole, rem = divmod(endpoint * HIDDEN, UNIT)
    return whole + (2*rem > UNIT or (2*rem == UNIT and whole % 2))


def reference(table, k):
    exponent, fraction = divmod(k, Q13)
    lo, hi = table[fraction]
    left, right = rounded_significand(lo), rounded_significand(hi)
    assert left == right, ("binary64 midpoint", k)
    encoded = ((1022+exponent) << 52) + left
    low_out = ((lo << exponent) + UNIT//2) // UNIT
    high_out = ((hi << exponent) + UNIT//2) // UNIT
    assert low_out == high_out, ("packing midpoint", k)
    return encoded, min(low_out, 65535)


def exponent_bits(k):
    if k == 0:
        return 0
    bit = k.bit_length()-1
    return ((1022+bit-13) << 52) + (k << (52-bit))


def pair(vm, offset):
    return vm.reg_read(REG[offset]) | vm.reg_read(REG[offset+1]) << 32


class Machine:
    def __init__(self, data, watch):
        vm = self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
        for page in (*PAGES, 0x63dd2000, SLOT & ~4095):
            vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in PAGES else 0))
            vm.mem_write(page, data[page-BASE:page-BASE+4096])
        vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(CAL, 4096, u.UC_PROT_READ)
        vm.mem_write(SLOT, struct.pack("<I", CAL))
        vm.mem_write(CAL+1, bytes([16]))
        self.events = []
        if watch:
            for pc in (CONVERTER, POWER, KERNEL, 0x63ab45f6, CALLS[0]+4, CALLS[1]+4):
                vm.hook_add(u.UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def observe(self, vm, pc, width, _):
        if pc == CONVERTER:
            self.events.append((pc, vm.reg_read(REG[0])))
        elif pc in (POWER, KERNEL):
            self.events.append((pc, pair(vm, 0), pair(vm, 2)))
        else:
            self.events.append((pc, pair(vm, 0)))

    def reset(self):
        vm = self.vm
        vm.reg_write(a.UC_ARM_REG_CPSR, 0x30)
        vm.reg_write(a.UC_ARM_REG_FPEXC, 1 << 30)
        vm.reg_write(a.UC_ARM_REG_FPSCR, 0)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.reg_write(a.UC_ARM_REG_LR, STOP|1)
        vm.mem_write(STACK, FILL)
        for reg, value in zip(REG[4:12], SAVED):
            vm.reg_write(reg,value)
        self.events.clear()

    def finish(self, start, stop):
        vm = self.vm
        vm.emu_start(start|1, stop, count=20000)
        assert vm.reg_read(a.UC_ARM_REG_PC) == stop and vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(reg) for reg in REG[4:12]) == SAVED
        assert vm.mem_read(STACK, 1024) == FILL[:1024] and vm.mem_read(SP, 2048) == FILL[2048:]

    def packed(self, x, y, low):
        self.reset()
        reciprocal = (0x7a120000 + low//2) // low
        calibration = struct.pack("<5i4I2B", 64*y,64*x,1<<20,reciprocal-16384,0,0,0,0,0,1,1)
        self.vm.mem_write(CAL+0xc60, calibration)
        self.vm.reg_write(REG[0],0xa9770000|low)
        self.finish(CALL, CALL+4)
        assert self.vm.mem_read(CAL+0xc60,len(calibration)) == calibration
        return self.vm.reg_read(REG[0])

    def direct(self, entry, k):
        self.reset()
        exponent = exponent_bits(k)
        for reg, value in zip(REG, (0,0x40000000,exponent & 0xffffffff,exponent >> 32)):
            self.vm.reg_write(reg,value)
        self.finish(entry,STOP)
        return pair(self.vm,0)


def verify(data, lanes):
    interval = interval_table()
    observed = Machine(data,True)
    clean = Machine(data,False)
    digest = hashlib.sha256()
    errors = Counter()
    witnesses = {}
    covered = set()
    for x in lanes:
        y = LIMIT-x
        low = (4096,32768,65535)[x%3]
        returned = observed.packed(x,y,low)
        assert clean.packed(x,y,low) == returned
        expected, expected_packed = [], []
        events = observed.events
        assert len(events) == 9 and events[0] == (CONVERTER,low)
        for index,k in enumerate((x,y)):
            start = 1+index*4
            entry_wrapper,entry_kernel,leave_kernel,leave_wrapper = events[start:start+4]
            operands = (0x4000000000000000, exponent_bits(k))
            assert entry_wrapper == (POWER,*operands) and entry_kernel == (KERNEL,*operands)
            bits = leave_kernel[1]
            assert leave_kernel == (0x63ab45f6,bits)
            assert leave_wrapper == (CALLS[index]+4,bits)
            nearest, packed = reference(interval,k)
            discrepancy = bits-nearest
            assert -1 <= discrepancy <= 1, (k, hex(bits), hex(nearest))
            if k not in covered:
                assert clean.direct(KERNEL,k) == bits
                assert clean.direct(POWER,k) == bits
                errors[discrepancy] += 1
                covered.add(k)
                witnesses.setdefault(discrepancy, (k,hex(bits),hex(nearest),packed))
            expected.append(bits)
            expected_packed.append(packed)
        assert returned == expected_packed[0] | (expected_packed[1] << 16)
        digest.update(struct.pack("<IIIQQ",x,y,returned,*expected))
    return {"caller_windows_per_profile":len(lanes),"distinct_lanes":len(covered),
            "signed_binary64_encoding_errors":dict(sorted(errors.items())),
            "first_examples":dict(sorted(witnesses.items())),"digest":digest.hexdigest()}


def main(image,index):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    data = Path(image).read_bytes()
    assert len(data) == 16674456 and hashlib.sha256(data).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,size in ((CONVERTER+6,580),(POWER,640),(KERNEL,2864)):
            assert db.execute("SELECT size FROM function WHERE va=?",(key,)).fetchall() == [(size,)]
        for site,target in ((CALL,WRAPPER),(0x63d90372,CONVERTER),(CALLS[0],POWER),
                            (CALLS[1],POWER),(0x63ab45f2,KERNEL)):
            assert db.execute("SELECT callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall()==[(target,"bl")]
    print(json.dumps({"index":logical,"image":IMAGE_SHA256,"unicorn":u.__version__,
                      "result":verify(data,range(LIMIT+1))},indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
