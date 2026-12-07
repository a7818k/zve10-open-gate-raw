# E2634 — Binary64 exponent scaling and power-kernel returns

The power kernel calls the stock binary64 exponent scaler at `0x635d72e8`. It returns the input multiplied by a power of two, with the exponent supplied in a signed 32-bit word. At all three audited revisions, `3f861ca7`, `72a561c6` and `6f37988d`, the 280-byte fixed key carries the [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED booking. This record advances the single key to SPEC_READY for the returned bits under the tested round-to-nearest configuration.

The low and high binary64 words enter in r0 and r1 and return in the same order. The exponent is the signed full 32-bit r2 word. At `0x635d7286` the real caller loads a word from r7+0x30, takes the BL and copies the returned words into r2 and r3. At entry the scaler captures r2 in r6 and uses the full word in arithmetic and signed comparisons. Cases distinguish 65535, 65536, -65537 and both signed endpoints. r3 starts with unrelated data in the direct and prepared calls.

The native scaler extracts the 11-bit exponent, preserves signed zero, normalizes subnormal inputs by multiplying by 2^54, and subtracts 54 from the intermediate exponent. The ordinary finite path inserts the adjusted exponent while preserving sign and fraction. For adjusted exponents from -53 to 0 it builds a normal intermediate with an exponent offset of 54, then multiplies by 2^-54 through `0x63ac3464`. This yields the gradual-underflow rounding step. For exponent 0x7ff it calls stock addition at `0x63ac3100` with the operand twice. The sampled infinities retain their signs and the sampled NaNs retain sign and payload with the quiet bit set.

The extreme subnormal-input branch compares signed n against -50000 before adding n, using a distinct tiny-multiply path below the threshold. In this branch the normalized magnitude is less than 2^-968 and the stock positive multiplier at `0x635d73f0` is about 1e-300, so the result rounds to signed zero. The low-adjusted-exponent path separately checks n > 50000, which recovers overflow when a very large positive signed input wraps the 32-bit exponent sum. The two paths, boundaries on both sides, and signed int32 endpoints were exercised. All returned bits agreed with the independent oracle.

## Replay evidence and limits

The independent oracle decodes a finite operand into an integer coefficient and a power of two. It computes the resulting binade using the coefficient's bit length, then compares quotient and remainder against half a subnormal unit. Ties increment only an odd quotient. It does not use host libm or reproduce the firmware's exponent thresholds. Examples include half the smallest subnormal rounding to signed zero, 1.5 units rounding to two, 2.5 units rounding to two, and the midpoint below the smallest normal rounding up to the smallest normal. Both signs are included.

Each extract ran 1,672 direct returns, the same 1,672 cases through a prepared caller frame at the stock load and BL, and eight complete executions starting at the stock power entry `0x635d67b8`. The prepared frame injects its input words. The complete power runs start from binary64 arguments only. Five of those runs, with base 2 and exponents -1023, -1024, -1050, -1073 and -1074, reach the BL with significand 1.0 and the expected signed exponent, then return the predicted bits. The -1022, -1075 and -1076 controls bypass the edge and return the smallest normal or positive zero as appropriate. These are synthetic mathematical power inputs. Normal color output rounds or clamps at much larger magnitudes. Whether photographic calibration reaches this subnormal range remains open.

The executable body is the 91-instruction span `[0x635d72e8, 0x635d73e0)`. The rest of the 280-byte fixed row holds literals. All 3,352 cases per extract reached their defined stops and matched hook-free controls, with zero oracle mismatches. Observed runs visited all 91 scaler body instructions in aggregate. The controls install no callbacks. The observation hooks log PCs, register values and bounded stack writes. Execution runs under Unicorn 2.1.4 with a Cortex-A9 model and initial FPSCR zero, a 4,000-instruction cap, mapped stock pages, a scratch stack, and a checked return boundary. Native helpers execute from the stock image. The verifier executes stock arithmetic throughout. The checked contract is return bits in the tested environment. Exception flags, alternate rounding configurations, and exhaustive binary64 coverage are outside its scope.

An initial run hit an unmapped read entering the whole power kernel with the scaler-only pages. Adding stock numerical pages resolved it. A later receipt records an overbroad call-edge assertion. The full power control at -1075 bypasses the scaler, and the final verifier now checks that bypass explicitly.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in binary64_scale; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `binary64_scale.py` | `1b774b0771dc8bd6958f029bfaee9a6ca02d6cfbd863268bb422b6a220255a7e` |

## binary64_scale.py

```python
"""Bounded stock binary64 scaler replay for ILCE-6400 v2.00."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import random
import sqlite3
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635C6000
ENTRY, CALLER, EDGE = 0x635D72E8, 0x635D67B8, 0x635D7288
STACK, STOP = 0x12000000, 0x13000000
FRAC, SIGN, INF = (1 << 52) - 1, 1 << 63, 0x7FF0000000000000
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def scale(bits, n):
    sign, magnitude = bits & SIGN, bits & (SIGN - 1)
    if magnitude >= INF:
        return bits | (1 << 51) if magnitude > INF else bits
    if not magnitude:
        return bits
    exp = magnitude >> 52
    coefficient = (magnitude & FRAC) + ((1 << 52) if exp else 0)
    power = max(exp, 1) - 1075 + n
    top = power + coefficient.bit_length() - 1
    if top > 1023:
        return sign | INF
    if top >= -1022:
        return sign | ((top + 1023) << 52) | ((coefficient << (53 - coefficient.bit_length())) & FRAC)
    shift = -1074 - power
    if shift <= 0:
        return sign | (coefficient << -shift)
    if shift > coefficient.bit_length():
        return sign
    quotient, remainder = divmod(coefficient, 1 << shift)
    half = 1 << (shift - 1)
    return sign | (quotient + (remainder > half or (remainder == half and quotient & 1)))


def replay(data, mode, bits, operand, observed):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    pages = (0x635D6000, 0x635D7000, 0x63AC3000, 0x63AC4000, 0x635D8000, 0x635D9000, 0x63DD2000)
    for page in pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page - BASE:page - BASE + 4096])
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    sp = STACK + 2048
    for i, reg in enumerate(REG[4:12], 4):
        vm.reg_write(reg, 0xAFE00000 + i)
    vm.reg_write(a.UC_ARM_REG_SP, sp)
    vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
    vm.reg_write(a.UC_ARM_REG_FPEXC, 1 << 30)
    vm.reg_write(a.UC_ARM_REG_FPSCR, 0)
    vm.reg_write(REG[0], bits & 0xFFFFFFFF)
    vm.reg_write(REG[1], bits >> 32)
    vm.reg_write(REG[2], operand & 0xFFFFFFFF)
    vm.reg_write(REG[3], (operand >> 32) & 0xFFFFFFFF if mode == "power" else 0xD5A57321)
    start, stop = ENTRY, STOP
    if mode == "window":
        start, stop = EDGE - 2, EDGE + 8
        vm.reg_write(REG[7], sp)
        vm.reg_write(REG[2], 0x7BAD0000)
        vm.mem_write(sp + 0x30, pack("<I", operand & 0xFFFFFFFF))
    elif mode == "power":
        start = CALLER
    edge, inputs, returns, path, writes = [], [], [], set(), []

    def result(low=0):
        return vm.reg_read(REG[low]) | (vm.reg_read(REG[low + 1]) << 32)

    if observed:
        def code(_, pc, size, __):
            path.add(pc)
            if pc == EDGE:
                edge.append((result(), vm.reg_read(REG[2])))
            if pc == ENTRY:
                inputs.append((result(), vm.reg_read(REG[2]), vm.reg_read(a.UC_ARM_REG_LR)))
            if pc == EDGE + 4:
                returns.append(result())

        def write(_, access, address, size, value, __):
            assert sp - 1024 <= address < address + size <= sp
            writes.append(address - sp)
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(start | 1, stop, count=4000)
    assert vm.reg_read(a.UC_ARM_REG_PC) == stop
    assert vm.reg_read(a.UC_ARM_REG_SP) == sp
    assert all(vm.reg_read(REG[i]) == (sp if mode == "window" and i == 7 else 0xAFE00000 + i)
               for i in range(4, 12))
    output = result(2 if mode == "window" else 0)
    if mode == "window":
        assert output == result()
    return output, edge, inputs, returns, path, len(writes)


def cases():
    magnitudes = (0, 1, 2, 3, 5, 1 << 51, FRAC, 1 << 52, (1 << 52) + 1,
                  (1 << 52) + 3, (1 << 53) - 1, 0x3FF0000000000000,
                  0x3FF0000000000001, 0x3FF0000000000003, INF - 1, INF,
                  INF + 1, INF + 0x100000001, INF + (1 << 51) + 0x1234, SIGN - 1)
    exponents = (-2147483648, -65537, -50001, -50000, -49999, -2099, -1076, -1075,
                 -1074, -1023, -1022, -54, -53, -52, -2, -1, 0, 1, 2, 52, 53,
                 1023, 1024, 1074, 50000, 50001, 65535, 65536, 2147483647)
    for magnitude, sign, n in product(magnitudes, (0, SIGN), exponents):
        yield magnitude | sign, n
    rng = random.Random(2634)
    for _ in range(512):
        yield rng.getrandbits(64), rng.randint(-2150, 2150)


def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image, index = map(Path, sys.argv[1:])
    data = image.read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT size FROM function WHERE va=?", (ENTRY,)).fetchall() == [(280,)]
        assert db.execute("SELECT site_va,kind FROM call_edge WHERE callee_va=?", (ENTRY,)).fetchall() == [(EDGE, "bl")]
    rows, deviations, coverage = [], [], set()
    for mode, vectors in (("direct", cases()), ("window", cases()),
                          ("power", ((0x4000000000000000, int.from_bytes(pack("<d", n), "little"))
                                     for n in (-1022, -1023, -1024, -1050, -1073, -1074, -1075, -1076)))):
        for bits, operand in vectors:
            out, edge, inputs, returns, path, writes = replay(data, mode, bits, operand, True)
            assert replay(data, mode, bits, operand, False)[0] == out
            coverage.update(path if mode != "power" else ())
            if mode == "power":
                exponent = int(unpack("<d", pack("<Q", operand))[0])
                assert out == scale(0x3FF0000000000000, exponent)
                if -1074 <= exponent <= -1023:
                    value, n = 0x3FF0000000000000, exponent
                    assert edge == [(value, n & 0xFFFFFFFF)]
                    assert inputs == [(value, n & 0xFFFFFFFF, EDGE + 5)]
                    assert returns == [scale(value, n)] == [out]
                else:
                    assert edge == inputs == returns == []
                    value, n = 0x3FF0000000000000, exponent
            else:
                value, n = bits, operand
                assert inputs == [(bits, n & 0xFFFFFFFF, (STOP | 1) if mode == "direct" else EDGE + 5)]
                assert (edge, returns) == (([], []) if mode == "direct" else ([(bits, n & 0xFFFFFFFF)], [out]))
            expected = scale(value, n)
            row = [mode, f"{bits:016x}", operand, f"{value:016x}", n,
                   f"{out:016x}", f"{expected:016x}", len(path), writes,
                   [hex(pc) for pc in (EDGE, ENTRY, 0x635D7394, 0x635D7364,
                                       0x635D73C0, 0x635D73A4) if pc in path]]
            if out != expected:
                deviations.append(row)
            rows.append(row)
    print(json.dumps({"image_sha256": IMAGE_SHA256, "index_logical_sha256": logical,
                      "unicorn": u.__version__, "coverage": sorted(map(hex, coverage)),
                      "case_count": len(rows), "deviations": deviations, "cases": rows}, indent=2))

    assert not deviations, "Stock return differs from the integer oracle"


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    main()
```
