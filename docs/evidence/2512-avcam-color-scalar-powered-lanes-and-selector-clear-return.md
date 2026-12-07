# E2512 — Packed color powers and selector-clear returns

The packing wrapper at `0x63d90366` takes the low halfword of its input, calls the original converter at `0x635da098` and returns the packed word in r0. Both direct entry and the original photographic BL at `0x63ae5ce8` complete through the original return. All seven instructions of the 18-byte wrapper execute. The 34-byte indexed span includes 16 adjacent bytes after the return.

## Enabled calibration

[E2369](2369-avcam-color-scalar-conversion.md) followed the original converter through two fixed-point lanes and obtained the native packed return when both lanes were zero. The new fixtures set bit 4 of the calibration object's byte +1, both byte divisors to one and the interpolation coefficients to zero. A signed offset paired with the reciprocal leaves the first matrix component at 16,384. Distinct signed coefficient words then supply the chosen nonnegative lane values without replacing either native power call.

The converter evaluates two powers with base 2 and exponent `lane/8192`, adds 0.5 to each, and compares that adjusted value to 65,535. It truncates an in-range result to an unsigned halfword and caps a larger one at 65,535. The first power supplies the low halfword. The verifier checks the original arguments to both calls and both saturation branches. Lanes 4,792 and 4,793 straddle the first rounding boundary. Lanes 131,071 and 131,072 distinguish a rounded 65,530 from a capped 65,535. Each extraction executes 300 direct and 300 caller cases plus matching hook-free controls, through the original return with preserved stack and callee-saved registers. The positive finite results apply to the stated coefficient fixtures.

## Selector-clear fallback

With the outer bit clear, the converter builds a pair through `0x63d90346`. Its two inner dispatchers consult bit 0 of two mode bytes. The paired controls exercise the first bit clear and the first bit set with the second clear. Both routes run the original piecewise integer transform and return through the wrapper. With the supplied pivot of 3,200 and upper threshold of 4,000 the transform can zero the input, compute twice its excess over 1,600, or use a truncated integer square root above the upper threshold. Two independent flags at object +0x0e control the latter adjustments. The transform then selects a coefficient pair, scales the signed offset by each Q13 slope and clamps each halfword. The returned low and high halves correspond to the two clamps in the order shown in the oracle.

Each extraction executes 736 cases with observation and 736 without hooks. The matrix crosses 23 low-half inputs, two nested-gate configurations, both entry routes, four flag combinations, and default or supplied slopes. It checks the complete packed result, stack pointer, preserved registers and r1–r3 after the wrapper's POP. An earlier oracle reversed the pair. The final check follows the native stores and verifies that the saved r1 stack slot is overwritten by the zero-extended input.

## Fixed ownership

[E2364](2364-avcam-signed-color-interpolation-and-scalar-packing.md) assigned DECOMPILED to the wrapper. Its credit was integrated at `cfa57b08`. The two revisions `2ed05404` and `81bd2485` have no later promotion of this row. The original converter has no separate fixed index row at its native entry. With the outer bit clear and both inner mode bits set, the firmware instead selects a table-driven interpolation and pair normalization. Its table contents and resulting pair are outside these two replays. The wrapper retains DECOMPILED. Runtime calibration and power overflow remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_power color_fallback; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_power.py` | `f9394c61a821e36d58abc856dfb9cee68584cd12f54017c27a957627721770d1` |
| `color_fallback.py` | `e2b328214711f7263505fb095d407a7a41e837bc76ce629e5f2ce66595fd5112` |

## color_power.py

```python
"""Replay the native enabled color-scalar wrapper through both powered lanes."""
from hashlib import sha256
from itertools import product
import json
import math
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635C6000
CALL = 0x63AE5CE8
WRAPPER = 0x63D90366
CONVERTER = 0x635DA098
POWER = 0x63AB45D8
RETURN = CALL + 4
SLOT = 0x645A3CB4
STACK, OBJECT = 0x12000000, 0x12001000
PAGES = (0x635d6000, 0x635d7000, 0x635d9000, 0x635da000, 0x63ab4000,
         0x63ac3000, 0x63ac4000, 0x63ae5000, 0x63d8d000, 0x63d90000)
SAVED = {getattr(a, f"UC_ARM_REG_R{i}"): 0xFEED0000 + i for i in range(4, 12)}
CALLER_SAVED = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)
WRAPPER_PC = {0x63D90366, 0x63D90368, 0x63D9036A, 0x63D9036C,
              0x63D90370, 0x63D90372, 0x63D90376}


def oracle(lane):
    return min(65535, int(math.exp2(lane / 8192) + 0.5)) if lane < 131072 else 65535


def replay(data, word, x, y, start, observed):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    for page in (*PAGES, 0x63DD2000, SLOT & ~4095):
        permission = u.UC_PROT_READ | (u.UC_PROT_EXEC if page in PAGES else 0)
        vm.mem_map(page, 4096, permission)
        vm.mem_write(page, data[page - BASE:page - BASE + 4096])
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(OBJECT, 4096, u.UC_PROT_READ)
    vm.mem_write(SLOT, pack("<I", OBJECT))
    vm.mem_write(OBJECT + 1, bytes([16]))
    low = word & 65535
    reciprocal = (0x7A120000 + low // 2) // low
    # Zero upper half, unit divisors, zero interpolation. Choose the signed
    # offset to leave the matrix's first component exactly 16384 in every case.
    vm.mem_write(OBJECT + 0xC60, pack("<5i", 64 * y, 64 * x, 1 << 20,
                                      reciprocal - 16384, 0))
    vm.mem_write(OBJECT + 0xC74, pack("<4I2B", 0, 0, 0, 0, 1, 1))
    vm.reg_write(a.UC_ARM_REG_FPEXC, 1 << 30)
    vm.reg_write(a.UC_ARM_REG_SP, STACK + 2048)
    vm.reg_write(a.UC_ARM_REG_R0, word)
    vm.reg_write(a.UC_ARM_REG_LR, RETURN | 1)
    for reg, value in SAVED.items():
        vm.reg_write(reg, value)

    powers, wrapper, saturated = [], [], []
    if observed:
        def code(_, pc, size, __):
            assert (pc & ~4095) in PAGES, hex(pc)
            if WRAPPER <= pc < WRAPPER + 34:
                wrapper.append(pc)
            if pc == CONVERTER:
                assert vm.reg_read(a.UC_ARM_REG_R0) == low
            if pc == POWER:
                powers.append(tuple(vm.reg_read(reg) for reg in CALLER_SAVED))
            if pc in (0x635DA25A, 0x635DA290):
                saturated.append(pc)

        def write(_, access, address, size, value, __):
            assert STACK + 1024 <= address < address + size <= STACK + 2048

        def unmapped(_, access, address, size, value, __):
            print((access, hex(address), hex(vm.reg_read(a.UC_ARM_REG_PC)), word, x, y), file=sys.stderr)
            return False
        vm.hook_add(u.UC_HOOK_MEM_UNMAPPED, unmapped)

        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)

    vm.emu_start(start | 1, RETURN, count=20000)
    assert vm.reg_read(a.UC_ARM_REG_PC) == RETURN
    assert vm.reg_read(a.UC_ARM_REG_SP) == STACK + 2048
    assert all(vm.reg_read(reg) == value for reg, value in SAVED.items())
    result = vm.reg_read(a.UC_ARM_REG_R0)
    assert result == oracle(x) | (oracle(y) << 16), (word, x, y, result)
    if observed:
        assert len(wrapper) == len(WRAPPER_PC) and set(wrapper) == WRAPPER_PC
        assert [(base, exp) for base, exp in
                ((unpack("<d", pack("<2I", *args[:2]))[0],
                  unpack("<d", pack("<2I", *args[2:]))[0]) for args in powers)] == [
                      (2.0, x / 8192), (2.0, y / 8192)]
        assert saturated == [pc for pc, lane in ((0x635DA25A, x), (0x635DA290, y))
                           if math.exp2(lane / 8192) + 0.5 > 65535]
    return result


def main():
    assert __debug__
    image, index = map(Path, sys.argv[1:])
    data = image.read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == IMAGE_SHA256
    index_hash = verify_index(index)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT size FROM function WHERE va=?", (WRAPPER,)).fetchall() == [(34,)]
        assert db.execute("SELECT size FROM function WHERE va=?", (CONVERTER,)).fetchall() == []
        for site, target in ((CALL, WRAPPER), (0x63D90372, CONVERTER),
                             (0x635DA234, POWER), (0x635DA276, POWER)):
            assert db.execute("SELECT callee_va,kind FROM call_edge WHERE site_va=?",
                              (site,)).fetchall() == [(target, "bl")]
    digest = sha256()
    lanes = (0, 1, 4096, 4792, 4793, 8192, 65536, 131071, 131072, 163840)
    cases = 0
    for low, x, y, start in product((4096, 32768, 65535), lanes, lanes, (CALL, WRAPPER)):
        word = 0xA9770000 | low if start == CALL else 0xBAC50000 | low
        result = replay(data, word, x, y, start, True)
        assert replay(data, word, x, y, start, False) == result
        digest.update(pack("<5I", word, x, y, start, result))
        cases += 1
    print(json.dumps({"cases_per_profile": cases, "case_sha256": digest.hexdigest(),
                      "stock_sha256": IMAGE_SHA256, "index_sha256": index_hash,
                      "wrapper_row_sha256": sha256(data[WRAPPER - BASE:WRAPPER - BASE + 34]).hexdigest(),
                      "unicorn": u.__version__}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
```

## color_fallback.py

```python
"""Replay the selector-clear arithmetic when at least one nested mode bit is clear."""
from hashlib import sha256
from itertools import product
import json
from math import isqrt
from pathlib import Path
from struct import pack
import sys
from index_identity import verify_index

import unicorn as u
from unicorn import arm_const as a

BASE, CALL, WRAPPER, STOP = 0x635c6000, 0x63ae5ce8, 0x63d90366, 0x63ae5cec
STACK, OBJECT, MODE = 0x12000000, 0x12001000, 0x12002000
POINTER_A, POINTER_B = 0x645a3cb4, 0x645a5c48
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
R = lambda i: getattr(a, f"UC_ARM_REG_R{i}")
CODE = ((CALL, STOP), (WRAPPER, 0x63d90378), (0x635da098, 0x635da2c0),
        (0x63d90346, WRAPPER), (0x63ad6480, 0x63ad6618), (0x63ad5db0, 0x63ad5e04),
        (0x63d8dcce, 0x63d8dcd6), (0x63d90206, 0x63d9020c), (0x63d90a3e, 0x63d90a64),
        (0x63d906fc, 0x63d9072c), (0x63d8e614, 0x63d8e61c), (0x63d8d77a, 0x63d8d788),
        (0x635d9b28, 0x635d9d7a))
DATA = ((0x635da318, 0x635da340), (0x63ad6618, 0x63ad6624),
        (0x63ad5e04, 0x63ad5e10), (POINTER_A, POINTER_A + 4), (POINTER_B, POINTER_B + 4),
        (OBJECT, OBJECT + 4096), (MODE, MODE + 1), (STACK + 1024, STACK + 2048))

def contains(ranges, addr, length):
    return any(lo <= addr < addr + length <= hi for lo, hi in ranges)

def clip(n):
    return max(0, min(65535, n))

def ratio(a, b, x, y):
    length = abs(x-y)
    return (abs(a-b)*8192 + length//2)//length

def oracle(word, bits, pair):
    v, pivot = word & 65535, 3200
    if 2*v <= 3200:
        v = 0
    elif v < 3200 and not bits & 64:
        v = 2*v-3200
    elif v > 4000 and not bits & 32:
        v = isqrt(v-4000) + 100
    if v > 5800:
        base_l, base_h, inc_l, dec_h, pivot = 0x6428, 0x2d08, 0x48d1, 0x1234, 5800
    elif v > 4300:
        base_l, base_h, inc_l, dec_h, pivot = 0x6428, 0x2d08, 0x6d3a, 0x2b85, 5800
    elif v > 3200:
        base_l, base_h = 0x4000, 0x4000
        inc_l, dec_h = ratio(0x5028, base_l, 4300, 3200), ratio(base_h, 0x3500, 4300, 3200)
    elif pair:
        base_l, base_h = 0x4000, 0x4000
        inc_l, dec_h = ratio(base_l, 0x3700, 3200, 2400), ratio(base_h, 0x4900, 3200, 2400)
    else:
        base_l, base_h, inc_l, dec_h = 0x4000, 0x4000, 0x47ae, 0x51ec
    low = clip(base_l + ((v-pivot)*inc_l+4096)//8192)
    high = clip(base_h - ((v-pivot)*dec_h+4096)//8192)
    return high | low << 16

def replay(image, start, word, gate, bits, pair, observed):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    code_pages = {page for lo, hi in CODE for page in range(lo & ~4095, (hi+4095)&~4095, 4096)}
    for page in sorted(code_pages | {POINTER_A & ~4095, POINTER_B & ~4095}):
        vm.mem_map(page, 4096, 5 if page in code_pages else 1)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, 3)
    vm.mem_map(OBJECT, 4096, 1)
    vm.mem_map(MODE, 4096, 1)
    vm.mem_write(POINTER_A, pack("<I", OBJECT))
    vm.mem_write(POINTER_B, pack("<I", MODE))
    vm.mem_write(OBJECT, bytes([gate[0], 0]))
    vm.mem_write(MODE, bytes([gate[1]]))
    vm.mem_write(OBJECT+0xe, bytes([bits]))
    vm.mem_write(OBJECT+0xc54, pack("<4H", 100, 100, 1, 4000))
    vm.mem_write(OBJECT+0x630, pack("<2H", 0x4900, 0x3700) if pair else bytes(4))
    vm.reg_write(a.UC_ARM_REG_FPEXC, 1 << 30)
    vm.reg_write(a.UC_ARM_REG_SP, STACK + 2048)
    vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
    vm.reg_write(R(0), word)
    for i in range(1, 12):
        vm.reg_write(R(i), 0xface0000+i)
    preserved_vfp = (a.UC_ARM_REG_D8, a.UC_ARM_REG_D9, a.UC_ARM_REG_D10)
    for i, register in enumerate(preserved_vfp):
        vm.reg_write(register, 0x1234567887654321+i)

    seen = set()
    if observed:
        def code(vm, pc, width, _):
            assert contains(CODE, pc, width), hex(pc)
            seen.add(pc)
        def read(vm, access, addr, width, value, _):
            assert contains(DATA, addr, width) or (addr & ~4095) in code_pages, (hex(vm.reg_read(a.UC_ARM_REG_PC)), hex(addr), width)
        def write(vm, access, addr, width, value, _):
            assert STACK + 1024 <= addr < addr + width <= STACK + 2048
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ, read)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(start | 1, STOP, count=4096)
    assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
    assert vm.reg_read(a.UC_ARM_REG_SP) == STACK + 2048
    for i in range(4, 12):
        assert vm.reg_read(R(i)) == 0xface0000+i
    for i, register in enumerate(preserved_vfp):
        assert vm.reg_read(register) == 0x1234567887654321+i
    assert tuple(vm.reg_read(R(i)) for i in range(1,4)) == (word, word & 65535, 0xface0002)
    result = vm.reg_read(R(0))
    assert result == oracle(word, bits, pair), (hex(word), gate, bits, pair, hex(result), hex(oracle(word,bits,pair)))
    if observed:
        assert {0x635da29c, 0x63ad65dc, 0x63ad5de2, 0x63d90376} <= seen
        assert (0x63ad64a4 in seen) == bool(gate[0])
        assert (0x63ad5dd0 in seen) == bool(gate[0])
    return result, seen

def main():
    identity = verify_index(sys.argv[2])
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    digest, pcs, cases = sha256(), set(), 0
    lows = (0, 1599, 1600, 1601, 2799, 2800, 2801, 3199, 3200, 3201, 3999, 4000, 4001, 4299,
            4300, 4301, 5799, 5800, 5801, 32767, 32768, 65534, 65535)
    for low, gate, start, bits, pair in product(lows, ((0, 0), (1, 0)), (CALL, WRAPPER),
                                               (0, 32, 64, 96), (False, True)):
        word = 0xbabe0000 | low
        result, visited = replay(image, start, word, gate, bits, pair, True)
        assert replay(image, start, word, gate, bits, pair, False)[0] == result
        pcs |= visited
        digest.update(pack("<7I", low, start, *gate, bits, pair, result))
        cases += 1
    print(json.dumps({"cases": cases, "index": identity, "case_sha256": digest.hexdigest(),
                      "observed_starts": len(pcs), "stock_sha256": SHA,
                      "unicorn": u.__version__}, indent=2))

if __name__ == "__main__":
    assert __debug__ and u.__version__ == "2.1.4"
    main()
```
