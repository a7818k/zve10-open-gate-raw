# E2529 — Scalar packing through rounded and saturated color returns

The native wrapper at `0x63d90366` occupies 18 bytes of a 34-byte indexed span. Its seven instructions save four words, clear the word at SP+4, store the input halfword there, reload that word and call the converter. The final POP leaves the returned pair in r0. It restores the input word to r1, the zero-extended input to r2, the incoming r2 to r3 and the caller address to PC. [E2364](2364-avcam-signed-color-interpolation-and-scalar-packing.md) booked this exact row as DECOMPILED at converter entry.

The powered-color fixtures run the wrapper from its original BL or direct entry through its native return. A measured input of zero selects the converter's reciprocal sentinel. For the other inputs the oracle models rounded reciprocal selection, optional signed interpolation, the non-unit scale and two signed matrix products. Both byte divisors are positive. Each finite rounded lane L becomes a power of two with exponent L/8,192. The stock code adds one half, applies the cap and packs the two unsigned lanes. A 70-digit decimal oracle independently checks these outputs.

| First lane L | Neighboring output values |
| --- | --- |
| 4,792 and 4,793 | 1 and 2, on opposite sides of the 1.5 rounding boundary |
| 23,813 and 23,814 | 7 and 8 |
| 81,925 and 81,926 | 1,024 and 1,025 |
| 131,071 and 131,072 | 65,530 and 65,535, with the cap active for the latter |

There are **172 observed and 172 hook-free returns per stock extraction**. The original power calls receive independently predicted exponents. The observer checks the clearing and halfword stores in order and checks all four saved stack words at converter entry and at the final POP. Successful runs exercise all combinations of finite lane caps. Changing only the upper input halfword among zero, one and 65,535 preserves the numerical result and changes the restored full word as predicted. An early exploratory calibration yielded a negative rounded lane interpreted as a very large unsigned exponent. That run stopped before native return and supplies no output evidence for that case.

The selector-clear calculations return through this same wrapper in [E2525](2525-avcam-color-pair-threshold-width-and-calibrated-slopes.md) and [E2526](2526-avcam-color-dispatcher-return-through-endpoint-normalization.md). Together the evidence upgrades the existing wrapper once to **SPEC_READY** for its local packing, call and return contract with valid staged calibration and returning converter paths. The original converter at `0x635da098` has no separate fixed row at its entry. Extreme powers outside the finite fixtures and runtime calibration values remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in power_packing; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `power_packing.py` | `aafa228662df0ef70c3cccd9d2ad050d610e58b0e445cad8bc2b606cce743489` |

## power_packing.py

```python
"""Replay the native wrapper with finite, nondegenerate powered calibrations."""
from hashlib import sha256
from itertools import product
import json
from decimal import Decimal, localcontext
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
WRAPPER_PC = (0x63D90366, 0x63D90368, 0x63D9036A, 0x63D9036C,
              0x63D90370, 0x63D90372, 0x63D90376)


def truncate(numerator, denominator):
    return abs(numerator) // denominator * (-1 if numerator < 0 else 1)


def model(word, coefficients, selector):
    low = word & 65535
    reciprocal = (0x7a120000 + low // 2) // low if low else 0x7fffffff
    c0, c1, scale, offset_x, offset_y = coefficients
    p, q = selector
    calibrated = p - truncate(q * (p - reciprocal) + q // 2, q) if q else reciprocal
    x = truncate((calibrated - offset_x) * 2**20 + scale // 2, scale)
    y = -offset_y

    def lane(value):
        return truncate(value + (2**19 if value >= 0 else -(2**19)), 2**20) % 2**32

    return lane(y * c0 + x * c1), lane(x * c0 - y * c1)


def power_result(lane):
    if lane >= 131072:
        return 65535
    with localcontext() as ctx:
        ctx.prec = 70
        return min(65535, int(Decimal(2) ** (Decimal(lane) / 8192) + Decimal('0.5')))


def replay(data, word, coefficients, selector, divisor, start, observed):
    x, y = model(word, coefficients, selector)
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
    p, q = selector
    vm.mem_write(OBJECT + 0xC60, pack("<5i", *coefficients))
    vm.mem_write(OBJECT + 0xC74, pack("<4I2B", p, 0, q, 0, divisor, 211))
    snapshot = vm.mem_read(OBJECT, 4096)
    for i, reg in enumerate(CALLER_SAVED[1:], 1):
        vm.reg_write(reg, 0xce110000 + i)
    vfp = (a.UC_ARM_REG_D8, a.UC_ARM_REG_D9, a.UC_ARM_REG_D10)
    for i, reg in enumerate(vfp):
        vm.reg_write(reg, 0x1234567887654321 + i)
    vm.reg_write(a.UC_ARM_REG_FPEXC, 1 << 30)
    vm.reg_write(a.UC_ARM_REG_SP, STACK + 2048)
    vm.reg_write(a.UC_ARM_REG_R0, word)
    vm.reg_write(a.UC_ARM_REG_LR, RETURN | 1)
    for reg, value in SAVED.items():
        vm.reg_write(reg, value)

    powers, wrapper, saturated, saved_writes = [], [], [], []
    expected = power_result(x) | (power_result(y) << 16)
    seen = set()
    if observed:
        def code(_, pc, size, __):
            assert (pc & ~4095) in PAGES, hex(pc)
            seen.add(pc)
            if WRAPPER <= pc < WRAPPER + 34:
                wrapper.append(pc)
            if pc in (CONVERTER, WRAPPER_PC[-1]):
                sp = vm.reg_read(a.UC_ARM_REG_SP)
                assert sp == STACK+2048-16
                assert unpack("<4I",vm.mem_read(sp,16)) == (word,low,0xce110002,RETURN|1)
                assert vm.reg_read(a.UC_ARM_REG_R0) == (low if pc==CONVERTER else expected)
            if pc == 0x635DA110:
                assert vm.reg_read(a.UC_ARM_REG_R5) == 0
                assert vm.reg_read(a.UC_ARM_REG_R1) == divisor
            if pc == POWER:
                powers.append(tuple(vm.reg_read(reg) for reg in CALLER_SAVED))
            if pc in (0x635DA25A, 0x635DA290):
                saturated.append(pc)

        def write(_, access, address, size, value, __):
            assert STACK + 1024 <= address < address + size <= STACK + 2048
            pc=vm.reg_read(a.UC_ARM_REG_PC)
            if pc in (WRAPPER_PC[2],WRAPPER_PC[3]):
                saved_writes.append((pc,address,size,value & ((1<<(8*size))-1)))

        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)

    vm.emu_start(start | 1, RETURN, count=20000)
    assert vm.reg_read(a.UC_ARM_REG_PC) == RETURN
    assert vm.reg_read(a.UC_ARM_REG_SP) == STACK + 2048
    assert all(vm.reg_read(reg) == value for reg, value in SAVED.items())
    assert vm.mem_read(OBJECT, 4096) == snapshot
    assert tuple(vm.reg_read(reg) for reg in CALLER_SAVED[1:]) == (word, low, 0xce110002)
    assert all(vm.reg_read(reg) == 0x1234567887654321 + i for i, reg in enumerate(vfp))
    result = vm.reg_read(a.UC_ARM_REG_R0)
    expected = power_result(x) | (power_result(y) << 16)
    assert result == expected, (hex(word), coefficients, selector, (x, y), hex(result), hex(expected))
    if observed:
        assert tuple(wrapper) == WRAPPER_PC
        assert saved_writes == [(WRAPPER_PC[2],STACK+2036,4,0),(WRAPPER_PC[3],STACK+2036,2,low)]
        assert (CALL in seen) == (start == CALL)
        assert (0x635DA0D6 in seen) == (low == 0)
        assert (0x635DA152 in seen) == bool(q)
        assert 0x635DA0E0 in seen and 0x635DA0F8 not in seen
        assert [(base, exp) for base, exp in
                ((unpack("<d", pack("<2I", *args[:2]))[0],
                  unpack("<d", pack("<2I", *args[2:]))[0]) for args in powers)] == [
                      (2.0, x / 8192), (2.0, y / 8192)]
        assert saturated == [pc for pc, lane in ((0x635DA25A, x), (0x635DA290, y))
                           if lane >= 131072]
    return result


def main():
    assert __debug__ and u.__version__ == "2.1.4"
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
    cases = 0
    outcomes = set()
    profiles = (
        (1, -257, 192, 773, 0, 0),
        (3, -511, 65536, 8192, 333, 1),
        (1, 257, 770, 250, 333, -1),
        (2, -12288, 8192, 8, 0, 0),
        (3, -1200000, 262144, 511, 16384, -1),
        (3, -2048, 262144, 511, 2000000, 1),
        (3, -2048, 262144, 262144, 2000000, 1),
    )
    for low, profile, divisor, start in product((0, 4096, 32768, 65535),
                                                profiles, (3, 17), (CALL, WRAPPER)):
        multiplier, offset_y, c0, c1, bias, side = profile
        reciprocal = (0x7a120000 + low // 2) // low if low else 0x7fffffff
        p = min(0x7fffffff, reciprocal + side * divisor)
        params = (p, 41 if side else 0)
        coeff = (c0, c1, multiplier * 2**20, reciprocal - bias, offset_y)
        word = (0xA9770000 if start == CALL else 0xBAC50000) | low
        lanes = model(word, coeff, params)
        assert max(lanes) < 8 * 131072, (profile, lanes)
        result = replay(data, word, coeff, params, divisor, start, True)
        assert replay(data, word, coeff, params, divisor, start, False) == result
        outcomes.add((lanes[0] >= 131072, lanes[1] >= 131072))
        digest.update(pack("<6I5i2I", word, start, divisor, *lanes, result, *coeff, *params))
        cases += 1
    half_points = []
    with localcontext() as ctx:
        ctx.prec = 70
        for threshold in (Decimal("1.5"),Decimal("7.5"),Decimal("1024.5")):
            half_points.append(int(threshold.ln()/Decimal(2).ln()*8192))
    boundaries = [v for k in half_points for v in (k,k+1)] + [131070,131071,131072,131073]
    examples = []
    for i, first_lane in enumerate(boundaries):
        second_lane = boundaries[-1-i]
        low = 32768
        reciprocal = (0x7a120000 + low//2)//low
        coeff = (first_lane, -second_lane, 2**20, reciprocal, -(2**20))
        params = (0,0)
        assert model(low,coeff,params) == (first_lane,second_lane)
        for start in (CALL,WRAPPER):
            for upper in (0,1,0xffff):
                word = upper<<16 | low
                result = replay(data,word,coeff,params,17,start,True)
                assert replay(data,word,coeff,params,17,start,False) == result
                digest.update(pack("<6I5i2I",word,start,17,first_lane,second_lane,result,*coeff,*params))
                cases += 1
        examples.append((first_lane,second_lane,result))
    assert len(outcomes) == 4, outcomes
    print(json.dumps({"cases_per_profile": cases, "case_sha256": digest.hexdigest(),
                      "saturation_outcomes": sorted(outcomes), "rounding_cases": examples,
                      "stock_sha256": IMAGE_SHA256, "index_sha256": index_hash,
                      "wrapper_row_sha256": sha256(data[WRAPPER - BASE:WRAPPER - BASE + 34]).hexdigest(),
                      "unicorn": u.__version__}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
```
