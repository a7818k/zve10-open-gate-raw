# E2525 — Color-pair threshold widths and calibrated slopes

The stock color-pair dispatcher converts the wrapper's unsigned halfword measurement into two packed coefficients. When either inner selector bit is clear it computes both lanes from calibration and four scalar regions. [E2512](2512-avcam-color-scalar-powered-lanes-and-selector-clear-return.md) measured the original wrapper return with the two bits clear and with only the first set. The eight calibration profiles here also exercise the second selector by itself. Each profile is staged in private memory.

The first object supplies a signed trim byte at +0xc50 and unsigned halfwords for top, offset, scale and knee at +0xc54 through +0xc5a. The pivot is 3,200 plus the trim. If twice the input is at most the pivot, the scalar becomes zero. Below the pivot with bit 6 clear, the surviving input becomes twice the input minus the pivot. Otherwise the routine divides the square of top minus offset by the positive scale, adds the knee and keeps the low 16 bits. With bit 5 clear, **strictly above** that cutoff it takes the unsigned integer square root of the low 32 bits of scale times the difference between input and knee. It then adds the offset and clips to 65,535.

| Staged inputs | Native observation |
| --- | --- |
| Top 320, offset 64, scale 1, knee 3,200 | The square is 65,536. The halfword cutoff is 3,200. Equality skips the square root. |
| Top 455, offset 200, scale 1, knee 4,000, input 3,490 | The sum 69,025 narrows to 3,489. The input passes the cutoff while below the knee. The square root receives 4,294,966,786 and returns 65,535 before the offset and cap. |
| Trim −128, first low-region ordinate 65,535, other ordinate zero | The pivot is 3,072. The rounded Q13 slope from the first ordinate is 599,174 before narrowing. The native slope helper returns 9,350. |

The oracle models the learned Q13 slopes as rounded unsigned halfword values. The native region test uses 5,800, 4,300 and the signed-trim pivot. At or below the pivot, strict straddling of 16,384 by the two ordinates selects the learned slopes. Equality at either ordinate selects the defaults. Each region uses a signed offset, multiplies by its respective slopes, adds 4,096 and shifts arithmetically by 13. The two lanes are clamped separately. The verifier checks the word sent to the square root, its result, the width of the cutoff and low-region slopes at stock return sites. An earlier oracle assumed that the cutoff sum and slope fit in halfwords. The three boundary profiles supplied the observations needed to remove those assumptions. Signed trim includes both −128 and +127.

Each extraction reproduced **2,560 observed and 2,560 hook-free returns**, from the original photographic BL and from direct wrapper entry, covering 134 of 139 dispatcher instructions. The verifier checks the complete packed result, expected return PC, SP and preserved registers. Observed writes are confined to the private stack. Both nested bits set select the table route documented in [E2516](2516-avcam-reciprocal-color-table-reader-and-pair-normalization.md). Physical calibration values and their optical effects remain open. This record supplies the calibrated fallback portion of the dispatcher contract.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_thresholds; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_thresholds.py` | `af03e953d36839c2836257a3cc3c513d293e7b66754330caf0ac4fb0c6fc07e0` |

## color_thresholds.py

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
    return ((abs(a-b)*8192 + length//2)//length) & 0xffff

def oracle(word, bits, calibration):
    trim, top, offset, scale, knee, a, b = calibration
    pivot = 3200 + trim
    upper = (knee + (top-offset)**2 // scale) & 0xffff
    v = word & 65535
    if 2*v <= pivot:
        v = 0
    elif v < pivot and not bits & 64:
        v = 2*v-pivot
    elif v > upper and not bits & 32:
        v = clip(isqrt((scale*(v-knee)) & 0xffffffff) + offset)
    if v > 5800:
        base_l, base_h, inc_l, dec_h, pivot = 0x6428, 0x2d08, 0x48d1, 0x1234, 5800
    elif v > 4300:
        base_l, base_h, inc_l, dec_h, pivot = 0x6428, 0x2d08, 0x6d3a, 0x2b85, 5800
    elif v > pivot:
        base_l, base_h = 0x4000, 0x4000
        inc_l, dec_h = ratio(0x5028, base_l, 4300, pivot), ratio(base_h, 0x3500, 4300, pivot)
    elif a > 16384 > b:
        base_l, base_h = 0x4000, 0x4000
        inc_l, dec_h = ratio(base_l, b, pivot, 2400), ratio(base_h, a, pivot, 2400)
    else:
        base_l, base_h, inc_l, dec_h = 0x4000, 0x4000, 0x47ae, 0x51ec
    def rounded_product(slope):
        biased = ((v-pivot)*slope+4096) & 0xffffffff
        signed = biased if biased < (1 << 31) else biased - (1 << 32)
        return signed >> 13

    low = clip(base_l + rounded_product(inc_l))
    high = clip(base_h - rounded_product(dec_h))
    return high | low << 16

def replay(image, start, word, gate, bits, calibration, observed):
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
    trim, top, offset, scale, knee, a_lane, b_lane = calibration
    vm.mem_write(OBJECT+0xc50, pack("<b", trim))
    vm.mem_write(OBJECT+0xc54, pack("<4H", top, offset, scale, knee))
    vm.mem_write(OBJECT+0x630, pack("<2H", a_lane, b_lane))
    vm.reg_write(a.UC_ARM_REG_FPEXC, 1 << 30)
    vm.reg_write(a.UC_ARM_REG_SP, STACK + 2048)
    vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
    vm.reg_write(R(0), word)
    for i in range(1, 12):
        vm.reg_write(R(i), 0xface0000+i)
    preserved_vfp = (a.UC_ARM_REG_D8, a.UC_ARM_REG_D9, a.UC_ARM_REG_D10)
    for i, register in enumerate(preserved_vfp):
        vm.reg_write(register, 0x1234567887654321+i)

    seen, edges = set(), set()
    previous = None
    if observed:
        def code(vm, pc, width, _):
            assert contains(CODE, pc, width), hex(pc)
            nonlocal previous
            if previous is not None and 0x63ad6480 <= previous < 0x63ad6618:
                edges.add((previous, pc))
            previous = pc
            seen.add(pc)
            scalar = word & 65535
            pivot = 3200 + trim
            quotient = (top-offset)**2 // scale
            if pc == 0x63ad660c:
                assert vm.reg_read(R(0)) == quotient
            if pc == 0x63ad6610:
                assert vm.reg_read(R(0)) == (knee + quotient) & 65535
            if pc in (0x63d90a3e, 0x63ad64ea):
                radicand = (scale*(scalar-knee)) & 0xffffffff
                expected = radicand if pc == 0x63d90a3e else isqrt(radicand)
                assert vm.reg_read(R(0)) == expected
            if pc in (0x63ad6564, 0x63ad6578):
                if vm.reg_read(R(4)) <= pivot:
                    slope = ratio(16384, a_lane if pc==0x63ad6564 else b_lane, pivot, 2400)
                    assert vm.reg_read(R(0)) == slope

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
    assert result == oracle(word, bits, calibration), (hex(word), gate, bits, calibration, hex(result), hex(oracle(word,bits,calibration)))
    if observed:
        assert {0x635da29c, 0x63ad65dc, 0x63ad5de2, 0x63d90376} <= seen
        assert (0x63ad64a4 in seen) == bool(gate[0])
        assert (0x63ad5dd0 in seen) == bool(gate[0])
    return result, seen, edges

def main():
    identity = verify_index(sys.argv[2])
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    digest, pcs, edges, cases = sha256(), set(), set(), 0
    profiles = (
        (-107, 296, 101, 19, 3500, 0x4abc, 0x3650),
        (117, 244, 117, 16, 2750, 0x4c00, 0x3900),
        (-1, 702, 442, 31, 3000, 0x4000, 0x3900),
        (1, 142, 41, 5, 3400, 0x4abc, 0x4000),
        (39, 65535, 65200, 47, 3000, 0x4200, 0x3800),
        (-128, 320, 64, 1, 3200, 0xffff, 0),
        (127, 455, 200, 1, 4000, 0xa000, 0x2000),
        (0, 0xffff, 0x1000, 0xffff, 42, 0x8000, 1),
    )
    for calibration in profiles:
        trim, top, offset, scale, knee, _, _ = calibration
        pivot = 3200+trim
        upper = (knee+(top-offset)**2//scale) & 0xffff
        lows = {0, 65535}
        for boundary in (pivot//2, 2400, pivot, upper, 4300, 5800):
            lows.update(value for value in range(boundary-1,boundary+2) if 0 <= value <= 65535)
        for low, gate, start, bits in product(sorted(lows), ((0, 1), (1, 0)),
                                              (CALL, WRAPPER), (0, 32, 64, 96)):
            word = 0xbabe0000 | low
            result, visited, transfers = replay(image, start, word, gate, bits, calibration, True)
            assert replay(image, start, word, gate, bits, calibration, False)[0] == result
            pcs |= visited
            edges |= transfers
            digest.update(pack("<6I", low, start, *gate, bits, result))
            cases += 1
    print(json.dumps({"cases": cases, "index": identity, "case_sha256": digest.hexdigest(),
                      "owner_transfers": sorted(edges), "dispatcher_pcs": [hex(x) for x in sorted(pcs) if 0x63ad6480 <= x < 0x63ad6618], "observed_starts": len(pcs), "stock_sha256": SHA,
                      "unicorn": u.__version__}, indent=2))

if __name__ == "__main__":
    assert __debug__ and u.__version__ == "2.1.4"
    main()
```
