# E2480 — Distortion coefficients in optical modes 4 and 5

The two optical modes share an integer coefficient calculation in the stock ILCE-6400 v2.00 image. At the arithmetic entry the fixture supplies the effective optical input F and a positive divisor D. The routine computes q = floor(6250 × F / D). A zero quotient yields zero. For positive q it computes floor(2⁴⁸ / q²) and caps the result at 2,147,483,647. Scales of zero and 4096 preserve this result. Other unsigned halfword scales multiply it, shift right by 12, and retain the low 32 bits.

Each of two extractions passed 270 register-result checks. The combinations included 45 saturated coefficients and five zero quotients. The native scalar reached the continuation in at most 738 instructions, under a cap of 2,000. The verifier checks the output word in r4, the restored stack pointer and the permitted stack and scale-field accesses. A preliminary reciprocal model had the numerator and denominator reversed. Independent integer arithmetic with the division in the order above matched every stock result.

This evidence covers the coefficient window. [E2481](2481-avcam-optical-mode-selection-and-grid-publication.md) follows its selection, field loads and use in the two output planes. No additional fixed function entry is credited for this intra-function calculation.

## Reproduction

Run from the repository root with assertion-enabled Python and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Each has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use a temporary directory named by `PACKET`. Save the Python fence as `lens_coefficient.py`.

```sh
python -B "$PACKET/lens_coefficient.py" "$IMAGE_A" > "$PACKET/coeff-a.json"
python -B "$PACKET/lens_coefficient.py" "$IMAGE_B" > "$PACKET/coeff-b.json"
cmp "$PACKET/coeff-a.json" "$PACKET/coeff-b.json"
```

The paired receipts have SHA-256 `0f4021b9c6ed12a763a3fcd2e01897666805a9f283e6bd3865635ce83fe36d7b`.

## lens_coefficient.py

```python
"""Replay the numerical window shared by lens modes 4 and 5."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START, STOP = 0x638852a8, 0x638852f4
CODE = [(START, STOP), (0x635d9b28, 0x635d9d7a),
        (0x635d9d84, 0x635d9da0), (0x63ac4100, 0x63ac412c),
        (0x63ac4160, 0x63ac4192), (0x63ac4510, 0x63ac4834)]
SP, CONFIG = 0x25000800, 0x25001000


def replay(path):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    image = Path(path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    assert u.__version__ == "2.1.4"
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in sorted({pc & ~4095 for lo, hi in CODE for pc in range(lo, hi)}):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(SP & ~4095, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
    pcs, reads = [], set()

    def step(_, pc, width, unused):
        assert any(lo <= pc and pc + width <= hi for lo, hi in CODE), hex(pc)
        pcs.append(pc)

    def access(_, kind, address, width, value, unused):
        if kind == u.UC_MEM_READ and (address, width) == (CONFIG + 0x2c, 2):
            reads.add(address)
            return
        assert SP - 128 <= address <= address + width <= SP, (hex(address), width)

    vm.hook_add(u.UC_HOOK_CODE, step)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    results, coverage = [], set()
    for focal, divisor, scale in product(
        (1, 16, 200, 4096, 32768, 65535),
        (1, 2, 3, 17, 127, 256, 2000, 6250, 65535),
        (0, 1, 3072, 4096, 65535),
    ):
        vm.mem_write(SP - 128, bytes(128))
        vm.mem_write(CONFIG + 0x2c, pack("<H", scale))
        for reg in range(a.UC_ARM_REG_R0, a.UC_ARM_REG_R12 + 1):
            vm.reg_write(reg, 0)
        for reg, value in ((a.UC_ARM_REG_SP, SP), (a.UC_ARM_REG_R6, focal),
                           (a.UC_ARM_REG_R7, CONFIG), (a.UC_ARM_REG_R9, divisor)):
            vm.reg_write(reg, value)
        pcs.clear()
        reads.clear()
        vm.emu_start(START | 1, STOP, count=2000)
        assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert reads == {CONFIG + 0x2c}
        quotient = focal * 6250 // divisor
        raw = (1 << 48) // (quotient * quotient) if quotient else 0
        clamped = min(raw, 0x7fffffff)
        expected = clamped if scale in (0, 4096) else clamped * scale >> 12
        actual = vm.reg_read(a.UC_ARM_REG_R4)
        assert actual == expected & 0xffffffff, (focal, divisor, scale, actual, expected)
        coverage.update(pcs)
        results.append([focal, divisor, scale, quotient, raw, actual, len(pcs)])
    return dict(image_sha256=SHA, cases=len(results), unique_pcs=len(coverage),
                saturated=sum(row[4] > 0x7fffffff for row in results),
                zero_quotient=sum(row[3] == 0 for row in results),
                longest=max(row[-1] for row in results), cases_detail=results)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    print(json.dumps(replay(sys.argv[1]), indent=2))
```
