# E2503 — Signed quotient and remainder in calibrated color dot products

The stock Thumb entry at `0x63ac412c` consumes signed two's-complement 64-bit numerator N in r0/r1 and signed divisor D in r2/r3, low word first. The fifth argument is a pointer to eight writable aligned bytes, stored at entry SP. The wrapper saves the original N and D, then makes the stock BL at `0x63ac413a` into `0x63ac4194`. The latter returns Q in r0/r1. The wrapper uses MUL, UMULL and MLA for the low 64 bits of Q*D, subtracts from N with SUBS and SBC, then performs STRD at `0x63ac4156` to store the remainder R. The wrapper returns Q in r0/r1. The independent Python oracle forms `abs(N)//abs(D)`, applies a negative sign if exactly one operand is negative, and then computes `R = N - Q*D`. The remainder has magnitude below |D| and, when nonzero, the sign of N. The domain excludes zero divisors and the unrepresentable signed quotient `INT64_MIN / -1`.

At entry to the 892-byte quotient row, conditional sign normalization branches to `0x63ac4346` for negative N and `0x63ac433c` for negative D. The sign flag is updated as each magnitude is made nonnegative in unsigned limb representation. Normalized magnitude division is followed by conditional two-word negation at `0x63ac425e` and `0x63ac4260`. The unsigned E2500 wrapper instead BLs from `0x63ac416e` to `0x63ac4510`. Its address and fixed key are `0x63ac4160`.

Each extraction executes 11,810 deterministic scalar pairs for each of the two signed entry points. The cases include both operand signs, signed extrema, divisors of all magnitude bit lengths, neighbors of powers of two, adjacent and exact multiples, and seeded wide random pairs. Each pair is repeated in a hook-free VM. The observer checks exact allowed instruction ranges, write bounds and the two remainder words. Both VMs check return PC, restored SP, preserved r4–r11, adjacent output guards, the signed quotient and applicable remainder. The native Thumb byte ranges exclude the zero-divisor branches. The unconditional VM instruction budget is 4,096 per invocation.

## Original photographic execution

[E2145](2145-avcam-color-dot-product-and-two-q12-ratios.md) establishes the calibrated color dot product at `0x63d8dbe0` and [E1834](1834-avcam-signed-color-rounding-and-matrix-composition.md) covers a separate signed color-rounding caller. This verifier enters the full E2145 dot routine and follows its original table-selection helper through its calibrated branch. Fixtures supply the selector, the table coefficients and normalization halfwords, the row's three signed weights and three unsigned scaling factors, and the two gate bytes that select this path. The row and table values are numeric fixtures.

For selector i, the caller reads three signed 32-bit lane values L, three signed 16-bit row weights W, and three unsigned 16-bit row factors F. Indices above 2 select lane 0. For the selected positive normalization halfword H, the independent model forms `D = H << 18` and `N = s64(sum(L[j]*W[j]*F[j]) + D//2)`. Original code computes both operands. Its BL at `0x63d8dc9c` enters signed quotient adapter `0x63ac40c8`. The nonzero-divisor path reserves native remainder scratch and BLs from `0x63ac40f0` to the signed wrapper. The observer captures N and D at each of the adapter, wrapper and quotient entries. It also checks native Q at the caller's continuation `0x63d8dca0` before negative results are suppressed and the low halfword is returned. Both VMs check the native scratch remainder and the final low halfword of `max(0,Q)`.

The 238 caller returns per extract include all selector lanes and the fallback selector, positive divisors above and below the one-word boundary, 89 negative numerators, 81 negative quotients, eight negative numerators truncated to zero, and two signed accumulator wrap fixtures. One deterministic case forms `N=-262145, D=262144`, returns signed `Q=-1, R=-1` from the divider, and returns zero from the original caller. The replay establishes behavior for the staged calibrated branch and fixture numeric fields. Runtime producers, calibration validity on a camera, and optical response remain open.

## Credit and limits

The corrected index gives `0x63ac412c` and its dependency `0x63ac4194` distinct 52-byte and 892-byte S9R rows. The 52-byte wrapper has 16 executable instructions and a trailing alignment NOP at `0x63ac415e`. All 16 were observed. The signed quotient dependency reached 295 of 318 decoded starts on these runs. Estimate correction and carry cases in that dependency remain open in this evidence.

The exact fixed keys and Thumb aliases at `68f2794f` and `2ed05404` have prior transitive references in E1834, E2010 and E2145. The ledger assigns those grades to other rows. This record moves **only the signed remainder wrapper** from UNMAPPED to SPEC_READY for nonzero divisors with representable quotient. [E2500](2500-avcam-weighted-white-balance-quotient-and-remainder.md) establishes its unsigned counterpart. The observed caller follows native entry `0x63ac40c8`, whose inner prologue also appears in the index at `0x63ac40ec`.

Earlier runs stopped in the host argument setup, at an alternate calibration gate and on a mathematical accumulator beyond the signed range. The successful fixture selects the documented calibrated branch and models the modulo-64-bit arithmetic for both wrapping cases.

## Reproduction

Use two separate extractions of the same stock ILCE-6400 v2.00 image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `IMAGE_A` and `IMAGE_B` to those files. In a temporary directory named by `PACKET`, save the Python fence as `signed_color.py` and the index verifier from [E2450](2450-avcam-makernote-parent-field-windows.md) as `index_identity.py`. Run from the repository root with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. The corrected index's logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/signed_color.py" "$IMAGE_A" "$INDEX" > "$PACKET/signed_color-a.json"
python -B "$PACKET/signed_color.py" "$IMAGE_B" "$INDEX" > "$PACKET/signed_color-b.json"
cmp "$PACKET/signed_color-a.json" "$PACKET/signed_color-b.json"
```

Each extraction produced the same receipt, SHA-256 `afdfee471a80b73014d4787adcdce93138ae55d3ec4757a24e8f83a21acbdfa2`.

## signed_color.py

```python
"""Replay signed division and the stock calibrated color dot product."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
from struct import pack, unpack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
DIVMOD, QUOT, FRONT, DOT = 0x63ac412c, 0x63ac4194, 0x63ac40c8, 0x63d8dbe0
CODE = ((DIVMOD, 0x63ac415e), (QUOT, 0x63ac42aa),
        (0x63ac42b4, 0x63ac450e), (0x635d9b28, 0x635d9da0),
        (FRONT, 0x63ac40cc), (0x63ac40e8, 0x63ac40fe),
        (DOT, 0x63d8dcb8), (0x63ae2ad4, 0x63ae2b0c),
        (0x63ae2b10, 0x63ae2b16), (0x63d8dcce, 0x63d8dcd6))
STACK, DATA, STOP = 0x11000000, 0x12000000, 0x13000000
SP, REM = STACK + 2048, DATA + 0x20
OBJ, DESC, SLOT, TABLE, ROW = (DATA + i for i in (0x80, 0x100, 0x280, 0x300, 0x500))
GATE_A, GATE_B = 0x643349b8, 0x64338060
MASK = (1 << 32) - 1
LOW, HIGH = -(1 << 63), (1 << 63) - 1
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def limbs(value):
    return value & MASK, (value >> 32) & MASK


def signed(value):
    return (value - LOW) % (1 << 64) + LOW


def decode(words):
    return signed(words[0] | words[1] << 32)


def oracle(numerator, divisor):
    assert LOW <= numerator <= HIGH and LOW <= divisor <= HIGH and divisor
    quotient = abs(numerator) // abs(divisor)
    if (numerator < 0) != (divisor < 0):
        quotient = -quotient
    assert LOW <= quotient <= HIGH
    remainder = numerator - quotient * divisor
    assert abs(remainder) < abs(divisor) and (not remainder or (remainder < 0) == (numerator < 0))
    return quotient, remainder


def scalar_vectors():
    rng = Random(2503)
    positive = {1, 3, 5, HIGH} | {min(HIGH, max(1, (1 << bit) + delta))
                                 for bit in range(63) for delta in (-1, 0, 1)}
    divisors = sorted(positive | {-d for d in positive} | {LOW})
    cases = set()
    for divisor in divisors:
        magnitude = abs(divisor)
        last = HIGH // magnitude * magnitude
        magnitudes = {0, 1, magnitude - 1, magnitude, magnitude + 1, last - 1,
                      last, rng.randrange(magnitude), rng.getrandbits(63)}
        numerators = {LOW, LOW + 1, HIGH, HIGH - 1}
        numerators |= {sign * n for sign, n in product((-1, 1), magnitudes) if LOW <= sign * n <= HIGH}
        cases.update((n, divisor) for n in numerators if (n, divisor) != (LOW, -1))
    for i in range(4096):
        divisor = rng.getrandbits(1 + i % 63) or 1
        cases.add((rng.randrange(LOW, HIGH + 1), divisor * rng.choice((-1, 1))))
    return sorted(cases)


def photo_vectors():
    # Normalizer, selector, signed table lane, signed row weights, unsigned factors.
    for normalizer, selector, value in product((1, 3, 65535), (0, 1, 2, 255),
                                                (-2147483648, -393217, -393216, -131073,
                                                 0, 131071, 131072, 393216, 2147483647)):
        yield normalizer, selector, (value, 0, 0), (1, 0, 0), (1, 1, 1)
    yield 1, 2, (-2147483648,) * 3, (-32768,) * 3, (65535,) * 3
    yield 65535, 0, (-2147483648,) * 3, (32767,) * 3, (65535,) * 3
    rng = Random(2145)
    for _ in range(128):
        yield (rng.randrange(1, 65536), rng.randrange(3),
               tuple(rng.randrange(-(1 << 31), 1 << 31) for _ in range(3)),
               tuple(rng.randrange(-32768, 32768) for _ in range(3)),
               tuple(rng.randrange(65536) for _ in range(3)))


class Replay:
    def __init__(self, image, observed):
        self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        self.observed = observed
        self.coverage = {}
        pages = {page for lo, hi in CODE for page in range(lo & ~4095, (hi+4095) & ~4095, 4096)}
        for page in sorted(pages | {0x645a3000, 0x645a5000}):
            self.vm.mem_map(page, 4096, 5 if page in pages else 1)
            self.vm.mem_write(page, image[page-BASE:page-BASE+4096])
        for page, permissions in ((STACK, 3), (DATA, 3), (GATE_A & ~4095, 1), (GATE_B & ~4095, 1)):
            self.vm.mem_map(page, 4096, permissions)
        self.vm.mem_write(GATE_A, b"\x01")
        self.vm.mem_write(GATE_B, b"\x02")
        if observed:
            self.vm.hook_add(u.UC_HOOK_CODE, self.observe_code)
            self.vm.hook_add(u.UC_HOOK_MEM_WRITE, self.observe_write)

    def words(self, count):
        return tuple(self.vm.reg_read(reg) for reg in REGS[:count])

    def observe_code(self, vm, pc, width, _):
        assert any(lo <= pc and pc + width <= hi for lo, hi in CODE), hex(pc)
        self.coverage.setdefault(self.entry, set()).add(pc)
        if pc in (FRONT, DIVMOD, QUOT):
            words = self.words(4)
            self.calls.append((pc, decode(words[:2]), decode(words[2:])))
        if self.entry == DOT and pc == 0x63d8dca0:
            self.calls.append((pc, decode(self.words(2))))

    def observe_write(self, vm, kind, address, width, value, _):
        assert (SP-256 <= address and address+width <= SP or
                self.entry == DIVMOD and REM <= address and address+width <= REM+8), hex(address)
        if vm.reg_read(arm.UC_ARM_REG_PC) == 0x63ac4156:
            self.remainder_writes.append((address, width, value & ((1 << (width*8)) - 1)))

    def start(self, entry, args):
        vm = self.vm
        self.entry = entry
        self.calls = []
        self.remainder_writes = []
        vm.mem_write(SP-256, b"\xcd" * 264)
        vm.mem_write(REM-8, b"\xa5" * 24)
        vm.mem_write(SP, pack("<I", REM))
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x30)
        for i, reg in enumerate(REGS):
            vm.reg_write(reg, args[i] if i < len(args) else 0x55000000+i)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        try:
            vm.emu_start(entry | 1, STOP, count=4096)
        except u.UcError as error:
            raise AssertionError((hex(entry), hex(vm.reg_read(arm.UC_ARM_REG_PC)), args)) from error
        assert vm.reg_read(arm.UC_ARM_REG_PC) == STOP, args
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert all(vm.reg_read(REGS[i]) == 0x55000000+i for i in range(4, 12))
        assert bytes(vm.mem_read(REM-8, 8)) == bytes(vm.mem_read(REM+8, 8)) == b"\xa5" * 8

    def scalar(self, entry, numerator, divisor):
        quotient, remainder = oracle(numerator, divisor)
        self.start(entry, (*limbs(numerator), *limbs(divisor)))
        assert decode(self.words(2)) == quotient, (hex(entry), numerator, divisor, quotient, self.words(2))
        expected = pack("<q", remainder) if entry == DIVMOD else b"\xa5" * 8
        assert self.vm.mem_read(REM, 8) == expected
        if self.observed:
            targets = (DIVMOD, QUOT) if entry == DIVMOD else (QUOT,)
            assert self.calls == [(target, numerator, divisor) for target in targets]
            self.check_store(REM, remainder, entry == DIVMOD)
        return quotient, remainder if entry == DIVMOD else None

    def check_store(self, address, remainder, expected=True):
        assert self.remainder_writes == ([(address, 4, limbs(remainder)[0]),
                                          (address+4, 4, limbs(remainder)[1])] if expected else [])

    def photo(self, normalizer, selector, lane, weights, factors):
        selected = selector if selector <= 2 else 0
        vm = self.vm
        vm.mem_write(OBJ+0xc, pack("<I", TABLE-0x4c))
        vm.mem_write(DESC+0x13c, pack("<I", SLOT))
        vm.mem_write(SLOT, pack("<I", ROW))
        lanes = [(374501, -77516, 1361)] * 3
        lanes[selected] = lane
        norms = [971, 173, 574]
        norms[selected] = normalizer
        vm.mem_write(TABLE+0x10, pack("<9i", *(value for triple in lanes for value in triple)))
        vm.mem_write(TABLE+0x42, pack("<3H", *norms))
        vm.mem_write(ROW+0x14, pack("<3h", *weights))
        vm.mem_write(ROW+0x64, pack("<3H", *factors))
        divisor = normalizer << 18
        raw = sum(x*y*z for x,y,z in zip(lane, weights, factors, strict=True)) + divisor//2
        numerator = signed(raw)
        quotient, remainder = oracle(numerator, divisor)
        self.start(DOT, (OBJ, DESC, selector))
        result = max(0, quotient) & 0xffff
        assert self.words(1) == (result,)
        # The dot entry pushes 32 bytes and FRONT then reserves 8 bytes.
        assert unpack("<q", vm.mem_read(SP-40, 8)) == (remainder,)
        if self.observed:
            assert self.calls == [(pc, numerator, divisor) for pc in (FRONT, DIVMOD, QUOT)] + [(0x63d8dca0, quotient)]
            self.check_store(SP-40, remainder)
        return numerator, divisor, quotient, remainder, result, raw != numerator


def main(stock, index):
    assert __debug__ and u.__version__ == "2.1.4"
    image = stock.read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA256
    index_digest = verify_index(index)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        rows = db.execute("SELECT va,size,region,origins FROM function WHERE va IN (?,?,?,?) ORDER BY va",
                          (DIVMOD, QUOT, 0x63ac4160, 0x63ac4510)).fetchall()
        assert rows == [(va, size, "code", "prologue") for va, size in
                        ((DIVMOD, 52), (0x63ac4160, 52), (QUOT, 892), (0x63ac4510, 840))]
    observed, control = Replay(image, True), Replay(image, False)
    pairs = scalar_vectors()
    scalar_hash = sha256()
    for entry, (n, d) in product((DIVMOD, QUOT), pairs):
        result = observed.scalar(entry, n, d)
        assert control.scalar(entry, n, d) == result
        scalar_hash.update(json.dumps((entry, n, d, result)).encode() + b"\n")
    photos = []
    for case in photo_vectors():
        result = observed.photo(*case)
        assert control.photo(*case) == result
        photos.append(result)

    disassembler = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    edges = ((0x63d8dc9c, FRONT), (0x63ac40f0, DIVMOD), (0x63ac413a, QUOT))
    for site, target in edges:
        instruction, = disassembler.disasm(image[site-BASE:site-BASE+4], site)
        assert instruction.mnemonic == "bl" and int(instruction.op_str[1:], 0) == target
    coverage = {}
    for entry, size in ((DIVMOD, 52), (QUOT, 892)):
        starts = {i.address for i in disassembler.disasm(image[entry-BASE:entry-BASE+size], entry)}
        seen = observed.coverage[entry] & starts
        coverage[hex(entry)] = {"starts": len(starts), "visited": len(seen),
                                "missing": list(map(hex, sorted(starts - seen)))}
    print(json.dumps({"image_sha256": IMAGE_SHA256, "index_sha256": index_digest, "rows": rows,
                      "scalar_pairs_per_entry": len(pairs), "scalar_receipt_sha256": scalar_hash.hexdigest(),
                      "edges": edges, "coverage": coverage, "photo_returns": photos}, indent=2))


if __name__ == "__main__":
    main(*(Path(arg) for arg in sys.argv[1:]))
```
