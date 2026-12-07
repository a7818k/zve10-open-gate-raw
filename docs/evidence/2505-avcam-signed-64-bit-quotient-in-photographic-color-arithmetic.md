# E2505 — Signed 64-bit quotient in stock photographic color arithmetic

The ILCE-6400 v2.00 color dot product calls a signed 64-bit division routine at `0x63ac4194`. Two separately extracted copies of the same stock build reproduced the quotient through native return. The replay reached 295 of 318 decoded instruction starts. Domain bounds account for the other 23 and for the missing outcomes at conditional branches and IT blocks.

## Entry and prior grade

The corrected 58,144-row SQLite index identifies the exact native even entry as a code prologue of 892 bytes, through exclusive end `0x63ac4510`. That end starts the distinct unsigned 840-byte row. The sole indexed incoming BL is `0x63ac413a` in the E2503 signed wrapper at `0x63ac412c`. All 17 indexed BL sites in the signed row match its disassembly, targeting the native integer helpers at `0x635d9b28` and `0x635d9d84`. One BL is in the excluded zero-divisor block. The row SHA-256 is `b1acab412697b1cb96b9b69001460e891454e5f8c6c90ddb7f77b29ed3434a38`.

At upstream `2ed05404` and topic `b65bf021`, the fixed row and its Thumb alias have no independent grade in the function ledgers or manual shard notes. [E2503](2503-avcam-signed-quotient-and-remainder-for-color-dot-products.md) credited the 52-byte remainder wrapper and explicitly deferred its signed quotient dependency. [E2501](2501-avcam-white-balance-positive-divisor-quotient-corrections.md) establishes the separate unsigned division routine. This record moves the single signed quotient key from **UNMAPPED to SPEC_READY** for representable quotients and nonzero divisors.

## Scalar contract and original caller

Input is two's-complement N in r0/r1 and D in r2/r3, low word first. The signed domain includes negative minimum operands and excludes D = 0 and the single unrepresentable pair `(-2^63, -1)`. The sign branches at `0x63ac4346` and `0x63ac433c` negate the limbs as unsigned magnitudes and maintain the XOR of operand signs. This accommodates magnitude `2^63`. The row divides magnitudes, conditionally negates the result at `0x63ac425e` and returns Q in r0/r1 with restored SP and r4–r11. The wrapper computes and stores R = N − QD, with |R| < |D| and sign of N for nonzero R. Direct quotient calls leave the remainder guard intact.

The E2503 original calibrated dot caller at `0x63d8dbe0` runs through the original BL chain to the signed adapter, wrapper and quotient. Its staged integer fixtures select the native table path. Both replays check Q at the caller continuation, the native scratch remainder and the final low halfword after suppressing negative quotients. The 238 photo cases include negative numerators and signed accumulator wrap. The correction fixtures below enter the scalar routines directly. Their divisors need not occur in the caller's narrower D = H × 2^18 domain.

The independent oracle starts with Python's signed, floor-based `divmod(N,D)`. For opposite signs and a nonzero floor remainder, it adds one to Q and subtracts D from R. It checks N = QD + R, the magnitude bound and the sign of R. The reused E2503 harness separately computes a magnitude quotient. Neither computation services a firmware call.

## Correction witnesses

Set B = 65536, W = B² and V = (B/2)B + B−2. Let P = (B−2)(B/2). At each of the five selected digit positions the leading prefix P divided by the high digit B/2 gives a trial digit B−2 with trial remainder zero. The low-digit product (B−2)² = 4,294,705,156 exceeds V = 2,147,549,182. Both corrections are necessary. The observer checks the native comparison operands and the execution of the second decrement. The table shows magnitudes in hexadecimal. Each row runs all four independent sign combinations through both the quotient and the remainder wrapper.

| Second decrement | N magnitude | D magnitude | Q magnitude | R magnitude |
| --- | ---: | ---: | ---: | ---: |
| `0x63ac4216` | 7fff000000000000 | 8000fffe | fffc000b | 7fed0016 |
| `0x63ac424e` | 7fff00000000 | 8000fffe | fffc | 5fff8 |
| `0x63ac42f8` | 7fffffff00000000 | 40007fff | 1fffc000b | 3ff6800b |
| `0x63ac4330` | 4000bffe80000000 | 40007fff | 10000fffc | 2fffc |
| `0x63ac44ee` | fffe00000000 | 10001fffc | fffc | bfff0 |

These specialize E2501's unsigned constructions. The first places P in the upper word. The fourth divides both operands of E2501's over-range single-word-divisor example by two, preserving the normalized comparison. Its resulting remainder is also scaled. E2501's unsigned `0xfffe000000000000 / 0x10001fffc` high-digit witness exceeds the signed magnitude limit. The wide first-digit proof below rules out any signed substitute for that second decrement.

**Carry at the exact word boundary.** Choose D = (W−4)/4 and N = [2(B−1)B+4] × 2^30. The normalization shift is 2. At `0x63ac43cc` the native product 2(B−4) = 131064 exceeds trial remainder 4, forcing one decrement. Addition of the normalized divisor W−4 gives exactly W. The carry branch at `0x63ac43d6` takes `0x63ac43e0`. For positive operands this is `0x7fff800100000000 / 0x3fffffff`, Q = `0x1fffe000b`, R = `0x3ffe000b`. All four sign combinations pass. This adds a branch outcome missing from the first two receipts of the experiment without changing the count of visited instruction starts.

## Native arithmetic and exclusions

In the base-B division steps, write a normalized divisor as V = hB+l with h ≥ B/2. For an incoming prefix t < V and next digit k, the trial digit g = floor(t/h) and trial remainder field T = (t mod h)B+k satisfy tB+k − gV = T−gl. A negative result requires a decrement and an addition of V. Here g ≤ B+1 and gl ≤ (B+1)(B−1) < W ≤ 2V. Two decrements suffice, and carry from T+V already makes the corrected comparison nonnegative. This explains the comparisons and their two correction slots. For a wide divisor, the same digit steps first divide the shifted numerator's leading part by the normalized high word H. The final cross-product compares the estimated quotient times the normalized low word with the available remainder and low numerator word. With shift s from 1 through 31 and |N| ≤ 2^63, the provisional quotient is ≤ 2^s ≤ 2^31 ≤ H. Write the normalized divisor as D′ = H·W + L and the numerator as N′ = A·W + C. For the estimated quotient g = floor(A/H), the provisional remainder is (A−gH)·W + C − gL. Since g ≤ H and L < W, the subtracted product gL is strictly smaller than H·W ≤ D′. One final decrement and one addition of D′ suffice whenever the provisional remainder is negative.

The following addresses use the fixed `0x63ac` prefix. They account for every missing start in the native listing decoded from the hash-checked row.

| Missing starts | Domain argument |
| --- | --- |
| `4290, 4298, 42a2, 42a4, 42a6` | At `4284` the wide divisor high word has leading bit set and is ≤ the numerator high word. The magnitude ceiling forces both full magnitudes to be exactly 2^63. Both low words are zero. The HS condition at `428a` is true, HI at `4296` is false and the branch at `42a0` returns the magnitude quotient 1. |
| `42aa, 42ac, 42ae, 42b2` | At `42a8` the divisor high word is already zero. Its low word can fall through only for the excluded divisor zero. |
| `4398, 439c, 43a0, 4502, 4504, 4506, 450a, 450c` | In the shifted one-word-divisor path, let s = CLZ(divisor). The initial numerator prefix floor(\|N\| × 2^s / 2^64) is ≤ 2^(s−1). For s ≤ 15 it is smaller than h, giving trial digit zero. For s ≥ 16 the shifted divisor has l = 0. Thus the product at `4394` is zero, the branch at `4396` always skips the correction, and its out-of-line continuation is unreachable. |
| `43dc, 43de` | For s ≤ 15, after that zero first digit the next prefix is floor(\|N\| × 2^s / 2^48) ≤ 2^(s+15). The next trial digit is ≤ 2^s ≤ B/2. Its product with l is strictly below W/2 ≤ V. For s ≥ 16 the product is zero. After one correction the product cannot exceed the adjusted trial remainder, so `43da` always takes the exit when reached. The carry exit one instruction earlier is reachable as shown above. |
| `44b0` | In the wide-divisor cross-product, r2 at `44ac` holds the high quotient digit times the low 16 bits of the normalized divisor's low word. For s ≤ 15 the provisional quotient ≤ 2^s < B. For s ≥ 16 the low 16 bits of the shifted divisor are zero. Thus r2 = 0 and unsigned HI at `44ae` is false. |
| `44fa, 44fe` | On the wide-divisor path the first trial prefix floor(\|N\| × 2^s / 2^64) ≤ 2^30, even at s = 31. The high digit of the normalized high word H is ≥ B/2. The trial digit is therefore ≤ B/2, and its product with H's low digit is < W/2 ≤ H. After the first adjustment (with no carry on this route), the product cannot exceed the trial remainder plus H. The HI at `44f8` is always false. |
| `450e` | Terminal alignment NOP follows an unconditional backward branch. The index's next entry begins at `4510`. There is no branch into the NOP from the executed entry. |

The receipts record successors of native conditional branches and the actual CPSR truth values at IT instructions. Of 30 conditional branch sites, 25 showed both edges, four showed one reachable edge and one was unreachable. Of 12 IT blocks, seven had both condition values, four had a single reachable value and one was unreachable. No unexplained local start, conditional branch edge or IT condition remains in this domain. Counts apply to this row only. Helper internals and combinations of path decisions carry no separate grade here.

## Verification and reproduction

Each extract and each observation mode produced 11,810 direct baseline returns, 48 scalar returns from 24 directed pairs at two entries, and 238 returns from the original photographic caller with staged table inputs. Each call had a 4,096-instruction ceiling. The deepest observed direct stack write was 68 bytes below entry SP. A separate VM with no installed code or memory hooks checked the result, preserved registers, SP, guard bytes and the applicable remainder. The first receipts missed the exact carry outcome at `0x63ac43d6`. The final four sign combinations exercise that branch. Physical calibration and zero-divisor behavior remain outside the contract.

Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extracts. The image is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Use Python 3.13.18 with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7 to reproduce the receipt digest, which includes tool versions. In a temporary directory named by `PACKET`, save the verifier below as `signed_quotient.py`, [E2503](2503-avcam-signed-quotient-and-remainder-for-color-dot-products.md)'s verifier as `signed_color.py` and [E2450](2450-avcam-makernote-parent-field-windows.md)'s logical-index verifier as `index_identity.py`. The expected logical SHA-256 for the corrected index is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Run from the repository root.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/signed_quotient.py" "$IMAGE_A" "$INDEX" > "$PACKET/signed-a.json"
python -B "$PACKET/signed_quotient.py" "$IMAGE_B" "$INDEX" > "$PACKET/signed-b.json"
cmp "$PACKET/signed-a.json" "$PACKET/signed-b.json"
```

Both receipts have SHA-256 `143acaf4fb24924b24c29bf323507fb51fa04ee008ce53c241b1f1f04ec01f2f`.

## signed_quotient.py

```python
"""Verify representable signed integer division in the pinned stock Thumb image."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import signed_color as stock
from index_identity import verify_index, IMAGE_SHA256


ROW_END = 0x63ac4510
ROW = stock.QUOT
STOP = stock.STOP
B = 1 << 16
V = (B // 2) * B + B - 2
P = (B - 2) * (B // 2)

# (name, positive magnitude pair, second-correction PC, pre-correction CMP, operands)
FAMILIES = (
    ("single-word divisor, high digit", P << 32, V, 0x63ac4216, 0x63ac4204, (3, 11)),
    ("single-word divisor, low digit", P * B, V, 0x63ac424e, 0x63ac423e, (3, 5)),
    ("multiword quotient, middle digit", (V + P) << 31, V >> 1, 0x63ac42f8, 0x63ac42e8, (2, 3)),
    ("multiword quotient, low digit", ((V << 32) + P * B) >> 1, V >> 1, 0x63ac4330, 0x63ac4320, (11, 5)),
    ("wide divisor, low digit", P << 17, V << 1, 0x63ac44ee, 0x63ac4472, (2, 3)),
)
UNSEEN = {
    "unique magnitudes at zero CLZ of wide high word": (0x4290, 0x4298, 0x42a2, 0x42a4, 0x42a6),
    "excluded divisor zero": (0x42aa, 0x42ac, 0x42ae, 0x42b2),
    "one-word early digit product zero": (0x4398, 0x439c, 0x43a0, 0x4502, 0x4504, 0x4506, 0x450a, 0x450c),
    "one-word next digit product bound": (0x43dc, 0x43de),
    "wide product carry impossible": (0x44b0,),
    "wide first digit signed bound": (0x44fa, 0x44fe),
    "alignment after terminal branch": (0x450e,),
}


def oracle(n, d):
    if not (stock.LOW <= n <= stock.HIGH and stock.LOW <= d <= stock.HIGH):
        raise ValueError("outside signed 64-bit inputs")
    if not d or (n, d) == (stock.LOW, -1):
        raise ValueError("outside representable nonzero-divisor contract")
    # Python divmod rounds down and gives the remainder the divisor's sign.
    q, r = divmod(n, d)
    if r and (n < 0) != (d < 0):
        q, r = q + 1, r - d
    assert n == q*d + r and abs(r) < abs(d)
    assert r == 0 or (r < 0) == (n < 0)
    return q, r


class Observer(stock.Replay):
    def __init__(self, image):
        self.starts = set()
        self.sites = {}
        self.branches = {}
        self.pending = None
        self.predicates = {}
        self.stack_low = stock.SP
        super().__init__(image, True)

    def observe_code(self, vm, pc, width, user):
        super().observe_code(vm, pc, width, user)
        if self.entry == ROW:
            assert ROW <= pc < ROW_END or 0x635d9b28 <= pc < 0x635d9da0
            self.starts.add(pc)
            if pc in self.predicates:
                condition, outcomes = self.predicates[pc]
                flags = vm.reg_read(stock.arm.UC_ARM_REG_CPSR)
                z, c = bool(flags & (1 << 30)), bool(flags & (1 << 29))
                outcomes.add({"hi": c and not z, "hs": c, "ne": not z}[condition])
            if self.pending is not None:
                self.branches[self.pending].add(pc)
            self.pending = pc if pc in self.branches else None
            if pc in self.sites:
                self.comparison = tuple(vm.reg_read(stock.REGS[i]) for i in self.sites[pc])

    def observe_write(self, vm, kind, address, width, value, user):
        super().observe_write(vm, kind, address, width, value, user)
        if self.entry == ROW:
            self.stack_low = min(self.stack_low, address)


def verify_pair(observed, control, n, d, wrapper=False):
    expected = oracle(n, d)
    for entry in ((ROW, stock.DIVMOD) if wrapper else (ROW,)):
        result = observed.scalar(entry, n, d)
        assert control.scalar(entry, n, d) == result
        assert result == (expected if entry == stock.DIVMOD else (expected[0], None))
    return expected


def run(image_file, index):
    image = image_file.read_bytes()
    assert len(image) == 16_674_456 and hashlib.sha256(image).hexdigest() == IMAGE_SHA256
    logical_digest = verify_index(index)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        rows = db.execute("SELECT * FROM function WHERE va BETWEEN ? AND ? ORDER BY va",
                          (ROW, ROW_END)).fetchall()
        assert rows == [(ROW, 892, "code", "prologue"), (ROW_END, 840, "code", "prologue")]
        callers = db.execute("SELECT * FROM call_edge WHERE callee_va=?", (ROW,)).fetchall()
        assert callers == [(0x63ac413a, stock.DIVMOD, ROW, "bl")]
        callees = db.execute("SELECT site_va,callee_va FROM call_edge WHERE caller_va=? ORDER BY site_va",
                             (ROW,)).fetchall()
    dis = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    row_bytes = image[ROW-stock.BASE:ROW_END-stock.BASE]
    insns = list(dis.disasm(row_bytes, ROW))
    assert sum(i.size for i in insns) == len(row_bytes)
    assert [(i.address, int(i.op_str[1:], 0)) for i in insns if i.mnemonic == "bl"] == callees
    observed, control = Observer(image), stock.Replay(image, False)
    cond = [i for i in insns if i.mnemonic.startswith("b") and i.mnemonic.split(".")[0] not in ("b", "bl")
            or i.mnemonic in ("cbz", "cbnz")]
    observed.branches = {i.address: set() for i in cond}
    observed.predicates = {i.address: (i.op_str, set()) for i in insns if i.mnemonic.startswith("it")}
    digest = hashlib.sha256()
    pairs = stock.scalar_vectors()
    for n, d in pairs:
        q, r = verify_pair(observed, control, n, d)
        digest.update(struct.pack("<4q", n, d, q, r))
    baseline = observed.starts.copy()
    examples = []
    for name, a, b, target, cmp_pc, regs in FAMILIES:
        observed.sites = {cmp_pc: regs}
        for n in (a, -a):
            for d in (b, -b):
                observed.comparison = None
                observed.starts.clear()
                q, r = verify_pair(observed, control, n, d, wrapper=True)
                assert target in observed.starts
                assert observed.comparison == ((B-2)**2, 0)
                examples.append(dict(family=name, n=n, d=d, q=q, r=r, correction=hex(target),
                                     comparison=observed.comparison))
        observed.sites.clear()

    # Carry exactly at 2**32 after the first high-quotient correction.
    observed.sites = {0x63ac43cc: (2, 8, 4)}
    n_abs = (2 * (B-1) * B + 4) << 30
    d_abs = ((B-1) * B + (B-4)) >> 2
    carry_cases = []
    for n in (n_abs, -n_abs):
        for d in (d_abs, -d_abs):
            observed.starts.clear()
            observed.comparison = None
            q, r = verify_pair(observed, control, n, d, wrapper=True)
            assert observed.comparison == (2 * (B-4), 4, B**2 - 4)
            assert {0x63ac43d6, 0x63ac43e0} <= observed.starts
            assert 0x63ac43d8 not in observed.starts
            carry_cases.append(dict(n=n, d=d, q=q, r=r, comparison=observed.comparison))
    observed.sites.clear()

    # Each staged caller uses its own native arithmetic through the exact BL chain.
    photo_hash = hashlib.sha256()
    photo_count = 0
    for case in stock.photo_vectors():
        result = observed.photo(*case)
        assert control.photo(*case) == result
        n, d, q, r, pixel, wrapped = result
        assert (q, r) == oracle(n, d)
        photo_hash.update(struct.pack("<4qH?", n, d, q, r, pixel, wrapped))
        photo_count += 1
    visited = observed.coverage[ROW] & {i.address for i in insns}
    unseen = {i.address for i in insns} - visited
    assert unseen == {0x63ac0000 + off for offsets in UNSEEN.values() for off in offsets}
    assert visited == baseline & {i.address for i in insns}
    single_edges = {}
    for i in cond:
        seen = observed.branches[i.address]
        possible = {int(i.op_str.split("#")[-1], 0), i.address + i.size}
        assert seen <= possible
        if seen != possible:
            single_edges[hex(i.address)] = dict(observed=[hex(x) for x in sorted(seen)],
                                                absent=[hex(x) for x in sorted(possible-seen)])
    assert set(single_edges) == {hex(0x63ac0000 + off) for off in (0x42a0, 0x42a8, 0x4396, 0x43a0, 0x43da)}
    missing_predicates = {hex(pc): [condition, sorted(outcomes)] for pc, (condition, outcomes)
                          in observed.predicates.items() if outcomes != {True, False}}
    assert missing_predicates == {
        "0x63ac428a": ["hs", [True]], "0x63ac4296": ["hi", [False]],
        "0x63ac44ae": ["hi", [False]], "0x63ac44f8": ["hi", [False]], "0x63ac4504": ["hi", []],
    }
    assert len(insns) == 318 and len(cond) == 30 and len(observed.predicates) == 12
    return dict(image_sha256=IMAGE_SHA256, image_bytes=len(image), corrected_index_sha256=logical_digest,
                fixed_row=rows[0], row_sha256=hashlib.sha256(row_bytes).hexdigest(), incoming=callers,
                outgoing=callees, python=sys.version.split()[0], unicorn=stock.u.__version__, capstone=capstone.__version__,
                baseline_pairs=len(pairs), baseline_hash=digest.hexdigest(), observed_and_hook_free=True,
                photo_cases=photo_count, photo_hash=photo_hash.hexdigest(), targeted_cases=examples,
                carry_cases=carry_cases, direct_stack_write_depth=stock.SP-observed.stack_low,
                it_blocks=len(observed.predicates), it_blocks_with_absent_outcomes=missing_predicates,
                instruction_starts=len(insns), visited=len(visited), missing=[hex(x) for x in sorted(unseen)],
                conditional_branch_count=len(cond), conditional_branches_with_absent_outcomes=single_edges)


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run with assertions enabled")
    assert stock.u.__version__ == "2.1.4" and capstone.__version__ == "5.0.7"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock_image", type=Path)
    parser.add_argument("corrected_index", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.stock_image, args.corrected_index), indent=2))
```
