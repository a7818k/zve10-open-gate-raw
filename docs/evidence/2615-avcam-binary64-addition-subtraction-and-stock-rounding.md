# E2615 — Stock binary64 addition and subtraction across normal and subnormal results

The 642-byte S9R row at 0x63ac3100 is graded DECOMPILED at upstream 3f861ca7 and topic 72a561c6. Its contiguous bytes [0x63ac3100, 0x63ac3382) hash to a6ba5fa49cbf1c509b03b55c7149688d173c453813661bae20c5290ee36f3d03. The historical [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) decoder digest covers its 59 stored instruction records and is distinct from the contiguous-byte hash. The shared subtraction entry at 0x63ac30fc flips the second sign bit and has no separate fixed key. This record promotes addition once to SPEC_READY for its stock numerical return bits.

## Result contract and proof

Each operand occupies a low/high register pair in r0:r1 and r2:r3. The result is r0:r1. Subtraction first XORs the second sign bit. The proof below uses the effective operands, including their effective NaN signs.

- 0x3102–0x3126 isolates absolute encodings, equality, zeros and special exponents. The chained IT instructions gate on the newly set Z bit. For finite equal magnitudes, opposite signs give +0 and equal signs double the operand, preserving negative zero and overflowing at raw exponent 2046. A lone signed zero returns its companion. Doubling a subnormal shifts its fraction and restores its sign from the high-word carry.
- At 0x334e–0x3374, select the first operand with exponent 2047, in original effective argument order. If only one is special, the companion becomes a copy of the selected word. Set the selected quiet bit if either special has a nonzero fraction or the special words differ. Otherwise return the selected infinity. This preserves the first NaN's sign and payload when the first operand is NaN. When the first operand is infinity and the second is NaN or opposite infinity, it yields a signed canonical quiet NaN based on the first infinity.
- 0x312a–0x3188 sorts by raw exponent and selects the larger exponent's unit scale. For a raw gap greater than 54, the smaller magnitude is strictly below one quarter of an ulp on that scale, including the narrower downward half-ulp at a power of two. 0x32da–0x32ec replaces the implicit one for each subnormal with zero and uses raw exponent one as its effective exponent. The signed significands have at most 53 magnitude bits.
- Represent the aligned sum as an integer with 32 fractional bits at the larger effective exponent. 0x3196–0x31ae performs exact signed alignment for effective gaps 0–32. For gaps 33–54, write the smaller signed significand as 2^32 times a signed floor quotient plus an unsigned remainder. 0x31b2–0x31cc aligns the quotient and ORs bit 1 of the 32-bit fractional field if the remainder is nonzero. The quotient contributes only at bit 10 or higher, so OR agrees with addition. This is the stock wide-alignment jam. It can change the rounded result, especially after left normalization, since it discards the low word before alignment.
- 0x31d0–0x31e6 takes the sign and absolute value across the full aligned triple. Wide alignment cannot reverse the result sign because the magnitude of the smaller operand is far below the larger one's minimum. At a carry into bit 53, 0x31f2–0x31f8 shifts the triple right by one and drops its bottom bit. The oracle clears that bit before rounding on the carried scale. This can drop the sole sticky bit and convert an above-halfway case to a tie. 0x3208 takes the early infinity return when the effective exponent before the carry shift is 2046. Otherwise 0x320c–0x3222 compares the fractional word with 0x80000000 and uses the retained low bit at equality to implement ties-to-even. Integer packing carries naturally into the next exponent, including infinity.
- 0x3224 doubles a magnitude below bit 52 and reduces the packed exponent offset by one. If it now reaches bit 52, the same rounding logic applies. An exception occurs at effective exponent one, with unequal nonzero magnitudes and exact magnitude m in [2^51, 2^52) in units of 2^-1074. The packed offset becomes -1 and subtracts 2^52, so the returned magnitude is 2*m - 2^52. The sign survives even if this produces zero.
- For a second left shift, the aligned magnitude must have been below 2^51 before the first doubling. Gap two or more cannot do this: opposite signs leave at least 2^52 - (2^53-1)/4 > 2^51 and equal signs only increase magnitude. Thus the effective gap is zero or one and the first doubling leaves an exact integral significand. CLZ now gives the remaining distance to bit 52. 0x3258 covers shifts 21–31 with the original high word zero. 0x326e handles the other shift distances with 32-bit register shifts. For subnormal results, the right shifts at 0x329c, 0x32ba and 0x32d2 undo excess normalization on the minimum-unit scale. Finite operands already lie on that lattice, so no fractional rounding is needed. The 0x32ba path is reached by exact subnormal results with leading bit 21–31.

The ledger's measured extent also contains the alignment NOP at 0x63ac3376 and the front of a separate integer conversion at 0x63ac3378. The corrected index records four BLs into that entry. Both add/sub entries terminate through an earlier POP, with the last one at 0x63ac3374. The conversion returns zero for r0=0 and otherwise enters via 0x63ac3394 with r1=0 and exponent offset 1074, sharing the CLZ and packing code. For nonzero unsigned 32-bit r0 with leading bit j, the shift is 52-j and the final packed exponent is 1023+j. This suffix was inspected statically. The numerical execution receipts cover binary64 entries and their arithmetic decisions.

## Directed deviations

| Rule | Effective A | Effective B | IEEE RN-even | Stock |
|---|---|---|---|---|
| Early subnormal pack | 0000000000000001 | 0007ffffffffffff | 0008000000000000 | 0000000000000000 |
| Carry shift drops sticky | 064ffffffffffffd | 0440000000000001 | 065000000007ffff | 065000000007fffe |
| Wide-alignment jam | 0640000000000000 | 8430000000000001 | 063ffffffff00000 | 063fffffffefffff |
| First special quieting | 7ff0000000000000 | 7ff0000000000001 | NaN | 7ff8000000000000 |

Development failures preserved above: the initial IEEE-plus-subnormal oracle failed on the carry-shift row. A second attempt accounting for that row failed on the wide-alignment row. The final model uses signed unbounded integer arithmetic, with explicit scale reduction and a separate IEEE integer result for classifying deviations.

The wide-alignment case leaves bit zero clear. The carry shift therefore cannot independently discard a second sticky bit on that path.

Each stock extraction and observation profile reproduced 86,933 returns. There are 13,027 inputs at each direct entry plus 4,683 inputs at each of the 13 original BLs in the magnitude kernel. Those sites account for five of 71 indexed addition calls and eight of 107 indexed subtraction calls. The caller windows supply the operands immediately before the original BL and stop upon return. [E2610](2610-avcam-photometric-numeric-comparisons-and-subnormal-addition.md) provides the comparison baseline. Both direct entries exercise each arithmetic instruction and both sides of all 39 local branch and IT decisions, including the flag-changing chains. The verifier checks numerical result bits, return PC, restored SP and callee-saved registers. The mathematical oracle uses integer arithmetic independently of stock execution. Neither output NZCV, floating-point exception flags, nor credit for the neighboring integer conversion is included.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in binary64_add_subtract; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `binary64_add_subtract.py` | `d6ca316d83cb665400f44f0630f6d87c982fa437646ef16f3ce0a0e4f0819c68` |

## binary64_add_subtract.py

```python
"""Offline stock scalar replay. Run with assertions enabled."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
import sys

import unicorn as u
from unicorn import arm_const as arm
from binary64_add_model import stock, H
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from collections import Counter
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ADD, SUB, GT, UNORDERED = 0x63ac3100, 0x63ac30fc, 0x63ac3984, 0x63ac3998
FLAGS = 0x63ac3924
INF, SIGN, MASK = 0x7ff0000000000000, 1 << 63, (1 << 52) - 1
PAGE, STACK, STOP = 0x63ac3000, 0x15000000, 0x16000000
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def cases():
    seeds = [0, 1, MASK, MASK + 1, 0x3ca0000000000000,
             0x3ff0000000000000, 0x3ff0000000000001, INF - 1]
    seeds += [word | SIGN for word in seeds]
    yield from product(seeds, repeat=2)
    rng = Random(2610)
    for exponent in range(2047):
        a = (exponent << 52) | rng.getrandbits(52)
        for other in (exponent, max(0, exponent - 53), rng.randrange(2047)):
            b = (other << 52) | rng.getrandbits(52)
            signs = rng.getrandbits(2)
            yield a | ((signs & 1) << 63), b | ((signs >> 1) << 63)
        yield a, a | SIGN


def replay(data, entry, pairs, observed, site=None):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(PAGE, 4096)
    vm.mem_write(PAGE, data[PAGE-BASE:PAGE-BASE+4096])
    vm.mem_protect(PAGE, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    stop = STOP if site is None else site + 4
    if site is not None:
        page = site & ~4095
        vm.mem_map(page, 4096)
        vm.mem_write(page, data[page-BASE:page-BASE+4096])
        vm.mem_protect(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    seen = set()
    spans = {ADD: ((ADD, 0x63ac3376),), SUB: ((SUB, 0x63ac3376),),
             GT: ((0x63ac3898, 0x63ac3934), (GT, UNORDERED)),
             UNORDERED: ((UNORDERED, 0x63ac39c4),),
             FLAGS: ((0x63ac3898, 0x63ac3934),)}

    def trace(uc, pc, size, _):
        assert pc == site or any(lo <= pc and pc + size <= hi for lo, hi in spans[entry]), hex(pc)
        seen.add(pc)
        edges[previous[0], pc] += 1
        previous[0] = pc

    if observed:
        vm.hook_add(u.UC_HOOK_CODE, trace)
    digest = sha256()
    saved = tuple(range(0x261004, 0x26100c))
    count = 0
    rules = Counter()
    edges = Counter()
    for a, b in pairs:
        previous = [0]
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x30)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        for reg, word in zip(REG, (a & 0xffffffff, a >> 32, b & 0xffffffff, b >> 32, *saved, 0)):
            vm.reg_write(reg, word)
        try:
            vm.emu_start((site or entry) | 1, stop, count=256)
        except u.UcError as error:
            raise RuntimeError(f"entry={entry:#x} pc={vm.reg_read(arm.UC_ARM_REG_PC):#x} "
                               f"a={a:#x} b={b:#x}: {error}") from error
        out = vm.reg_read(REG[0])
        out |= vm.reg_read(REG[1]) << 32
        expected, rule = stock(a, b ^ (SIGN if entry == SUB else 0))
        rules[rule] += 1
        assert (vm.reg_read(arm.UC_ARM_REG_PC), vm.reg_read(arm.UC_ARM_REG_SP)) == (stop, SP)
        assert tuple(vm.reg_read(reg) for reg in REG[4:12]) == saved
        assert out == expected, tuple(map(hex, (entry, a, b, out, expected)))
        digest.update(out.to_bytes(8, "little"))
        count += 1
    return count, digest.hexdigest(), dict(sorted(rules.items())), {f"{a:08x}->{b:08x}": n for (a, b), n in sorted(edges.items())}


def directed():
    seeds = [0, 1, 2, H//2-1, H//2, H//2+1, H-1, H, H+1, 2*H-1,
             2*H, 4*H-1, INF-1, INF, INF+1, INF+H//2, INF+H-1]
    words = seeds + [a | SIGN for a in seeds]
    yield from product(words, repeat=2)
    for bit in range(53):
        for exponent in (1, 2, 54, 100, 2046):
            yield exponent*H+(1<<bit), SIGN | (exponent*H)
    for gap in range(1, 56):
        for low in (0, 1, (1 << min(gap-1, 51))-1, 1 << min(gap-1, 51), H-1):
            for high in (0, 1, H-4, H-3, H-2, H-1):
                for sign in (0, SIGN):
                    yield 100*H+high, sign | ((100-gap)*H+low)


def check_branches(data, results):
    ops = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(
        data[SUB-BASE:0x63ac3376-BASE], SUB))
    assert ops[-1].address + ops[-1].size == 0x63ac3376
    conditions = {"beq", "bne", "bge", "ble", "blt", "bgt", "bpl", "blo", "bhs"}
    for entry in (ADD, SUB):
        edges = results[hex(entry)]["observed"][3]
        assert all(any(e.endswith(f"->{op.address:08x}") for e in edges)
                   for op in ops if op.address >= entry)
        count = 0
        for i, op in enumerate(ops):
            addr = op.address
            mnemonic = op.mnemonic.removesuffix(".w")
            if mnemonic in conditions:
                sites = (addr, addr)
                destinations = (addr+op.size, int(op.op_str.lstrip("#"), 16))
            elif mnemonic.startswith("it"):
                block = ops[i+1:i+1+len(mnemonic)-1]
                sites = (addr, addr)
                if mnemonic == "itte" and addr == 0x63ac3366:
                    # The first EQ instruction may alter Z, affecting the
                    # following comparison and the final NE instruction.
                    sites = (addr, block[0].address)
                    destinations = (block[0].address, block[-1].address)
                    assert f"{addr:08x}->{block[-1].address:08x}" in edges
                    assert f"{block[0].address:08x}->{block[1].address:08x}" in edges
                    assert f"{block[1].address:08x}->{block[-1].address:08x}" in edges
                    assert f"{block[1].address:08x}->{ops[i+len(mnemonic)].address:08x}" in edges
                else:
                    after = ops[i+len(mnemonic)].address
                    other = next((b.address for c, b in zip(mnemonic[2:], block[1:])
                                  if c == "e"), after)
                    destinations = (block[0].address, other)
                    if addr == 0x63ac3114:
                        # Each of the first three flag-setting instructions can
                        # suppress the remaining slots.
                        for b in block[:-1]:
                            assert f"{b.address:08x}->{after:08x}" in edges
            else:
                continue
            keys = [f"{a:08x}->{b:08x}" for a, b in zip(sites, destinations)]
            assert all(k in edges for k in keys), (hex(entry), keys)
            count += 1
        assert count == 39


def main(image, index):
    data = Path(image).read_bytes()
    assert len(data)==16674456 and sha256(data).hexdigest()==IMAGE_SHA256
    assert sha256(data[ADD-BASE:ADD-BASE+642]).hexdigest()=="a6ba5fa49cbf1c509b03b55c7149688d173c453813661bae20c5290ee36f3d03"
    logical = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("select * from function where va=?", (ADD,)).fetchall() == [
            (ADD, 642, "code", "prologue")]
        sites = db.execute("select site_va,callee_va from call_edge where caller_va=? "
                           "and callee_va in (?,?) order by site_va", (0x63c01ad4, ADD, SUB)).fetchall()
    targeted = list(dict.fromkeys(directed()))
    all_pairs = list(dict.fromkeys([*targeted, *cases()]))
    results = {}
    for site, entry in [(None, ADD), (None, SUB), *sites]:
        pairs = [(a, b ^ (SIGN if entry == SUB else 0))
                 for a, b in (targeted if site else all_pairs)]
        observed = replay(data, entry, pairs, True, site)
        control = replay(data, entry, pairs, False, site)
        assert observed[:3] == control[:3]
        results[hex(site or entry)] = {"entry": hex(entry), "observed": observed, "hook_free": control}
    check_branches(data, results)
    print(json.dumps({"image": IMAGE_SHA256, "index": logical, "unicorn": u.__version__,
                      "results": results}, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```

## binary64_add_model.py

```python
"""Binary64 exact integer result and separately named stock adjustments."""
H = 1 << 52
SIGN = 1 << 63
INF = 2047 * H
QUIET = H // 2

def magnitude_units(word):
    exponent, fraction = divmod(word & (SIGN - 1), H)
    return (H + fraction) << (exponent - 1) if exponent else fraction

def stock(a, b):
    x, y = a & (SIGN - 1), b & (SIGN - 1)
    if x >= INF or y >= INF:
        selected, companion = (a, b) if x >= INF else (b, a)
        if min(x, y) < INF:
            companion = selected
        if selected & (H - 1) or companion != selected:
            return selected | QUIET, "first_special_quieting"
        return selected, "infinity"
    total = sum(-magnitude_units(w) if w & SIGN else magnitude_units(w) for w in (a, b))
    if not total:
        return a & b & SIGN, "exact_zero"
    sign = SIGN if total < 0 else 0
    m = abs(total)
    if H // 2 <= m < H and x and y and x != y and max(x, y) < 2 * H:
        return sign | (2 * m - H), "early_subnormal_pack"
    ieee = round_magnitude(m)
    large, small = sorted((a, b), key=lambda word: word & INF, reverse=True)
    high_exp = max(1, (large & INF) // H)
    low_exp = max(1, (small & INF) // H)
    gap = high_exp - low_exp
    if not min(x, y) or gap > 54:
        return sign | ieee, "rn_even"
    large_sig = magnitude_units(large) >> (high_exp - 1)
    small_sig = magnitude_units(small) >> (low_exp - 1)
    if large & SIGN:
        large_sig = -large_sig
    if small & SIGN:
        small_sig = -small_sig
    fixed = large_sig << 32
    if gap > 32:
        high, low = divmod(small_sig, 1 << 32)
        fixed += (high << (64 - gap)) | (2 if low else 0)
    else:
        fixed += small_sig << (32 - gap)
    magnitude = abs(fixed)
    if magnitude >= H << 33:
        magnitude &= ~1
    # Retain exact fractional bits even when the chosen scale is below the
    # minimum binary64 unit. The rounding lattice is shifted by 32 here.
    result = round_magnitude(magnitude << (high_exp - 1), 32)
    if result == ieee:
        return sign | ieee, "rn_even"
    return sign | result, ("wide_alignment_jam" if gap > 32
                           else "carry_shift_drops_sticky")


def round_magnitude(magnitude, fractional_bits=0):
    shift = max(fractional_bits, magnitude.bit_length() - 53)
    q, remainder = divmod(magnitude, 1 << shift)
    half = 1 << shift
    if 2 * remainder > half or (2 * remainder == half and q & 1):
        q += 1
    return min(INF, (shift - fractional_bits) * H + q)
```
