# E2608 — Binary64 square-root rounding and the equal-trial boundary

On both stock ILCE-6400 v2.00 extracts, all 42,657 finite input words matched the integer oracle bit for bit and returned through the supplied LR with SP and r4–r11 preserved. That count includes both signed zeros, each of the 2,046 normal exponent fields, and 2,507 positive subnormals spanning every leading-bit position. Every word was run once with observation and once with zero hooks on each extract. Both receipts are byte-identical. The finite input/result transcript digest (ascending input words, each little-endian uint64 input followed by uint64 output) is `17f6a5608e54dc8f20ddfd725faea6057290a5d1d0fc8afe264dc5adc86034ab`.

## Contract and oracle

The Thumb entry at `0x63ab48e8` receives the input as low word r0, high word r1, and returns the result in that same order. Both zeros preserve their sign. The finite body normalizes the fraction, splits odd/even exponents, obtains root digits in two word-sized stages through trial comparison and subtraction, and packs the result using the guard digit and residual. The replay covers exact and inexact residues, rounding increment and its low-word carry path (`0x63ab4aa0`), powers of two, integer squares and adjacent binary64 words, and squared thresholds around retained-word and rounding boundaries. The test corpus is stratified and deterministic.

For positive finite input write x = m × 2^p. A normal input has m = 2^52 + fraction and p = exponent field − 1075. A subnormal has m = fraction and p = −1074. Let e = floor((bit_length(m) − 1 + p)/2). The root is normal since the smallest positive input has root 2^−537, and the largest root is below 2^512. Define N = m × 2^(p + 104 − 2e). The shift is 104 − (bit_length(m) − 1) plus the parity of the unscaled binary exponent, so it is 52 through 105. The scaled root is sqrt(N) in [2^52, 2^53).

Find q = isqrt(N), then compare 4N against (2q + 1)^2. Round up above the midpoint, and on equality round up when q is odd. Equality is impossible here since the left side is divisible by four and the right side is odd. Pack by adding q to (e + 1022) × 2^52. Addition also handles a rounded significand carry. This derivation defines the correctly rounded result across the domain. The stock comparison is sampled at every exponent, with no claim of exhaustive enumeration of significands.

[E2606](2606-avcam-photometric-vector-length-and-coordinate-rounding.md) verifies two original square-root calls in the magnitude kernel. The input corpus here also includes a mathematically constructed equal-high-word trial.

## Exceptional observations

Nine supplemental inputs per profile per extract use the stock arithmetic helpers on the original code page at `0x63ac3000`. Positive infinity returns itself. Negative infinity produces a negative quiet NaN. Three negative finite examples, including the smallest-magnitude negative subnormal, return `0x7ff8000000000000`. The two signaling NaN examples quiet with the sign and sample payload preserved. The two quiet NaN examples return their input words. These observations cover the category branches and representative values. Exception flags, errno, alternate rounding modes and all possible NaN payloads are outside the measured contract.

## Coverage and ledger

The corrected [E2450](2450-avcam-makernote-parent-field-windows.md) index identifies 600 bytes, `[0x63ab48e8, 0x63ab4b40)`, with 215 linear Thumb instructions. The final eight bytes at `0x63ab4b38` and `0x63ab4b3c` are beyond the reachable square-root body. The preceding block ends in an unconditional branch to the return path, and the decoded local transfers and helper return addresses contain no edge to either trailing instruction. The exact reachable-body envelope through `0x63ab4b36` is 592 bytes and 213 instruction slots. Its SHA-256 `fa65f1923e1b773cc3080030c604d4dfc54ccdefc516eeeee65d5cec7051f1d3` matches the existing ledger. The full indexed extent hashes to `1f36ac889cc2a1fb602fcaf507b2cfcf71f32fcae1d8a4b70caba91df8d41baf`.

The finite trace visits 190 of 213 body slots. Supplemental inputs exercise the 13-instruction exponent-all-ones block and the nine-instruction negative-finite block. Combined coverage is 212 of 213 slots. The remaining instruction, 0x63ab4a80, would increment a carry in the second half of a low-word iteration.

At the second half of a low-word iteration let the current trial bit be b. Previous accepted doubled bits make r4 a multiple of 4b modulo 2^32. If b = 2^30 then r4 is zero and the carry arm is bypassed. For smaller b, r4+b and r4+2b occupy the same 4b block and have the same sign bit. The updated signed word stays negative on the carry arm, excluding the GE instruction and the taken branch at 0x63ab4a84.

The original 42,656 finite samples missed the fall-through at 0x63ab49b8. For a positive binary64 input in [1,2) with 53-bit significand m, the high-word loop leaves trial q = floor(sqrt(m/1024)) and residual (m × 2^23) − (q² × 2^33). Choosing q = 2^21 and m = 1024(q² + q + 1/4) makes the next trial equal to that residual. The resulting input 0x3ff0000080000100 returns 0x3ff0000040000000. It takes the previously missing edge from 0x63ab49b8 to 0x63ab49ba. With this additional word the verifier checks 47 of 48 explicit conditional successors across 24 branches. The sole omitted successor is the GE outcome excluded above.

The 600-byte [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md)-linked S9R row at 0x63ab48e8 is promoted once from DECOMPILED to SPEC_READY for the finite nonnegative numerical result and signed zeros in the stated rounding mode. The nine exceptional inputs have separately recorded results. The positive-input conclusion rests on the integer rounding derivation, native decision coverage and representative bit-for-bit comparisons at every normal exponent. The three original call sites are 0x63ab4864, 0x63c01c08 and 0x63c01d16. Live input distributions, exception flags, payload rules outside the probes and alternate rounding modes remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in magnitude_sqrt; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `magnitude_sqrt.py` | `7bbeba2499967ab7de5831587b9986ec78444c97aeb32fdb419c2f948edf0d1c` |

## magnitude_sqrt.py

```python
"""Bounded stock Thumb square-root replay with an integer-only oracle."""
import hashlib
import json
from math import isqrt
from pathlib import Path
from random import Random
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE, START, END = 0x635c6000, 0x63ab48e8, 0x63ab4b40
STACK, STOP = 0x15000000, 0x15002000
SP = STACK + 0x800
MASK = (1 << 52) - 1
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def oracle(word):
    if word in (0, 1 << 63):
        return word
    exp, frac = word >> 52, word & MASK
    assert exp < 2047
    m, p = ((1 << 52) | frac, exp - 1075) if exp else (frac, -1074)
    e = (m.bit_length() - 1 + p) // 2
    n = m << (p + 104 - 2 * e)
    q = isqrt(n)
    delta = 4 * n - (2 * q + 1)**2
    q += delta > 0 or (delta == 0 and q & 1)
    return ((e + 1022) << 52) + q


def samples():
    random = Random(2608)
    words = {0, 1 << 63}
    for exp in range(1, 2047):
        fractions = {0, 1, 2, MASK, MASK-1, MASK//2,
                     *(random.getrandbits(52) for _ in range(12))}
        words.update((exp << 52) | f for f in fractions)
    for k in range(52):
        for v in (1 << k, (1 << (k+1))-1):
            words.update(v+d for d in (-1, 0, 1) if v+d >= 0)
        words.update((1 << k) | random.getrandbits(k) for _ in range(50))
    # For both exponent parities, invert squared retained-word boundaries
    # and half-ulp thresholds to find the adjacent representable inputs.
    for exp in (1, 2, 1022, 1023, 1024, 2045, 2046):
        parity = (exp - 1023) & 1
        for hi in (0x100000, 0x110000, 0x13ffff, 0x160000, 0x180000, 0x1fffff, 0x200000):
            for low in (-2, -1, 0, 1, 2):
                q = (hi << 32) + low
                for numerator, shift in ((q*q, 52), ((2*q+1)**2, 54)):
                    m = numerator >> (shift + parity)
                    words.update((exp << 52) + m - (1 << 52) + d
                                 for d in range(-2, 3) if 0 <= m - (1 << 52) + d <= MASK)
    # Exact squares of integers, including the neighbors of word-size transitions.
    for k in (*range(1, 1025), 65535, 65536, 65537, (1<<26)-1):
        sq = k*k
        e = sq.bit_length()-1
        w = ((e+1023)<<52) + ((sq << (52-e)) & MASK)
        words.update((w-1, w, w+1))
    words.add(0x3ff0000080000100)
    return sorted(words)


def run(data, words, observed, exceptional=False):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = (0x63ab4000, 0x63ac3000) if exceptional else (0x63ab4000,)
    for page in pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    seen, edges = set(), set()
    digest = hashlib.sha256()
    results = {}
    previous = None
    def code(_vm, address, size, _):
        nonlocal previous
        assert START <= address < 0x63ab4b38 or exceptional and 0x63ac3000 <= address < 0x63ac4000
        seen.add(address)
        if previous is not None:
            edges.add((previous, address))
        previous = address
    def memory(_vm, _kind, address, size, _value, _):
        assert SP-128 <= address < address+size <= SP, hex(address)
    if observed:
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE | u.UC_HOOK_MEM_READ, memory)
    for word in words:
        previous = None
        vm.reg_write(a.UC_ARM_REG_CPSR, 0x33)
        for i, reg in enumerate(REG):
            vm.reg_write(reg, 0x12340000+i)
        vm.reg_write(REG[0], word & 0xffffffff)
        vm.reg_write(REG[1], word >> 32)
        vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.mem_write(STACK, b"\xb7"*4096)
        vm.emu_start(START | 1, STOP, count=5000)
        assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(r) for r in REG[4:12]] == [0x12340000+i for i in range(4,12)]
        assert vm.mem_read(STACK,0x780) == b"\xb7"*0x780
        assert vm.mem_read(SP,0x800) == b"\xb7"*0x800
        result = vm.reg_read(REG[0]) | vm.reg_read(REG[1]) << 32
        if exceptional:
            results[f"{word:016x}"] = f"{result:016x}"
        else:
            assert result == oracle(word), (hex(word), hex(result), hex(oracle(word)))
        digest.update(struct.pack("<QQ", word, result))
    return seen, edges, digest.hexdigest(), results


def main():
    image, index = map(Path, sys.argv[1:])
    data = image.read_bytes()
    assert len(data) == 16674456 and hashlib.sha256(data).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        row = db.execute("SELECT size FROM function WHERE va=?", (START,)).fetchall()
        assert row == [(600,)]
        callers = db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? ORDER BY site_va", (START,)).fetchall()
    body = data[START-BASE:END-BASE]
    decoded = {i.address: f"{i.mnemonic} {i.op_str}" for i in capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB).disasm(body, START)}
    words = samples()
    seen, edges, digest, _ = run(data, words, True)
    assert run(data, words, False)[2] == digest
    extra = [0x8000000000000001, 0xbff0000000000000, 0xffefffffffffffff,
             0x7ff0000000000000, 0xfff0000000000000, 0x7ff0000000000001,
             0x7ff8000000000123, 0xfff0000000000001, 0xfff8000000000123]
    extra_seen, extra_edges, _, special = run(data, extra, True, True)
    assert run(data, extra, False, True)[3] == special
    # Verify both successors from the disassembled conditional branches.
    code = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    expected_edges = set()
    for ins in code.disasm(body[:592], START):
        op = ins.mnemonic.split('.')[0]
        if op in ('beq','bne','blt','bgt','bge','ble','bhi','bls','cbnz','cbz'):
            destination = int(ins.op_str.rsplit('#',1)[1],16)
            expected_edges.update(((ins.address,destination),(ins.address,ins.address+ins.size)))
    missing_edges = expected_edges - edges - extra_edges
    assert missing_edges == {(0x63ab4a84,0x63ab4a20)}, sorted(missing_edges)
    witness = 0x3ff0000080000100
    _, witness_edges, witness_digest, _ = run(data, [witness], True)
    assert (0x63ab49b8,0x63ab49ba) in witness_edges
    assert run(data, [witness], False)[2] == witness_digest
    assert set(decoded) - seen - extra_seen == {0x63ab4a80,0x63ab4b38,0x63ab4b3c}
    assert oracle(0x3ff0000080000100) == 0x3ff0000040000000
    for word in extra:
        if word & (0x7ff << 52) != 0x7ff << 52:
            expected = 0x7ff8000000000000
        elif word == 0xfff0000000000000:
            expected = 0xfff8000000000000
        elif word == 0x7ff0000000000000:
            expected = word
        else:
            expected = word | 1<<51
        assert int(special[f"{word:016x}"],16) == expected
    print(json.dumps(dict(image=IMAGE_SHA256, index=logical, body=hashlib.sha256(body).hexdigest(),
        explicit_conditional_edges=len(expected_edges), observed_conditional_edges=len(expected_edges)-len(missing_edges),
        callers=[[hex(s),hex(c)] for s,c in callers], cases=len(words),
        subnormals=sum(0 < w <= MASK for w in words),
        decoded=len(decoded), finite_visited=len(seen), output_digest=digest,
        special=special, union_visited=len((seen | extra_seen) & decoded.keys()),
        finite_unvisited={hex(pc): ins for pc,ins in decoded.items() if pc not in seen},
        union_unvisited={hex(pc): ins for pc,ins in decoded.items() if pc not in seen | extra_seen},
        edges=[[hex(s),hex(t)] for s,t in sorted(edges)]), indent=2))


if __name__ == "__main__":
    main()
```
