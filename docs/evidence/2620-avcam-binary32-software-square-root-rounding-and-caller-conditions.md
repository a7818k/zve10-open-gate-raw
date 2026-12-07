# E2620 — Binary32 software square root and caller conditions

Both stock ILCE-6400 v2.00 extracts returned the independent integer oracle's binary32 bits for 40,922 finite nonnegative inputs and signed zeros, including 1,691 positive subnormals, all 23 subnormal leading-bit positions, and all 254 normal exponent fields. Fifteen additional words exercise negative finite operands, infinities, and signed quiet and signaling NaNs. Each extract ran the same corpus with code and memory observation and again with zero hooks. The bounded direct calls returned through the supplied LR, conserved SP and r4–r11, and preserved stack sentinels outside the 128-byte permitted window. Only the original code pages at 0x63ab4000 and 0x63ac3000 and the scratch stack were mapped. Each call had a 2,000-instruction cap.

Negative finite samples return 0x7fc00000. Positive infinity passes through and negative infinity returns 0xffc00000. The NaN samples preserve sign and sample payload while setting the quiet bit. Both zeros preserve sign. These are scalar r0 input and r0 return observations. Flags, exception handling, errno, alternate rounding modes, and exhaustive NaN payload behavior are outside scope.

## Integer oracle and native decisions

Write a positive finite input as m × 2^p. For normals, m = 2^23 + fraction and p = exponent field − 150. For subnormals, m = fraction and p = −149. Let e = floor((bit_length(m) − 1 + p)/2). Every positive root is normal. Shift m left by p + 46 − 2e to produce the integer N. The shift equals 46 − (bit_length(m) − 1) plus the input exponent parity, placing sqrt(N) in [2^23, 2^24). Let q = isqrt(N). Round up exactly when 4N > (2q + 1)^2. The two sides cannot be equal since one is divisible by four and the other is odd. Return ((e + 126) << 23) + the rounded significand, which also handles a carry into the next exponent.

The native path sets flags for exponent-all-ones before its prologue and branches on them after saving registers. It preserves signed zeros, left-normalizes positive subnormals, uses exponent parity to scale the mantissa, and tests root digits through trial compare and subtract at 0x63ab4b92–0x63ab4bb8. The packing stage uses the low root bit and nonzero remainder before the final shift. The oracle independently computes the result, with samples including exact integer squares, adjacent words and inputs bordering squared rounding midpoints. The comparisons are stratified, with no exhaustive stock-equivalence claim.

Observation visited 90 of 92 decoded slots and 20 of 22 explicit conditional successors. The two missing successors are excluded by incoming values.

- At 0x63ab4b7e, reconstructed mantissa has bit 23 set. The left shift at 0x63ab4b72 makes r3 at least 0x01000000 even before accounting for odd exponent parity. It remains a positive signed integer. The signed greater-than comparison with r2 = 0x01000000 cannot branch.
- At 0x63ab4bd8, the positive subnormal arm came through ASRS r1,r0,#23 with a zero result. The subsequent ANDS at 0x63ab4bcc masks the same absent bit 23. Its NE pair at 0x63ab4bd2 and 0x63ab4bd6 and NE successor at 0x63ab4bd8 cannot execute.


## Fixed row and callers

The original Thumb entry at 0x63ab4b38 starts eight bytes before the fixed 236-byte row at 0x63ab4b40. The indexed span of the preceding binary64 square root includes that eight-byte prefix. The double-precision routine returns or branches away before it. The [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md)-linked fixed row already identifies 0x63ab4b38 as the binary32 entry and hashes its native 244-byte extent through the final POP. The exact fixed entry was DECOMPILED on 3f861ca7, 72a561c6 and d55b916f. This record promotes it once to SPEC_READY for the finite nonnegative numerical result and both signed zeros. Its fifteen exceptional operand fixtures are observations.

A 21-word prepared replay enters the wrapper at 0x63ab48a8 and executes its actual prologue and BL at 0x63ab48b0. It stops upon return at 0x63ab48b4. The original wrapper sizes and continuation are checked separately from direct calls. The seven indexed lens fallback sites in 0x638861b8 first perform VSQRT on an unsigned-converted finite nonnegative value and branch around the software call on an ordered result. At the two other indexed fallback sites a magnitude is divided by a positive denominator after the unsigned input passed its greater-than-one gate. Conversion to binary32 can round an unsigned integer to 2^32. The scaled square can reach 2^44. The sum of that term and the second finite unsigned-derived term, divided by at least one, is bounded far below the binary32 overflow threshold. The computed square-root argument remains finite and nonnegative. These branches establish why a stock lens caller's positive inputs bypass the software fallback. The prepared wrapper shows the software calculation directly. This record assigns no optical path or live-lens credit.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in binary32_sqrt; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `binary32_sqrt.py` | `ebb348570096f40b16dfcd12c5fa953ea2be54a6defc5f01dfdb23b314f830af` |

## binary32_sqrt.py

```python
"""Verify stock binary32 square-root return bits under bounded Thumb execution."""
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
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, KEY, END = 0x63ab4b38, 0x63ab4b40, 0x63ab4c2c
PARENT, CALL, RESUME = 0x63ab48a8, 0x63ab48b0, 0x63ab48b4
STACK, SP, STOP = 0x15000000, 0x15000800, 0x15002000
MASK = (1 << 23) - 1
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
SPECIAL = [0x80000001, 0x807fffff, 0x80800000, 0xbf800000, 0xff7fffff,
           0x7f800000, 0xff800000, 0x7f800001, 0x7fbfffff, 0x7fc00000,
           0x7fffffff, 0xff800001, 0xffbfffff, 0xffc12345, 0xffffffff]


def oracle(word):
    if word in (0, 0x80000000):
        return word
    exp, frac = (word >> 23) & 255, word & MASK
    if exp == 255:
        if frac or word >> 31:
            return word | (1 << 22)
        return word
    if word >> 31:
        return 0x7fc00000
    m, p = ((1 << 23) | frac, exp - 150) if exp else (frac, -149)
    e = (m.bit_length() - 1 + p) // 2
    n = m << (p + 46 - 2*e)
    q = isqrt(n)
    return ((e + 126) << 23) + q + (4*n > (2*q + 1)**2)


def samples():
    random = Random(2620)
    words = {0, 0x80000000}
    for exp in range(1, 255):
        fractions = {0, 1, 2, MASK, MASK-1, MASK//2,
                     *(random.getrandbits(23) for _ in range(100))}
        words.update((exp << 23) | f for f in fractions)
    for k in range(23):
        words.update((1 << k) | random.getrandbits(k) for _ in range(100))
        words.update((1 << k) + d for d in (-1, 0, 1))
    for k in range(1, 4096):
        square = k*k
        exponent = square.bit_length() - 1
        word = ((127 + exponent) << 23) | ((square << (23 - exponent)) & MASK)
        words.update((word-1, word, word+1))
    for exp in (1, 2, 126, 127, 128, 253, 254):
        parity = (exp - 127) & 1
        for q in (0x800000, 0x800001, 0x9fffff, 0xb504f3, 0xc00000, 0xfffffe, 0xffffff):
            midpoint = (2*q+1)**2 >> (25+parity)
            words.update((exp << 23) + f for d in range(-2, 3)
                         if 0 <= (f := midpoint - (1 << 23) + d) <= MASK)
    return sorted(words)


def run(data, words, observed, prepared=False):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in (0x63ab4000, 0x63ac3000):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    seen, edges = set(), set()
    digest = hashlib.sha256()
    previous = None

    def code(_vm, address, _size, _):
        nonlocal previous
        assert ENTRY <= address < END or prepared and PARENT <= address <= CALL or 0x63ac3000 <= address < 0x63ac4000, hex(address)
        seen.add(address)
        if previous is not None:
            edges.add((previous, address))
        previous = address

    def memory(_vm, _kind, address, size, _value, _):
        assert SP-128 <= address < address+size <= SP, hex(address)

    if observed:
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE | u.UC_HOOK_MEM_READ, memory)
    end = RESUME if prepared else STOP
    for word in words:
        previous = None
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
        for i, reg in enumerate(REG):
            vm.reg_write(reg, 0x12340000+i)
        vm.reg_write(REG[0], word)
        vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.mem_write(STACK, b"\xb7"*4096)
        vm.emu_start((PARENT if prepared else ENTRY) | 1, end, count=2000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == end
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP - (24 if prepared else 0)
        if not prepared:
            assert [vm.reg_read(r) for r in REG[4:12]] == [0x12340000+i for i in range(4,12)]
        assert vm.mem_read(STACK, 0x780) == b"\xb7"*0x780
        assert vm.mem_read(SP, 0x800) == b"\xb7"*0x800
        result = vm.reg_read(REG[0])
        assert result == oracle(word), (hex(word), hex(result), hex(oracle(word)))
        digest.update(struct.pack("<II", word, result))
    return seen, edges, digest.hexdigest()


def main():
    assert __debug__
    image, index = map(Path, sys.argv[1:])
    data = image.read_bytes()
    assert len(data) == 16674456 and hashlib.sha256(data).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        rows = db.execute("SELECT va,size FROM function WHERE va IN (?,?,?) ORDER BY va",
                          (0x63ab48e8, ENTRY, KEY)).fetchall()
        assert rows == [(0x63ab48e8, 600), (KEY, 236)], rows
        calls = db.execute("SELECT site_va,caller_va,callee_va FROM call_edge "
                           "WHERE callee_va IN (?,?,?) ORDER BY site_va",
                           (PARENT, ENTRY, KEY)).fetchall()
        assert [row for row in calls if row[2] != PARENT] == [(CALL, PARENT, ENTRY)]
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)

    def decode(lo, hi):
        return list(decoder.disasm(data[lo-BASE:hi-BASE], lo))

    assert [(i.mnemonic, i.op_str) for i in decode(CALL, RESUME)] == [("bl", f"#{ENTRY:#x}")]
    body_digest = hashlib.sha256(data[ENTRY-BASE:END-BASE]).hexdigest()
    assert body_digest == "58cf6f4dc0f3b70f9b3457fa7f3d47429f431d9e8fe99730799d079a10702f00"
    words = samples()
    seen, edges, digest = run(data, words, True)
    assert run(data, words, False)[2] == digest
    extra_seen, extra_edges, special_digest = run(data, SPECIAL, True)
    assert run(data, SPECIAL, False)[2] == special_digest
    fixture = [0, 0x80000000, 1, 0x3f800000, 0x40000000, 0x7f7fffff, *SPECIAL]
    _, parent_edges, parent_digest = run(data, fixture, True, True)
    assert (CALL, ENTRY) in parent_edges
    assert run(data, fixture, False, True)[2] == parent_digest

    body = decode(ENTRY, END)
    expected_edges = set()
    for ins in body:
        op = ins.mnemonic.split('.')[0]
        if op in ("beq", "bne", "ble", "bgt", "cbz"):
            destination = int(ins.op_str.rsplit("#", 1)[1], 16)
            expected_edges.update(((ins.address, destination), (ins.address, ins.address+ins.size)))
    print(json.dumps(dict(image=IMAGE_SHA256, index=logical, body=body_digest,
        versions=[u.__version__, capstone.__version__],
        index_rows=[[hex(va), size] for va, size in rows],
        calls=[[hex(x) for x in row] for row in calls],
        cases=len(words), subnormals=sum(0 < word <= MASK for word in words),
        finite_digest=digest, special_digest=special_digest, prepared_parent_digest=parent_digest,
        decoded=len(body), visited=sum(i.address in seen | extra_seen for i in body),
        special={hex(word): hex(oracle(word)) for word in SPECIAL},
        expected_explicit_edges=len(expected_edges),
        missing_edges=[[hex(s), hex(t)] for s,t in sorted(expected_edges - edges - extra_edges)],
        unvisited={hex(i.address): f"{i.mnemonic} {i.op_str}" for i in body if i.address not in seen | extra_seen}),
        indent=2))


if __name__ == "__main__":
    main()
```
