# E2607 — Stock binary64 vector magnitude across finite and exceptional inputs

One S9R function at `0x63c01ad4`, indexed size 646 bytes, receives
`DECOMPILED → SPEC_READY` for its direct numerical ABI. The exact row in
`docs/avcam-map/linked-v3-decompiled-functions-2.jsonl` is DECOMPILED at
both `2a64d01d` and `3f861ca7`. Both snapshots have one exact ledger row,
no alternate entry or same-body-hash ledger alias, and the same incoming
stock BL at `0x63c019ec` in `0x63c019d8`. Thumb-tagged `0x63c01ad5` is
the execution spelling of the same entry. This record credits only the kernel. [E2606](2606-avcam-photometric-vector-length-and-coordinate-rounding.md) supplies the three original photographic call windows.

The reachable body is the contiguous 636 bytes through `0x63c01d4f`,
SHA-256 `325bfb4617f1efc1515325fb7fdfc1a525f28d2ebda8b694bf301dc3f499a1cb`.
The full indexed 646 bytes hash to
`3d8eb9c0168abdfcbb8f27d1ced7cd1e55fbe060504dbe4f44970959c13b18bd`.
The ten extra indexed bytes start after an unconditional back edge at
`0x63c01d4e`. They are beyond the proved local CFG and were excluded from
execution. The epilogue restores SP and returns through the saved LR.

## Numerical contract

Inputs are raw little-endian binary64 words in r0:r1 and r2:r3. The return
is binary64 in r0:r1. The entry clears both sign bits and orders operands
by unsigned high word, retaining input order on a high-word tie. Signed zero
pairs yield positive zero. The observation includes r4–r11 preservation and
return to the supplied LR with the initial SP.

| Local path | Stock rule |
| --- | --- |
| Dominance | A high-word gap strictly greater than `0x03c00000` returns the rounded sum of the sign-cleared operands. |
| High finite | Above high word `0x5f300000` after the dominance check, subtract 600 from both exponents and restore scale by multiplying the result by 2^600. |
| Low normal | Smaller high word at most `0x20afffff` with a nonzero exponent triggers a 600-exponent increase followed by a 2^-600 result scale. |
| Low subnormal or zero | A zero smaller operand returns the first magnitude. Otherwise multiply both by 2^1022 and rescale by 2^-1022. A high-word tie can leave zero in the first position and a low-word-only subnormal in the second, so it reaches this scaling path. |
| Compensated sum | Form the rounded difference x-y. If y is smaller than that difference, split x at its high word. Otherwise split y at its high word and form the high part of 2x by incrementing the high-word exponent. On the subnormal scaling path the high words used to construct the split components are retained from before scaling. The arithmetic uses the scaled operands. Evaluate the original operation order in `model()`, then take the square root and apply the result scale. |
| Infinity and NaN | A positive infinity operand after clearing signs dominates NaN and finite values. Otherwise quiet the selected NaN, retaining the selected payload. Selection uses the larger high word and the first input on a high-word tie. Dominance may return through the addition helper before the special-value branch. |
| Finite overflow | Result scaling can return positive infinity through the local multiply helper. The helper's overflow path at `0x63ac369c` constructs infinity and returns directly. |

The high and low scaling branches cannot combine. A finite pair that
survives dominance has an exponent gap of at most 60. High scaling leaves
the smaller exponent far above -500. The scaling-selected radicand paths
stay inside the normal positive sqrt domain. In the unscaled path the larger
magnitude is below 2^501 and the nonzero smaller magnitude is at least 2^-500.
High scaling places the larger magnitude below 2^424 and the smaller above
2^-161. Low normal scaling places the smaller magnitude at or above 2^-422
and the larger below 2^161. Subnormal scaling lifts each nonzero magnitude to
at least 2^-52 and the larger below 2^61. The operation model retains the stock high words used in the split calculation. In the x=0 tie case the tiny opposite corrections cannot remove the positive y² term. These margins exclude a
zero, negative, subnormal, NaN or infinite radicand on entry to sqrt. The
trace separately asserts the positive normal precondition for every call.

The runner uses a 10,000-instruction bound and read-execute stock instruction
ranges surrounded by undefined Thumb instructions. The private 4 KiB stack
is the only writable guest mapping and the return sentinel is unmapped. The
traced profile checks executed address ranges, write bounds and sqrt inputs.
The hook-free profile independently returns the same bits and preserves the
same stack guards and callee-saved registers. The first instrumentation
attempt stopped at the unmapped comparison implementation `0x63ac3898` for
`(+0, minimum subnormal)`. Native disassembly established its local
compare-and-return path and the admitted helper ranges were corrected.

The mathematical oracle represents finite magnitudes as integers in units of
2^-1074. It sums their exact squares, locates adjacent binary64 values using
integer square root, and compares 4 times the sum with the squared sum of
the neighboring endpoints. Equality uses ties-to-even. The upper endpoint
at the overflow boundary is the conceptual value 2^1024. The independent
operation model uses separate host binary64 operations and host sqrt for
the stock compensated computation, including the final power-of-two
multiplication. It checks every stock result bit-for-bit, including the
cases where the exact-real norm rounds to a different encoding.

## Results

Each extract passed 20,520 input pairs in both traced and hook-free
profiles. The trace matched all 237 reachable native instruction addresses
and both outcomes of all nine local conditional branches. Both compensated
formulas ran with each of the four scale selections. The finite inputs
produced 4 zeros, 136 subnormals, 18,552 other normals, 256 maximum-finite
results and 228 overflows. For finite inputs the signed difference in
adjacent binary64 encoding steps from the exact rounded norm was -1 in
500 cases, 0 in 18,252, and +1 in 424. All 924 differences matched the
stock-operation model exactly. Near the upper boundary, inputs
`7fe6a09e667f3bc8 / 7fe6a09e667f3bd0` returned maximum finite, and increasing
the first encoding by one returned positive infinity. Both matched the
integer oracle.

The two JSON receipts are byte-identical with SHA-256
`88c2b3c57e72b08b304249f6d2308b236041e905ac9f3d4fdf91c03e9ff122fa`.
The ordered input/output digest is
`7089cb597aa2580701d50a29bf98c520edd2cc58cc1dc4dbfcf2fcdf59711dd9`.

The host operation model requires binary64 round-to-nearest, ties-to-even and gradual underflow. The mathematical oracle uses only integers. Two early receipt comparisons saw an incomplete output file. Both final executions completed and emitted the same digest. The single-step deviations above are measurements of this corpus. An exhaustive error bound, floating-point status flags, alternate rounding modes and runtime caller data remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in binary64_magnitude; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `binary64_magnitude.py` | `88c2b3c57e72b08b304249f6d2308b236041e905ac9f3d4fdf91c03e9ff122fa` |

## binary64_magnitude.py

```python
"""Offline stock binary64 norm replay. Run with assertions enabled."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from math import isqrt, sqrt
from pathlib import Path
from random import Random
import sqlite3
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE, CORE, SQRT = 0x635c6000, 0x63c01ad4, 0x63ab48e8
STACK, SP, STOP = 0x15000000, 0x15000800, 0x16000000
INF, SIGN, QUIET = 0x7ff0000000000000, 1 << 63, 1 << 51
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
BRANCHES = {
    0x63c01b1a: {0x63c01c76, 0x63c01b1e},
    0x63c01b26: {0x63c01c30, 0x63c01b2a},
    0x63c01b38: {0x63c01b80, 0x63c01b3a},
    0x63c01b3e: {0x63c01d36, 0x63c01b42},
    0x63c01b4c: {0x63c01c26, 0x63c01b4e},
    0x63c01ba2: {0x63c01c82, 0x63c01ba4},
    0x63c01c0e: {0x63c01c26, 0x63c01c10},
    0x63c01c3a: {0x63c01d1c, 0x63c01c3c},
    0x63c01c4a: {0x63c01c5c, 0x63c01c4c},
}
SPANS = ((CORE, 0x63c01d50), (SQRT, 0x63ab4ae2),
         (0x63ac30fc, 0x63ac3376), (0x63ac3464, 0x63ac36b8),
         (0x63ac3898, 0x63ac3934), (0x63ac3984, 0x63ac3998))


def value(n):
    return unpack("<d", pack("<Q", n))[0]


def bits(x):
    return unpack("<Q", pack("<d", x))[0]


def units(n):
    """Finite positive binary64 in units of 2**-1074."""
    exponent, fraction = divmod(n, 1 << 52)
    return ((1 << 52) + fraction) << (exponent - 1) if exponent else fraction


def exact(a, b):
    """Round the real norm by squared midpoint tests, including overflow."""
    target = units(a)**2 + units(b)**2
    floor = isqrt(target)
    shift = max(0, floor.bit_length() - 53)
    lo = min(INF-1, (shift << 52) + (floor >> shift))
    hi = lo + 1
    cmp = 4*target - (units(lo) + units(hi))**2
    return lo + (cmp > 0 or (cmp == 0 and lo & 1))


def model(a, b):
    if a >> 32 < b >> 32:
        a, b = b, a
    ha, hb = a >> 32, b >> 32
    if ha - hb > 0x3c00000:
        return (a | QUIET if a > INF else bits(value(a) + value(b))), "dominant"
    if a >= INF:
        if a == INF or b == INF:
            return INF, "special"
        return a | QUIET, "nan_add"
    k, scale = 0, "plain"
    if ha > 0x5f300000:
        a -= 600 << 52
        b -= 600 << 52
        ha, hb = a >> 32, b >> 32
        k, scale = 600, "high"
    if hb <= 0x20afffff:
        if hb < 0x100000:
            if b == 0:
                return a, "zero"
            a, b = (bits(value(n) * 2.0**1022) for n in (a, b))
            k, scale = k - 1022, "subnormal"
        else:
            a += 600 << 52
            b += 600 << 52
            ha, hb = a >> 32, b >> 32
            k, scale = k - 600, "low"
    x, y = value(a), value(b)
    w = x - y
    if y < w:
        t = value(ha << 32)
        radicand = t*t + (y*y + (x-t)*(x+t))
        route = "split_x"
    else:
        t = value((ha + 0x100000) << 32)
        h = value(hb << 32)
        radicand = t*h + (w*w + (t*(y-h) + (x+x-t)*y))
        route = "split_xy"
    return bits(sqrt(radicand) * 2.0**k), scale + "/" + route


class Replay:
    def __init__(self, data, trace):
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        self.sites = set()
        self.edges = {pc: set() for pc in BRANCHES}
        for page in {lo & ~4095 for lo, _ in SPANS}:
            vm.mem_map(page, 4096, 5)
            vm.mem_write(page, b"\x00\xde" * 2048)
        for lo, hi in SPANS:
            vm.mem_write(lo, data[lo-BASE:hi-BASE])
        vm.mem_map(STACK, 4096, 3)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
        if trace:
            vm.hook_add(u.UC_HOOK_CODE, self.observe)
            vm.hook_add(u.UC_HOOK_MEM_WRITE, self.store)

    def observe(self, vm, pc, width, _):
        assert any(lo <= pc and pc + width <= hi for lo, hi in SPANS), hex(pc)
        if self.previous in self.edges:
            self.edges[self.previous].add(pc)
        self.previous = pc
        if CORE <= pc < 0x63c01d50:
            self.sites.add(pc)
        if pc == SQRT:
            assert 0x100000 <= vm.reg_read(REG[1]) < 0x7ff00000

    def store(self, vm, access, addr, size, value, _):
        assert SP-512 <= addr < addr+size <= SP

    def run(self, a, b):
        vm = self.vm
        self.previous = None
        for reg, word in zip(REG, (*unpack("<4I", pack("<QQ", a, b)), *range(4, 13))):
            vm.reg_write(reg, word)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        vm.mem_write(STACK, b"\xb7" * 4096)
        vm.emu_start(CORE | 1, STOP, count=10000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(r) for r in REG[4:12]] == list(range(4,12))
        assert vm.mem_read(STACK, 1536) == b"\xb7"*1536
        assert vm.mem_read(SP, 2048) == b"\xb7"*2048
        return vm.reg_read(REG[0]) | vm.reg_read(REG[1]) << 32


def cases():
    rng = Random(2607)
    edges = [0, 1, 2, 0xfffffffffffff, 0x10000000000000,
             0x20b0000000000000, 0x5f30000000000000, 0x5f30000100000000, INF-1]
    near = {n+d for n in edges for d in (-1,0,1) if 0 <= n+d < INF}
    near.update(bits(x) for x in (0.25, 0.5, 1, 2, 3, 4))
    ys = {INF, INF+1, INF+QUIET, INF+QUIET+42, INF+QUIET-1, INF+(1<<41)}
    pairs = set(product(near | ys, repeat=2))
    for n in (*edges, bits(1.0), bits(2.0)):
        for d in (-1,0,1):
            pairs.update((n, max(0, n - ((0x3c00000+d)<<32) + j)) for j in (-1,0,1))
    for _ in range(4000):
        a = rng.randrange(INF)
        b = max(0, a - (rng.randrange(65)<<52) + rng.randrange(-(1<<52), 1<<52))
        pairs.add((a, min(b, INF-1)))
    for n in (0x7fe6a09e667f3bcb, 0x7fe6a09e667f3bcc, 0x7fe6a09e667f3bcd):
        pairs.update((n+i,n+j) for i,j in product(range(-4,5),repeat=2))
    signed = {(a|s,b|t) for a,b in pairs for s,t in ((0,0),(SIGN,SIGN))}
    signed.update((b|SIGN,a) for a,b in pairs)
    signed.update((b,a|SIGN) for a,b in pairs)
    return sorted(signed)


def main():
    image, index = map(Path, sys.argv[1:])
    data = image.read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == IMAGE_SHA256
    body_hash = sha256(data[CORE-BASE:0x63c01d50-BASE]).hexdigest()
    assert body_hash == "325bfb4617f1efc1515325fb7fdfc1a525f28d2ebda8b694bf301dc3f499a1cb"
    logical = verify_index(index)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT size FROM function WHERE va=?", (CORE,)).fetchall() == [(646,)]
        assert db.execute("SELECT caller_va,site_va FROM call_edge WHERE callee_va=?", (CORE,)).fetchall() == [(0x63c019d8,0x63c019ec)]
    trace, control = Replay(data, True), Replay(data, False)
    counts, differences = Counter(), Counter()
    witnesses = {}
    digest = sha256()
    for a,b in cases():
        try:
            got = trace.run(a,b)
            assert control.run(a,b) == got
            x,y = a & ~SIGN,b & ~SIGN
            expect, route = model(x,y)
            assert got == expect, (route, hex(got), hex(expect))
            counts[route] += 1
            if max(x,y) < INF:
                ref = exact(x,y)
                delta = got-ref
                assert abs(delta) <= 1, (route, hex(got), hex(ref))
                differences[str(delta)] += 1
                category = "overflow" if got == INF else "max" if got == INF-1 else "zero" if not got else "subnormal" if got < 1<<52 else "normal"
                counts["output/" + category] += 1
                witnesses.setdefault(f"{route}/{delta}/{category}", [hex(z) for z in (a,b,got,ref)])
            digest.update(pack("<QQQ", a,b,got))
        except Exception as error:
            raise RuntimeError(f"inputs {a:016x} {b:016x}; pc {trace.vm.reg_read(arm.UC_ARM_REG_PC):08x}") from error
    required_sites = {
        0x63c01af2, 0x63c01af8, 0x63c01b1e, 0x63c01b2a, 0x63c01b3a,
        0x63c01b42, 0x63c01b48, 0x63c01b4e, 0x63c01b80, 0x63c01ba4,
        0x63c01c0c, 0x63c01c10, 0x63c01c26, 0x63c01c30, 0x63c01c3c,
        0x63c01c48, 0x63c01c4c, 0x63c01c6c, 0x63c01c70, 0x63c01c72,
        0x63c01c76, 0x63c01c82, 0x63c01d1c, 0x63c01d36,
    }
    assert trace.edges == BRANCHES, trace.edges
    assert len(trace.sites) == 237
    assert required_sites <= trace.sites, sorted(map(hex, required_sites-trace.sites))
    assert all(counts[f"{scale}/{route}"] for scale,route in product(
        ("plain","high","low","subnormal"), ("split_x","split_xy")))
    assert all(counts["output/"+kind] for kind in ("zero","subnormal","normal","max","overflow"))
    print(json.dumps(dict(image=IMAGE_SHA256, index=logical, unicorn=u.__version__,
        core_hash=sha256(data[CORE-BASE:CORE-BASE+646]).hexdigest(),
        reachable_body_hash=body_hash, branch_edges={hex(pc): sorted(map(hex, targets)) for pc, targets in trace.edges.items()},
        counts=counts, differences=differences, witnesses=witnesses, cases=sum(counts[k] for k in counts if not k.startswith("output/")),
        core_sites=sorted(map(hex,trace.sites)), result_digest=digest.hexdigest()), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
```
