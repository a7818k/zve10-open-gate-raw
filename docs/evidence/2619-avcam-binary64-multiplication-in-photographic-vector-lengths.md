# E2619 — Binary64 multiplication in photographic vector lengths

Within the original stock binary64 magnitude kernel, ten BLs use the multiplier at 0x63ac3464. The [E2450](2450-avcam-makernote-parent-field-windows.md) index contains a 596-byte S9R row with raw SHA-256 214003e199bc3ae6b1ab390050449fd72f3db2118cdc5106bd8a2dbf48c8ad1f. [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) had originally decoded 71 local instructions. The S4 v20 ledger already promotes this exact key to SPEC_READY on 3f861ca7, 72a561c6 and d55b916f. This independent numerical proof includes the in-span helper and adds zero grade credit. [Historical upgrade](../avcam-map/s4-band-upgrades-15.jsonl)

## Return bits

Two low-word-first register pairs hold the operands. The result is a binary64 word in r0:r1. The reference multiplies the integer significands exactly at their combined power-of-two scale, rounds to nearest with ties to even, handles gradual underflow and packs the result. The ordinary sign is the XOR of operand signs, including for a finite zero or a rounded-to-zero result. The first NaN in argument order takes precedence and retains its sign and payload with the quiet bit set. Zero times infinity produces a quiet NaN with the infinity operand's sign. Finite, nonzero operands that overflow produce signed infinity. The numerical contract covers returned bits.

The stock helper at 0x63ac3640 recognizes special operands and normalizes subnormal significands. The multiply-accumulate instructions form the 106-bit product. The quotient of the product by the relevant power of two supplies the retained significand, and the discarded low word contributes sticky information to rounding. Separate controls in the public verifier distinguish this contribution on normal and subnormal results.

## Verification

Each stock extract reproduced 33,113 cases at the direct entry and at each of the ten original call sites, once with tracing and once without hooks. The direct trace covered all 178 native instruction starts. The prepared BL windows check the original target and continuation. A separate replay of the full magnitude entry generated its own operands. On 20,520 input pairs per extract it checked 57,556 live multiply returns across all ten sites, and the full-kernel result matched its hook-free control for every pair. The numerical functions use the same stock build on two extraction paths. Hardware timing and floating-point flags are outside the evidence.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in binary64_product magnitude_products; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `binary64_product.py` | `86bdd300100d68fe714a52dfb2b96e57cf00cd2aaa296417277e7ef7b39b9001` |
| `magnitude_products.py` | `9404e8d544b458da2b541175e4d04f5a01d2c94cf34bb7e29da5880044c5b008` |

## binary64_product.py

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
from product_model import stock, H
from collections import Counter
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
MUL = 0x63ac3464
END = 0x63ac36b8
INF, SIGN, MASK = 0x7ff0000000000000, 1 << 63, (1 << 52) - 1
PAGE, STACK, STOP = 0x63ac3000, 0x15000000, 0x16000000
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def cases():
    seeds = [0, 1, 2, H//2-1, H//2, H//2+1, H-1, H, H+1,
             2*H-1, 2*H, 1022*H, 1023*H, 1023*H+1, 1024*H,
             INF-1, INF, INF+1, INF+H//2, INF+H-1]
    seeds += [word | SIGN for word in seeds]
    yield from product(seeds, repeat=2)
    rng = Random(2619)
    for exponent in range(2047):
        for other in (0, rng.randrange(2047), *(
                max(0, min(2046, total - exponent))
                for total in (968, 969, 970, 991, 992, 1002, 1003, 1021, 1022, 1023, 3068, 3069, 3070))):
            a = (exponent << 52) | rng.getrandbits(52)
            b = (other << 52) | rng.getrandbits(52)
            signs = rng.getrandbits(2)
            yield a | ((signs & 1) << 63), b | ((signs >> 1) << 63)
    for shift in range(1, 54):
        for fraction in (0, 1, 2, H//2, H-2, H-1):
            yield H+fraction, (1023-shift)*H
            yield (1023-shift)*H, H+fraction
    for bit in range(52):
        yield 1 << bit, 1 << (51-bit)
        yield 1 << bit, (2046 << 52) | 1
        yield (2046 << 52) | 1, 1 << bit
    for a in range(8):
        for b in (-1, 0, 1):
            yield 1023*H+a, 1023*H+H//2+b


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
    spans = ((MUL, END),)

    def trace(uc, pc, size, _):
        assert pc == site or any(lo <= pc and pc + size <= hi for lo, hi in spans), hex(pc)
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
            vm.emu_start((site or entry) | 1, stop, count=1024)
        except u.UcError as error:
            raise RuntimeError(f"entry={entry:#x} pc={vm.reg_read(arm.UC_ARM_REG_PC):#x} "
                               f"a={a:#x} b={b:#x}: {error}") from error
        out = vm.reg_read(REG[0])
        out |= vm.reg_read(REG[1]) << 32
        expected, rule = stock(a, b)
        rules[rule] += 1
        assert (vm.reg_read(arm.UC_ARM_REG_PC), vm.reg_read(arm.UC_ARM_REG_SP)) == (stop, SP)
        assert tuple(vm.reg_read(reg) for reg in REG[4:12]) == saved
        assert out == expected, tuple(map(hex, (entry, a, b, out, expected)))
        digest.update(out.to_bytes(8, "little"))
        count += 1
    return count, digest.hexdigest(), dict(sorted(rules.items())), {f"{a:08x}->{b:08x}": n for (a, b), n in sorted(edges.items())}


def main(image, index):
    data = Path(image).read_bytes()
    assert sha256(data).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    assert sha256(data[MUL-BASE:END-BASE]).hexdigest() == "214003e199bc3ae6b1ab390050449fd72f3db2118cdc5106bd8a2dbf48c8ad1f"
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        row = db.execute("select * from function where va=?", (MUL,)).fetchall()
        assert len(row) == 1 and row[0][:2] == (MUL, 596), row
        sites = db.execute("select site_va from call_edge where caller_va=? "
                           "and callee_va=? order by site_va", (0x63c01ad4, MUL)).fetchall()
        assert len(sites)==10
    pairs = list(dict.fromkeys(cases()))
    results = {}
    for site in [None, *(address for address, in sites)]:
        observed = replay(data, MUL, pairs, True, site)
        control = replay(data, MUL, pairs, False, site)
        assert observed[:3] == control[:3]
        results[hex(site or MUL)] = {"entry": hex(MUL), "observed": observed, "hook_free": control}
    # The first two results differ by one unit if the lowest product word is lost.
    sticky_witnesses = [
        (1023*H+1, 1023*H+H//2+1, 1023*H+H//2+3),
        (H+1, 1022*H+4, H//2+3),
        (1023*H+H//2, 1, 2),
        (H//2, 1024*H, H),
    ]
    assert all(stock(a,b)[0] == expected for a,b,expected in sticky_witnesses)
    vectors = [(a,b) for a,b,_ in sticky_witnesses]
    assert replay(data,MUL,vectors,True)[:3] == replay(data,MUL,vectors,False)[:3]
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    decoded = {op.address for op in Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(data[MUL-BASE:END-BASE], MUL)}
    visited = {int(edge.split("->")[1],16) for edge in results[hex(MUL)]["observed"][3]}
    assert decoded == visited and len(decoded)==178
    print(json.dumps({"image": IMAGE_SHA256, "index": logical, "unicorn": u.__version__,
                      "results": results}, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```

## magnitude_products.py

```python
"""Check actual multiplier operands and returns from stock magnitude execution."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json
import sys
from binary64_product import MUL, REG, arm, BASE, IMAGE_SHA256
from product_model import stock

import magnitude_inputs as norm
from index_identity import verify_index

class Photo(norm.Replay):
    def observe(self, vm, pc, width, arg):
        super().observe(vm, pc, width, arg)
        if pc == MUL:
            site = (vm.reg_read(arm.UC_ARM_REG_LR) & ~1) - 4
            assert norm.CORE <= site < 0x63c01d50 and self.pending is None
            a, b, c, d = (vm.reg_read(r) for r in REG[:4])
            expected, rule = stock(a | b << 32, c | d << 32)
            self.pending = site, expected, rule
        elif self.pending and pc == self.pending[0] + 4:
            site, expected, rule = self.pending
            actual = vm.reg_read(REG[0]) | vm.reg_read(REG[1]) << 32
            assert actual == expected, (hex(site), hex(actual), hex(expected))
            self.calls[hex(site), rule] += 1
            self.pending = None

    pending = None

verify_index(sys.argv[2])
data = Path(sys.argv[1]).read_bytes()
assert sha256(data).hexdigest() == IMAGE_SHA256
trace, control = Photo(data, True), norm.Replay(data, False)
trace.calls = Counter()
cases = norm.cases()
digest = sha256()
for a, b in cases:
    result = trace.run(a, b)
    assert trace.pending is None and result == control.run(a, b)
    digest.update(result.to_bytes(8, "little"))
assert len({site for site, _ in trace.calls}) == 10
print(json.dumps(dict(cases=len(cases), result_sha256=digest.hexdigest(),
                      calls={f"{site}/{rule}": n
                             for (site, rule), n in sorted(trace.calls.items())}), indent=2))
```

## product_model.py

```python
"""Exact binary64 product rounded once on the final exponent lattice."""
H = 1 << 52
SIGN = 1 << 63
INF = 2047 * H
QUIET = H // 2

def stock(a, b):
    x, y = a % SIGN, b % SIGN
    sign = (a ^ b) & SIGN
    if x >= INF or y >= INF:
        if not x or not y:
            special = b if not x else a
            return special | QUIET, "zero_special"
        if x > INF or y > INF:
            return (a if x > INF else b) | QUIET, "nan"
        return sign | INF, "infinity"
    if not x or not y:
        return sign, "zero"
    e, m = divmod(x, H)
    f, n = divmod(y, H)
    coefficient = (m + H * bool(e)) * (n + H * bool(f))
    power = max(e, 1) + max(f, 1) - 2150
    lattice = max(-1074, coefficient.bit_length() - 53 + power)
    shift = lattice - power
    if shift > 0:
        divisor = 1 << shift
        q, r = divmod(coefficient, divisor)
        q += 2*r > divisor or (2*r == divisor and q & 1)
    else:
        q = coefficient << -shift
    bits = min(INF, (lattice + 1074) * H + q)
    return sign | bits, "overflow" if bits == INF else "subnormal" if 0 < bits < H else "underflow" if not bits else "normal"
```

## magnitude_inputs.py

```python
"""Offline stock binary64 norm replay. Run with assertions enabled."""
from itertools import product
from random import Random
from struct import pack, unpack

import unicorn as u
from unicorn import arm_const as arm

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


def bits(x):
    return unpack("<Q", pack("<d", x))[0]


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
```
