# E2406 — Lens calibration curve scaling and reciprocal normalization

Two stock ILCE-6400 2.00 consumers extend the calibration grid calculation
in [E2395](2395-avcam-lens-grid-interpolation.md). Each takes the prepared
lens object in r0, the horizontal query in r1, the row phase with seven
fractional bits in r2, and an independent unsigned argument in r3. The
consumers differ in which object modes they accept and how they use the
grid result. Physical units and upstream provenance of the independent
argument remain open.

| Operation | Corrected S9R key and true entry | Indexed bytes | Native tail caller | Grid call |
| --- | --- | ---: | --- | --- |
| Curve scaling | `0x63d0e5e4` | 224 | `0x63d0e6da` | `0x63d0e5f2` |
| Reciprocal normalization | `0x63d0e6de` | 58 | `0x63d0e72e` | `0x63d0e6ea` |

Both routines read the mode at object +0. They pass r0–r2 unchanged to
the stock grid routine at `0x63d0e454` when enabled. A grid result of
0 or 65535 yields zero. The 16-bit scale at object +0xa is the high
halfword of the first source record word copied by the builder in
[E2404](2404-avcam-lens-calibration-descriptor-builder.md). Curve scaling
accepts modes 1 and 2 and returns zero in mode 0. Normalization accepts
mode 1 and returns zero in modes 0 and 2.

## Curve scaling

Object +0x14 points to the auxiliary curve table. Its first unsigned
halfword is the knot count `n`, followed by `n` unsigned halfword keys
and then `n` unsigned halfword levels. All 45 stock rows have 4, 6 or 7
strictly increasing keys. Their pointers come from record +0xc in the
packaged table at `0x64532fa8`.

Let `i` be the zero-based index of the first key strictly greater than
the r3 argument `arg`. A match at index zero or a scan that finds no
greater key returns zero. Otherwise the routine takes the preceding
key and level as `(x1,y1)`, and the pair before it as `(x0,y0)`. When
`i=1`, it uses the origin `(0,0)` for `(x0,y0)`. It derives the level
as follows, with unsigned division and 32-bit wrapping denoted by `u32`.

1. For distinct preceding keys, compute
   `level = u32(y1 + u32((y1-y0) * (arg-x1)) / (x1-x0))`,
   with division truncating before the addition.
2. For equal preceding keys, use the first table level.
3. If the result exceeds the level at index `i`, use the first level.

With grid result `g` and object scale `s`, it returns
`u32(s * g * level) >> 16`. The cutoff at the first strictly greater
key, the use of the preceding slope, and the fallback above the matched
level are observed native behavior. The equal-key fallback is exercised
with an explicitly constructed nondecreasing curve.

## Reciprocal normalization

For admissible grid result `g` and nonzero scale `s`, the two native
unsigned divider calls at `0x63d0e702` and `0x63d0e70a` implement
`u32(floor(arg/g) << 8) / s`, with both divisions truncating.
The zero-scale case returns zero before either final divider. The first
division runs before the left shift and must retain its truncation.

## Coverage and grade

Each extraction independently completes 7,322 native returns per
consumer. The stock-row corpus covers 2,430 cases per mode and per
consumer, including all 45 rows and r3 at or next to every auxiliary
knot. Four constructed two-column, one-row grids exercise the 0 and
65535 grid sentinels, a duplicate-key auxiliary curve and the wrapped
normalization shift. The replay initializes the object from the stock
record bytes and chosen mode. It starts at the two original tail
branches with their arguments already present. Every consumed callee
runs original code. The verifier checks the grid arguments and returns,
exact ordered calibration samples and auxiliary halfwords, final divider
operands, return value, stack and saved registers. It stops at the native
return sentinel with a 3,000-instruction cap and tightly bounded access.

Normalization covers all 25 local instructions and all six conditional
edges. Curve scaling covers all 78 local instructions and 17 of 18
conditional edges. The unexecuted equality branch at `0x63d0e694`
would require r8 to equal `n+1` in a full-width comparison. At loop entry
r8 starts at zero, `0x63d0e630` admits a read only while r8 is below the
halfword count `n`, and `0x63d0e618` increments it once for that read.
Only a match with r8 at least 2 reaches the comparison. It therefore
arrives with `2 <= r8 <= n`, including when `n` is 65535. The exit on an
unsuccessful scan leads to zero and bypasses the comparison.

Advance both fixed S9R rows from DECOMPILED to SPEC_READY for the local
numeric contracts. The corresponding E7027 rows covered 17/78 and 8/25
instructions. The corrected index has one exact row per true entry and
no overlapping aliases. The audit checked the keys, entry aliases and
body hashes on upstream `4c855a43`, topic baseline `87dc0c93`, and all 20
pinned open topics through #856. Neither promotion overlaps another
grade. The E2395 grid owner and tags retain their grades.

## Reproduction

Save the Python fence as `verify.py`. Run with Python assertions
enabled, Capstone 5.0.7 and Unicorn 2.1.4. The verifier checks the stock
image and corrected SQLite index hashes before execution.

```sh
ORIL=firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
IMAGE_A="firmware/extracted_ILCE6400V200/$ORIL"
IMAGE_B="firmware/recheck-goal20-ILCE6400V200/$ORIL"
: "${INDEX:?Set INDEX to the corrected SQLite index with the specified SHA-256}"
VERIFIER=/path/to/saved/verify.py
RECEIPTS=$(mktemp -d)

python3 -B "$VERIFIER" "$IMAGE_A" "$INDEX" > "$RECEIPTS/image-a.json"
python3 -B "$VERIFIER" "$IMAGE_B" "$INDEX" > "$RECEIPTS/image-b.json"
cmp "$RECEIPTS/image-a.json" "$RECEIPTS/image-b.json"
```

The two receipts have SHA-256
`3e6ae9a3300c840b79bbf66485a711c6202f7feb55753d85b33cc192bf5651a5`.

## Executable verifier

```python
"""Verify two native numeric consumers of the lens calibration grid."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

import capstone as cs
import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
STOCK = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
SHAPE, RATIO, GRID, SEARCH, DIV = 0x63d0e5e4, 0x63d0e6de, 0x63d0e454, 0x63d0e3b2, 0x635d9b28
FUNCTIONS = {SHAPE: (224, 0x63d0e6da), RATIO: (58, 0x63d0e72e)}
OBJECT, DATA, STACK, RETURN = 0x21000000, 0x21100000, 0x21300000, 0x21400000
SP = STACK + 0x800
MASK = 0xffffffff
R = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))


def bracket(keys, query, lo, hi):
    if hi - lo <= 1:
        return lo if query <= keys[hi] else hi
    mid = (lo + hi) // 2
    if query == keys[mid]:
        return mid
    if query < keys[mid]:
        return bracket(keys, query, lo, mid)
    return bracket(keys, query, mid, hi)


def pair(keys, query):
    lo = bracket(keys, query, 0, len(keys) - 1)
    hi = lo + 1 if lo + 1 < len(keys) and keys[lo] <= query else lo
    return lo, hi


def grid(mode, xs, ys, cells, x, phase):
    if mode == 2:
        return cells[0], [0]
    a, b = pair(xs, x)
    c, d = pair(ys, phase >> 7)
    indices = [row * len(xs) + col for col in (a, b) for row in (c, d)]
    a0, a1, b0, b1 = (cells[i] for i in indices)
    x0, x1 = xs[a], xs[b]
    if x0 == x1:
        v0, v1 = a0, a1
    else:
        v0 = ((((x1 - x) * a0 + (x - x0) * b0) & MASK) // (x1 - x0)) & 0xffff
        v1 = ((((x1 - x) * a1 + (x - x0) * b1) & MASK) // (x1 - x0)) & 0xffff
    y0, y1 = ys[c], ys[d]
    if y0 == y1:
        return v0, indices
    numerator = ((128 * y1 - phase) * v0 + (phase - 128 * y0) * v1) & MASK
    return ((numerator // (y1 - y0)) >> 7) & 0xffff, indices


def model(entry, value, scale, arg, keys, values):
    if value in (0, 0xffff):
        return 0, [], []
    if entry == RATIO:
        if scale == 0:
            return 0, [], []
        shifted = ((arg // value) << 8) & MASK
        return shifted // scale, [(0x63d0e702, arg, value), (0x63d0e70a, shifted, scale)], []
    i = next((i for i, key in enumerate(keys) if arg < key), len(keys))
    n = len(keys)
    indices = [0, *range(1, min(i + 1, n) + 1)]
    if i in (0, n):
        return 0, [], indices
    x0, x1 = (0 if i == 1 else keys[i - 2]), keys[i - 1]
    y0, y1 = (0 if i == 1 else values[i - 2]), values[i - 1]
    indices += [1, n + 1] if i == 1 else [n + i, n + i - 1, i, i - 1]
    divides = []
    if x1 == x0:
        indices.append(n + 1)
        level = values[0]
    else:
        product = ((y1 - y0) * (arg - x1)) & MASK
        divides.append((0x63d0e682, product, x1 - x0))
        level = (y1 + product // (x1 - x0)) & MASK
    indices.append(n + i + 1)
    if level > values[i]:
        indices.append(n + 1)
        level = values[0]
    return ((scale * value * level) & MASK) >> 16, divides, indices


def verify(image_path, index_path):
    image = Path(image_path).read_bytes()
    index = Path(index_path).resolve()
    assert len(image) == 16674456 and sha256(image).hexdigest() == STOCK
    assert sha256(index.read_bytes()).hexdigest() == INDEX

    def stock(va, n):
        assert BASE <= va <= va + n <= BASE + len(image), (hex(va), n)
        return image[va - BASE:va - BASE + n]

    md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    local, bodies = {}, {}
    with sqlite3.connect(index.as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("select count(*) from function").fetchone() == (58144,)
        for function, (size, site) in FUNCTIONS.items():
            assert db.execute("select * from function where va<? and va+size>?",
                              (function + size, function)).fetchall() == [
                                  (function, size, "code", "prologue")]
            assert db.execute("select site_va from call_edge where callee_va=?", (function,)).fetchall() == []
            tail, = md.disasm(stock(site, 4), site)
            assert tail.mnemonic == "b.w" and int(tail.op_str[1:], 0) == function
            body = stock(function, size)
            local[function] = {ins.address for ins in md.disasm(body, function)}
            bodies[hex(function)] = sha256(body).hexdigest()
    for site, target in ((0x63d0e5f2, GRID), (0x63d0e6ea, GRID), (0x63d0e682, DIV),
                         (0x63d0e702, DIV), (0x63d0e70a, DIV)):
        ins, = md.disasm(stock(site, 4), site)
        assert ins.mnemonic == "bl" and int(ins.op_str[1:], 0) == target

    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    cpu.mem_map(BASE, (len(image) + 0xfff) & ~0xfff, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_write(BASE, image)
    cpu.mem_map(OBJECT, 0x1000, uc.UC_PROT_READ)
    cpu.mem_map(DATA, 0x1000, uc.UC_PROT_READ)
    cpu.mem_map(STACK, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    trace, calls, grid_returns, reads, divides = [], [], [], [], []
    ranges = [(GRID, 0x63d0e5ca), (SEARCH, 0x63d0e3e4), (DIV, 0x635d9d7a)]
    ranges += [(fn, fn + size) for fn, (size, _) in FUNCTIONS.items()]
    ranges += [(site, site + 4) for _, site in FUNCTIONS.values()]
    allowed = []

    def code(vm, pc, size, _):
        assert any(lo <= pc < pc + size <= hi for lo, hi in ranges), hex(pc)
        trace.append(pc)
        if pc == GRID:
            calls.append(tuple(vm.reg_read(reg) for reg in R[:3]))
        if pc in (0x63d0e5f6, 0x63d0e6ee):
            grid_returns.append(vm.reg_read(R[0]))
        if pc == DIV:
            site = (vm.reg_read(arm.UC_ARM_REG_LR) & ~1) - 4
            if site in (0x63d0e682, 0x63d0e702, 0x63d0e70a):
                divides.append((site, vm.reg_read(R[0]), vm.reg_read(R[1])))

    def read(vm, _access, va, size, _value, _data):
        assert any(lo <= va < va + size <= hi for lo, hi in allowed), (hex(va), size)
        reads.append((va, size))

    def write(vm, _access, va, size, _value, _data):
        assert SP - 256 <= va < va + size <= SP, (hex(va), size)

    cpu.hook_add(uc.UC_HOOK_CODE, code)
    cpu.hook_add(uc.UC_HOOK_MEM_READ, read)
    cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write)
    counts, edges = Counter(), Counter()
    visited = {function: set() for function in FUNCTIONS}
    cases = sha256()

    def test(label, raw, xs, ys, cells, keys, values, vectors, mode):
        _, scale, descriptor, samples, aux = unpack("<HHIII", raw[:16])
        obj = pack("<IH2x", mode, 0xff if mode == 2 else 0) + raw
        cpu.mem_write(OBJECT, obj)
        for entry in FUNCTIONS:
            enabled = mode == 1 or (entry == SHAPE and mode == 2)
            allowed[:] = [(OBJECT, OBJECT + 4), (SP - 256, SP)]
            if enabled:
                ybase = descriptor + 4 * (2 + len(xs) + len(ys))
                allowed.extend([(OBJECT + 10, OBJECT + 24), (descriptor, descriptor + 8 + 4 * len(xs)),
                                (ybase, ybase + 4 * len(ys)), (samples, samples + 2 * len(cells))])
            if enabled and entry == SHAPE:
                allowed.append((aux, aux + 2 + 4 * len(keys)))
            for x, phase, arg in vectors:
                for seq in (trace, calls, grid_returns, reads, divides):
                    seq.clear()
                cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
                cpu.reg_write(arm.UC_ARM_REG_SP, SP)
                cpu.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
                for reg, value in zip(R, (OBJECT, x, phase, arg, *(0x52420000 + i for i in range(4, 13)))):
                    cpu.reg_write(reg, value)
                start = FUNCTIONS[entry][1]
                cpu.emu_start(start | 1, RETURN, count=3000)
                assert cpu.reg_read(arm.UC_ARM_REG_PC) == RETURN
                assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
                assert all(cpu.reg_read(R[i]) == 0x52420000 + i for i in range(4, 12))
                assert calls == ([(OBJECT, x, phase)] if enabled else [])
                value, sample_indices = grid(mode, xs, ys, cells, x, phase) if enabled else (0, [])
                assert grid_returns == ([value] if enabled else [])
                result, operands, aux_indices = model(entry, value, scale, arg, keys, values)
                assert [(va, size) for va, size in reads if aux <= va < aux + 2 + 4 * len(keys)] == [
                    (aux + 2 * index, 2) for index in aux_indices]
                actual = cpu.reg_read(R[0])
                assert (actual, divides) == (result, operands), (hex(entry), label, mode, x, phase, arg, value, actual, result, divides)
                assert [(va - samples) // 2 for va, size in reads
                        if samples <= va < samples + 2 * len(cells) and size == 2] == sample_indices
                assert cpu.mem_read(OBJECT, len(obj)) == obj
                counts[(label.partition("-")[0], entry, mode)] += 1
                visited[entry].update(set(trace) & local[entry])
                edges.update((a, b) for a, b in zip(trace, trace[1:]) if a in local[entry])
                cases.update(repr((label, entry, mode, x, phase, arg, value, result, divides, sample_indices, aux_indices)).encode())

    for row in range(45):
        raw = stock(0x64532fa8 + row * 28, 28)
        _, _, desc, samples, aux = unpack("<HHIII", raw[:16])
        nx, ny = unpack("<II", stock(desc, 8))
        xs = unpack(f"<{nx}I", stock(desc + 8, 4 * nx))
        ys = unpack(f"<{ny}I", stock(desc + 4 * (2 + nx + ny), 4 * ny))
        cells = unpack(f"<{nx * ny}H", stock(samples, 2 * nx * ny))
        n, = unpack("<H", stock(aux, 2))
        assert n in (4, 6, 7)
        keys = unpack(f"<{n}H", stock(aux + 2, 2 * n))
        values = unpack(f"<{n}H", stock(aux + 2 + 2 * n, 2 * n))
        assert list(keys) == sorted(set(keys))
        xys = [(xs[0], ys[0] * 128), ((xs[0] + xs[-1]) // 2, (ys[0] + ys[-1]) * 64 + 1),
               (xs[-1], ys[-1] * 128)]
        args = sorted({0, MASK, 65535, *(k + delta for k in keys for delta in (-1, 0, 1))})
        vectors = [(x, phase, arg) for x, phase in xys for arg in args]
        for mode in (0, 1, 2):
            test(f"stock-{row}", raw, xs, ys, cells, keys, values, vectors, mode)

    for gain in (0, 0xffff, 1, 512):
        xs, ys, cells = (10, 20), (0,), (gain, gain)
        keys, values = (0, 0, 10, 20), (2, 4, 5, 50)
        desc, samples, aux = DATA, DATA + 0x40, DATA + 0x60
        cpu.mem_write(desc, pack("<6I", 2, 1, *xs, 0xdeadbeef, *ys))
        cpu.mem_write(samples, pack("<2H", *cells))
        cpu.mem_write(aux, pack("<9H", len(keys), *keys, *values))
        raw = pack("<HH6I", 0x8010, 320, desc, samples, aux, 0, 0, 0)
        vectors = [(15, 0, arg) for arg in (0, 1, 9, 10, 19, 20, 0x1000000, MASK)]
        test(f"fixture-{gain}", raw, xs, ys, cells, keys, values, vectors, 1)

    assert visited == local
    expected_shape_edges = {
        0x63d0e5f0: {0x63d0e5f2, 0x63d0e6b8}, 0x63d0e604: {0x63d0e606, 0x63d0e6be},
        0x63d0e61e: {0x63d0e620, 0x63d0e62c}, 0x63d0e628: {0x63d0e62a, 0x63d0e636},
        0x63d0e632: {0x63d0e614, 0x63d0e634}, 0x63d0e63a: {0x63d0e63c, 0x63d0e64c},
        0x63d0e676: {0x63d0e678, 0x63d0e68a}, 0x63d0e694: {0x63d0e696},
        0x63d0e69e: {0x63d0e6a0, 0x63d0e6a8},
    }
    for pc, outcomes in expected_shape_edges.items():
        assert {b for a, b in edges if a == pc} == outcomes
    for pc, outcomes in ((0x63d0e6e8, {0x63d0e6ea, 0x63d0e710}),
                         (0x63d0e6fa, {0x63d0e6fc, 0x63d0e710}),
                         (0x63d0e6fe, {0x63d0e700, 0x63d0e714})):
        assert {b for a, b in edges if a == pc} == outcomes
    print(json.dumps({
        "image_sha256": STOCK, "index_sha256": INDEX, "body_sha256": bodies,
        "counts": {f"{kind}:{va:#x}:mode{mode}": n for (kind, va, mode), n in counts.items()},
        "visited": {hex(va): len(pcs) for va, pcs in visited.items()},
        "unvisited": {hex(va): [hex(pc) for pc in sorted(local[va] - pcs)] for va, pcs in visited.items()},
        "shape_branch_outcomes": {hex(pc): sorted(hex(b) for a, b in edges if a == pc)
                                  for pc in sorted(local[SHAPE])
                                  if len([b for a, b in edges if a == pc]) > 1},
        "cases_sha256": cases.hexdigest(), "capstone": cs.__version__, "unicorn": uc.__version__,
    }, indent=2))


if __name__ == "__main__":
    verify(*sys.argv[1:])
```
