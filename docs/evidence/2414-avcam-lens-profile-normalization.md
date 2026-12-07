# E2414 — Packed lens scale normalization and auxiliary curve

The stock lens scalar at `0x6383144c` consumes the lens grid and two halfword arrays from the packaged descriptor. The indexed caller at `0x63d0f99c` calls the original wrapper at `0x63d0e5ca`. The wrapper resolves the packaged object at `0x642f880c` and tail-branches to the scalar at `0x63d0e5e0`. The scalar calls the original Q7 lens grid at `0x6383145a`. E2404 established the stock descriptor builder, E2406 measured two other consumers, and E2412 exercised the grid itself. The logger in this scalar identifies the scale halfword at object +0x0a as `fc_pitch`.

## Observed contract

For the measured nonnegative arguments, the scalar derives the auxiliary query as the integer quotient of `argument << 16` by `grid_result * fc_pitch`. The actual unsigned 64-bit divide entry at `0x63ac4100` receives the checked numerator and denominator words. The scalar searches the second halfword array for the first threshold strictly greater than the quotient. A duplicate threshold therefore advances the search past both equal entries when the quotient reaches it. Five nonzero-pitch records in this corpus have duplicate first thresholds.

Below the first threshold the scalar takes the first coefficient. In a subsequent segment with distinct thresholds, it starts with the upper coefficient and adds the unsigned division of the low word of `(upper_coefficient - lower_coefficient) * (quotient - upper_threshold)` by the threshold difference. The second segment uses an implicit zero lower endpoint. When another coefficient exists, the code bounds the intermediate result by that coefficient. Above the last threshold it uses the final segment with no additional bound. The verifier checks the original divider operands and the final unsigned word against a separate scalar model.

The byte at object +0x20 contributes a fixed bias of 16 times its value. When the builder-set flag at +0x276a is set, the original code calls the snapshot accessor and adds a term derived from its word at +0x34. The stock image's zero-initialized snapshot selects a zero word in these runs, so the optional term is `1999 / 2000` truncated to zero. The test verifies the native branch and operands on 528 returns. The contract for a populated snapshot remains open.

The verifier uses the genuine builder to populate the object from all 45 stock lens records, in modes 1 and 2. Numerical calls use the builder's reset-state context and the first, midpoint and last grid queries, with auxiliary arguments on both sides of representable threshold crossings. The code reads the original axes, samples and auxiliary arrays from the stock image. The verifier checks the grid's ordered sample reads inside the scalar wrapper. Local object and stack ranges are bounded, and native callees execute without replacement.

Both stock extractions reproduced these counts.

| Observation | Count |
| --- | ---: |
| Packaged records found by the stock lookup | 45 |
| Exact builder returns checked across modes and existing state fixtures | 1,620 |
| Record-and-mode combinations reaching the scalar | 90 |
| Scalar numerical returns, across the 36 nonzero-pitch records | 3,699 |
| Logger entry stops, across the 9 zero-pitch records | 216 |
| Executed scalar instructions | 98 of 100 |

The numerical results in this corpus range from 1,323 to 1,955,638. The zero-pitch path reaches the original reporter with the `fc_pitch is null` format and line operand `0x51d`. Execution stops at reporter entry. The subsequent branch at `0x63831498` and the grid-sentinel result instruction at `0x6383154a` remain unexecuted. The inputs characterize the packaged numerical profiles. Camera-mode coverage and the physical meaning or units of the final result remain open.

## Reproduction

Save the Python fence below as `verify.py` in a temporary directory named by `PACKET`. Use Capstone 5.0.7 and Unicorn 2.1.4. Supply two independent ILCE-6400 v2.00 stock extractions, each containing 16,674,456 ORIL bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Use the corrected SQLite index, SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The verifier checks the exact 268-byte scalar prologue, 26-byte wrapper, builder and grid keys and original call edges. Run from the repository root with assertions enabled.

```sh
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-a.json"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > "$PACKET/receipt-b.json"
cmp "$PACKET/receipt-a.json" "$PACKET/receipt-b.json"
```

The two receipts match byte for byte with SHA-256 `a8524c3438a6972762c8d9ce7f4b1c8d1638fa76700aa98419dbce4911b09159`. The scalar's indexed body SHA-256 is `37d09492939997f26c2c2794d3c04f6a8a134f9cfa64e01daca28f4e792dbfe2`.

## Grade

The corrected index classifies exact key `0x6383144c` in S9R at 268 bytes. The pinned upstream ledgers at `2ed05404` reference it as a callee and grid caller. They contain no credit row keyed to it. E2371's isolated reference is the exclusive end of a read range for a different lens routine. The address and its Thumb form occur only in those two ledger files and E2371 at this baseline. Credit the single fixed key `0x6383144c` from UNMAPPED to DECOMPILED for the measured numerical branches.

## Executable verifier

```python
"""Verify the native lens auxiliary curve through the packaged descriptor builder."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone as cs
import unicorn as uc
from unicorn import arm_const as arm


BASE = 0x635c6000
STOCK = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DB_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
BUILD, CONSUME = 0x63d0e010, 0x63d0e454
WRAPPER, SCALAR, LOGGER = 0x63d0e5ca, 0x6383144c, 0x6393ff0c
SNAPSHOT = 0x642fea0c
GOT, GLOBAL = 0x645a9088, 0x642fe7b8
RECORDS = 0x64532fa8
OBJECT, STATE, STACK, RETURN = 0x642f880c, 0x21100000, 0x21300000, 0x21400000
SP = STACK + 0x800
CODE = (
    (WRAPPER, WRAPPER + 26), (SCALAR, 0x63831552),
    (0x63859260, 0x63859268), (0x63d12964, 0x63d12976),
    (0x63ac4100, 0x63ac412c), (0x63ac4160, 0x63ac4192), (0x63ac4510, 0x63ac4840),
    (0x635d9d84, 0x635d9f40),
    (BUILD, 0x63d0e066), (CONSUME, 0x63d0e5ca),
    (0x63d0de34, 0x63d0de4a), (0x63d0ded4, 0x63d0e010),
    (0x63830f24, 0x63830f2a), (0x63830f30, 0x63830f70),
    (0x6383116e, 0x6383119e), (0x63d0e3b2, 0x63d0e3e4), (0x635d9b28, 0x635d9d7a),
)
CALLS = {
    0x6383119a: BUILD, 0x63d0e06c: BUILD, 0x63d0e034: 0x63d0ded4,
    0x63d0e042: 0x63d0df9a, 0x63d0e04c: 0x63d0df24, 0x63d0e058: 0x63830f30,
    0x6383145a: CONSUME, 0x63d0e5f2: CONSUME, 0x63d0e6ea: CONSUME,
}
FLAG_68 = {0x8025, 0x803c, 0x803d, 0x8135, 0x8136, 0x803e, 0x8130, 0x8131, 0x802a, 0x802f, 3}
FLAG_69_6A = {0x801c, 0x8021, 0x8033, 0x8134, 0x8034, 0x8132, 0x8133, 0x8035,
              0x803d, 0x8135, 0x8136, 0x803f}
OVERRIDE = {0x803d, 0x8135, 0x8136}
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


def model(mode, xs, ys, cells, x, phase):
    if mode == 2:
        return cells[0], [0]
    a, b = pair(xs, x)
    c, d = pair(ys, phase >> 7)
    indexes = [row * len(xs) + col for col in (a, b) for row in (c, d)]
    a0, a1, b0, b1 = (cells[i] for i in indexes)
    x0, x1 = xs[a], xs[b]

    def horizontal(left, right):
        if x0 == x1:
            return left
        numerator = ((x1 - x) * left + (x - x0) * right) & 0xffffffff
        return (numerator // (x1 - x0)) & 0xffff

    v0, v1 = horizontal(a0, b0), horizontal(a1, b1)
    y0, y1 = ys[c], ys[d]
    if y0 == y1:
        return v0, indexes
    numerator = ((128 * y1 - phase) * v0 + (phase - 128 * y0) * v1) & 0xffffffff
    return ((numerator // (y1 - y0)) >> 7) & 0xffff, indexes


def response(coefficients, thresholds, query):
    """Model the scaler's own endpoint/segment selection, independent of emulation."""
    k = next((i + 1 for i, key in enumerate(thresholds) if query < key), len(coefficients) + 1)
    if k == 1:
        return coefficients[0], k, None
    if k == 2:
        low_key = low_level = 0
    else:
        low_key = coefficients[k - 3]
        low_level = thresholds[k - 3]
    high_key = coefficients[k - 2]
    high_level = thresholds[k - 2]
    denominator = high_level - low_level
    if denominator:
        numerator = ((high_key - low_key) * (query - high_level)) & 0xffffffff
        result = (high_key + numerator // (denominator & 0xffffffff)) & 0xffffffff
        operands = numerator, denominator & 0xffffffff
    else:
        result, operands = coefficients[k - 1], None
    if k <= len(coefficients):
        result = min(result, coefficients[k - 1])
    return result, k, operands


def verify(image_path, index_path):
    image = Path(image_path).read_bytes()
    index_path = Path(index_path).resolve()
    assert len(image) == 16674456 and sha256(image).hexdigest() == STOCK
    assert sha256(index_path.read_bytes()).hexdigest() == DB_SHA

    def stock(address, length):
        assert BASE <= address <= address + length <= BASE + len(image), hex(address)
        return image[address - BASE:address - BASE + length]

    def word(address):
        return struct.unpack("<I", stock(address, 4))[0]

    md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    with sqlite3.connect(index_path.as_uri() + "?mode=ro", uri=True) as db:
        edges = db.execute(
            "select site_va, callee_va from call_edge where caller_va=? or callee_va in (?,?)",
            (BUILD, BUILD, CONSUME),
        ).fetchall()
        assert dict(edges) == CALLS
        for address, length in ((BUILD, 86), (CONSUME, 374), (SCALAR, 268), (WRAPPER, 26)):
            overlaps = db.execute("select * from function where va<? and va+size>?",
                                  (address + length, address)).fetchall()
            assert overlaps == [(address, length, "code", "prologue")]
    for site, target in CALLS.items():
        ins, = md.disasm(stock(site, 4), site)
        assert ins.mnemonic == "bl" and int(ins.op_str[1:], 0) == target
    for site, target, instruction in ((0x6383145a, CONSUME, "bl"), (0x63d0e5e0, SCALAR, "b.w"),
                                      (0x63d0f99c, WRAPPER, "bl"), (0x6383147a, 0x63ac4100, "bl")):
        ins, = md.disasm(stock(site, 4), site)
        assert ins.mnemonic == instruction and int(ins.op_str[1:], 0) == target
    assert (0x6383117a + word(0x6383124c)) & 0xffffffff == RECORDS
    assert (0x63830f38 + word(0x63830f70) + word(0x63830f74)) & 0xffffffff == GOT
    assert word(GOT) == GLOBAL and word(GLOBAL) == 0

    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    cpu.mem_map(BASE, (len(image) + 0xfff) & ~0xfff, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_write(BASE, image)
    obj_page = OBJECT & ~0xfff
    cpu.mem_protect(obj_page, 0x4000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    cpu.mem_map(STATE, 0x1000, uc.UC_PROT_READ)
    cpu.mem_map(STACK, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    reads, writes, trace, operands = [], [], [], []
    allowed_reads, allowed_writes = [], []

    def within(ranges, address, size):
        return any(lo <= address < address + size <= hi for lo, hi in ranges)

    def code(vm, pc, size, _data):
        if pc == LOGGER:
            arguments = tuple(vm.reg_read(reg) for reg in R[:2])
            assert arguments == (error_format, 0x51d)
            vm.emu_stop()
            return
        if pc in (0x63ac4100, 0x635d9b28):
            site = (vm.reg_read(arm.UC_ARM_REG_LR) & ~1) - 4
            if site in (0x6383147a, 0x638314fe, 0x63831542):
                operands.append((site, *(vm.reg_read(reg) for reg in R[:4])))
        if pc == 0x6383119e:
            vm.emu_stop()
            return
        assert within(CODE, pc, size), hex(pc)
        trace.append(pc)

    error_format = (0x63831496 + word(0x63831554)) & 0xffffffff
    error_text = image[error_format-BASE:].split(b"\0", 1)[0].decode("ascii")

    def read(vm, _access, address, size, _value, _data):
        assert within(allowed_reads, address, size), (hex(vm.reg_read(arm.UC_ARM_REG_PC)), hex(address), size)
        reads.append((address, size))

    def write(vm, _access, address, size, value, _data):
        assert within(allowed_writes, address, size), (hex(vm.reg_read(arm.UC_ARM_REG_PC)), hex(address), size)
        writes.append((address, size, value))

    cpu.hook_add(uc.UC_HOOK_CODE, code)
    cpu.hook_add(uc.UC_HOOK_MEM_READ, read)
    cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write)

    def run(entry, arguments, stop=RETURN):
        reads.clear()
        writes.clear()
        trace.clear()
        operands.clear()
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        for i, reg in enumerate(R):
            cpu.reg_write(reg, arguments[i] if i < len(arguments) else 0x52420000 + i)
        cpu.emu_start(entry | 1, RETURN, count=3000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == stop
        if stop == LOGGER:
            return None
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
        assert all(cpu.reg_read(R[i]) == 0x52420000 + i for i in range(4, 12))
        return cpu.reg_read(R[0])

    seen, counters = set(), Counter()
    digest = sha256()
    profiles = []
    scalar_seen = set()
    stack = [(SP - 256, SP)]
    object_address = (0x63830f2a + word(0x63830f2c)) & 0xffffffff
    assert object_address == 0x642f880c
    ids = [struct.unpack("<H", stock(RECORDS + 28 * i, 2))[0] for i in range(45)]
    assert len(set(ids)) == 45 and 0xffff not in ids
    for i, lens in enumerate((*ids, 0xffff)):
        allowed_reads[:] = [(RECORDS, RECORDS + 45 * 28),
                            (0x6383124c, 0x63831250), (0x63830f2c, 0x63830f30)]
        allowed_writes.clear()
        reads.clear()
        trace.clear()
        operands.clear()
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(R[5], lens)
        cpu.emu_start(0x6383116f, BUILD, count=1024)
        assert [(a, s) for a, s in reads if RECORDS <= a < RECORDS + 45 * 28] == [
            (RECORDS + 28 * row, 2) for row in range(45)]
        if i == 45:
            assert cpu.reg_read(arm.UC_ARM_REG_PC) == 0x6383119e
            counters["lookup_miss"] += 1
        else:
            assert cpu.reg_read(arm.UC_ARM_REG_PC) == BUILD
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == 0x6383119f
            assert [cpu.reg_read(reg) for reg in R[:3]] == [object_address, i, RECORDS + i * 28]
            counters["lookup_match"] += 1

    for selector in range(45):
        record = RECORDS + selector * 28
        raw = stock(record, 28)
        lens, config, samples = struct.unpack_from("<H2xII", raw)
        nx, ny = struct.unpack("<II", stock(config, 8))
        assert 1 <= nx <= 15 and 1 <= ny <= 129
        xbase, ybase = config + 8, config + 4 * (2 + nx + ny)
        xs = struct.unpack(f"<{nx}I", stock(xbase, nx * 4))
        ys = struct.unpack(f"<{ny}I", stock(ybase, ny * 4))
        cells = struct.unpack(f"<{nx * ny}H", stock(samples, nx * ny * 2))
        assert tuple(sorted(xs)) == xs and tuple(sorted(ys)) == ys, (selector, xs, ys)
        for mode, incoming in ((1, selector), (2, 255)):
            for prior in (0, 1, 2):
                for camera in ("unset", "clear", "set"):
                    for matching in (False, True):
                        current_id = lens if matching else (lens + 1) & 0xffff
                        initial = bytearray(b"\xa5" * 0x3000)
                        struct.pack_into("<IH", initial, 0x28, prior, current_id)
                        cpu.mem_write(OBJECT, bytes(initial))
                        cpu.mem_write(GLOBAL, struct.pack("<I", 0 if camera == "unset" else STATE))
                        cpu.mem_write(STATE + 0x162, bytes([0xa5 if camera == "clear" else 0xa7]))
                        allowed_reads[:] = stack + [(record, record + 28), (OBJECT + 8, OBJECT + 10),
                            (OBJECT + 0x28, OBJECT + 0x2e), (0x63830f70, 0x63830f78),
                            (GLOBAL, GLOBAL + 4), (GOT, GOT + 4), (STATE + 0x162, STATE + 0x163)]
                        allowed_writes[:] = stack + [(OBJECT, OBJECT + 6), (OBJECT + 8, OBJECT + 0x24),
                            (OBJECT + 0x2768, OBJECT + 0x276b)]
                        in_prior = prior == 1 and matching
                        put_override = camera == "clear" and lens in OVERRIDE
                        expected = initial.copy()
                        struct.pack_into("<IH", expected, 0, mode, incoming)
                        expected[8:0x24] = raw
                        expected[0x2768:0x276b] = bytes((lens in FLAG_68 or in_prior,
                                                        lens in FLAG_69_6A and not in_prior,
                                                        lens in FLAG_69_6A and not in_prior))
                        if put_override:
                            expected[0x20] = 0x53
                        assert run(BUILD, (OBJECT, incoming, record)) == int(put_override)
                        expected_writes = [(OBJECT + 4, 2, incoming), (OBJECT, 4, mode)]
                        expected_writes += [(OBJECT + 8 + i * 4, 4, v)
                                            for i, v in enumerate(struct.unpack("<7I", raw))]
                        expected_writes += [(OBJECT + offset, 1, expected[offset])
                                            for offset in range(0x2768, 0x276b)]
                        if put_override:
                            expected_writes.append((OBJECT + 0x20, 1, 0x53))
                        assert [w for w in writes if OBJECT <= w[0] < OBJECT + 0x3000] == expected_writes
                        assert [(a, s) for a, s in reads if record <= a < record + 28] == [
                            (record + i * 4, 4) for i in range(7)]
                        assert cpu.mem_read(OBJECT, len(expected)) == expected
                        assert (0x63d0e01c in trace, 0x63d0e01e in trace) == (mode == 2, mode == 1)
                        at_branch = trace.index(0x63d0e05c)
                        assert trace[at_branch + 1] == (0x63d0e05e if put_override else 0x63d0e064)
                        seen.update(pc for pc in trace if BUILD <= pc < 0x63d0e066)
                        counters[f"build_mode_{mode}"] += 1
                        counters[f"build_override_{int(put_override)}"] += 1
                        digest.update(expected)
                        if (prior, camera, matching) != (0, "unset", False):
                            continue
                        _, scale, _, _, aux = struct.unpack_from("<HHIII", raw)
                        aux_count, = struct.unpack("<H", stock(aux, 2))
                        coefficients = struct.unpack(f"<{aux_count}H", stock(aux + 2, aux_count * 2))
                        thresholds = struct.unpack(f"<{aux_count}H", stock(aux + 2 + aux_count * 2, aux_count * 2))
                        assert list(coefficients) == sorted(set(coefficients))
                        allowed_reads[:] = stack + [(OBJECT, OBJECT + 4), (OBJECT + 10, OBJECT + 24),
                            (OBJECT + 0x20, OBJECT + 0x21), (OBJECT + 0x276a, OBJECT + 0x276b),
                            (config, xbase + nx * 4), (ybase, ybase + ny * 4),
                            (samples, samples + len(cells) * 2), (aux, aux + 2 + 4 * aux_count),
                            (0x63830f2c, 0x63830f30), (0x63831554, 0x63831558),
                            (0x63859268, 0x6385926c), (SNAPSHOT, SNAPSHOT + 0x8c)]
                        allowed_writes[:] = stack
                        xmid = (xs[0] + xs[-1]) // 2
                        ymid = (ys[0] + ys[-1]) * 64
                        queries = {(xs[0], ys[0] * 128), (xmid, ymid + 1), (xs[-1], ys[-1] * 128)}
                        outcomes = Counter()
                        totals = []
                        for x, phase in sorted(queries):
                            value, indexes = model(mode, xs, ys, cells, x, phase)
                            assert run(CONSUME, (OBJECT, x, phase)) == value
                            assert [(a - samples) // 2 for a, s in reads
                                    if samples <= a < samples + len(cells) * 2 and s == 2] == indexes
                            den = scale * value
                            inputs = {0, 1, 0x7fff, 0xffff}
                            if scale and value not in (0, 0xffff):
                                assert 0 < den < 0x80000000
                                for threshold in thresholds:
                                    crossing = (threshold * den + 0xffff) >> 16
                                    inputs.update(v for v in range(crossing - 1, crossing + 2) if 0 <= v <= 0xffff)
                            for argument in sorted(inputs):
                                stop = LOGGER if value not in (0, 0xffff) and scale == 0 else RETURN
                                result = run(WRAPPER, (x, phase, argument), stop)
                                scalar_seen.update(pc for pc in trace if SCALAR <= pc < 0x63831552)
                                assert [(a - samples) // 2 for a, size in reads
                                        if samples <= a < samples + 2 * len(cells) and size == 2] == indexes

                                def used(site):
                                    return [args for caller, *args in operands if caller == site]
                                if value in (0, 0xffff):
                                    assert result == 0 and not operands
                                    assert not any(aux <= a < aux + 2 + 4 * aux_count for a, _ in reads)
                                    outcomes["sentinel_zero"] += 1
                                elif scale == 0:
                                    assert not operands and stop == LOGGER
                                    outcomes["zero_scale_report"] += 1
                                else:
                                    quotient = (argument << 16) // den
                                    assert used(0x6383147a) == [[argument << 16, 0, den, 0]]
                                    curve, segment, divides = response(coefficients, thresholds, quotient)
                                    assert [tuple(row[:2]) for row in used(0x638314fe)] == ([divides] if divides else []), (selector, mode, argument, quotient, coefficients, thresholds, segment, divides, used(0x638314fe))
                                    flag = expected[0x276a]
                                    bank = SNAPSHOT + 0x44 * ((word(SNAPSHOT + 0x88) - 1) & 1)
                                    bank_value = word(bank + 0x34)
                                    assert (bank_value, word(SNAPSHOT + 0x88)) == (0, 0)
                                    numerator = ((bank_value << 8) & 0xffffffff) >> 2
                                    numerator += 1999
                                    assert [tuple(row[:2]) for row in used(0x63831542)] == ([(numerator, 2000)] if flag else [])
                                    bias = (expected[0x20] << 4) + (numerator // 2000 if flag else 0)
                                    assert result == (curve + bias) & 0xffffffff, (selector, mode, x, phase, argument, value, result, curve, bias)
                                    totals.append(result)
                                    outcomes[f"segment_{segment}"] += 1
                                    outcomes["numeric_returns"] += 1
                                    outcomes["snapshot_term_enabled"] += bool(flag)
                                assert cpu.mem_read(OBJECT, len(expected)) == expected
                                digest.update(repr((selector, mode, x, phase, argument, value, result, operands)).encode())
                        profiles.append({"lens": f"{lens:#06x}", "mode": mode, "scale": scale,
                                         "output_range": [min(totals), max(totals)] if totals else None,
                                         "outcomes": outcomes})

    body = stock(BUILD, 86)
    assert seen == {i.address for i in md.disasm(body, BUILD)}, sorted(hex(pc) for pc in seen)
    totals = Counter()
    for profile in profiles:
        totals.update(profile["outcomes"])
    instructions = {ins.address for ins in md.disasm(stock(SCALAR, 0x63831552-SCALAR), SCALAR)}
    assert (len(scalar_seen), instructions - scalar_seen) == (98, {0x63831498, 0x6383154a})
    assert (len(profiles), totals["numeric_returns"], totals["zero_scale_report"]) == (90, 3699, 216)
    print(json.dumps({"profiles": profiles, "scalar_totals": totals, "scalar_instructions": len(scalar_seen),
                      "unvisited_scalar_instructions": [hex(pc) for pc in sorted(instructions-scalar_seen)],
                      "scalar_body_sha256": sha256(stock(SCALAR, 268)).hexdigest(), "error_format": error_text,"counts": counters, "producer_body_sha256": sha256(body).hexdigest(),
                      "producer_instructions": len(seen),
                      "image_sha256": STOCK, "index_sha256": DB_SHA, "cases_sha256": digest.hexdigest(),
                      "capstone": cs.__version__, "unicorn": uc.__version__}, indent=2))


if __name__ == "__main__":
    verify(*sys.argv[1:])
```
