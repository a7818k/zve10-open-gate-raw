# E2407 — Packaged EC gamma curves and signed threshold interpolation

The stock inverse gamma routine at `0x63ba8d24` runs on the 96 knots and nine exponent bytes prepared in the EC work record. [E1788](1788-avcam-color-lut-and-gamma-inverse.md) replayed the routine on three constructed schedules. This study checks all 36 distinct nonnull curves in the packaged pointer bank through an original caller window. A separate signed threshold operator at `0x63db8372` receives a direct stock replay. The original caller uses it in a second adjustment after the unsigned scalar studied in [E2403](2403-avcam-gamma-inverse-interpolation-scalar.md).

| Exact S9R entry and index key | Indexed bytes | Original use |
| --- | ---: | --- |
| `0x63ba8d24` | 356 | Three original callers supply the work pointer, work +0x1a4, and u16 work +0x6c6. |
| `0x63db8372` | 56 | Caller `0x63b6236c` passes the signed threshold query at BL `0x63b62a08` and uses the result in a Q8-scaled adjustment. |

## Stock gamma rows and inverse calculation

The producer at `0x63ba8e88` resolves the pointer table at `0x64564ec8` through slot `0x645a83b0`. Its ordinary knot copy at `0x63ba9252`–`0x63ba926c` takes 96 words from the selected row. At `0x63ba90e6` and `0x63ba90ee`, it publishes the low byte of a row word to work +0x1a4 plus the band index when work +0x646 is zero. The loop advances its source offset by four bytes from +0x180. The replay uses these static source-field observations to stage each packaged row's decoded work record. It executes the original window from `0x63ba9538` through the result store at `0x63ba9546`, stopping at `0x63ba954a`. It does not replay the upstream preparation decisions or establish that every row reaches this caller in operation.

The 72-slot table contains 36 nonnull rows, each with 96 nondecreasing u32 knots in the u16 range. The nine exponents form five distinct stock schedules. For every schedule the sum of the nine dyadic lengths is 96. The routine derives its output axis from the two nine-word stock tables at `0x63e3c990`. A band's length is `2**e`. With band start `s` and width `w`, the first band's ordinate is `4*s + k*floor(4*w/(2**e+1))` for one-based `k`. The remaining bands use `4*s + k*floor(4*w/2**e)` for zero-based `k`. The adjacent ordinate used by the interpolator adds the same band's step.

When the knot range is wider than one, the routine clamps the query to the open range, finds the rightmost knot at or below it, and calls the original unsigned rounded scalar on that interval. It returns the interpolated ordinate divided by four with truncation. Six ordered u16 stores publish the clamped query, two input knots, two output ordinates and result to the stock report at `0x64171106`. The caller then stores the result to work +0x6c8. A knot range of at most one returns the input unchanged and leaves the report untouched.

The 12,572 stock queries per extraction exercise 3,098 reachable intervals across the 36 rows. The corpus includes values at each knot and on either side, interval midpoints and the u16 endpoints. Thirty-six constructed controls cover constant and one-unit ranges and repeated knots. The replay visits 125 of the 129 body instructions. The three instructions starting at `0x63ba8db4` belong to the fallback that would exhaust the input search before finding a knot strictly greater than the clamped query. The instruction at `0x63ba8df4` belongs to the fallback that would exhaust the nine output bands. The monotone knots, open-range clamp and verified 96-member schedules exclude those paths on admitted inputs.

## Signed threshold operator

The exact original edge at `0x63b62a08` passes the lower coordinate in r1, upper coordinate 512 in r2, zero in r3 and the lower ordinate on the incoming stack. The original instructions at `0x63b629ca` load 256 into the preserved register that supplies both the lower coordinate and the lower ordinate at this call. This call-site observation is static. The verifier sweeps that segment and tests additional prepared signed ordinates and ordered knots.

For signed coordinates `x, l, r`, lower ordinate `a` from the low halfword at incoming SP, and upper ordinate `b` from r3, the native route returns signed `a` if `x ≤ l` and signed `b` if `x ≥ r`. For an interior query with positive span `d = r-l ≤ 32767` and a representable signed halfword slope `a-b`, it returns the signed low halfword of

```text
b + trunc_toward_zero(((r-x)*(a-b) + floor(d/2)) / d)
```

The replay checks all 24 local instructions, 3,972 native returns and 1,566 original signed-divider calls. The equal and adjacent knot controls return through the endpoints. The local narrowing fallback is unreachable for an interior span in the stated positive domain. The replay verifies exact dividend and divisor, the stack halfword read, signed return, stack restoration and callee-saved registers.

## Boundaries and grade

The gamma replay checks each scalar call's full argument tuple, ordered report and caller stores, the native return and call-frame restoration. It admits only the original caller window, resampler, scalar and software dividers. Each gamma invocation has a 2,200-instruction limit. Each signed invocation has a 256-instruction limit. Both runs fail on an unexpected PC, access or incomplete return. Neither run measures physical image response, identifies the use of the fourth gamma coefficient or assigns menu names to the rows.

Promote only `0x63ba8d24` from DECOMPILED to SPEC_READY for the documented, ordinary inverse-table domain. Commit `d9237c2493e7b84c74a41b38c66e1b6f4c37b9c0`, the immediate predecessor of E1788's `6884b24d`, already booked one DECOMPILED resampler and one SPEC_READY LUT packer in aggregate. That commit is an ancestor of the upstream base. The proposed promotion therefore moves one function from DECOMPILED to SPEC_READY with the inventory unchanged.

Exact keys, true entries and body hashes were checked against upstream `4c855a4330ab3b86da7a35988d92831e57c91373`, topic `87dc0c93fbfedf55de4ee09c2d4b53906147bfcf`, and all 20 open PR heads through #856. PR #843 introduces DECOMPILED rows for both keys. PRs #847, #851, #853 and #856 inherit them. Their `from_state: UNMAPPED` for the inverse resampler overlaps E1788's earlier aggregate credit and requires reconciliation on integration. The signed operator has no booked grade on base and receives no credit in this change. Its bounded numerical contract is available for a subsequent DECOMPILED to SPEC_READY decision after the pending peer grade is reconciled. No parent, scalar from E2403, or tag is credited here.

## Reproduction

Use Python with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to the two independent packaged ILCE-6400 2.00 extracts. Each stock image is 16,674,456 bytes at base `0x635c6000` and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `INDEX` to the corrected 58,144-function SQLite index with SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

```sh
receipts=$(mktemp -d)
awk '/^```python$/{copy=1; next} /^```$/{if(copy) exit} copy' \
  docs/evidence/2407-avcam-photometric-table-arithmetic.md > "$receipts/verify.py"
python -B "$receipts/verify.py" "$IMAGE_A" "$INDEX" > "$receipts/image-a.json"
python -B "$receipts/verify.py" "$IMAGE_B" "$INDEX" > "$receipts/image-b.json"
cmp "$receipts/image-a.json" "$receipts/image-b.json"
```

The receipt SHA-256 is `e9689c9b7e9ab31fe9e3c13a6856f1e76446c26da1625acd410c31649196a9e2`. The case digest is `1537f73c2751e3683235c3165e74afae0c993e7224970181c49fd8289241406a`. An initial private attempt stopped while mapping a page that extends beyond the end of the input file. The final verifier maps the page and writes only the stock file bytes present there.

## Executable verifier

```python
"""Verify original EC gamma inversion and signed threshold interpolation."""
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

import capstone as cs
import unicorn as uc
from unicorn import arm_const as arm

BASE, SIZE = 0x635C6000, 16_674_456
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
INVERSE, SIGNED = 0x63BA8D24, 0x63DB8372
WINDOW, WINDOW_STOP = 0x63BA9538, 0x63BA954A
TABLE, AXIS, GOT, REPORT = 0x64564EC8, 0x63E3C990, 0x645AC434, 0x64171106
SCALAR, DIV = 0x63DB833E, 0x635D9DA0
WORK, SP, RETURN = 0x22000000, 0x23000800, 0x24000000
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
SAVED = [0x51515100 + i for i in range(4, 12)]
SAVED[0] = WORK
CALLERS = {
    INVERSE: ((0x63BA9542, 0x63BA9334), (0x63BA9A60, 0x63BA95B4),
              (0x63BA9AF6, 0x63BA9A90)),
    SIGNED: ((0x63B62A08, 0x63B6236C),),
}
GAMMA_CODE = ((WINDOW, WINDOW_STOP), (INVERSE, 0x63BA8E78),
              (SCALAR, SIGNED), (0x635D9B28, 0x635DA034))
SIGNED_CODE = ((SIGNED, 0x63DB83A8), (DIV, 0x635DA034))
AXIS_STARTS = (0, 8, 16, 32, 64, 128, 256, 512, 1024)
AXIS_WIDTHS = (8, 8, 16, 32, 64, 128, 256, 512, 1024)


def gamma_intervals(exponents):
    intervals = []
    for i, (start, width, exp) in enumerate(zip(AXIS_STARTS, AXIS_WIDTHS, exponents)):
        count = 2**exp
        first = int(i == 0)
        step = 4 * width // (count + first)
        intervals.extend((4 * start + member * step, step)
                         for member in range(first, first + count))
    assert len(intervals) == 96
    return intervals


def inverse_model(knots, intervals, x):
    if knots[-1] - knots[0] <= 1:
        return x, (), None
    q = min(knots[-1] - 1, max(knots[0] + 1, x))
    i = bisect_right(knots, q) - 1
    a, b = knots[i:i+2]
    y, dy = intervals[i]
    out = (y + ((q - a) * dy + (b - a) // 2) // (b - a)) // 4
    return out, (q, a, b, y, y + dy, out), i


def signed_model(x, left, right, low, high):
    if x <= left:
        return low, None
    if x >= right:
        return high, None
    span = right - left
    numerator = (right - x) * (low - high) + span // 2
    quotient = abs(numerator) // span
    return high + (-quotient if numerator < 0 else quotient), (numerator, span)


def verify(image_path, index_path):
    raw = image_path.read_bytes()
    assert len(raw) == SIZE and sha256(raw).hexdigest() == IMAGE_SHA
    assert sha256(index_path.read_bytes()).hexdigest() == INDEX_SHA
    with sqlite3.connect(index_path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("select count(*) from function").fetchone() == (58144,)
        assert db.execute("select value from meta where key='image_sha256'").fetchone() == (IMAGE_SHA,)
        for entry, size in ((INVERSE, 356), (SIGNED, 56)):
            assert db.execute("select size,region,origins from function where va=?", (entry,)).fetchone() == (size, "code", "prologue")
            assert tuple(db.execute(
                "select site_va,caller_va from call_edge where callee_va=? order by site_va",
                (entry,))) == CALLERS[entry]

    def stock(address, size):
        assert BASE <= address <= address + size <= BASE + SIZE
        return raw[address-BASE:address-BASE+size]

    md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    for entry, callers in CALLERS.items():
        for site, _ in callers:
            instruction, = md.disasm(stock(site, 4), site)
            assert instruction.mnemonic == "bl" and int(instruction.op_str[1:], 16) == entry
    for site, target in ((0x63BA8E34, SCALAR), (0x63DB8398, DIV)):
        instruction, = md.disasm(stock(site, 4), site)
        assert instruction.mnemonic == "bl" and int(instruction.op_str[1:], 16) == target
    assert unpack("<I", stock(GOT, 4))[0] + 0x2DBE == REPORT
    assert unpack("<18I", stock(AXIS, 72)) == AXIS_STARTS + AXIS_WIDTHS
    def word(address):
        return unpack("<I", stock(address, 4))[0]

    assert word(0x63BA92C8) + 0x63BA8EB0 + word(0x63BA92CC) == 0x645A83B0
    assert word(0x645A83B0) == TABLE
    rows = unpack("<72I", stock(TABLE, 288))
    assert len({row for row in rows if row}) == sum(bool(row) for row in rows) == 36
    for pc, operation, operands in (
        (0x63BA90E6, "ldrb", "r7, [r3, r0]"),
        (0x63BA90EE, "strb.w", "r7, [r3, #0x1a4]"),
        (0x63BA91C4, "adds", "r1, #4"),
        (0x63BA9262, "ldr", "r2, [r2, r3]"),
        (0x63BA9264, "str", "r2, [r7, r3]"),
        (0x63B62A02, "mov", "r1, r8"),
        (0x63B62A04, "mov.w", "r2, #0x200"),
    ):
        instruction = next(md.disasm(stock(pc, 4), pc))
        assert (instruction.mnemonic, instruction.op_str) == (operation, operands)


    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    pages = {p for start, stop in GAMMA_CODE + SIGNED_CODE
             for p in range(start & ~4095, ((stop - 1) & ~4095) + 4096, 4096)}
    for page in sorted(pages | {AXIS & ~4095, GOT & ~4095}):
        vm.mem_map(page, 4096, uc.UC_PROT_READ | (uc.UC_PROT_EXEC if page in pages else 0))
        vm.mem_write(page, stock(page, min(4096, BASE + SIZE - page)))
    for page in (WORK, SP & ~4095, REPORT & ~4095):
        vm.mem_map(page, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    vm.mem_map(RETURN, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    pristine = vm.context_save()
    reads, writes, pcs, calls = [], [], [], []
    code_ranges, data_ranges = (), ()

    def on_code(cpu, pc, size, _):
        assert any(lo <= pc < pc + size <= hi for lo, hi in code_ranges), hex(pc)
        pcs.append(pc)
        if pc in (SCALAR, DIV):
            inputs = tuple(cpu.reg_read(reg) for reg in R[:(4 if pc == SCALAR else 2)])
            if pc == SCALAR:
                inputs += (unpack("<I", cpu.mem_read(cpu.reg_read(arm.UC_ARM_REG_SP), 4))[0],)
            calls.append((pc, inputs))

    def on_read(_cpu, _kind, address, size, _value, _data):
        assert any(lo <= address < address + size <= hi for lo, hi in data_ranges), (hex(address), size)
        reads.append((address, size))

    def on_write(_cpu, _kind, address, size, value, _data):
        if SP - 144 <= address < address + size <= SP:
            return
        assert (REPORT <= address < address + size <= REPORT + 12
                or address == WORK + 0x6C8 and size == 2)
        writes.append((address, size, value & ((1 << (8 * size)) - 1)))

    vm.hook_add(uc.UC_HOOK_CODE, on_code)
    vm.hook_add(uc.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, on_write)

    def run(entry, stop, args, cap):
        vm.context_restore(pristine)
        for log in (reads, writes, pcs, calls):
            log.clear()
        for reg, value in zip(R, args):
            vm.reg_write(reg, value % 2**32)
        for reg, value in zip(R[4:12], SAVED):
            vm.reg_write(reg, value)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        vm.emu_start(entry | 1, stop, count=cap)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(reg) for reg in R[4:12]] == SAVED
        return vm.reg_read(R[0])

    counts = Counter()
    digest = sha256()
    gamma_visits, signed_visits = set(), set()
    code_ranges = GAMMA_CODE
    data_ranges = ((SP - 144, SP + 4), (WORK, WORK + 384),
                   (WORK + 0x1A4, WORK + 0x1AD), (WORK + 0x6C6, WORK + 0x6C8),
                   (AXIS, AXIS + 72), (GOT, GOT + 4), (0x63BA8E78, 0x63BA8E88))

    def verify_gamma(slot, knots, schedule, queries):
        intervals = gamma_intervals(schedule)
        vm.mem_write(WORK, pack("<96I", *knots))
        vm.mem_write(WORK + 0x1A4, bytes(schedule))
        segments = set()
        for query in queries:
            vm.mem_write(WORK + 0x6C6, pack("<HH", query, 0xFFFF))
            vm.mem_write(REPORT, b"\xa5" * 12)
            expected, report, segment = inverse_model(knots, intervals, query)
            assert run(WINDOW, WINDOW_STOP, (), 2200) == expected
            gamma_visits.update(pc for pc in pcs if INVERSE <= pc < 0x63BA8E78)
            expected_writes = [(REPORT + 2 * i, 2, value) for i, value in enumerate(report)]
            expected_writes.append((WORK + 0x6C8, 2, expected))
            assert writes == expected_writes
            assert vm.mem_read(REPORT, 12) == (pack("<6H", *report) if report else b"\xa5" * 12)
            assert vm.mem_read(WORK + 0x6C8, 2) == pack("<H", expected)
            assert [args for pc, args in calls if pc == SCALAR] == ([report[:5]] if report else [])
            assert reads[0] == (WORK + 0x6C6, 2)
            assert sum(pc == INVERSE for pc in pcs) == 1
            if segment is not None:
                segments.add(segment)
            counts["stock_gamma_returns" if slot < 72 else "control_gamma_returns"] += 1
            digest.update(pack("<3I", slot, query, expected) + pack(f"<{len(report)}H", *report))
        return segments

    unique_schedules = set()
    covered_segments = 0
    for slot, row in enumerate(rows):
        if not row:
            continue
        knots = unpack("<96I", stock(row, 384))
        schedule = unpack("<9I", stock(row + 0x180, 36))
        assert 0 <= knots[0] < knots[-1] <= 0xFFFF and tuple(sorted(knots)) == knots
        assert all(1 <= exp <= 4 for exp in schedule)
        unique_schedules.add(schedule)
        queries = {0, 0xFFFF}
        queries.update(knot + delta for knot in knots for delta in (-1, 0, 1)
                       if 0 <= knot + delta <= 0xFFFF)
        queries.update((a + b) // 2 for a, b in zip(knots, knots[1:]))
        expected_segments = set()
        for j, (a, b) in enumerate(zip(knots, knots[1:])):
            if max(a, knots[0] + 1) < min(b, knots[-1]):
                expected_segments.add(j)
        assert verify_gamma(slot, knots, schedule, sorted(queries)) == expected_segments
        covered_segments += len(expected_segments)
        counts["stock_gamma_rows"] += 1

    stock_schedule = min(unique_schedules)
    for j, curve in enumerate(([200] * 96, [200] * 80 + [201] * 16,
                              [10 + i // 3 for i in range(96)]), 72):
        verify_gamma(j, curve, stock_schedule, (0, 10, 11, 19, 25, 40, 41, 199, 200, 201, 202, 0xFFFF))

    code_ranges = SIGNED_CODE
    data_ranges = ((SP - 16, SP + 4),)
    coordinates = [(x, 256, 512) for x in range(0, 641)]
    for left, right in ((-1024, -256), (-2048, 2048), (0, 1), (72, 72)):
        coordinates.extend((x, left, right) for x in sorted(
            {left - 1, left, left + 1, (left + right) // 2, right - 1, right, right + 1}))
    for (x, left, right), (low, high) in product(
            coordinates, ((256, 0), (0, 256), (0, 0), (17, -12), (-12, 17), (-400, -40))):
        expected, division = signed_model(x, left, right, low, high)
        vm.mem_write(SP, pack("<HH", low & 0xFFFF, 0xA5A5))
        assert run(SIGNED, RETURN, (x, left, right, high), 256) == expected % 2**32
        assert not writes
        assert [entry for entry in reads if entry[0] >= SP] == [(SP, 2)]
        assert calls == ([(DIV, (division[0] % 2**32, division[1]))] if division else [])
        signed_visits.update(pc for pc in pcs if SIGNED <= pc < 0x63DB83A8)
        counts["signed_returns"] += 1
        counts["signed_interior_divisions"] += int(division is not None)
        digest.update(pack("<6i", x, left, right, low, high, expected))
    inverse_body = {i.address for i in md.disasm(stock(INVERSE, 0x154), INVERSE)}
    signed_body = {i.address for i in md.disasm(stock(SIGNED, 0x36), SIGNED)}
    assert gamma_visits <= inverse_body and signed_visits == signed_body
    return dict(image_sha256=IMAGE_SHA, index_sha256=INDEX_SHA, cases=dict(counts),
                schedules=len(unique_schedules), covered_stock_intervals=covered_segments,
                inverse_instructions=len(gamma_visits), signed_instructions=len(signed_visits),
                inverse_unvisited=[hex(pc) for pc in sorted(inverse_body - gamma_visits)],
                capstone=cs.__version__, unicorn=uc.__version__, case_sha256=digest.hexdigest())


if __name__ == "__main__":
    assert __debug__
    print(json.dumps(verify(*map(Path, sys.argv[1:])), indent=2))
```
