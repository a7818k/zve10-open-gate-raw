# E2404 — Packaged lens calibration descriptor producer and Q7 consumer

On stock ILCE-6400 2.00, the ordinary lookup at `0x6383116e` scans the 45
28-byte records at `0x64532fa8`. It compares the input lens ID with the
first unsigned halfword of each row and carries the matched index to
`0x6383119a`. At that native BL, r0 is the object at `0x642f880c`, r1 is
the zero-based matched row index, and r2 is the exact stock row address.
All 45 IDs are unique. A miss leaves the selector at `0xff` and bypasses
this BL to `0x6383119e`. The separate wrapper at `0x63d0e066` also calls
the builder at `0x63d0e06c`. This experiment reads that caller statically.
The ordinary lookup is replayed starting with the lens ID already in r5.

## Builder and consumer contract

`0x63d0e010` takes a writable lens object, selector and 28-byte source
record in r0, r1 and r2. It stores the low halfword of the selector at
object +4. The full selector comparison with `0xff` sets word +0 to 2 on
equality and 1 otherwise. It copies all seven record words in order to
object +8 through +0x23. Record words +4 and +8 therefore become the
descriptor pointer at object +0xc and sample pointer at object +0x10.
The builder does not inspect either pointed-to table.

The copied lens ID at object +8 and the existing object subrecord at
+0x28 determine the flag bytes. Define **prior match** as word +0x28 equal
to 1 and the halfword at +0x2c equal to the copied lens ID.

- Byte +0x2768 is the prior match OR membership in
  `{8025, 803c, 803d, 8135, 8136, 803e, 8130, 8131, 802a, 802f, 0003}`.
- Bytes +0x2769 and +0x276a are independently produced by the two native
  predicates at `0x63d0df9a` and `0x63d0df24`. Each is 1 for membership in
  `{801c, 8021, 8033, 8134, 8034, 8132, 8133, 8035, 803d, 8135, 8136, 803f}`
  with no prior match. The literal `0003` short circuit for the +0x2768
  predicate is a static observation outside the stock-row fixture set.
- `0x63830f30` uses the stock GOT slot `0x645a9088` to locate the runtime
  pointer at `0x642fe7b8`. When the runtime pointer is present, bit 1 of
  its byte +0x162 is clear, and the lens ID is `803d`, `8135` or `8136`,
  the helper returns 1 and the builder overwrites object byte +0x20 with
  `0x53`. Otherwise the helper returns 0 and that byte retains the source
  value. r0 at builder return carries this helper predicate in the
  measured cases. The modeled runtime pointer states are fixture inputs.

The E2395 consumer `0x63d0e454` reads object mode and dereferences the
two copied pointers directly. On the stock table set the descriptor
widths range from 2–15 and row counts from 1–129. Both axes are stored
as sorted unsigned words; the consumer interprets r2 as the row phase
with seven fractional bits, and reads the row-major unsigned halfword
samples from the separate pointer. Native returns and exact sample
read order agree with the E2395 integer model at the first, middle
and last query per stock table. Mode 2 reads only sample zero. Pairing
the same ordinary stock records with selector `0xff` is a direct
builder-boundary fixture, since the measured lookup bypasses the builder
on a miss. Physical lens response, key units, earlier acquisition,
and callers outside the bounded lookup are open.

## Replay and grade

Each extraction independently yields 45 matched stock lookups and one
miss, 1,620 completed native builder calls, and 270 native returns from
the associated interpolation routine using the actual built object.
The builder covers 31 of 31 instructions, both selector IT outcomes,
and both override branch destinations. The verifier checks seven actual
record reads, every ordered object write, the complete resulting object,
caller-preserved registers and SP, read/write bounds, consumer return
values and sample indices. Only passed object, runtime pointer/state,
and stack are initialized. Every exercised routine executes stock code
without replacement callees. The contract and proposed grade apply to
the producer with ordinary initialized inputs.

The 86-byte producer is the only proposed function credit.
The corrected index gives it one S9R prologue row and no overlapping
alias. Both `a953a719` and `4c855a43` carry its identical E7020
DECOMPILED body with 28/31 instructions visited. The open patch snapshot
contains 19 topics through #855. Checking added grade rows for native
entry, indexed key, and the producer body SHA-256 yields no competing
grade. Propose DECOMPILED → SPEC_READY for this one row. Keep the E2395
consumer DECOMPILED because its guards remain outside this proof.
The caller is a bounded source slice, both 118-byte flag helpers and
the separate wrapper already have SPEC_READY, and the three unindexed
callee entries are within other corrected-index spans, so none earns
a second credit. No tag credit is proposed.

## Reproduction

Save the executable fence below as `verify.py` and run from the
repository root with Python assertions enabled, Capstone
5.0.7 and Unicorn 2.1.4. The verifier accepts only stock ORIL SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
and corrected-index SHA-256
`14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

```sh
ORIL=firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
IMAGE_A="firmware/extracted_ILCE6400V200/$ORIL"
IMAGE_B="firmware/recheck-goal20-ILCE6400V200/$ORIL"
: "${INDEX:?Set INDEX to the corrected SQLite index with the SHA-256 above}"
VERIFIER=verify.py
RECEIPTS=$(mktemp -d)

python3 -B "$VERIFIER" "$IMAGE_A" "$INDEX" > "$RECEIPTS/image-a.json"
python3 -B "$VERIFIER" "$IMAGE_B" "$INDEX" > "$RECEIPTS/image-b.json"
cmp "$RECEIPTS/image-a.json" "$RECEIPTS/image-b.json"
```

Both JSON replay receipts hash to
`64fd29c0642767a3345b1615c602e3b1b27be77071fdf563ebc97da25f531fd9`.

## Executable verifier

```python
"""Verify the stock lens calibration descriptor producer and consumer."""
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
GOT, GLOBAL = 0x645a9088, 0x642fe7b8
RECORDS = 0x64532fa8
OBJECT, STATE, STACK, RETURN = 0x21000000, 0x21100000, 0x21300000, 0x21400000
SP = STACK + 0x800
CODE = (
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
        for address, length in ((BUILD, 86), (CONSUME, 374)):
            overlaps = db.execute("select * from function where va<? and va+size>?",
                                  (address + length, address)).fetchall()
            assert overlaps == [(address, length, "code", "prologue")]
    for site, target in CALLS.items():
        ins, = md.disasm(stock(site, 4), site)
        assert ins.mnemonic == "bl" and int(ins.op_str[1:], 0) == target
    assert (0x6383117a + word(0x6383124c)) & 0xffffffff == RECORDS
    assert (0x63830f38 + word(0x63830f70) + word(0x63830f74)) & 0xffffffff == GOT
    assert word(GOT) == GLOBAL and word(GLOBAL) == 0

    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    cpu.mem_map(BASE, (len(image) + 0xfff) & ~0xfff, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_write(BASE, image)
    cpu.mem_map(OBJECT, 0x3000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    cpu.mem_map(STATE, 0x1000, uc.UC_PROT_READ)
    cpu.mem_map(STACK, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    reads, writes, trace = [], [], []
    allowed_reads, allowed_writes = [], []

    def within(ranges, address, size):
        return any(lo <= address < address + size <= hi for lo, hi in ranges)

    def code(vm, pc, size, _data):
        if pc == 0x6383119e:
            vm.emu_stop()
            return
        assert within(CODE, pc, size), hex(pc)
        trace.append(pc)

    def read(vm, _access, address, size, _value, _data):
        assert within(allowed_reads, address, size), (hex(vm.reg_read(arm.UC_ARM_REG_PC)), hex(address), size)
        reads.append((address, size))

    def write(vm, _access, address, size, value, _data):
        assert within(allowed_writes, address, size), (hex(vm.reg_read(arm.UC_ARM_REG_PC)), hex(address), size)
        writes.append((address, size, value))

    cpu.hook_add(uc.UC_HOOK_CODE, code)
    cpu.hook_add(uc.UC_HOOK_MEM_READ, read)
    cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write)

    def run(entry, arguments):
        reads.clear()
        writes.clear()
        trace.clear()
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        for i, reg in enumerate(R):
            cpu.reg_write(reg, arguments[i] if i < len(arguments) else 0x52420000 + i)
        cpu.emu_start(entry | 1, RETURN, count=3000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
        assert all(cpu.reg_read(R[i]) == 0x52420000 + i for i in range(4, 12))
        return cpu.reg_read(R[0])

    seen, consumer_seen, counters = set(), set(), Counter()
    digest = sha256()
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
                        allowed_reads[:] = stack + [(OBJECT, OBJECT + 4), (OBJECT + 12, OBJECT + 20),
                            (config, xbase + nx * 4), (ybase, ybase + ny * 4),
                            (samples, samples + len(cells) * 2)]
                        allowed_writes[:] = stack
                        xmid = (xs[0] + xs[-1]) // 2
                        ymid = (ys[0] + ys[-1]) * 64
                        queries = {(xs[0], ys[0] * 128), (xmid, ymid + 1), (xs[-1], ys[-1] * 128)}
                        for x, phase in sorted(queries):
                            value, indexes = model(mode, xs, ys, cells, x, phase)
                            assert run(CONSUME, (OBJECT, x, phase)) == value, (selector, mode, x, phase)
                            assert [(a - samples) // 2 for a, s in reads
                                    if samples <= a < samples + len(cells) * 2 and s == 2] == indexes
                            assert cpu.mem_read(OBJECT, len(expected)) == expected
                            consumer_seen.update(pc for pc in trace if CONSUME <= pc < 0x63d0e5ca)
                            counters[f"consume_mode_{mode}"] += 1
                            digest.update(struct.pack("<5I", selector, mode, x, phase, value))

    body = stock(BUILD, 86)
    assert seen == {i.address for i in md.disasm(body, BUILD)}, sorted(hex(pc) for pc in seen)
    print(json.dumps({"counts": counters, "producer_body_sha256": sha256(body).hexdigest(),
                      "producer_instructions": len(seen), "consumer_instructions": len(consumer_seen),
                      "image_sha256": STOCK, "index_sha256": DB_SHA, "cases_sha256": digest.hexdigest(),
                      "capstone": cs.__version__, "unicorn": uc.__version__}, indent=2))


if __name__ == "__main__":
    verify(*sys.argv[1:])
```
