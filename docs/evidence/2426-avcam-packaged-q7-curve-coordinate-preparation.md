# E2426 — Packaged Q7 curve coordinate preparation

The original lens caller at `0x63d0e3e4` computes a coordinate and endpoint mode with `0x63d0e0a2`, then calls the E2371 curve at `0x63831254` with those two words. E2371 staged the words at the consuming call site. This replay runs both calls and checks the words at the actual consumer entry and the final return to the original caller's caller.

The stock lens lookup resolves all 45 packaged profiles at `0x64532fa8`. The original builder stages each descriptor pointer and flag. In the reset-state builder context, ten profiles enable the curve path in mode 1. Each supplies 15 strictly increasing keys through object +0x18 and 129 rows of 15 strictly increasing halfwords through object +0x1c. The tested IDs are `0x8025`, `0x802a`, `0x802f`, `0x803c`, `0x803e`, `0x8135`, `0x8136`, `0x803d`, `0x8130` and `0x8131`. Every mode-2 profile and the other 35 mode-1 profiles return their incoming query unchanged at the caller's gate. Those 80 calls skip both numerical functions.

## Numerical contract

The producer splits the phase into an integer row and a fraction in units of 1/128. Rows 0–127 use the selected row and its next neighbor. Row 128 uses its own samples. The producer truncates the Q7 blend of neighboring-row halfwords and searches the blended values for the first entry strictly greater than the query.

- Below the first blended value it emits mode 1. It computes a signed integer slope from the first two key and sample differences, truncates that division toward zero, then applies the distance below the first sample.
- At or beyond the last blended value it emits mode 2. It uses the last two key and sample differences, truncates their signed slope toward zero, and applies the distance above the last sample.
- Between those ranges it emits mode 0. It uses the two bracketing blended values to weight their packaged keys, then divides the unsigned low-word sum by their sample difference.

The original caller forwards the resulting coordinate, mode and consumer phase to E2371's curve. The verifier checks the resulting halfword against an independent model of the consumer. It samples every Q7 row at fractions 0, 63 and 127 and checks lower and upper endpoint boundaries and an interior midpoint for every row. At rows 0, 1, 63, 127 and 128 it also checks all knots and neighboring midpoints. The original signed and unsigned divide routines and native stack initialization execute under bounded code and memory ranges. The calibration data remain in the read-only stock image, and the caller and both calculations write only private stack memory.

The 27,120 active cases in each extraction return through both original numerical bodies and the caller. The producer emits 3,870 mode-1, 15,510 mode-0 and 7,740 mode-2 records. Each observed handoff has the original curve object, calculated key and mode, and incoming consumer phase. Completion restores the stack and all callee-saved registers. The exploratory guard at consumer PC `0x6383128a` caught the original 32-bit descriptor read from +0x04 while the verifier's initial allowlist covered two bytes. The final allowlist covers the verified four-byte field. No firmware or input bytes changed.

## Independent phase arguments

The row-and-knot sweep above passes the same phase to both calculations. A separate directed corpus sends three unequal, nonzero phase pairs to every active profile: (1, 16,447), (1,431, 12,507) and (8,065, 8,319). It uses both argument orders at three queries per pair and checks the key and endpoint mode produced using the first phase, the exact second phase forwarded at the native handoff, and the final halfword using that second phase. The 180 directed returns and 90 swap comparisons are counted separately from the 27,120 equal-phase returns.

Swapping phases changes both the key or mode and the final halfword in 63 comparisons spanning seven profiles. For example, on `0x8025` at query 17,243, producer/consumer phases 1 and 16,447 give key 178,263, mode 2, and return 21,001. Swapping them gives key 68,015, mode 0, and return 16,601. The other three profiles, `0x803e`, `0x8130` and `0x8131`, share the same 129 identical rows at `0x6458cfe4`. Their 27 swapped pairs preserve the numerical outputs, and the verifier still checks the exact consumer phase register on both calls. The receipt includes one native swap witness for each phase-sensitive profile.

The verifier asserts the exact caller branch edges `0x63d0e3f0 → 0x63d0e3f2`, `0x63d0e3f0 → 0x63d0e418`, `0x63d0e3fa → 0x63d0e3fc`, and `0x63d0e3fa → 0x63d0e418`.

## Stock outer entry

The adjunct uses the original 26-byte wrapper at `0x63d0e41c`. Its call at `0x63d0e424` resolves the singleton at `0x642f880c` using the original code. The verifier stages that singleton through the native descriptor builder and runs the wrapper through its stock tail branch at `0x63d0e432` to `0x63d0e3e4`. At the inner entry, it checks the singleton in r0, the query in r1, the distinct producer and consumer phases in r2 and r3, the restored SP, and the original LR. The final return restores SP and all callee-saved registers.

A separate adjunct count covers the same 180 unequal-phase active cases through the outer entry and 80 inactive combinations with unequal phases. Active cases match the original inner-entry replay at the downstream curve handoff and final return. Inactive combinations return the incoming query without a curve handoff. The adjunct covers all ten local wrapper instructions. The wrapper retains its already booked E7027 SPEC_READY grade.

## Grade

The corrected index gives `0x63d0e0a2` one exact 524-byte S9R entry, SHA-256 `55fcc5aaa12f26b31c81a9992745d4719cdb46b82aa5aa33df9f254057c81246`. The raw body and entry agree with the partial E7020/E7024 ledger at line 1867 of `linked-decompiled-functions-2.jsonl` in upstream `2ed05404` and receiving commit `c8e3fd4b`. This study reaches 183 of its 196 local instructions and retains DECOMPILED for that producer. Single-row active data, non-reset inputs capable of setting different builder flags, calls through the other two indexed callers, and unsupported or out-of-domain values remain outside this study.

The 56-byte caller `0x63d0e3e4` is a distinct S9R key with SHA-256 `62a5ed2037cd7f18d048ce83923d5657f7cbc2b969635f0b1e75f5f02b8bc8d2`. E2371's earlier replay covers the caller suffix at `0x63d0e408` and records no grade for this caller. The current native replay covers all 23 caller instructions and both edges of each of its two conditional sites. The exact upstream and receiving ledgers do not contain a grade row for this key. The aggregate shard notes and historical references at both pins give this caller no earlier grade. E7027 credits the distinct 26-byte function at `0x63d0e41c`, whose tail branch targets this caller. The caller advances from UNMAPPED to SPEC_READY for the verified packaged domain.

## Reproduce

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. From the repository root use the tracked av-cam ledger, Capstone 5.0.7 and Unicorn 2.1.4 with assertions enabled. Supply two independent ILCE-6400 v2.00 stock extractions, each 16,674,456 ORIL bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, and the corrected 58,144-row SQLite index with SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

The index can be regenerated directly from either stock extract. Its digest is checked before replay.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-outer-a.json"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > "$PACKET/receipt-outer-b.json"
cmp "$PACKET/receipt-outer-a.json" "$PACKET/receipt-outer-b.json"
```

The directed phase case digest is `4561ae6574aa5461c936bb9e684a9ea327dae0c4eb5327760ada47fa81b7f60f`. The equal-phase case digest remains `98a56e9347865533c679f1399ff3b2765f333965209f7c9004bb2ec6affd70a2`.

The outer-entry case digest is `560e658d45bec8df9beca547c170b687c84bf9dba110a0dffaa6e9c2479d4e0f`. Both full receipts have SHA-256 `cbe19565f8b500b3204f5e274234919d790b5f92488ddb2c933abfbdee40c573`.

## Executable verifier

```python
"""Verify the stock Q7 lens input producer and caller against the packaged curves."""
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
from tools.research.avcam_leaf_specs import Index


BASE = 0x635c6000
STOCK = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DB_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
BUILD, PRODUCE, CALLER, CONSUME = 0x63d0e010, 0x63d0e0a2, 0x63d0e3e4, 0x63831254
OUTER, OUTER_TAIL = 0x63d0e41c, 0x63d0e432
GOT, GLOBAL = 0x645a9088, 0x642fe7b8
RECORDS = 0x64532fa8
OBJECT, STATE, STACK, RETURN = 0x642f880c, 0x21100000, 0x21300000, 0x21400000
SP = STACK + 0x800
CODE = (
    (BUILD, 0x63d0e066), (CONSUME, 0x63831442), (PRODUCE, PRODUCE+524), (CALLER, CALLER+56),
    (OUTER, OUTER+26), (0x63ab877c, 0x63ab8910), (0x635d9da0, 0x635da034),
    (0x63d0de34, 0x63d0de4a), (0x63d0ded4, 0x63d0e010),
    (0x63830f24, 0x63830f2a), (0x63830f30, 0x63830f70),
    (0x6383116e, 0x6383119e), (0x63d0e3b2, 0x63d0e3e4), (0x635d9b28, 0x635d9d7a),
)
CALLS = {
    0x6383119a: BUILD, 0x63d0e06c: BUILD, 0x63d0e034: 0x63d0ded4,
    0x63d0e042: 0x63d0df9a, 0x63d0e04c: 0x63d0df24, 0x63d0e058: 0x63830f30,
    0x63d0e404: PRODUCE, 0x63d0e2c8: PRODUCE, 0x63d0e2fa: PRODUCE,
    0x63d0e424: 0x63830f24, 0x63d0e412: CONSUME, 0x63d0e44e: CONSUME,
    0x63d0e178: 0x635d9b28, 0x63d0e1d6: 0x635d9b28, 0x63d0e254: 0x635d9da0,
    0x63d0e272: 0x635d9da0, 0x63d0e29e: 0x635d9b28,
    0x63d0e110: 0x63ab877c,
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


MASK = 0xffffffff


def truncdiv(number, divisor):
    return (abs(number) // divisor) * (-1 if number < 0 else 1)


def prepare(keys, samples, query, phase):
    row, frac = divmod(phase, 128)
    nxt = min(row + 1, 128)
    row0 = samples[row]
    row1 = samples[nxt]
    axis = [(a * (128-frac) + b * frac) >> 7 for a, b in zip(row0,row1)]
    assert all(a < b for a,b in zip(axis,axis[1:]))
    upper = next((i for i, value in enumerate(axis) if value > query), len(axis))
    if upper == 0:
        q = keys[0] + (axis[0]-query) * truncdiv(keys[0]-keys[1], axis[1]-axis[0])
        return (q & MASK, 1)
    if upper == len(axis):
        q = keys[-1] + (query-axis[-1]) * truncdiv(keys[-1]-keys[-2], axis[-1]-axis[-2])
        return (q & MASK, 2)
    a, b = axis[upper-1:upper+1]
    lo, hi = keys[upper-1:upper+1]
    return (((((b-query)*lo + (query-a)*hi) & MASK) // (b-a)), 0)


def interpolate(keys, samples, coordinate, mode, phase):
    row, frac = divmod(phase,128)
    nxt = min(row+1,128)
    if mode == 0:
        k = bracket(keys,coordinate,0,len(keys)-1)
        if k == len(keys)-1:
            mode = 2
        elif keys[k] > coordinate:
            mode = 1
    if mode:
        k = 0 if mode == 1 else len(keys)-2
    low, high = keys[k:k+2]
    assert low < high

    def along_axis(which):
        a,b = samples[which][k:k+2]
        if mode == 0:
            return ((((high-coordinate)*a + (coordinate-low)*b) & MASK) // (high-low)) & 0xffff
        distance = low-coordinate if mode == 1 else coordinate-high
        step = ((distance * (b-a)) & MASK) // (high-low)
        return (a-step if mode == 1 else b+step) & 0xffff

    return ((along_axis(row)*(128-frac) + along_axis(nxt)*frac) >> 7) & 0xffff


def verify(image_path, index_path):
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    image = Path(image_path).read_bytes()
    index_path = Path(index_path).resolve()
    assert len(image) == 16674456 and sha256(image).hexdigest() == STOCK
    assert sha256(index_path.read_bytes()).hexdigest() == DB_SHA

    def stock(address, length):
        assert BASE <= address <= address + length <= BASE + len(image), hex(address)
        return image[address - BASE:address - BASE + length]

    def word(address):
        return struct.unpack("<I", stock(address, 4))[0]

    fixed_index = Index(index_path)
    assert len(fixed_index.rows) == 58144
    assert {fixed_index.shard(va) for va in (PRODUCE,CALLER,CONSUME,OUTER)} == {"9R"}
    source = "docs/avcam-map/linked-decompiled-functions-2.jsonl"
    ledger_rows = (json.loads(line) for line in Path(source).read_text().splitlines())
    previous = [row for row in ledger_rows if row["va"] == "0x63d0e0a2"]
    assert len(previous) == 1
    assert (previous[0]["state"], previous[0]["index_size"]) == ("DECOMPILED", 524)
    assert previous[0]["body_sha256"] == sha256(stock(PRODUCE, 524)).hexdigest()

    md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    with sqlite3.connect(index_path.as_uri() + "?mode=ro", uri=True) as db:
        edges = db.execute(
            "select site_va, callee_va from call_edge where caller_va=? or callee_va in (?,?,?)",
            (BUILD, BUILD, PRODUCE, CONSUME),
        ).fetchall()
        assert dict(edges).items() <= CALLS.items()
        assert {site for site, target in edges if target == PRODUCE} == {0x63d0e404,0x63d0e2c8,0x63d0e2fa}
        assert {site for site, target in edges if target == CONSUME} == {0x63d0e412,0x63d0e44e}
        for address, length in ((BUILD, 86), (PRODUCE, 524), (CALLER, 56), (CONSUME, 504), (OUTER,26)):
            overlaps = db.execute("select * from function where va<? and va+size>?",
                                  (address + length, address)).fetchall()
            assert overlaps == [(address, length, "code", "prologue")]
    for site, target in CALLS.items():
        ins, = md.disasm(stock(site, 4), site)
        assert ins.mnemonic == ("blx" if site == 0x63d0e110 else "bl") and int(ins.op_str[1:], 0) == target
    tail, = md.disasm(stock(OUTER_TAIL,4),OUTER_TAIL)
    assert (tail.mnemonic, tail.op_str) == ("b.w",f"#{CALLER:#x}")
    assert (0x6383117a + word(0x6383124c)) & 0xffffffff == RECORDS
    assert (0x63830f38 + word(0x63830f70) + word(0x63830f74)) & 0xffffffff == GOT
    assert word(GOT) == GLOBAL and word(GLOBAL) == 0

    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    cpu.mem_map(BASE, (len(image) + 0xfff) & ~0xfff, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_write(BASE, image)
    cpu.mem_protect(OBJECT & ~0xfff, 0x4000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    cpu.mem_map(STATE, 0x1000, uc.UC_PROT_READ)
    cpu.mem_map(STACK, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    reads, writes, trace, handoffs, outer_inputs = [], [], [], [], []
    allowed_reads, allowed_writes = [], []

    def within(ranges, address, size):
        return any(lo <= address < address + size <= hi for lo, hi in ranges)

    def code(vm, pc, size, _data):
        if pc == CALLER and trace and trace[-1] == OUTER_TAIL:
            outer_inputs.append(tuple(vm.reg_read(reg) for reg in (*R[:4],arm.UC_ARM_REG_SP,arm.UC_ARM_REG_LR)))
        if pc == CONSUME:
            handoffs.append(tuple(vm.reg_read(reg) for reg in R[:4]))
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
        handoffs.clear()
        outer_inputs.clear()
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        for i, reg in enumerate(R):
            cpu.reg_write(reg, arguments[i] if i < len(arguments) else 0x52420000 + i)
        cpu.emu_start(entry | 1, RETURN, count=3000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
        assert all(cpu.reg_read(R[i]) == 0x52420000 + i for i in range(4, 12))
        if entry == CALLER:
            local_trace = {pc for pc in trace if CALLER <= pc < CALLER+56}
            caller_seen.update(local_trace)
            caller_edges.update((a,b) for a,b in zip(trace,trace[1:]) if a in (0x63d0e3f0,0x63d0e3fa))
        return cpu.reg_read(R[0])

    seen, producer_seen, counters = set(), set(), Counter()
    profiles = {}
    all_edges = Counter()
    caller_seen = set()
    caller_edges = Counter()
    phase_pairs = ((1, 128*128+63), (128*11+23, 128*97+91), (128*63+1, 128*64+127))
    directed = Counter()
    directed_digest = sha256()
    outer_digest = sha256()
    outer_counts = Counter()
    outer_seen = set()

    def run_outer(query, producer_phase, consumer_phase, expected_result, expected_handoffs):
        result = run(OUTER, (query,producer_phase,consumer_phase))
        assert outer_inputs == [(OBJECT,query,producer_phase,consumer_phase,SP,RETURN|1)]
        assert result == expected_result and handoffs == expected_handoffs
        outer_seen.update(pc for pc in trace if OUTER<=pc<OUTER+26)
        outer_counts["active" if expected_handoffs else "inactive"] += 1
        outer_digest.update(struct.pack("<4I",query,producer_phase,consumer_phase,result))
        for _,coordinate,endpoint,phase in handoffs:
            outer_digest.update(struct.pack("<3I",coordinate,endpoint,phase))
    directed_profiles = {}
    swap_witnesses = {}
    phase_invariant_profiles = []
    digest = sha256()
    stack = [(SP - 768, SP)]
    object_address = (0x63830f2a + word(0x63830f2c)) & 0xffffffff
    assert object_address == OBJECT == 0x642f880c
    ids = [struct.unpack("<H", stock(RECORDS + 28 * i, 2))[0] for i in range(45)]
    assert len(set(ids)) == 45 and 0xffff not in ids
    for i, lens in enumerate((*ids, 0xffff)):
        allowed_reads[:] = [(RECORDS, RECORDS + 45 * 28),
                            (0x6383124c, 0x63831250), (0x63830f2c, 0x63830f30)]
        allowed_writes.clear()
        reads.clear()
        trace.clear()
        handoffs.clear()
        outer_inputs.clear()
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
                        _, _, _, _, _, curve_key_ptr, sample_ptr, _ = struct.unpack("<HH6I", raw)
                        key_count, = struct.unpack("<H", stock(curve_key_ptr, 2))
                        active = mode == 1 and bool(expected[0x2768])
                        assert active == (mode == 1 and key_count == 15)
                        if not active:
                            allowed_reads[:] = stack + [(OBJECT, OBJECT+4), (OBJECT+0x2768, OBJECT+0x2769), (0x63830f2c,0x63830f30)]
                            allowed_writes[:] = stack
                            assert run(CALLER, (OBJECT, 16384, 64, 64)) == 16384
                            assert not handoffs and PRODUCE not in trace
                            counters["inactive_passthrough"] += 1
                            run_outer(16384,1,128*128+63,16384,[])
                            assert cpu.mem_read(OBJECT,len(expected)) == expected
                            continue
                        keys = struct.unpack(f"<{key_count}I", stock(curve_key_ptr+4, 4*key_count))
                        assert all(a < b for a,b in zip(keys,keys[1:]))
                        payload = struct.unpack(f"<{129*key_count}H", stock(sample_ptr, 2*129*key_count))
                        samples = [payload[n:n+key_count] for n in range(0,len(payload),key_count)]
                        assert all(all(a<b for a,b in zip(row,row[1:])) for row in samples)
                        allowed_reads[:] = stack + [(OBJECT, OBJECT+4), (OBJECT+12, OBJECT+16),
                            (OBJECT+24, OBJECT+32), (OBJECT+0x2768, OBJECT+0x2769),
                            (0x63830f2c,0x63830f30), (config+4, config+8), (curve_key_ptr, curve_key_ptr+4+4*key_count),
                            (sample_ptr, sample_ptr+2*129*key_count)]
                        allowed_writes[:] = stack
                        summary = Counter()
                        for row_num in range(129):
                            for fraction in (0, 63, 127):
                                phase = 128*row_num+fraction
                                lo_row, hi_row = samples[row_num], samples[min(row_num+1,128)]
                                axis = [(a*(128-fraction)+b*fraction)>>7 for a,b in zip(lo_row,hi_row)]
                                candidates = {axis[0]-1, axis[0], axis[-1]-1, axis[-1], axis[-1]+1,
                                              (axis[7]+axis[8])//2}
                                if row_num in (0,1,63,127,128):
                                    candidates.update(axis)
                                    candidates.update((a+b)//2 for a,b in zip(axis,axis[1:]))
                                for query in sorted(candidates):
                                    coord, out_mode = prepare(keys, samples, query, phase)
                                    result = run(CALLER, (OBJECT, query, phase, phase))
                                    assert handoffs == [(OBJECT, coord, out_mode, phase)], (
                                        lens, phase, query, handoffs, (coord,out_mode))
                                    assert result == interpolate(keys,samples,coord,out_mode,phase), (
                                        lens, phase, query, coord, out_mode, result)
                                    assert cpu.mem_read(OBJECT,len(expected)) == expected
                                    producer_seen.update(pc for pc in trace if PRODUCE <= pc < PRODUCE+524)
                                    all_edges.update((a,b) for a,b in zip(trace,trace[1:]) if PRODUCE<=a<PRODUCE+524)
                                    summary[str(out_mode)] += 1
                                    counters["numeric_returns"] += 1
                                    digest.update(struct.pack("<6I",lens,phase,query,coord,out_mode,result))
                        profiles[f"{lens:#06x}"] = summary
                        profile = f"{lens:#06x}"
                        directed_profile = Counter()
                        for first_phase, second_phase in phase_pairs:
                            assert 0 < first_phase < second_phase < 129*128
                            first_row, second_row = first_phase//128, second_phase//128
                            queries = sorted({
                                min(samples[first_row][0], samples[second_row][0])-1,
                                (samples[first_row][7]+samples[second_row][7])//2,
                                max(samples[first_row][-1], samples[second_row][-1])+1,
                            })
                            for query in queries:
                                native = []
                                for producer_phase, consumer_phase in ((first_phase,second_phase),
                                                                          (second_phase,first_phase)):
                                    coordinate, endpoint = prepare(keys, samples, query, producer_phase)
                                    expected_result = interpolate(keys, samples, coordinate, endpoint, consumer_phase)
                                    returned = run(CALLER, (OBJECT,query,producer_phase,consumer_phase))
                                    assert handoffs == [(OBJECT,coordinate,endpoint,consumer_phase)]
                                    assert returned == expected_result
                                    assert cpu.mem_read(OBJECT,len(expected)) == expected
                                    directed_profile["complete_returns"] += 1
                                    native.append((coordinate, endpoint, returned))
                                    run_outer(query,producer_phase,consumer_phase,returned,
                                              [(OBJECT,coordinate,endpoint,consumer_phase)])
                                    assert cpu.mem_read(OBJECT,len(expected)) == expected
                                    directed_digest.update(struct.pack("<7I", lens,query,producer_phase,
                                                                       consumer_phase,coordinate,endpoint,returned))
                                directed_profile["swapped_pairs"] += 1
                                input_changes = native[0][:2] != native[1][:2]
                                result_changes = native[0][2] != native[1][2]
                                directed_profile["coordinate_or_mode_differs"] += input_changes
                                directed_profile["return_differs"] += result_changes
                                directed_profile["both_differ"] += input_changes and result_changes
                                if input_changes and result_changes and profile not in swap_witnesses:
                                    swap_witnesses[profile] = {
                                        "query": query, "first_phase": first_phase, "second_phase": second_phase,
                                        "first_order_key_mode_result": native[0],
                                        "second_order_key_mode_result": native[1],
                                    }
                        if len(set(samples)) == 1:
                            phase_invariant_profiles.append(profile)
                            assert directed_profile["both_differ"] == 0
                        else:
                            assert directed_profile["both_differ"] > 0, (profile,directed_profile)
                        assert directed_profile["complete_returns"] == 2*directed_profile["swapped_pairs"] == 18
                        directed_profiles[profile] = directed_profile
                        directed.update(directed_profile)

    body = stock(BUILD, 86)
    assert seen == {i.address for i in md.disasm(body, BUILD)}, sorted(hex(pc) for pc in seen)
    decoded = {i.address for i in md.disasm(stock(PRODUCE, 524), PRODUCE)}
    assert len(profiles) == 10 and counters["inactive_passthrough"] == 80
    caller_pcs = {i.address for i in md.disasm(stock(CALLER,56), CALLER)}
    assert caller_pcs == caller_seen
    assert set(caller_edges) == {
        (0x63d0e3f0,0x63d0e3f2), (0x63d0e3f0,0x63d0e418),
        (0x63d0e3fa,0x63d0e3fc), (0x63d0e3fa,0x63d0e418),
    }
    assert directed == {"complete_returns": 180, "swapped_pairs": 90, "coordinate_or_mode_differs": 63,
                        "return_differs": 63, "both_differ": 63}
    assert phase_invariant_profiles == ["0x803e", "0x8130", "0x8131"]
    assert len(swap_witnesses) == 7
    assert outer_seen == {i.address for i in md.disasm(stock(OUTER,26),OUTER)} and len(outer_seen) == 10
    assert outer_counts == {"active":180,"inactive":80}
    assert digest.hexdigest() == "98a56e9347865533c679f1399ff3b2765f333965209f7c9004bb2ec6affd70a2"
    assert directed_digest.hexdigest() == "4561ae6574aa5461c936bb9e684a9ea327dae0c4eb5327760ada47fa81b7f60f"
    print(json.dumps({"caller_pc_count": len(caller_seen), "caller_body_sha256": sha256(stock(CALLER,56)).hexdigest(),
                      "caller_branch_edges": {f"{a:#x}->{b:#x}": n for (a,b),n in sorted(caller_edges.items())},
                      "profiles": profiles,
                      "outer_wrapper_counts": outer_counts,
                      "outer_wrapper_local_instructions": len(outer_seen),
                      "outer_wrapper_cases_sha256": outer_digest.hexdigest(),
                      "directed_phase_totals": directed, "directed_phase_by_profile": directed_profiles,
                      "directed_phase_cases_sha256": directed_digest.hexdigest(),
                      "directed_phase_swap_witnesses": swap_witnesses,
                      "phase_invariant_profiles": phase_invariant_profiles, "producer_pc_count": len(producer_seen),
                      "unvisited_producer": [hex(x) for x in sorted(decoded-producer_seen)],
                      "producer_edge_counts": {f"{a:#x}->{b:#x}": n
                                               for (a,b),n in sorted(all_edges.items())
                                               if a in (0x63d0e19a,0x63d0e1a8,0x63d0e1f4,0x63d0e244)},
                      "curve_input_body_sha256": sha256(stock(PRODUCE,524)).hexdigest(),"counts": counters, "producer_body_sha256": sha256(body).hexdigest(),
                      "builder_instructions": len(seen),
                      "image_sha256": STOCK, "index_sha256": DB_SHA, "cases_sha256": digest.hexdigest(),
                      "capstone": cs.__version__, "unicorn": uc.__version__}, indent=2))


if __name__ == "__main__":
    verify(*sys.argv[1:])
```
