# E2431 — Lens Q7 coordinate return and Q11 publication

The two original callers at `0x63d0e2ae` and `0x63d0e2d8` use the coordinate and endpoint mode prepared by the same Q7 routine as E2426. E2426 passes the two words to a second interpolation. These two callers consume the coordinate directly.

The native profile lookup and builder stage all 45 packaged lens records in modes 1 and 2. In the verified reset-state builder context, ten mode-1 records enable the auxiliary curve, and each supplies 15 strictly increasing keys, starting at zero, and 129 rows of 15 increasing samples. The other 80 record-and-mode combinations bypass the active calculation. Tests use positive queries at and between packaged sample values, including one integer below and up to 257 above the endpoints. All queries fit the positive 15-bit input range. The Q11 corpus samples rows 0, 1, 63, 127 and 128 at fractions 0, 63 and 127. The direct caller corpus uses phase zero, as staged at the original call site.

## Coordinate returned in r0

The 42-byte caller at `0x63d0e2ae` loads the native lens object and calls `0x63d0e0a2` at `0x63d0e2c8`. It returns 1 for endpoint mode 1 and otherwise returns the producer's coordinate word. The verifier checks the native two-word producer handoff and observes the conditional overwrite at `0x63d0e2d2` only for mode 1. Inactive records preserve the producer's initialized `0xffffffff` word, which the caller returns unchanged.

Each extraction verifies 70 active returns, including ten mode-1 overrides, and 80 inactive returns. It executes all 18 local instructions and both outcomes of the conditional store. The indexed incoming call at `0x63838074` sets phase to zero. Its enclosing upstream path also gates on a helper that requires lens ID 3. The 45 packaged records omit that ID. The replay starts at the 42-byte caller entry and establishes its local callable contract with the packaged lens object. The enclosing path's reachability with these packaged records remains open.

### Ordinary parent path

The adjunct starts at the ordinary argument-producing instruction `0x638179a6` in the parent body at `0x638177ae`. The original multiply-add selects a private source row, `LDRH` loads its positive query at +0x24, and the next load supplies the phase from the private outer record at +0xd0. The private lens singleton at `0x642f880c` still comes from the original builder and the actual packaged descriptor. The fixture supplies the row base, stride and index at this suffix boundary. It leaves the parent's earlier selection logic outside the replay.

The original BL at `0x638179b4` enters `0x63d042ac`. Stock tail branches pass through `0x63d0d4b0`, `0x63d0d35e` and `0x63d0fa34` to `0x63d0e2ae`. The verifier checks the loaded arguments, SP and original return address at the target, then observes the return at `0x638179b8`. All 210 active and 80 inactive calls complete per extraction, including 30 mode-1 overrides. The parent intentionally replaces r8 with the loaded query. The original callees preserve the remaining callee-saved registers and SP. This alternate path is separate from the caller whose earlier gate requires lens ID 3.

## Q11 halfword output

The original wrapper at `0x63d0e336` calls the 94-byte normalizer at `0x63d0e2d8` and returns the halfword written to its stack slot. The normalizer requires mode 1 and the builder flag at object +0x2768. Otherwise it writes `0xffff`. On the active path it replaces a mode-1 coordinate with 1, computes the low 32 bits of the coordinate shifted left by 11, and divides this unsigned word by the difference between the last and first packaged keys. It narrows the quotient to a halfword and writes that value. If the narrowed quotient exceeds `0x800`, it overwrites the same slot with `0x800`.

Each extraction verifies the packaged producer handoff, the exact divisor and numerator, the conditional overwrite of the coordinate, the ordered halfword stores, and the original wrapper's final return. The 1,050 active returns include 150 mode-1 overrides, 276 exact-unity results without a clipping write, and 174 clipping writes. The 80 inactive returns preserve the sentinel. All 38 normalizer instructions execute. Both gate outcomes and both clipping outcomes execute. The only untaken conditional edge is the equal-endpoint guard at `0x63d0e312 → 0x63d0e32e`. Every active packaged key list has 15 strictly increasing entries with first key zero, so last and first cannot compare equal on this domain. The later write of `0xffff` is measured on the genuine inactive paths.

The two further Q11 call sites at `0x6382fdf6` and `0x6382fe34` both resolve through `0x63d0d4b4 → 0x63d0d362 → 0x63d0fa38 → 0x63d0e336`. Their argument loads use the same runtime table at `0x64413ace`. All 1,024 examined halfwords are zero in each packaged reset image. The positive-query proof therefore starts at the existing E2431 wrapper entry. The runtime producer of the parent query table remains open.

The original divide routines and native stack initialization execute under bounded code and memory ranges. Packaged calibration bytes are read-only. Once the builder finishes, both calculations write only private stack memory and preserve the lens object. All reported cases complete through the original return with preserved caller stack and callee-saved registers. The exploratory observer initially compared the full register value from a halfword-store hook to the stored halfword. The final verifier masks the observation to the instruction's write width.

## Grade and provenance

The corrected index gives both functions distinct S9R code/prologue entries with their native address equal to the fixed key. The only explicit earlier credits at either key on upstream `2ed05404` or receiving commit `c8e3fd4b` are DECOMPILED. E7025 records `0x63d0e2ae` at line 1816 of `linked-decompiled-functions-3.jsonl`. E7026 records `0x63d0e2d8` at line 1815 of `linked-decompiled-functions-4.jsonl`. The two independent stock extractions confirm the prior body digests, exact sizes, and original call sites. Neighboring entry and Thumb pointer searches found no alternate booking. The existing E2426 caller, outer Q11 wrapper, and shared producer keep their earlier grades.

The full local instruction and conditional evidence supports DECOMPILED → SPEC_READY at `0x63d0e2ae`. The same transition is supported for `0x63d0e2d8` within the packaged reset-state domain, with the equal-endpoint guard excluded by the verified finite key invariant. The booked movement is `(0, 0, -2, +2)` in UNMAPPED, LOCATED, DECOMPILED, SPEC_READY order. Dynamic record producers and other array layouts remain open.

## Reproduce

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. Run from the repository root with the tracked av-cam ledgers, Capstone 5.0.7 and Unicorn 2.1.4. Supply two independent ILCE-6400 v2.00 stock extractions, each containing 16,674,456 ORIL bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, and the corrected 58,144-row SQLite index with SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-parent-a.json"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > "$PACKET/receipt-parent-b.json"
cmp "$PACKET/receipt-parent-a.json" "$PACKET/receipt-parent-b.json"
```

The two byte-identical receipts have SHA-256 `9fb5a001d40ff712b8f1f2b7de253757dd5b0e36b82e346eb68855e348827ec1`.

The alternate direct-parent case digest is `e89387b4d61a4b5c7ba14c4eaf28d29fc07128455e5efce80c5fbf158bb3bc7c`. The original direct and Q11 case digests are unchanged.

## Executable verifier

```python
"""Verify two packaged lens callers that return a coordinate and publish Q11."""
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
BUILD, PRODUCE, DIRECT, NORMALIZE, WRAPPER = 0x63d0e010, 0x63d0e0a2, 0x63d0e2ae, 0x63d0e2d8, 0x63d0e336
PARENT_ENTRY, PARENT_RETURN = 0x638179a6, 0x638179b8
DIRECT_CHAIN = (0x63d042ac,0x63d0d4b0,0x63d0d35e,0x63d0fa34,DIRECT)
Q11_CHAIN = (0x63d0d4b4,0x63d0d362,0x63d0fa38,WRAPPER)
ARGUMENTS = 0x21500000
GOT, GLOBAL = 0x645a9088, 0x642fe7b8
RECORDS = 0x64532fa8
OBJECT, STATE, STACK, RETURN = 0x642f880c, 0x21100000, 0x21300000, 0x21400000
SP = STACK + 0x800
CODE = (
    (BUILD, 0x63d0e066), (PRODUCE, PRODUCE+524),
    (PARENT_ENTRY,PARENT_RETURN), *((va,va+4) for va in DIRECT_CHAIN[:-1]),
    (DIRECT, DIRECT+42), (NORMALIZE, NORMALIZE+94), (WRAPPER, 0x63d0e35a),
    (0x63ab877c, 0x63ab8910), (0x635d9da0, 0x635da034),
    (0x63d0de34, 0x63d0de4a), (0x63d0ded4, 0x63d0e010),
    (0x63830f24, 0x63830f2a), (0x63830f30, 0x63830f70),
    (0x6383116e, 0x6383119e), (0x63d0e3b2, 0x63d0e3e4), (0x635d9b28, 0x635d9d7a),
)
CALLS = {
    0x6383119a: BUILD, 0x63d0e06c: BUILD, 0x63d0e034: 0x63d0ded4,
    0x63d0e042: 0x63d0df9a, 0x63d0e04c: 0x63d0df24, 0x63d0e058: 0x63830f30,
    0x63d0e404: PRODUCE, 0x63d0e2c8: PRODUCE, 0x63d0e2fa: PRODUCE,
    0x63838074: DIRECT, 0x63d0e350: NORMALIZE,
    0x63d0e2be: 0x63830f24, 0x63d0e346: 0x63830f24, 0x63d0e31a: 0x635d9b28,
    0x63d0e178: 0x635d9b28, 0x63d0e1d6: 0x635d9b28, 0x63d0e254: 0x635d9da0,
    0x63d0e272: 0x635d9da0, 0x63d0e29e: 0x635d9b28,
    0x63d0e110: 0x63ab877c,
}
FLAG_68 = {0x8025, 0x803c, 0x803d, 0x8135, 0x8136, 0x803e, 0x8130, 0x8131, 0x802a, 0x802f, 3}
FLAG_69_6A = {0x801c, 0x8021, 0x8033, 0x8134, 0x8034, 0x8132, 0x8133, 0x8035,
              0x803d, 0x8135, 0x8136, 0x803f}
OVERRIDE = {0x803d, 0x8135, 0x8136}
R = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))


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
    assert {fixed_index.shard(va) for va in (PRODUCE,DIRECT,NORMALIZE,WRAPPER)} == {"9R"}
    for va, size, number in ((DIRECT, 42, 3), (NORMALIZE, 94, 4)):
        source = Path(f"docs/avcam-map/linked-decompiled-functions-{number}.jsonl")
        rows = (json.loads(line) for line in source.read_text().splitlines())
        candidates = [row for row in rows if row["va"] == hex(va)]
        assert len(candidates) == 1
        row = candidates[0]
        assert (row["state"], row["index_size"]) == ("DECOMPILED", size)
        assert not row.get("entry_va") and row["body_sha256"] == sha256(stock(va, size)).hexdigest()

    md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    with sqlite3.connect(index_path.as_uri() + "?mode=ro", uri=True) as db:
        edges = db.execute(
            "select site_va, callee_va from call_edge where caller_va=? or callee_va in (?,?,?,?)",
            (BUILD, BUILD, PRODUCE, DIRECT, NORMALIZE),
        ).fetchall()
        assert dict(edges).items() <= CALLS.items()
        assert {site for site, target in edges if target == PRODUCE} == {0x63d0e404,0x63d0e2c8,0x63d0e2fa}
        assert {site for site, target in edges if target == DIRECT} == {0x63838074}
        assert {site for site, target in edges if target == NORMALIZE} == {0x63d0e350}
        for address, length in ((BUILD, 86), (PRODUCE, 524), (DIRECT,42), (NORMALIZE,94), (WRAPPER,38)):
            overlaps = db.execute("select * from function where va<? and va+size>?",
                                  (address + length, address)).fetchall()
            assert overlaps == [(address, length, "code", "prologue")]
    for site, target in CALLS.items():
        ins, = md.disasm(stock(site, 4), site)
        assert ins.mnemonic == ("blx" if site == 0x63d0e110 else "bl") and int(ins.op_str[1:], 0) == target
    for start, chain in ((0x638179b4,DIRECT_CHAIN),(0x6382fdf6,Q11_CHAIN),(0x6382fe34,Q11_CHAIN)):
        site = next(md.disasm(stock(start,4),start))
        assert (site.mnemonic,site.op_str) == ("bl",f"#{chain[0]:#x}")
        for address, target in zip(chain,chain[1:]):
            tail = next(md.disasm(stock(address,4),address))
            assert (tail.mnemonic,tail.op_str) == ("b.w",f"#{target:#x}")
    q11_table = (0x6382fdf4 + word(0x6382fe4c)) & MASK
    assert q11_table == (0x6382fe32 + word(0x6382fe58)) & MASK == 0x64413ace
    assert stock(q11_table,2*1024) == bytes(2*1024)
    for address,mnemonic,operands in ((0x63838066,"movs","r1, #0"),
                                       (0x63d0e38e,"b.w","#0x63d0e35a"),
                                       (0x63d0e364,"cmp","r4, #3")):
        ins = next(md.disasm(stock(address,4),address))
        assert (ins.mnemonic,ins.op_str) == (mnemonic,operands)
    assert (0x6383117a + word(0x6383124c)) & 0xffffffff == RECORDS
    assert (0x63830f38 + word(0x63830f70) + word(0x63830f74)) & 0xffffffff == GOT
    assert word(GOT) == GLOBAL and word(GLOBAL) == 0

    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    cpu.mem_map(BASE, (len(image) + 0xfff) & ~0xfff, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_write(BASE, image)
    cpu.mem_protect(OBJECT & ~0xfff, 0x4000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    cpu.mem_map(ARGUMENTS, 0x1000, uc.UC_PROT_READ)
    cpu.mem_map(STATE, 0x1000, uc.UC_PROT_READ)
    cpu.mem_map(STACK, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    reads, writes, trace, handoffs, normalized_args = [], [], [], [], []
    direct_entries = []
    allowed_reads, allowed_writes = [], []

    def within(ranges, address, size):
        return any(lo <= address < address + size <= hi for lo, hi in ranges)

    def code(vm, pc, size, _data):
        if pc == DIRECT and trace and trace[-1] == DIRECT_CHAIN[-2]:
            direct_entries.append(tuple(vm.reg_read(reg) for reg in (*R[:2],arm.UC_ARM_REG_SP,arm.UC_ARM_REG_LR)))
        if pc in (0x63d0e2cc,0x63d0e2fe):
            handoffs.append(struct.unpack("<II", vm.mem_read(vm.reg_read(arm.UC_ARM_REG_SP),8)))
        if pc == 0x635d9b28 and (vm.reg_read(arm.UC_ARM_REG_LR) & ~1) == 0x63d0e31e:
            normalized_args.append(tuple(vm.reg_read(reg) for reg in R[:2]))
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
        writes.append((address, size, value & ((1 << (8*size))-1)))

    cpu.hook_add(uc.UC_HOOK_CODE, code)
    cpu.hook_add(uc.UC_HOOK_MEM_READ, read)
    cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write)

    def run(entry, arguments, stop=RETURN, staged=None):
        reads.clear()
        writes.clear()
        trace.clear()
        handoffs.clear()
        normalized_args.clear()
        direct_entries.clear()
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        initial = [arguments[i] if i < len(arguments) else 0x52420000+i for i in range(len(R))]
        for idx,value in (staged or {}).items():
            initial[idx] = value
        for reg,value in zip(R,initial):
            cpu.reg_write(reg,value)
        cpu.emu_start(entry | 1, stop, count=3000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == stop
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
        assert all(cpu.reg_read(R[i]) == initial[i] for i in range(4, 12)
                   if entry != PARENT_ENTRY or i != 8)
        return cpu.reg_read(R[0])

    seen, counters = set(), Counter()
    direct_seen, normalize_seen = set(), set()
    normalize_edges = Counter()
    profiles = {}

    def inspect():
        direct_seen.update(pc for pc in trace if DIRECT<=pc<DIRECT+42)
        normalize_seen.update(pc for pc in trace if NORMALIZE<=pc<NORMALIZE+94)
        normalize_edges.update((a,b) for a,b in zip(trace,trace[1:])
                               if a in (0x63d0e2e2,0x63d0e2ec,0x63d0e312,0x63d0e326))

    digest = sha256()
    direct_digest = sha256()
    parent_digest = sha256()
    parent_counts = Counter()

    def run_parent(lens,query,phase,coordinate,mode_out,expected_result):
        row_address = ARGUMENTS + 0xac
        phase_address = ARGUMENTS + 0x1d0
        cpu.mem_write(row_address+0x24,struct.pack("<H", query))
        cpu.mem_write(phase_address,struct.pack("<I", phase))
        allowed_reads.extend(((row_address+0x24,row_address+0x26),(phase_address,phase_address+4)))
        try:
            result = run(PARENT_ENTRY,(),PARENT_RETURN,{3:0xac,4:ARGUMENTS+0x100,6:ARGUMENTS,8:1})
        finally:
            del allowed_reads[-2:]
        assert result == expected_result and handoffs == [(coordinate,mode_out)]
        assert cpu.reg_read(R[8]) == query
        assert direct_entries == [(query,phase,SP,PARENT_RETURN|1)]
        assert [(a,n) for a,n in reads if ARGUMENTS<=a<ARGUMENTS+0x1000] == [
            (row_address+0x24,2),(phase_address,4)]
        assert tuple(pc for pc in trace if pc in DIRECT_CHAIN) == DIRECT_CHAIN
        parent_counts["inactive" if coordinate == MASK else "active"] += 1
        parent_counts["mode_1_override"] += mode_out == 1
        parent_digest.update(struct.pack("<6I",lens,query,phase,coordinate,mode_out,result))
    stack = [(SP - 768, SP)]
    object_address = (0x63830f2a + word(0x63830f2c)) & 0xffffffff
    assert object_address == 0x642f880c
    ids = [struct.unpack("<H", stock(RECORDS + 28 * i, 2))[0] for i in range(45)]
    assert len(set(ids)) == 45 and 0xffff not in ids and 3 not in ids
    for i, lens in enumerate((*ids, 0xffff)):
        allowed_reads[:] = [(RECORDS, RECORDS + 45 * 28),
                            (0x6383124c, 0x63831250), (0x63830f2c, 0x63830f30)]
        allowed_writes.clear()
        reads.clear()
        trace.clear()
        handoffs.clear()
        normalized_args.clear()
        direct_entries.clear()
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
                        allowed_reads[:] = stack + [(OBJECT, OBJECT+4), (OBJECT+12, OBJECT+16),
                            (OBJECT+24, OBJECT+32), (OBJECT+0x2768, OBJECT+0x2769), (0x63830f2c, 0x63830f30)]
                        allowed_writes[:] = stack
                        if not active:
                            assert run(DIRECT,(16384,0)) == MASK
                            assert handoffs == [(MASK,0)]
                            direct_digest.update(struct.pack("<6I",lens,mode,16384,MASK,0,MASK))
                            inspect()
                            assert run(WRAPPER,(16384,64)) == 0xffff
                            assert not handoffs and not normalized_args
                            assert [w for w in writes if w[:2] == (SP-18,2)] == [
                                (SP-18,2,0xffff),(SP-18,2,0xffff)], writes
                            inspect()
                            run_parent(lens,16384,64,MASK,0,MASK)
                            assert cpu.mem_read(OBJECT,len(expected)) == expected
                            counters["inactive_direct"] += 1
                            counters["inactive_q11"] += 1
                            continue
                        keys = struct.unpack(f"<{key_count}I", stock(curve_key_ptr+4, 4*key_count))
                        assert keys[0] == 0 and all(a < b for a,b in zip(keys,keys[1:]))
                        payload = struct.unpack(f"<{129*key_count}H", stock(sample_ptr,2*129*key_count))
                        samples = [payload[n:n+key_count] for n in range(0,len(payload),key_count)]
                        assert all(all(a<b for a,b in zip(row,row[1:])) for row in samples)
                        allowed_reads += [(config+4, config+8), (curve_key_ptr,curve_key_ptr+4+4*key_count),
                                          (sample_ptr,sample_ptr+2*129*key_count)]
                        profile = Counter()
                        for row_num in (0,1,63,127,128):
                            for fraction in (0,63,127):
                                phase = 128*row_num+fraction
                                lo_row, hi_row = samples[row_num], samples[min(row_num+1,128)]
                                axis = [(a*(128-fraction)+b*fraction)>>7 for a,b in zip(lo_row,hi_row)]
                                candidates = sorted({axis[0]-1,axis[0],axis[7],axis[-1]-1,axis[-1],
                                                      axis[-1]+1,axis[-1]+257})
                                assert 0 < candidates[0] < candidates[-1] <= 0x7fff
                                for query in candidates:
                                    coordinate, mode_out = prepare(keys,samples,query,phase)
                                    selected = 1 if mode_out == 1 else coordinate
                                    if phase == 0:
                                        result = run(DIRECT,(query,phase))
                                        assert handoffs == [(coordinate,mode_out)] and result == selected
                                        override = [w for w in writes if w == (SP-24,4,1)]
                                        assert len(override) == (mode_out == 1)
                                        inspect()
                                        profile["direct_returns"] += 1
                                        profile["direct_mode_1"] += mode_out == 1
                                        direct_digest.update(struct.pack("<6I",lens,mode,query,coordinate,mode_out,result))
                                    if fraction == 63 and row_num in (1,63,128):
                                        run_parent(lens,query,phase,coordinate,mode_out,selected)
                                    shifted = (selected << 11) & MASK
                                    denominator = keys[-1]-keys[0]
                                    quantized = (shifted // denominator) & 0xffff
                                    clipped = min(quantized,0x800)
                                    result = run(WRAPPER,(query,phase))
                                    assert handoffs == [(coordinate,mode_out)]
                                    assert normalized_args == [(shifted,denominator)]
                                    assert len([w for w in writes if w == (SP-48,4,1)]) == (mode_out == 1)
                                    assert result == clipped
                                    expected_writes = [(SP-18,2,0xffff),(SP-18,2,quantized)]
                                    if quantized > 0x800:
                                        expected_writes.append((SP-18,2,0x800))
                                    assert [w for w in writes if w[:2] == (SP-18,2)] == expected_writes, (lens,phase,query,writes)
                                    assert cpu.mem_read(OBJECT,len(expected)) == expected
                                    inspect()
                                    profile["q11_returns"] += 1
                                    profile["q11_clamped"] += quantized > 0x800
                                    profile["q11_exact_unity"] += quantized == 0x800
                                    profile["q11_mode_1"] += mode_out == 1
                                    digest.update(struct.pack("<8I",lens,phase,query,coordinate,mode_out,selected,quantized,result))
                        profiles[f"{lens:#06x}"] = profile
                        counters.update(profile)

    body = stock(BUILD, 86)
    assert seen == {i.address for i in md.disasm(body, BUILD)}, sorted(hex(pc) for pc in seen)
    assert len(profiles) == 10 and counters["inactive_direct"] == counters["inactive_q11"] == 80
    assert (counters["direct_returns"],counters["direct_mode_1"],counters["q11_returns"],
            counters["q11_mode_1"],counters["q11_exact_unity"],counters["q11_clamped"]) == (70,10,1050,150,276,174)
    direct_local = {i.address for i in md.disasm(stock(DIRECT,42),DIRECT)}
    normalize_local = {i.address for i in md.disasm(stock(NORMALIZE,94),NORMALIZE)}
    assert direct_seen == direct_local and len(direct_local) == 18
    assert normalize_seen == normalize_local and len(normalize_local) == 38
    assert set(normalize_edges) == {
        (0x63d0e2e2,0x63d0e2e4),(0x63d0e2e2,0x63d0e32e),
        (0x63d0e2ec,0x63d0e2ee),(0x63d0e2ec,0x63d0e32e),
        (0x63d0e312,0x63d0e314),(0x63d0e326,0x63d0e328),(0x63d0e326,0x63d0e334),
    }
    assert parent_counts == {"inactive":80,"active":210,"mode_1_override":30}
    print(json.dumps({"profiles":profiles,"counts":counters,
                      "direct_parent_counts":parent_counts,"direct_parent_cases_sha256":parent_digest.hexdigest(),
                      "q11_reset_query_table":hex(q11_table),"q11_checked_zero_halfwords":1024,
                      "caller_local_instructions": {hex(DIRECT):len(direct_seen),hex(NORMALIZE):len(normalize_seen)},
                      "normalizer_edges": {f"{a:#x}->{b:#x}":n for (a,b),n in sorted(normalize_edges.items())},
                      "caller_body_sha256": {hex(DIRECT):sha256(stock(DIRECT,42)).hexdigest(),
                                             hex(NORMALIZE):sha256(stock(NORMALIZE,94)).hexdigest()},
                      "image_sha256":STOCK,"index_sha256":DB_SHA,"q11_cases_sha256":digest.hexdigest(),
                      "direct_cases_sha256":direct_digest.hexdigest(),
                      "capstone":cs.__version__,"unicorn":uc.__version__},indent=2))


if __name__ == "__main__":
    verify(*sys.argv[1:])
```
