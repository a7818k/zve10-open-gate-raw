# E2381 — Stock ExtInfo exposure-factor floor

The ILCE-6400 2.00 map-build ORIL contains the 156-byte S9R prologue row `0x63b9bd88`. Capstone separates its 45 Thumb instructions from an inline TBB table, two literal words, and the following code. The 45 instructions span `0x63b9bd88..0x63b9bdf7` excluding the TBB data at `0x63b9bdb0..0x63b9bdb7`. The remainder of the index row is outside its body.

E1898 identifies the ExtInfo owner at `0x63b9c040`. It loads a u16 input at `0x63b9c180` and calls this leaf at `0x63b9c184`. A second original site in `0x63dbb3ec` also loads a u16 input and supplies a private u32 output slot at `0x63dbb438..0x63dbb440`. That caller compares the slot to its old value after return. The leaf has no descendants.

## Local numeric contract

Use an aligned private source record, a disjoint aligned u32 output slot, any u32 sample in r1, and coefficient row 0 or 1. Both observed callers narrow their sample to u16 before the leaf. The leaf itself multiplies the full word. The row byte at source +0x204 indexes the two observed eight-halfword coefficient groups starting at `0x63e7458c`.

The parent’s separate table begins immediately after the two eight-halfword groups. The replay checks the table boundary and restricts all coefficient reads to these two groups.


1. The unsigned source word at +0x21c first chooses a fallback lane. Word values 1 and 2 read stock bytes 2 and 1 from `0x63f7b2ab`, respectively. Other word values choose lane 0.
2. The source byte at +0x248 overrides the lane for byte values 1 through 7. The inline TBB routes select lanes 1, 2, 4, 6, 3, 5, and 7, in that order. Byte values outside that range use the fallback lane.
3. The leaf computes `candidate = low32(coefficient[row][lane] × sample)`. Its single output store is the greater of the candidate and the previous u32 at the destination, compared unsigned. Equal and greater previous values take the same store path. The coefficient is a u16. With a u16 sample from either observed caller the product fits in u32. Full-width standalone values instead wrap modulo 2^32 before the unsigned comparison. The returned r0 is the original row byte and SP and r4–r11 are restored.

The 45-instruction static set has one infeasible instruction for the stock image, the conditional `movhi r3,#0` at `0x63b9bdd0`. The stock fallback is always 0, 1 or 2 before `cmp r3,#7`. The seven override branches join after the clamp. This fixes the clamp predicate to false on every input selecting the fallback. The proof depends on the original immutable ORIL bytes, checked by SHA-256 and exact fallback-byte assertions. No alternate table was supplied to manufacture the unattainable path.

## Replay

Both independently extracted stock images are 16,674,456 bytes, mapped at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the Python fence as `verify_e2381.py`. Run with assertions, Capstone 5.0.7, Unicorn 2.1.4, and the matching corrected 58,144-row SQLite index.

```sh
python -B "$PACKET/verify_e2381.py" "$INDEX" "$IMAGE_A" "$IMAGE_B"
```

Each image reproduces 94,074 complete native returns with no synthetic calls. The verifier checks all 256 selector bytes, both coefficient rows, both special fallback words and representative nonspecial words, u16 transitions, signed-bit transitions and full u32 extrema of r1, plus comparisons around the wrapped candidate. It records 44 executed instruction PCs, all seven TBB targets, and both outcomes of every feasible conditional. It checks both original BL encodings, all ordered nonstack reads and the unique destination write, source integrity and output canaries, restored SP and r4–r11, and the unmodified stock return. A strict hook accounts for fetched PCs and checks output store bytes independently. Each call is capped at 64 instructions.

The two image runs return identical verifier receipts. The rolling case/result digest is `e5312a88326543cdcad85f2d54ca8ce3a04257ab759a592489e6e66fcae73201`. The JSON receipt SHA-256 is `377eba702e6c9871b9498c73d60ca7b9e0a2bb31ea42da50bec5322e94f640dc`.

## Grade accounting

Use upstream main `4c855a4330ab3b86da7a35988d92831e57c91373`. The sole grade row for `0x63b9bd88` is currently DECOMPILED in `docs/avcam-map/linked-decompiled-functions-3.jsonl` (line 1333), where the previous replay visited 34 PCs. The address has no manual grade claim in `docs/evidence`, `docs/map/sources`, or shard notes. The upstream PR #840 and #843 patches contain no reference to the row. This instrument validates all feasible local behavior over the stated two-group contract.

One S9R function advances from DECOMPILED to SPEC_READY for the local numerical contract on the two verified rows. The two callers retain their previous grades. Live-camera effects and the upstream range of the row selector remain unverified.

## Executable verifier

```python
"""Verify the stock ExtInfo exposure-factor floor update."""
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

BASE, SIZE = 0x635C6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, END = 0x63B9BD88, 0x63B9BDF8
FALLBACK, FACTORS = 0x63F7B2AB, 0x63E7458C
INPUT, OUTPUT, STACK = 0x20001000, 0x20002100, 0x20003700
STOP = 0x30000000
REGS = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(12))
CANARY = tuple(0x23570000 + i for i in range(8))
TBB = (1, 2, 4, 6, 3, 5, 7)
SAMPLES = (0, 1, 32768, 65535, 65536, 65537, 0x7fffffff, 0x80000000,
           0x80000001, 0xfffffffe, 0xffffffff)
MASK = 0xFFFFFFFF


def read_image(path):
    b = Path(path).read_bytes()
    assert len(b) == SIZE and hashlib.sha256(b).hexdigest() == SHA
    return b


def replay(b, callers):
    d = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    prefix = d.disasm(b[ENTRY-BASE:0x63B9BDB0-BASE], ENTRY)
    tail = d.disasm(b[0x63B9BDB8-BASE:END-BASE], 0x63B9BDB8)
    instructions = {i.address: i for i in (*prefix, *tail)}
    assert sum(i.size for i in instructions.values()) == END - ENTRY - 8
    assert tuple(b[FALLBACK-BASE:FALLBACK-BASE+2]) == (2, 1)
    assert struct.unpack_from("<I", b, 0x63B9BDF8 - BASE)[0] + 0x63B9BD9A == FALLBACK
    assert struct.unpack_from("<I", b, 0x63B9BDFC - BASE)[0] + 0x63B9BDE0 == FACTORS
    factors = struct.unpack_from("<16H", b, FACTORS - BASE)
    assert factors == (0, 120, 240, 300, 480, 600, 960, 1200,
                       0, 100, 200, 250, 400, 500, 800, 1000)
    parent_sequence = [(i.mnemonic, i.op_str) for i in d.disasm(
        b[0x63B9C0A4-BASE:0x63B9C0A8-BASE], 0x63B9C0A4)]
    assert parent_sequence == [("ldr", "r3, [pc, #0x150]"), ("add", "r3, pc")]
    parent_table = struct.unpack_from("<I", b, 0x63B9C1F8-BASE)[0] + 0x63B9C0AA
    assert parent_table == FACTORS + 32
    for site, _ in callers:
        assert [(i.mnemonic, i.op_str) for i in d.disasm(b[site-BASE:site-BASE+4], site)] == [
            ("bl", "#0x63b9bd88")]

    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (SIZE + 4095) & ~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, b)
    vm.mem_map(INPUT, 0x3000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(STOP, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
    pcs = []
    read = []
    write = []

    def code(_, pc, size, __):
        assert pc in instructions, hex(pc)
        pcs.append(pc)

    def reads(_, access, address, size, value, __):
        if STACK - 16 <= address and address + size <= STACK:
            return
        read.append((address, size))

    def writes(_, access, address, size, value, __):
        if STACK - 16 <= address and address + size <= STACK:
            return
        assert (address, size) == (OUTPUT, 4), (hex(address), size)
        write.append(value)

    for kind, callback in ((u.UC_HOOK_CODE, code), (u.UC_HOOK_MEM_READ, reads),
                           (u.UC_HOOK_MEM_WRITE, writes)):
        vm.hook_add(kind, callback)
    pristine = vm.context_save()
    coverage = set()
    edges = set()
    receipts = hashlib.sha256()
    count = 0
    for row, fallback, selector, sample in product(range(2), (0, 1, 2, 3, MASK),
                                                     range(256), SAMPLES):
        lane = TBB[selector-1] if 1 <= selector <= 7 else {1: 2, 2: 1}.get(fallback, 0)
        coefficient_address = FACTORS + 2 * (8*row + lane)
        candidate = (factors[8*row + lane] * sample) & MASK
        for previous in sorted({max(0, candidate - 1), candidate, min(MASK, candidate + 1), MASK}):
            vm.context_restore(pristine)
            record = bytearray(b"\xc3" * 0x24c)
            record[0x204] = row
            struct.pack_into("<I", record, 0x21c, fallback)
            record[0x248] = selector
            vm.mem_write(INPUT, bytes(record))
            destination = struct.pack("<III", 0x98076543, previous, 0xabcdef12)
            vm.mem_write(OUTPUT - 4, destination)
            for reg, value in zip(REGS[4:], CANARY):
                vm.reg_write(reg, value)
            for reg, value in ((REGS[0], INPUT), (REGS[1], sample), (REGS[2], OUTPUT),
                               (a.UC_ARM_REG_SP, STACK), (a.UC_ARM_REG_LR, STOP | 1)):
                vm.reg_write(reg, value)
            pcs.clear()
            read.clear()
            write.clear()
            vm.emu_start(ENTRY | 1, STOP, count=64)
            assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
            assert vm.reg_read(a.UC_ARM_REG_SP) == STACK
            assert vm.reg_read(REGS[0]) == row
            assert tuple(vm.reg_read(r) for r in REGS[4:]) == CANARY
            assert bytes(vm.mem_read(INPUT, len(record))) == record
            expected = max(candidate, previous)
            assert bytes(vm.mem_read(OUTPUT - 4, 12)) == struct.pack(
                "<III", 0x98076543, expected, 0xabcdef12)
            assert write == [expected], write
            expected_reads = [(INPUT + 0x21c, 4)]
            if fallback in (1, 2):
                expected_reads += [(0x63B9BDF8, 4), (FALLBACK + fallback - 1, 1)]
            expected_reads += [(INPUT + 0x248, 1)]
            if 1 <= selector <= 7:
                expected_reads += [(0x63B9BDB0 + selector - 1, 1)]
            expected_reads += [(INPUT + 0x204, 1), (0x63B9BDFC, 4), (coefficient_address, 2), (OUTPUT, 4)]
            assert read == expected_reads, (read, expected_reads)
            coverage.update(pcs)
            edges.update(zip(pcs, pcs[1:]))
            receipts.update(struct.pack("<IIIIII", row, fallback, selector, sample, previous, expected))
            count += 1

    assert set(instructions) - coverage == {0x63B9BDD0}, sorted(set(instructions) - coverage)
    expected_branches = {
        0x63B9BD92: {0x63B9BD94, 0x63B9BDA0},
        0x63B9BDAA: {0x63B9BDAC, 0x63B9BDCC},
        0x63B9BDAC: {0x63B9BDB8, 0x63B9BDBC, 0x63B9BDC0, 0x63B9BDC4,
                     0x63B9BDC8, 0x63B9BDF0, 0x63B9BDF4},
        0x63B9BDE8: {0x63B9BDEA, 0x63B9BDEC},
    }
    assert all({to for source, to in edges if source == start} == targets
               for start, targets in expected_branches.items())
    return dict(cases=count, observed_pcs=len(coverage), static_pcs=len(instructions),
                capstone_version=capstone.__version__, unicorn_version=u.__version__,
                verified_coefficient_rows=[0, 1], adjacent_parent_table=hex(parent_table),
                sample_values=[hex(sample) for sample in SAMPLES],
                unreachable_pcs=["0x63b9bdd0"], stub_hits=[], replay_sha256=receipts.hexdigest(),
                image_sha256=SHA, decoded_body_sha256=hashlib.sha256(b[ENTRY-BASE:END-BASE]).hexdigest())


def main():
    assert len(sys.argv) == 4 and Path(sys.argv[2]).resolve() != Path(sys.argv[3]).resolve()
    with sqlite3.connect(Path(sys.argv[1]).resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("select count(*) from function").fetchone() == (58144,)
        assert db.execute("select value from meta where key='image_sha256'").fetchone() == (SHA,)
        assert db.execute("select va,size,origins from function where va=?", (ENTRY,)).fetchone() == (
            ENTRY, 156, "prologue")
        callers = db.execute(
            "select site_va,caller_va from call_edge where callee_va=? order by site_va", (ENTRY,)
        ).fetchall()
        assert callers == [(0x63B9C184, 0x63B9C040), (0x63DBB440, 0x63DBB3EC)]
    first, second = [replay(read_image(p), callers) for p in sys.argv[2:]]
    assert first == second
    print(json.dumps(first, indent=2))


if __name__ == "__main__":
    main()
```
