# E2240 — Movie autofocus direction-mode thresholds

Thirteen stock C++ class tables in `Camera::LC::MovieContrastAF` use ten different methods in their second slot. Each method returns whether an unsigned 16-bit contrast measurement is strictly greater than its unsigned 32-bit input limit. A two-lane method returns as soon as the first comparison succeeds. In contrast to the separate E2222 reduction, these methods never read the neighboring enable bytes.

The table gives byte offsets in comparison order. The middle column shows the methods with a mode-selected observation record. The right column shows methods with a fixed observation record. The names are literal suffixes from the stock direction-mode type information. The `fh`, `fa`, and `fl` fixed-record implementations each occupy the same slot in their `_s` and `_t` classes, accounting for the three reused entries.

| Direction suffix and offsets | Mode-selected, class suffix `_l` | Fixed, class suffix `_s` |
| --- | --- | --- |
| `fh`, +0x7a | `0x63ceaec2` | `0x63ceb036` |
| `fa`, +0x14a | `0x63ceaefe` | `0x63ceb072` |
| `fl`, +0x21a | `0x63ceaf3a` | `0x63ceb0ae` |
| `fhfa`, +0x14a then +0x7a | `0x63ceaed8` | `0x63ceb04c` |
| `fafl`, +0x21a then +0x14a | `0x63ceaf14` | `0x63ceb088` |

The fixed getter loads the original pointer at `0x645318d4` to record `0x641f6074`. The mode-selected getter reads the halfword at `0x640c4b70` through an original pointer. For values 1 and 2 it selects `0x641f6074` directly. Otherwise it loads the packaged pointer at `0x645318dc` to the second record at `0x641f65a4`. The packaged selector is zero. The replay retains the original pointer words, then supplies private selector and measurement values to distinguish the alternatives. In a two-lane method the original repeats the getter before reading the second lane. The verifier checks that read only occurs when the first lane is less than or equal to the limit.

Each stock extraction produces 5,390 native returns, 539 per distinct entry. The tests distinguish equality, unsigned high-bit halfwords, limits above 65,535, first- and second-lane wins and both record sources. At each original return the verifier checks the exact non-stack read order, result, stack pointer, callee-saved registers, and all stack bytes. The read-only stock and private observation pages cannot be written by the guest. For example, a threshold of 0xffff exceeds a limit of 0xfffe and never exceeds 0x10000. This difference is lost if the limit is incorrectly narrowed to 16 bits.

The corrected index assigns all ten exact original starts to S9R. The six single-lane entries span 22 bytes each and the four two-lane entries span 38 bytes each. Their table pointers establish the typed virtual slots. No indexed direct call to these ten entries is present. This evidence supports SPEC_READY for the local scalar methods. The live producer of the measurements, the choice of a class at runtime, and any physical lens response remain outside the replay.

## Reproduction

Use Python with assertions enabled, Capstone 5 and Unicorn 2.1.4. Both independently extracted ILCE-6400 v2.00 stock images are 16,674,456 bytes with load base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the two script fences together and provide the identity-matched first-party SQLite index containing 58,144 function starts. Run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" bc787a14 e565076d
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" bc787a14 e565076d
```

The matching full receipt SHA-256 is `7471c2f62fe5083da70e8c26542967a8651f67a28a2fb9bc90f8604c38cccbaf`.

### verify.py

```python
"""Replay the second virtual slot of the stock MovieContrastAF direction modes."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OFFSETS = (0x7a, 0x14a, 0x21a)
FIXED, SWITCHED, SELECT = 0x637da848, 0x637da828, 0x637d8f04
FIRST, SECOND = 0x641f6074, 0x641f65a4
SLOT_FIXED, SLOT_ALTERNATE = 0x645318d4, 0x645318dc
MODE_SLOT, MODE = 0x645ab5c0, 0x640c4b70
STACK, SP, END = 0x19500000, 0x19500900, 0x19600000
REGS = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
# Lane numbers index OFFSETS in observed comparison order.
METHODS = {
    0x63ceaec2: (SWITCHED, (0,)), 0x63ceaed8: (SWITCHED, (1, 0)),
    0x63ceaefe: (SWITCHED, (1,)), 0x63ceaf14: (SWITCHED, (2, 1)),
    0x63ceaf3a: (SWITCHED, (2,)), 0x63ceb036: (FIXED, (0,)),
    0x63ceb04c: (FIXED, (1, 0)), 0x63ceb072: (FIXED, (1,)),
    0x63ceb088: (FIXED, (2, 1)), 0x63ceb0ae: (FIXED, (2,)),
}


def stock(path):
    data = Path(path).read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == SHA
    return data


def method_size(lanes):
    return 22 if len(lanes) == 1 else 38


def selected_record(getter, mode):
    if getter == FIXED:
        return FIRST, [(0x637da850, 4), (SLOT_FIXED, 4)]
    common = [(0x637d8f20, 4), (0x637d8f24, 4), (MODE_SLOT, 4), (MODE, 2)]
    if mode in (1, 2):
        return FIRST, common + [(0x637da844, 4)]
    return SECOND, common + [(0x637da840, 4), (SLOT_ALTERNATE, 4)]


def verify(image):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    code = [(pc, pc + method_size(lanes)) for pc, (_, lanes) in METHODS.items()]
    code.extend(((FIXED, FIXED+8), (SWITCHED, SWITCHED+22), (SELECT, SELECT+26)))
    code_pages = {pc & ~4095 for pc, _ in code}
    data_pages = {pc & ~4095 for pc in (FIRST, SECOND, MODE, SLOT_FIXED, MODE_SLOT)}
    for page in code_pages | data_pages:
        permissions = uc.UC_PROT_READ | (uc.UC_PROT_EXEC if page in code_pages else 0)
        vm.mem_map(page, 4096, permissions)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    sentinels = bytes((i * 37 + 19) & 255 for i in range(4096))
    reads, writes, calls = [], [], []

    def instruction(cpu, pc, size, _):
        assert any(lo <= pc < pc+size <= hi for lo, hi in allowed), hex(pc)
        if pc in (FIXED, SWITCHED, SELECT):
            calls.append(pc)

    def memory(cpu, kind, addr, size, value, _):
        if kind == uc.UC_MEM_WRITE:
            assert size == 4 and SP-16 <= addr <= SP-4
            writes.append((addr, value & 0xffffffff))
        elif not STACK <= addr < STACK + 4096:
            assert kind == uc.UC_MEM_READ
            reads.append((addr, size))

    vm.hook_add(uc.UC_HOOK_CODE, instruction)
    vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    digest = sha256()
    rows = {}
    thresholds = (0, 1, 20, 0x7fff, 0x8000, 0xfffe, 0xffff,
                  0x10000, 0x7fffffff, 0x80000000, 0xffffffff)
    triples = ((0, 0, 0), (20, 20, 20), (0, 21, 19), (21, 19, 20),
               (19, 20, 21), (0x8000, 0x7fff, 0xffff), (0xfffe, 0xffff, 1))
    seeds = tuple(0x23457000 + i for i in range(13))
    for entry, (getter, lanes) in METHODS.items():
        allowed = [(entry, entry + method_size(lanes)), (getter, getter + (8 if getter == FIXED else 22))]
        if getter == SWITCHED:
            allowed.append((SELECT, SELECT+26))
        outcomes = Counter()
        for mode in (0, 1, 2, 3, 0x101, 0x8000, 0xffff):
            vm.mem_write(MODE, pack("<H", mode))
            record, getter_reads = selected_record(getter, mode)
            for first in triples:
                second = tuple(v ^ 0xffff for v in first)
                for base, values in ((FIRST, first), (SECOND, second)):
                    for offset, value in zip(OFFSETS, values):
                        vm.mem_write(base + offset, pack("<H", value))
                active = first if record == FIRST else second
                for limit in thresholds:
                    expected_reads, expected_calls = [], []
                    winner = 0
                    for index, lane in enumerate(lanes, start=1):
                        expected_calls.append(getter)
                        if getter == SWITCHED:
                            expected_calls.append(SELECT)
                        expected_reads.extend(getter_reads)
                        expected_reads.append((record + OFFSETS[lane], 2))
                        if active[lane] > limit:
                            winner = index
                            break
                    vm.mem_write(STACK, sentinels)
                    for reg, val in zip(REGS, (seeds[0] ^ mode, limit, *seeds[2:])):
                        vm.reg_write(reg, val)
                    vm.reg_write(arm.UC_ARM_REG_SP, SP)
                    vm.reg_write(arm.UC_ARM_REG_LR, END | 1)
                    reads.clear()
                    writes.clear()
                    calls.clear()
                    vm.emu_start(entry | 1, END, count=100)
                    assert vm.reg_read(arm.UC_ARM_REG_PC) == END
                    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
                    assert tuple(vm.reg_read(reg) for reg in REGS[4:12]) == seeds[4:12]
                    assert vm.reg_read(REGS[0]) == int(winner != 0)
                    assert reads == expected_reads and calls == expected_calls, (entry, mode, reads)
                    assert writes[:2] == [(SP-8, seeds[4]), (SP-4, END | 1)]
                    remaining = writes[2:]
                    if getter == SWITCHED:
                        tested = winner or len(lanes)
                        assert len(remaining) == 2 * tested
                        for j in range(tested):
                            reg_save, link_save = remaining[2*j:2*j+2]
                            assert reg_save[0] == SP-16
                            assert link_save == (SP-12, (entry+(8 if j==0 else 20)) | 1)
                    else:
                        assert not remaining
                    shadow = bytearray(sentinels)
                    for address, value in writes:
                        pack_into("<I", shadow, address-STACK, value)
                    assert vm.mem_read(STACK, 4096) == shadow
                    outcomes[(hex(record),winner)] += 1
                    digest.update(repr((entry, mode, first, limit, reads, winner)).encode())
        assert {w for _, w in outcomes} == set(range(len(lanes) + 1))
        rows[hex(entry)] = {f"{r}/win{w}": n for (r,w),n in sorted(outcomes.items())}
    return {"image_sha256": SHA, "native_returns": sum(sum(row.values()) for row in rows.values()),
            "outcomes": rows, "transcript_sha256": digest.hexdigest()}


if __name__ == "__main__":
    assert __debug__
    print(json.dumps(verify(stock(sys.argv[1])), sort_keys=True))
```

### membership.py

```python
"""Authenticate the MovieContrastAF method table slots and canonical S9R membership."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import (BASE, FIRST, SECOND, FIXED, SWITCHED, SELECT, METHODS, OFFSETS,
                    SLOT_FIXED, SLOT_ALTERNATE, MODE, MODE_SLOT, SHA, method_size, stock)

# Address of first virtual slot, literal class suffix, second-slot implementation.
TABLES = (
    (0x644fb7d0, "CDirMode_wob_fa_l", 0x63ceaefe),
    (0x644fb7f0, "CDirMode_wob_fl_s", 0x63ceb0ae),
    (0x644fb810, "CDirMode_wob_fh_s", 0x63ceb036),
    (0x644fb830, "CDirMode_wob_fa_t", 0x63ceb072),
    (0x644fb870, "CDirMode_wob_fl_l", 0x63ceaf3a),
    (0x644fb890, "CDirMode_wob_fafl_s", 0x63ceb088),
    (0x644fb8b0, "CDirMode_wob_fh_l", 0x63ceaec2),
    (0x644fb8d0, "CDirMode_wob_fl_t", 0x63ceb0ae),
    (0x644fb8f0, "CDirMode_wob_fhfa_l", 0x63ceaed8),
    (0x644fb930, "CDirMode_wob_fa_s", 0x63ceb072),
    (0x644fb950, "CDirMode_wob_fh_t", 0x63ceb036),
    (0x644fb970, "CDirMode_wob_fafl_l", 0x63ceaf14),
    (0x644fb990, "CDirmode_wob_fhfa_s", 0x63ceb04c),
)


def check(path, index, *refs):
    image = stock(path)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def word(addr):
        return unpack_from("<I", image, addr-BASE)[0]

    def instruction(pc):
        op, = decoder.disasm(image[pc-BASE:pc-BASE+4], pc, count=1)
        return op.mnemonic, op.op_str

    assert {entry for _, _, entry in TABLES} == METHODS.keys()
    for table, name, entry in TABLES:
        assert word(table-8) == 0 and word(table+4) == entry | 1
        typeinfo = word(table-4)
        address = word(typeinfo+4)
        expected = f"N6Camera2LC15MovieContrastAF{len(name)}{name}E".encode() + b"\0"
        assert image[address-BASE:address-BASE+len(expected)] == expected

    assert (word(0x637da840) + 0x637da836) & 0xffffffff == SLOT_ALTERNATE
    assert (word(0x637da844) + 0x637da83e) & 0xffffffff == FIRST
    assert (word(0x637da850) + 0x637da84e) & 0xffffffff == SLOT_FIXED
    assert (word(0x637d8f20) + 0x637d8f0c + word(0x637d8f24)) & 0xffffffff == MODE_SLOT
    assert (word(SLOT_FIXED), word(SLOT_ALTERNATE), word(MODE_SLOT) + 0x150) == (FIRST, SECOND, MODE)
    assert instruction(SWITCHED+2) == ("bl", f"#{SELECT:#x}")
    assert instruction(SELECT+8) == ("ldrh.w", "r0, [r3, #0x150]")
    assert unpack_from("<H", image, MODE-BASE)[0] == 0
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        for entry, (getter, lanes) in METHODS.items():
            assert owners.get(entry, "9R") == "9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (entry,)).fetchall() == [
                (method_size(lanes), "code", "prologue")]
            assert not db.execute("SELECT 1 FROM call_edge WHERE callee_va=?", (entry,)).fetchall()
            for n, lane in enumerate(lanes):
                site = entry + (4 if n == 0 else 16)
                assert instruction(site) == ("bl", f"#{getter:#x}")
                dst = "r3" if len(lanes) == 2 and n == 0 else "r0"
                assert instruction(site+4) == ("ldrh.w", f"{dst}, [r0, #{OFFSETS[lane]:#x}]")
                assert instruction(site+8) == ("cmp", dst+", r4")
            if len(lanes) == 2:
                assert instruction(entry+14) == ("bhi", f"#{entry+34:#x}")
    for ref in refs or ("bc787a14", "e565076d"):
        for name in ("leaf-functions", "setting-functions"):
            lines = subprocess.check_output(
                ["git", "show", f"{ref}:docs/avcam-map/{name}.jsonl"], text=True).splitlines()
            assert not METHODS.keys() & {int(json.loads(line)["va"], 0) for line in lines}
        pattern = "|".join(f"{v:x}" for v in METHODS)
        hits = subprocess.run(["git", "grep", "-iEl", pattern, ref, "--", "docs/evidence",
                               "docs/avcam-map/shards", "docs/map/sources"], capture_output=True)
        assert hits.returncode == 1 and not hits.stdout and not hits.stderr
    print(json.dumps({"image": SHA, "typed_method_slots": len(TABLES), "distinct_s9r_rows": len(METHODS)}))


if __name__ == "__main__":
    assert __debug__
    check(*sys.argv[1:])
```
