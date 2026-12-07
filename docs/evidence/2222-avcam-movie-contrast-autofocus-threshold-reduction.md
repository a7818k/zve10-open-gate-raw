# E2222 — Movie contrast autofocus threshold reduction

The original 94-byte S9R function `0x63cebd7c` reduces three enabled contrast thresholds to a single boolean. E2210 and E2213 exercised it as a dependency of the named `Camera::LC::MovieContrastAF::CComparatorS` method at `0x637d8f28`. It had no separate function grade. Its two original callers supply 20. The named comparator branches on the result at `0x637d8f84`. The other original caller stores the byte at `0x637d3c8e` in the first field of its output.

The unchanged original getter at `0x637da7fc` resolves the private record base `0x641f6074` from an original PC-relative word. The reducer visits halfword offsets `+0x7a`, `+0x14a`, and `+0x21a` in that order. For each lane it reads the byte four bytes past the halfword. If this byte is zero, it skips the halfword read. Otherwise it returns one immediately when the unsigned halfword exceeds the unsigned 32-bit r0 input. If no enabled lane exceeds the input, it returns zero. A limit of 20 with thresholds 20, 21, 19 and enables 1, 128, 255 returns one after the second lane. This proof supplies private record bytes and leaves the live producer of those bytes and the optical effect outside its scope.

In 5,376 complete native returns on each extraction, the independent model predicts the result and exact read sequence, including the getter's literal read for each field access. The fixtures check unsigned high bits in enables, thresholds and limits, strict equality, lane precedence and cases that distinguish a full-width limit from a narrowed or signed one. Outcomes are 1,488 first-lane wins, 456 second, 300 third and 3,132 with no win. The verifier checks the restored SP and callee-saved registers, the saved-register writes and stack canaries, and unchanged input page. This qualifies the original reducer for UNMAPPED → SPEC_READY on both baselines. Function credit is limited to that exact indexed start.

## Reproduction

Use Python with assertions enabled, Capstone and Unicorn from the repository root. Supply two independently extracted ILCE-6400 2.00 ORIL images, each 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `AVCAM_INDEX` to the corrected 58,144-row SQLite index and save the scripts together under `PACKET`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Membership defaults to merged `ed4af0c6`. Both images also pass with explicit baselines `ed4af0c6 c3649228` after the index path. The matching receipt SHA-256 is `78a2fdc9871dd4a5cf48ca5b3540a1bf027afbb9ad52c90993fa079827d7aa86`.

### verify.py

```python
"""Replay the stock MovieContrastAF three-lane threshold reduction."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY, GETTER, DATA = 0x635c6000, 0x63cebd7c, 0x637da7fc, 0x641f6074
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, SP, RET = 0x19200000, 0x19200800, 0x19300000
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
LANES = (0x7a, 0x14a, 0x21a)
CODE = ((ENTRY, ENTRY+94), (GETTER, GETTER+6))


def stock(path):
    image = Path(path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    return image


def verify(image):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for lo, hi in CODE:
        vm.mem_map(lo&~4095, 4096, u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(lo, image[lo-BASE:hi-BASE])
    vm.mem_write(GETTER+8, image[GETTER+8-BASE:GETTER+12-BASE])
    dp = DATA&~4095
    vm.mem_map(dp, 4096, u.UC_PROT_READ)
    vm.mem_map(STACK, 4096, u.UC_PROT_READ|u.UC_PROT_WRITE)
    reads, writes = [], []

    def code(cpu, pc, size, _):
        assert any(lo <= pc < pc+size <= hi for lo, hi in CODE), hex(pc)

    def memory(cpu, kind, addr, size, value, _):
        if kind == u.UC_MEM_WRITE:
            assert size == 4 and addr in (SP-8, SP-4)
            writes.append((addr, value&0xffffffff))
        else:
            assert kind == u.UC_MEM_READ
            if addr not in (SP-8, SP-4):
                reads.append((addr, size))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE, memory)
    seed = tuple(0x15aabb00+i for i in range(13))
    sentinels = bytes((i*13+29)%256 for i in range(4096))
    counts = Counter()
    digest = sha256()
    for limit, values, enables in product(
            (0, 1, 19, 20, 21, 0x7fff, 0x8000, 0xfffe, 0xffff, 0x10000, 0x80000000, 0xffffffff),
            ((0, 1, 20), (20, 20, 20), (20, 21, 19), (21, 19, 20),
             (0x8000, 0x7fff, 0xffff), (0xffff, 0x8000, 0x7fff),
             (0xfffe, 0xffff, 0xfffe)),
            product((0, 1, 128, 255), repeat=3)):
        data_page = bytearray(sentinels)
        possible_reads = []
        selected = 3
        for i, (off, value, enable) in enumerate(zip(LANES, values, enables, strict=True)):
            pack_into("<H", data_page, DATA-dp+off, value)
            data_page[DATA-dp+off+4] = enable
            if selected != 3:
                continue
            possible_reads.extend(((GETTER+8, 4), (DATA+off+4, 1)))
            if enable:
                possible_reads.extend(((GETTER+8, 4), (DATA+off, 2)))
                if value > limit:
                    selected = i
        vm.mem_write(dp, bytes(data_page))
        vm.mem_write(STACK, sentinels)
        for reg, val in zip(R, (limit, *seed[1:]), strict=True):
            vm.reg_write(reg, val)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RET|1)
        reads.clear()
        writes.clear()
        vm.emu_start(ENTRY|1, RET, count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == RET
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(r) for r in R[4:12]) == seed[4:12]
        rval = vm.reg_read(R[0])
        assert rval == int(selected < 3)
        assert reads == possible_reads, (reads, possible_reads)
        assert writes == [(SP-8, seed[4]), (SP-4, RET|1)]
        expected_stack = bytearray(sentinels)
        pack_into("<II", expected_stack, SP-STACK-8, seed[4], RET|1)
        assert vm.mem_read(STACK, 4096) == expected_stack
        assert vm.mem_read(dp, 4096) == data_page
        counts[("first", "second", "third", "none")[selected]] += 1
        digest.update(repr((limit, values, enables, selected, rval, reads)).encode())
    print(json.dumps(dict(image=SHA, returns=sum(counts.values()), outcomes=counts,
                          trace_sha256=digest.hexdigest()), sort_keys=True))


if __name__ == "__main__":
    assert __debug__
    verify(stock(sys.argv[1]))
```

### membership.py

```python
"""Authenticate the two contrast callers and unique ungraded S9R start."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, DATA, ENTRY, GETTER, SHA, stock

CALLS = ((0x637d3c8a, 0x637d34fc), (0x637d8f80, 0x637d8f28))


def check(path, index, *refs):
    image = stock(path)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(pc):
        insn, = decoder.disasm(image[pc-BASE:pc-BASE+4], pc, count=1)
        return insn.mnemonic, insn.op_str

    def word(pc):
        return unpack_from("<I", image, pc-BASE)[0]

    assert GETTER+6+word(GETTER+8) == DATA
    assert [op(GETTER+n) for n in (0,2,4)] == [
        ("ldr","r0, [pc, #4]"), ("add","r0, pc"), ("bx","lr")]
    assert all(op(site) == ("bl", f"#{ENTRY:#x}") for site, _ in CALLS)
    assert op(0x637d3c86) == op(0x637d8f7e) == ("movs", "r0, #0x14")
    assert op(0x637d3c8e) == ("strb", "r0, [r4]")
    assert op(0x637d8f84) == ("cbnz", "r0, #0x637d8fb6")
    assert op(ENTRY+4) == ("bl", f"#{GETTER:#x}")
    table, ti, name = 0x644fbb40, 0x645318ac, 0x63efb21f
    assert (word(table-8),word(table-4),word(table),word(ti+4)) == (0,ti,0x637d8f29,name)
    expected = b"N6Camera2LC15MovieContrastAF12CComparatorSE\0"
    assert image[name-BASE:name-BASE+len(expected)] == expected
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R") == "9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall() == [
            (94,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall() == [(site, owner, "bl") for site, owner in CALLS]
    refs = refs or ("ed4af0c6",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw = subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0) != ENTRY for row in map(json.loads,raw.splitlines()))
        hits = subprocess.check_output(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence",
                                        "docs/avcam-map/shards","docs/map/sources"],text=True)
        expected_paths = [f"{ref}:docs/evidence/2210-avcam-contrast-autofocus-level-comparators.md"]
        hit2213 = f"{ref}:docs/evidence/2213-avcam-complete-local-movie-contrast-af-comparator.md"
        if hit2213 in hits.splitlines():
            expected_paths.append(hit2213)
        assert hits.splitlines() == expected_paths, hits
        for path in expected_paths:
            previous = subprocess.check_output(["git","show",path],text=True)
            assert f"0x637d8f28,{ENTRY:#x},0x637da7fc" in previous
    print(json.dumps(dict(image=SHA, shard="S9R", entry=hex(ENTRY), index_size=94,
                          incoming_bl=2, refs=refs), sort_keys=True))


if __name__ == "__main__":
    assert __debug__
    check(*sys.argv[1:])
```
