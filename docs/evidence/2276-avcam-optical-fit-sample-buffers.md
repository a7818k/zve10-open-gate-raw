# E2276 — Optical sample-buffer initialization and paired appends

E2239 bounds the original optical-fit caller. Within that caller, the native BL at `0x637e0ac6` passes the optical context to `0x63cecbae`. Later, the BL at `0x637e0b04` passes the same context, a selected coordinate and a signed word sample to `0x63cecfe4`. The replay independently enters those two exact stages on a private context and retains the initializer's output for every append. Both original functions return, including all intervening native callees.

The initializer uses headers at context +0x2d0 and +0x2fc. In each, offsets +0, +4, +8, +0xc, +0x10, +0x14, +0x18 and +0x1c receive respectively `0x7fffffc3, 60, 60, 0, 0, 0xffffffff, 0xffffffff, 0x63ce3c29`. The two original constructor branches at `0x63cecb68` and `0x63cecb8a` retain the backing base at header +0x20 and +0x24. They store the last slot pointer at +0x28. The first lane starts at the context base and its last slot is 236 bytes later. The second starts at context +0xf0 and its last slot is 472 bytes later. The initializer clears context +0x328 and returns the second header pointer.

The original selector-zero paths read the Thumb accessor `0x63ce3c29` from the packaged pointer slot at `0x645a7868`. Membership resolves the PC-relative base and offset independently. Native append execution takes the corresponding two calls per lane with original arguments `(0,60)` and `(i,60)`. On append i, the first child writes the coordinate word at context +4i. The second writes binary64 1.0/s at context +0xf0+8i, using the original signed conversion and divide. For each header, +0x14 and +0x18 become i, +0x24 retains the backing base, and +0x28 becomes the current slot pointer. Both native children and the paired append return i. The verifier checks the literal read allowlist, native call and return sites, final values at every written byte, untouched context bytes and stack guards.

Each extraction reproduces 24 paired initializations and 108 complete paired appends, spanning independently seeded lists of one through eight samples. Fixtures include signed coordinate extremes and nonzero signed samples with both exact and rounded reciprocals. The append evidence covers these fresh stock buffers and short sequences. Different selectors, later fitted vertices, large or wrapped lists, and stock production of the samples are outside the measured contract.

The fixed index assigns all six exact starts to S9R. The paired initializer `0x63cecbae` (42 indexed bytes) is SPEC_READY for its fixed stock initialization. The two constructor children `0x63cecb68` (34) and `0x63cecb8a` (36) are DECOMPILED for the selector-zero optical calls. The paired append `0x63cecfe4` (160 indexed bytes, 58-byte native body ending before `0x63ced01e`) and children `0x63ce69ea` (34) and `0x63cecfbe` (38) are DECOMPILED for the short-sequence optical path. Previously graded routines keep their grades. Both frozen baselines and peer heads `c095888f`, `9b93b07e` and `c4b60cff` showed no prior exact-address mentions or named ledger credits for the six claimed entries.

## Reproduction

Run with Python assertions, Capstone, Unicorn and the corrected 58,144-row index. Save both scripts under PACKET. The two original ILCE-6400 v2.00 ORIL extractions are 16,674,456 bytes with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` at base `0x635c6000`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is `794e95552d3d793a6d8af11b0040814119ba637569d1af8472c3d4c9e75611c8`.

### verify.py

```python
"""Run original optical sample initialization and bounded paired appends."""
from hashlib import sha256
import json
from pathlib import Path
from struct import calcsize, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INIT, APPEND, ACCESSOR = 0x63cecbae, 0x63cecfe4, 0x63ce3c29
CONTEXT, STACK, END = 0x22800000, 0x22801000, 0x22802000
SP = STACK + 0x800
A, B = 0x2d0, 0x2fc
CODE = ((0x63cecb68, 0x63cecbd0), (0x63ce3f64, 0x63ce3f7e),
        (0x637a7454, 0x637a7488), (0x63ce3c28, 0x63ce3c3a),
        (0x63ce6944, 0x63ce6950), (0x63ce6996, 0x63ce6a0c),
        (0x63cecf5e, 0x63ced01e), (0x63ce2742, 0x63ce2750),
        (0x63ce402c, 0x63ce405e), (0x63ce4098, 0x63ce40a6),
        (0x63ce05aa, 0x63ce05b4), (0x63ce05c4, 0x63ce05ca))
CALLS = {0x63cecb68, 0x63cecb8a, 0x63ce69ea, 0x63cecfbe, 0x63ce6996, 0x63cecf6a,
         ACCESSOR & ~1}
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data) == 16674456 and sha256(data).hexdigest() == SHA
    return data


def verify(image):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {pc & ~4095 for lo, hi in CODE for pc in range(lo, hi, 2)}
    for page in sorted(pages | {0x645a7000}):
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in pages else 0))
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (CONTEXT, STACK):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
    calls = []
    writes = []
    accesses = []
    child_results = []
    digest = sha256()

    def execute(cpu, pc, size, _):
        assert any(lo <= pc < pc+size <= hi for lo, hi in CODE), hex(pc)
        if pc in (0x63cecbbc, 0x63cecbc8, 0x63cecffc, 0x63ced01a):
            child_results.append((pc, cpu.reg_read(REGS[0])))
        if pc in CALLS:
            calls.append(pc)
        if pc == ACCESSOR & ~1:
            accesses.append(tuple(cpu.reg_read(r) for r in REGS[:2]))

    def write(cpu, access, addr, size, value, _):
        if SP-128 <= addr < addr+size <= SP:
            return
        assert CONTEXT <= addr < addr+size <= CONTEXT+4096, hex(addr)
        writes.append((addr-CONTEXT, size, value & ((1 << (8*size))-1)))

    def read(cpu, access, addr, size, value, _):
        assert (0 <= addr-CONTEXT < addr+size-CONTEXT <= 0x329
                or SP-128 <= addr < addr+size <= SP
                or (addr, size) in {(0x637a7488, 4), (0x637a7490, 4), (0x645a7868, 4)}), hex(addr)

    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.hook_add(u.UC_HOOK_CODE, execute)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)

    def run(entry, args, expect, trace, access, changed, result, returns):
        writes.clear()
        calls.clear()
        accesses.clear()
        child_results.clear()
        regs = list(args) + [0x22440000+i for i in range(len(args), 13)]
        for reg, value in zip(REGS, regs):
            vm.reg_write(reg, value & 0xffffffff)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END | 1)
        vm.emu_start(entry | 1, END, count=450)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(r) for r in REGS[4:12]] == regs[4:12]
        assert vm.reg_read(REGS[0]) == result
        assert calls == trace and accesses == access, (calls, accesses)
        assert child_results == returns, child_results
        observed = {}
        for off, size, value in writes:
            data = value.to_bytes(size, "little")
            observed.update({off+i: byte for i, byte in enumerate(data)})
        assert observed.keys() == changed, (writes, sorted(changed))
        assert all(expect[off] == byte for off, byte in observed.items())
        assert vm.mem_read(CONTEXT, 4096) == expect
        assert vm.mem_read(STACK, 0x780) == bytes([0x67])*0x780
        assert vm.mem_read(SP, 0x800) == bytes([0x67])*0x800
        digest.update(json.dumps([entry, args, calls, accesses, writes, result, child_results]).encode())

    initializations = appends = 0
    for count in range(1, 9):
        for salt in (0x57, 0xae, 0x31):
            expect = bytearray([salt])*4096
            vm.mem_write(CONTEXT, bytes(expect))
            vm.mem_write(STACK, bytes([0x67])*4096)
            changed = set()

            def put(fmt, at, *values):
                pack_into(fmt, expect, at, *values)
                changed.update(range(at, at+calcsize(fmt)))

            for header, backing, last in ((A, CONTEXT, CONTEXT+236),
                                          (B, CONTEXT+240, CONTEXT+712)):
                put("<11I", header, 0x7fffffc3,60,60,0,0,0xffffffff,0xffffffff,
                    ACCESSOR,backing,backing,last)
            put("<B", 0x328, 0)
            run(INIT, [CONTEXT], expect, [0x63cecb68, 0x63cecb8a], [], changed, CONTEXT+B,
                [(0x63cecbbc, CONTEXT+A), (0x63cecbc8, CONTEXT+B)])
            initializations += 1
            for index in range(count):
                changed.clear()
                x = (-9, 3, 0, 0x7fffffff, -0x80000000, 456, -81, 15)[index] + (salt & 1 if index != 3 else 0)
                y = (3, 7, 32, 0x7fffffff, -113, 121, 19, 56)[index]
                for header, base, stride in ((A, CONTEXT, 4), (B, CONTEXT+240, 8)):
                    put("<2I", header+0x14, index, index)
                    put("<2I", header+0x24, base, base+stride*index)
                put("<i", index*4, x)
                put("<d", 240+index*8, 1.0/y)
                trace = [0x63ce69ea, 0x63ce6996, ACCESSOR & ~1, ACCESSOR & ~1,
                         0x63cecfbe, 0x63cecf6a, ACCESSOR & ~1, ACCESSOR & ~1]
                run(APPEND, [CONTEXT, x, y], expect, trace,
                    [(0, 60), (index, 60), (0, 60), (index, 60)], changed, index,
                    [(0x63cecffc, index), (0x63ced01a, index)])
                appends += 1
    return dict(image=SHA, stock_accessor=hex(ACCESSOR), initializations=initializations,
                append_returns=appends, trace_sha256=digest.hexdigest())


if __name__ == "__main__":
    print(json.dumps(verify(stock(sys.argv[1])), sort_keys=True))
```

### membership.py

```python
"""Verify native optical call edges, accessor literal and unique index rows."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, INIT, APPEND, ACCESSOR, stock

ROWS = {0x63cecb68:34, 0x63cecb8a:36, INIT:42, APPEND:160, 0x63ce69ea:34, 0x63cecfbe:38}
BOUNDS = {0x63cecb68:0x63cecb80, 0x63cecb8a:0x63cecba4,
          INIT:0x63cecbd0, APPEND:0x63ced01e, 0x63ce69ea:0x63ce6a0c, 0x63cecfbe:0x63cecfe4}
EDGES = ((0x637e0ac6, INIT, "bl"), (0x637e0b04, APPEND, "bl"),
         (0x63cecbb8, 0x63cecb80, "bl"), (0x63cecbc4, 0x63cecba4, "bl"),
         (0x63cecb84, 0x63cecb68, "b.w"), (0x63cecba8, 0x63cecb8a, "b.w"),
         (0x63cecb70, 0x63ce3f64, "bl"), (0x63cecb92, 0x63ce3f64, "bl"),
         (0x63ce3f76, 0x637a7454, "bl"), (0x63cecff8, 0x63ce69ea, "bl"),
         (0x63ced016, 0x63cecfbe, "bl"))


def check(image, index, refs):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(pc):
        insn, = decoder.disasm(image[pc-BASE:pc-BASE+4], pc, 1)
        return insn.mnemonic, insn.op_str

    def word(va):
        return unpack_from("<I", image, va-BASE)[0]

    for pc, target, kind in EDGES:
        assert op(pc) == (kind, f"#{target:#x}")
    for pc in (0x63cecb6e, 0x63cecb90):
        assert op(pc) == ("movs", "r1, #0x3c")
    for pc in (0x63cecb82, 0x63cecba6):
        assert op(pc) == ("movs", "r2, #0")
    assert op(0x637a7458) == ("add", "r3, pc") and op(0x637a7484) == ("str", "r3, [r0, #0x1c]")
    pool = (0x637a745c + word(0x637a7488)) & 0xffffffff
    assert pool == 0x645a21e4 and pool + word(0x637a7490) == 0x645a7868
    assert word(0x645a7868) == ACCESSOR
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        for va, indexed in ROWS.items():
            assert owners.get(va, "9R") == "9R"
            assert db.execute("select size,region,origins from function where va=?", (va,)).fetchall() == [
                (indexed, "code", "prologue")]
            assert BOUNDS[va] <= va + indexed
        for site, target, kind in EDGES:
            if kind == "bl":
                assert db.execute("select callee_va,kind from call_edge where site_va=?", (site,)).fetchall() == [
                    (target, "bl")]
    for ref in refs:
        for name in ("leaf-functions", "setting-functions"):
            raw = subprocess.check_output(["git", "show", f"{ref}:docs/avcam-map/{name}.jsonl"], text=True)
            assert all(int(str(json.loads(line)["va"]), 0) not in ROWS for line in raw.splitlines())
        pattern = "|".join(f"{va:x}" for va in ROWS)
        search = subprocess.run(["git", "grep", "-ilE", pattern, ref, "--", "docs/evidence",
                                 "docs/map/sources", "docs/avcam-map"], capture_output=True, text=True)
        assert search.returncode == 1 and not search.stderr and not search.stdout, (ref, search.stdout)
    print(json.dumps(dict(image=SHA, indexed={hex(k):v for k,v in ROWS.items()}, refs=refs,
                          native_edges=len(EDGES), stock_accessor=hex(ACCESSOR)), sort_keys=True))


if __name__ == "__main__":
    check(stock(sys.argv[1]), sys.argv[2], sys.argv[3:] or ("68e4011a", "633888a9"))
```
