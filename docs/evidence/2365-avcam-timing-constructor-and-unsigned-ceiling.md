# E2365 — High-rate frame records and ceiling division

The 120p and 240p callers in [E1812](1812-avcam-high-rate-frame-report-fields.md) reach the same constructor with factors 2 and 4. This replay follows each original zero-flag caller from its test through the complete constructor and back to the timing epilogue. The caller's earlier result word and the other input fields are prepared.

For a nonzero divisor the constructor multiplies the sequence word by the scale, retaining the low 32 bits. It divides the product by the divisor and rounds up if the remainder is nonzero. It subtracts one from that quotient with 32-bit wrap. It then adds that offset to each of the two context words and retains the low 24 bits of each sum. The local addition entry at `0x63d5b228` runs twice. It has no separate index row at that start.

| Frame record offset | Value written |
| --- | --- |
| +0x00, +0x04 | Original sequence and secondary words |
| +0x08, +0x24 | Adjusted context words from +0x10 and +0x08, respectively |
| +0x0c, +0x28 | Same caller-supplied phase word |
| +0x10 | One zero byte |
| +0x14, +0x1c | One zero word each |

The harness checks the order, size and value of all nine stores and compares the complete 64-byte record, including its unwritten bytes. A direct call with a zero divisor reaches the original context provider at `0x639d3d68` before any record write. The replay stops at provider entry. Every arithmetic case runs original instructions through return, including both stock division routines. The private output, stack, and context inputs are disjoint.

| Indexed entry | Extent | New grade | Boundary |
| --- | ---: | --- | --- |
| `0x6369df5c` | 140 bytes | UNMAPPED → DECOMPILED | Full nonzero result and zero-divisor provider entry |
| `0x63d5a92c` | 74 bytes | UNMAPPED → DECOMPILED | Complete unsigned ceiling quotient for nonzero divisors. The direct zero-divisor behavior is outside the tested domain |

The record constructor was previously cited as the stop in E1812. Neither entry appears in the four published function ledgers at `db7386ce` or `e082153c`. The verifier checks the corrected SQLite function extents, S9R ownership and the two original caller edges (`0x6369b882`, `0x6369bd30`) plus the call to the ceiling helper at `0x6369dfac`.

Each stock ILCE-6400 v2.00 extraction ran 540 direct nonzero constructor cases, 12 zero-factor stops, 24 real caller windows, and 108 direct nonzero ceiling calculations. Cases include quotient zero, exact division, a remainder, multiplication overflow and 24-bit rollover. The image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The two deterministic receipts have SHA-256 `a6dc117496311a2f0ff180e2a8674b7048d2f61fcaede766e56e6c23919d8ed0`. Tested with Unicorn 2.1.4.

A separate rebase audit checked both entries against all nine function ledgers in upstream commit `fa7efbe8` (seven DAG ledgers, one leaf ledger and one settings ledger). Neither entry was present.

## Run the verifier

Save the Python block below as `verify.py` in a directory of your choice. From the repository root, set `VERIFY` to that file and `IMAGE_A` and `IMAGE_B` to paths to two local stock extractions. Use Python with assertions enabled.

Set `INDEX_DIR` to a new directory. Build the corrected index with `python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"` from commit `fa7efbe8cbdacabe033a8273c5fb9a9450d37405`. Set `AVCAM_INDEX` to `$INDEX_DIR/avcam_map.sqlite`.

Run the verifier with the repository's `tools.research.avcam_shards` module on PYTHONPATH.

```sh
PYTHONPATH=. python -B "$VERIFY" "$IMAGE_A" "$AVCAM_INDEX" > receipt.json
PYTHONPATH=. python -B "$VERIFY" "$IMAGE_B" "$AVCAM_INDEX" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

```python
"""Replay original frame-record arithmetic on the packaged ILCE-6400 image."""
import hashlib
import itertools
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm
from tools.research import avcam_shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RECORD, CEIL, MOD24 = 0x6369df5c, 0x63d5a92c, 0x63d5b228
CONTEXT_PROVIDER = 0x639d3d68
CALLERS = {0x6369b856: (2, 0x6369b886), 0x6369bd04: (4, 0x6369bd34)}
STACK, CONTEXT, OBJECT, RESULT, RETURN = (0x12000000 + 0x1000*i for i in range(5))
SP = STACK + 0xa00
MASK = 0xffffffff
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
SPAN = ((RECORD, 0x6369dfe0), (CEIL, 0x63d5a94e), (MOD24, 0x63d5b230),
        (0x635d9d84, 0x635d9d9e), (0x635d9b28, 0x635d9d7a),
        *((start, end) for start, (_, end) in CALLERS.items()))

def index_check(index):
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        domains = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        for start, length in ((RECORD, 140), (CEIL, 74)):
            assert domains.get(start, "9R") == "9R"
            assert db.execute("select size, region, origins from function where va=?", (start,)).fetchall() == [(length, "code", "prologue")]
        for site, caller, callee in ((0x6369b882,0x6369b702,RECORD),(0x6369bd30,0x6369bbae,RECORD),(0x6369dfac,RECORD,CEIL)):
            assert db.execute("select caller_va, callee_va, kind from call_edge where site_va=?", (site,)).fetchall() == [(caller, callee, "bl")]

def replay(image, start, seq, sub, scale, divisor, phase, main_pair):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    stop = CALLERS[start][1] if start in CALLERS else RETURN
    if divisor == 0:
        assert start == RECORD
        stop = CONTEXT_PROVIDER
    pages = {stop & ~4095}
    for lo, hi in SPAN:
        pages.update(range(lo & ~4095, ((hi-1) & ~4095)+4096, 4096))
    for page in pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        if page >= BASE:
            vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (STACK, CONTEXT, OBJECT, RESULT):
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_WRITE if page in (STACK,RESULT) else 0))
    target = bytes((73,)) * 64
    vm.mem_write(RESULT, target)
    vm.mem_write(CONTEXT + 8, pack("<I", main_pair[0]))
    vm.mem_write(CONTEXT + 16, pack("<I", main_pair[1]))
    vm.mem_write(OBJECT, b"\x00")
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
    inputs = [0x83830000+i for i in range(13)]
    if start in CALLERS:
        rate, _ = CALLERS[start]
        assert divisor == rate and scale == 1
        inputs[0], inputs[4], inputs[5] = phase, OBJECT, CONTEXT
        inputs[8], inputs[9], inputs[11] = seq, sub, RESULT
    elif start == RECORD:
        inputs[:4] = [CONTEXT, OBJECT, seq, sub]
        vm.mem_write(SP, pack("<4I", scale, divisor, phase, RESULT))
    else:
        assert start == CEIL and divisor != 0
        inputs[0], inputs[1] = seq, divisor
    for reg, value in zip(REGS, inputs):
        vm.reg_write(reg, value)
    visited, args, writes = set(), [], []
    def instruction(cpu, pc, width, _):
        if pc == stop:
            cpu.emu_stop()
            return
        assert any(lo <= pc and pc+width <= hi for lo,hi in SPAN), hex(pc)
        visited.add(pc)
        if pc == MOD24:
            args.append(tuple(cpu.reg_read(reg) for reg in REGS[:2]))
    def memory(cpu, kind, address, width, value, _):
        if STACK <= address and address+width <= STACK + 4096:
            return
        if kind == u.UC_MEM_WRITE:
            assert RESULT <= address and address+width <= RESULT+64, hex(address)
            writes.append((address-RESULT, width, value & ((1<<(8*width))-1)))
        else:
            assert (address, width) in ((CONTEXT+8,4),(CONTEXT+16,4),(OBJECT,1)), hex(address)
    vm.hook_add(u.UC_HOOK_CODE, instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(start|1, 0, count=1600)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
    if not divisor:
        assert not writes and vm.mem_read(RESULT,64) == target and not args
        return [hex(stop)]
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert all(vm.reg_read(REGS[i]) == inputs[i] for i in range(4,12))
    num = seq if start == CEIL else (scale * seq) & MASK
    quotient = (num + divisor - 1) // divisor
    assert (0x63d5a942 in visited) == bool(num % divisor)
    if start == CEIL:
        assert vm.reg_read(REGS[0]) == quotient and not writes and not args
        return [quotient]
    delta = (quotient - 1) & MASK
    assert args == [(v,delta) for v in main_pair]
    expected = [(0,4,seq),(4,4,sub),(40,4,phase),(36,4,(main_pair[0]+delta)&0xffffff),
                (12,4,phase),(16,1,0),(28,4,0),(20,4,0),(8,4,(main_pair[1]+delta)&0xffffff)]
    assert writes == expected
    result = bytearray(target)
    for offset, width, value in expected:
        pack_into("<B" if width == 1 else "<I", result, offset, value)
    assert vm.mem_read(RESULT,64) == result
    return [hex(stop),result.hex()]

def main():
    image = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image) == 16674456 and hashlib.sha256(image).hexdigest() == SHA
    index_check(sys.argv[2])
    digest = hashlib.sha256()
    counts = {}
    def check(entry, n, scale, divisor, ordinal):
        sub, phase = (ordinal*7919+19)&MASK, (ordinal*38183+33)&MASK
        pair = ((0xffffff-ordinal%5)&MASK, (0xf3000000+ordinal)&MASK)
        result = replay(image, entry, n, sub, scale, divisor, phase, pair)
        key = hex(entry) if divisor else "zero_factor_stop"
        counts[key] = counts.get(key,0)+1
        digest.update(json.dumps([entry,n,sub,scale,divisor,phase,pair,result]).encode()+b"\n")
    numbers = (0,1,2,3,4,5,127,251,0x7fffffff,0x80000000,0xfffffffe,MASK)
    divisors = (1,2,3,4,7,29,256,0x80000000,MASK)
    for i,(n,div) in enumerate(itertools.product(numbers,divisors)):
        check(CEIL,n,1,div,i)
    for i,(n,k,div) in enumerate(itertools.product(numbers,(0,1,3,0x10001,MASK),divisors)):
        check(RECORD,n,k,div,i)
    for start,(div,_) in CALLERS.items():
        for i,n in enumerate(numbers): check(start,n,1,div,i)
    for i,n in enumerate(numbers): check(RECORD,n,1,0,i)
    print(json.dumps(dict(image=SHA, counts=counts, cases_sha256=digest.hexdigest()), indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
```
