# E2317 — Three-stage EC tone-curve calculation

E1887 identified the original unsigned segment interpolator through three calls in this EC routine. This record follows its caller from entry to return. The corrected index assigns the 752-byte entry `0x63ba88b8` to S9R. The original BL at `0x63b8ccc2` passes the curve record in r0. E1887 credited four arithmetic helpers and excluded their callers.

### Curve evaluation

The replay supplies an initialized private curve record in the original layout. The two 96-knot schedules use four-byte slots at offsets zero and +0x330. The middle schedule uses two 28-halfword arrays at +0x64e and +0x686. The halfword at +0x6be is the input. The fixtures bound it from zero through the last first-stage knot, inclusive. The tested middle input knots start at zero and end at 12287. The tested knots increase, the values in the four-byte knot slots fit unsigned halfwords, and interpolation products fit in 32 bits. The record byte at +0x6db and the two original configuration bytes contain zero or one. These are numerical fixtures. The source of the real calibration and its effect on a photographed scene remain open.

1. The firmware searches the first 96-knot schedule using the low halfwords. Zero is the implicit input before the first knot. It uses the original unsigned segment interpolator to read the corresponding value from the second schedule. When configuration byte +1 is zero, values above 4095 are counted and clipped. The firmware saves this first result before the next conversion.
2. An original helper normalizes the first result by shifting until bit 11 is set or eleven shifts have occurred. Two reads from the stock 129-halfword table determine the fractional log value. The firmware saves the raw result, limits it to 12287, then interpolates through the middle 28-point curve. It compares the result with a fresh call to the same helper on 4095. Above that ceiling the next value is 4095. At or below the ceiling the firmware interpolates over the original 65-halfword exponential table and applies the native shifts. At the tested exact ceiling of 12288, the register shift yields zero. No floating-point approximation is used in the oracle.
3. The last search compares the full words in the second 96-knot schedule and narrows the chosen endpoints to halfwords for interpolation back into the first schedule. The last upper slot is capped at index 95. If both endpoints coincide, the stock helper returns the lower ordinate. The firmware writes the computed result to +0x6c0. When the byte at +0x6db is zero or the first configuration byte is nonzero, a second store restores the input there. The numeric return register still holds the computed result. The local report records the final stored value and the original input separately.

### Native verification

The fixtures use four ordered curve sets and test on either side of every first-stage knot. The oracle uses insertion positions in ordered arrays. It compares all five calls to the original numeric helpers, the addresses of the stock lookup halfwords, every ordered output write, the complete result pages, restored SP and callee-saved registers. A block hook restricts execution to the caller, the native interpolation and log routines and the bounded unsigned division code. The stock pointer slots stay intact.

Both independent stock extractions gave 12,352 full native returns and 364,840 ordered stores each. The cases include 188 first-stage clips, 268 raw log clips, 48 exact exponential-ceiling cases, 188 above-ceiling cases, 1,848 zero-width final intervals and 9,264 restores of the original input. The implementation and replay specify the local calculation on the admitted ordered records. The owner advances from UNMAPPED to SPEC_READY. The log helper's true entry `0x63ba80d8` is absent from the index. Its adjacent indexed push at +2 receives no credit.

### Reproduction

Save the two Python blocks under `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7, the corrected 58,144-entry index and two independently extracted ILCE-6400 v2.00 ORIL images. The image size is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 38459497
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 38459497
```

The two receipts have SHA-256 `75285bbff29131b56fbcf3d9f4c156e7a39c76cbef6b6b5960ef6794b658dfc9`.

### verify.py

```python
"""Replay the three-stage EC tone-table calculation in the packaged ILCE-6400 image."""
from bisect import bisect_right
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, INTERP, LOG = 0x63ba88b8, 0x63db52e8, 0x63ba80d8
EXP_TABLE, LOG_TABLE = 0x63e75a7c, 0x63e75afe
REPORT, FLAGS = 0x6416e348 + 0x2080, 0x64490b59
STACK, RECORD, RETURN = 0x14000000, 0x14001000, 0x14002000
SP = STACK + 0x800
R = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))


def stock(path):
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    data = Path(path).read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == SHA
    def word(addr):
        return unpack_from("<I", data, addr - BASE)[0]
    got = (0x63ba88cc + word(0x63ba8b98)) & 0xffffffff
    assert word(got + word(0x63ba8b9c)) + 0x2080 == REPORT
    assert word(got + word(0x63ba8ba0)) == FLAGS
    assert (0x63ba8100 + word(0x63ba8120)) & 0xffffffff == LOG_TABLE
    assert (0x63ba8a7c + word(0x63ba8ba4)) & 0xffffffff == EXP_TABLE
    return data


def tables(shape):
    x = [(i + 1) * 48 for i in range(96)]
    y_limit = (4095, 4607, 3584, 4095)[shape]
    y = [i * y_limit // 95 for i in range(96)]
    middle_x = [i * 12287 // 27 for i in range(28)]
    middle_y = [i * (12284, 12292, 12287, 12288)[shape] // 27 for i in range(28)]
    if shape == 2:
        middle_y = [i * (54 - i) * 12287 // (27 * 27) for i in range(28)]
    return x, y, middle_x, middle_y


def model(data, series, q, wide, keep, override, counter):
    x, y, mx, my = series
    log_table = unpack_from("<129H", data, LOG_TABLE - BASE)
    exp_table = unpack_from("<65H", data, EXP_TABLE - BASE)
    writes, calls, lookups = [], [], []

    def report(off, size, value):
        writes.append((REPORT + off, size, value))

    def interpolate(v, a, b, c, d):
        calls.append((INTERP, (v, a, b, c, d)))
        assert a <= v or a == b
        return (c + ((v-a)*(d-c)//(b-a) if b != a else 0)) & 65535

    def log_value(v):
        calls.append((LOG, (v,)))
        scaled = v
        shift = 0
        while not scaled & 2048 and shift < 11:
            scaled = (2 * scaled) & 65535
            shift += 1
        node = (scaled >> 4) & 127
        lookups.extend((LOG_TABLE + 2*node, LOG_TABLE + 2*node + 2))
        return (11-shift)*1024 + log_table[node] + ((scaled % 16)*(log_table[node+1]-log_table[node])+8)//16

    def power_value(v):
        exponent = v >> 10
        node = (v >> 4) & 63
        lookups.extend((EXP_TABLE + 2*node, EXP_TABLE + 2*node + 2))
        mantissa = exp_table[node] + ((v % 16)*(exp_table[node+1]-exp_table[node])+8)//16
        bias = 1 << (10-exponent) if exponent <= 10 else 0
        shift = (11-exponent) & 255
        return (2048 + bias + mantissa) >> min(shift, 32)

    # The first schedule has an implicit zero input before its first stored knot.
    lo = bisect_right(x[:-1], q)
    hi = lo + 1
    a, b, c, d = x[lo-1] if lo else 0, x[hi-1], y[lo], y[min(95, hi)]
    report(0x3a, 1, hi)
    report(0x3b, 1, lo)
    if lo == 0:
        report(0x3c, 1, (counter + 1) % 256)
    if hi <= 95:
        report(0x3d, 1, (counter + 1) % 256)
    first = interpolate(q, a, b, c, d)
    for off, val in zip((0x60, 0x62, 0x64, 0x66), (c, d, a, b)):
        report(off, 2, val)
    if not wide and first > 4095:
        report(0x3e, 1, (counter + 1) % 256)
        first = 4095
    report(0x40, 2, first)
    log_q = log_value(first)
    report(0x42, 2, log_q)
    if log_q > 12287:
        report(0x44, 1, (counter + 1) % 256)
        log_q = 12287
    lo = bisect_right(mx[1:-1], log_q)
    hi = lo + 1
    report(0x52, 1, hi)
    report(0x53, 1, lo)
    tone = interpolate(log_q, mx[lo], mx[hi], my[lo], my[hi])
    for off, val in zip((0x46, 0x48, 0x4a, 0x4c, 0x4e), (tone, mx[lo], mx[hi], my[lo], my[hi])):
        report(off, 2, val)
    ceiling = log_value(4095)
    limited = tone > ceiling
    target = 4095 if limited else power_value(tone)
    report(0x50, 2, target)
    lo = bisect_right(y[1:], target)
    hi = lo + 1
    upper = min(95, hi)
    for off, val in ((0x54, lo), (0x55, hi), (0x56, upper)):
        report(off, 1, val)
    a, b, c, d = y[lo], y[upper], x[lo-1] if lo else 0, x[hi-1]
    result = interpolate(target, a, b, c, d)
    writes.append((RECORD + 0x6c0, 2, result))
    report(0x26, 1, 1)
    for off, val in zip((0x58, 0x5a, 0x5c, 0x5e), (a, b, c, d)):
        report(off, 2, val)
    final = result
    if not keep or override:
        final = q
        writes.append((RECORD + 0x6c0, 2, final))
        report(0x26, 1, 2)
    report(0x38, 2, final)
    report(0x36, 2, q)
    return result, writes, calls, lookups, limited


def replay(data):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(data)+4095) & ~4095, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    vm.mem_write(BASE, data)
    report_page = REPORT & ~4095
    vm.mem_protect(report_page, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    vm.mem_map(STACK, 8192, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    vm.mem_map(RETURN, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    writes, calls, lookups = [], [], []

    def observe_write(cpu, kind, addr, size, value, unused):
        if SP-256 <= addr < addr+size <= SP:
            return
        writes.append((addr, size, value & ((1 << (8*size))-1)))

    def observe_call(cpu, addr, size, unused):
        if addr == INTERP:
            sp = cpu.reg_read(arm.UC_ARM_REG_SP)
            args = tuple(cpu.reg_read(r) for r in R[:4]) + (unpack_from("<H", cpu.mem_read(sp, 2))[0],)
        else:
            args = (cpu.reg_read(R[0]),)
        calls.append((addr, args))

    def observe_table(cpu, kind, addr, size, value, unused):
        assert size == 2
        lookups.append(addr)

    spans = ((ENTRY,0x63ba8b98), (LOG,0x63ba811e), (0x63db52da,0x63db5302),
             (0x635d9b28,0x635d9d7a))

    def observe_block(cpu, addr, size, unused):
        assert size and any(start <= addr < addr+size <= stop for start,stop in spans), (hex(addr),size)

    vm.hook_add(uc.UC_HOOK_BLOCK, observe_block)
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, observe_write)
    for addr in (LOG, INTERP):
        vm.hook_add(uc.UC_HOOK_CODE, observe_call, begin=addr, end=addr)
    for addr, length in ((LOG_TABLE, 258), (EXP_TABLE, 130)):
        vm.hook_add(uc.UC_HOOK_MEM_READ, observe_table, begin=addr, end=addr+length-1)
    digest = sha256()
    counts = dict(cases=0, restored_input=0, limited_power=0, stores=0, first_clamps=0, zero_spans=0, exact_log_ceiling=0, second_clamps=0)
    for shape in range(4):
        series = tables(shape)
        x, y, mx, my = series
        q_values = sorted({0, 1, 17, *[k+offset for k in x for offset in (-23,-1,0,1) if k+offset <= x[-1]]})
        template = bytearray([0x5a])*4096
        for off, values, width in ((0,x,4),(0x330,y,4),(0x64e,mx,2),(0x686,my,2)):
            for i, v in enumerate(values):
                pack_into("<I" if width == 4 else "<H", template, off + width*i, v)
        for j, (q,wide,keep,override) in enumerate(product(q_values,(0,1),(0,1),(0,1))):
            counter = (0,17,255)[j % 3]
            record = template.copy()
            pack_into("<H", record, 0x6be, q)
            record[0x6db] = keep
            before = bytearray([counter])*4096
            vm.mem_write(report_page, bytes(before))
            vm.mem_write(RECORD, bytes(record))
            vm.mem_write(FLAGS,bytes((override,wide)))
            vm.mem_write(STACK, bytes([0xa7])*4096)
            saved = [0x48350000 + n*97 for n in range(8)]
            for reg,v in zip(R[4:12],saved):
                vm.reg_write(reg,v)
            vm.reg_write(R[0], RECORD)
            vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
            vm.reg_write(arm.UC_ARM_REG_SP, SP)
            writes.clear()
            calls.clear()
            lookups.clear()
            result, expected, edges, reads, limited = model(data, series, q, wide, keep, override, counter)
            vm.emu_start(ENTRY | 1, RETURN, count=3000)
            assert vm.reg_read(arm.UC_ARM_REG_PC) == RETURN and vm.reg_read(arm.UC_ARM_REG_SP) == SP
            assert vm.reg_read(R[0]) == result and [vm.reg_read(r) for r in R[4:12]] == saved
            assert calls == edges and lookups == reads, (shape,q,calls,edges,lookups,reads)
            assert writes == expected, (shape,q,writes,expected)
            for addr,size,v in expected:
                target, base = (record, RECORD) if RECORD <= addr < RECORD+4096 else (before,report_page)
                target[addr-base:addr-base+size] = v.to_bytes(size,"little")
            assert vm.mem_read(RECORD,4096) == record and vm.mem_read(report_page,4096) == before
            assert vm.mem_read(STACK,SP-256-STACK) == bytes([0xa7])*(SP-256-STACK)
            assert vm.mem_read(SP,STACK+4096-SP) == bytes([0xa7])*(STACK+4096-SP)
            counts["cases"] += 1
            counts["restored_input"] += int(not keep or override)
            counts["limited_power"] += limited
            counts["stores"] += len(writes)
            counts["exact_log_ceiling"] += sum(addr == REPORT+0x46 and v == 12288 for addr,_,v in writes)
            counts["second_clamps"] += sum(addr == REPORT+0x44 for addr,_,_ in writes)
            counts["first_clamps"] += sum(addr == REPORT+0x3e for addr,_,_ in writes)
            counts["zero_spans"] += int(edges[-1][1][1] == edges[-1][1][2])
            digest.update(repr((shape,q,wide,keep,override,writes,calls,lookups)).encode())
    assert min(counts.values()) > 0, counts
    return dict(image=SHA,entry=hex(ENTRY),counts=counts,trace_sha256=digest.hexdigest())


if __name__ == "__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check the original EC table calls and historical credit for the enclosing entry."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, INTERP, LOG, SHA, stock

REFS = ("38459497", "afb539b0")
SITES = ((0x63ba8960, INTERP), (0x63ba89b0, LOG), (0x63ba8a36, INTERP),
         (0x63ba8a64, LOG), (0x63ba8b3a, INTERP))
PRIOR = "docs/evidence/1887-avcam-gamma-table-interpolation-helpers.md"


def git(*args):
    return subprocess.check_output(("git", *args), text=True)


def verify(image, index, refs):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site, target in ((0x63b8ccc2, ENTRY), *SITES):
        insn, = decoder.disasm(image[site-BASE:site-BASE+4], site, count=1)
        assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        assert avcam_shards._propagate(avcam_shards._own_domains(signals), signals).get(ENTRY,"9R") == "9R"
        assert db.execute("select size,region,origins from function where va=?", (ENTRY,)).fetchone() == (752,"code","prologue")
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?", (ENTRY,)).fetchall() == [(0x63b8ccc2,0x63b8cca0,"bl")]
        assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va", (ENTRY,)).fetchall() == [(s,t,"bl") for s,t in SITES]
        assert db.execute("select size from function where va=?", (LOG,)).fetchone() is None
        assert db.execute("select size from function where va=?", (LOG+2,)).fetchone() == (80,)
    commits = []
    for ref in refs:
        commit = git("rev-parse",ref).strip()
        for name in ("leaf-functions","setting-functions"):
            values = git("show",f"{commit}:docs/avcam-map/{name}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0) != ENTRY for line in values)
        hits = git("grep","-il",f"{ENTRY:x}",commit,"--","docs/evidence","docs/avcam-map","docs/map/sources")
        assert hits.splitlines() == [f"{commit}:{PRIOR}"]
        old = git("show",f"{commit}:{PRIOR}")
        assert "EC table caller 0x63ba88b8" in old and "their callers. E1858" in old
        commits.append(commit)
    return dict(entry=hex(ENTRY),size=752,image=SHA,original_numeric_calls=len(SITES),refs=commits)


if __name__ == "__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
