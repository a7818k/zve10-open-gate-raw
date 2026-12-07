# E1860 — FC normalization over twenty signed breakpoints

The ILCE-6400 v2.00 stock flat image is 16,674,456 bytes at 0x635c6000
and has SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Original entry 0x63b0a084 is one exact 136-byte indexed S9R prologue.
Five original BL sites resolve directly to this entry, at 0x63b19728,
0x63b1a642, 0x63d9de0e, 0x63d9f35a and 0x63d9f836. Original
source and format literals at 0x63f7036f and 0x63f7038b identify
`FC/Alg/fc_alg_normalize.cpp` and `in:%d, out:%d, table_num:%d`.

The code compares the signed s32 argument in r0 to signed s16 knots
in the original read-only table 0x63e69a2c. Its twenty 4-byte records
contain one little-endian s16 knot, one u8 output, and one unused byte.
The knots are strictly ascending from -4754 to 4247, and outputs are
monotone from 16 to 100. The table is read directly from the pinned
image in every fixture.

The selected index is the first table knot strictly greater than x,
or 20 if none is greater. Index zero clamps to 16. Index 20 clamps
to 100, including an exact match at the final knot. For other indices
let x0,x1 denote the preceding and selected knots and y0,y1 their
outputs. The native divide computes
`y0 + floor(((y1-y0)*(x-x0) + floor((x1-x0)/2))/(x1-x0))`.
The nonnegative quotient rounds to nearest, with exact halves upward.
On this stock table, the unsigned narrowed deltas agree with ordinary
differences and the final byte narrowing preserves the result.

From the original entry the replay observes r0-r3 and four stack
words at BL 0x63b0a0f4, before the reporter runs. The reporter receives
the source, exact format, original input, computed result and selected
index. This proves the pre-report arithmetic and numeric publication.
The caller's calibration/field meaning and normal whole-function
return through the reporter remain open. Propose a single LOCATED
function row. The format contains no bracketed tag.

Run `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4 and
Capstone 5.0.7. The portable verifier also checks all five original
BLs and restricts accesses to the local stack, three literal words,
and the original table. It tests each integer from -4754 through
4247 and six tail probes, including both signed word extrema.
The 9,008 cases give 9,001 interior divisions, 20 exact upward half
ties, three lower clamps, and four upper clamps. The two receipts
have SHA-256 `6f5add459f075569b0c16436d87d42ade4dd447bb1692b7dd1654f41be72dcaf`.

From a repository root, separately run
`PYTHONPATH=. python membership.py /path/to/av-cam.bin /path/to/avcam_map.sqlite [prior-ledger ...]`
using the corrected first-party 58,144-row index with xrefs. Membership
checks index size, domain, five inbound BL sites and optional exact
address overlap in prior ledgers.

### verify.py

```python
"""Replay original FC normalization from entry to the logger call."""
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from, unpack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, STOP, LOGGER = 0x63B0A084, 0x63B0A0F4, 0x63DAC866
TABLE, SOURCE, FORMAT = 0x63E69A2C, 0x63F7036F, 0x63F7038B
DIVIDER, STACK = 0x635D9DA0, 0x10000800
CALLERS = (0x63B19728, 0x63B1A642, 0x63D9DE0E, 0x63D9F35A, 0x63D9F836)


def verify(image):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == DIGEST
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for call, target in [(site, ENTRY) for site in CALLERS] + [(STOP, LOGGER)]:
        instruction = next(cs.disasm(image[call-BASE:call-BASE+4], call))
        assert (instruction.mnemonic, instruction.op_str) == ("bl", f"#{target:#x}")
    for literal, pc, target in ((0x63B0A100, 0x63B0A090, TABLE),
                                (0x63B0A104, 0x63B0A0E6, FORMAT),
                                (0x63B0A108, 0x63B0A0F0, SOURCE)):
        assert (unpack_from("<I", image, literal-BASE)[0]+pc+4)&0xffffffff == target
    for addr, expected in ((SOURCE,b"FC/Alg/fc_alg_normalize.cpp\0"),
                          (FORMAT,b"in:%d, out:%d, table_num:%d\0")):
        assert image[addr-BASE:addr-BASE+len(expected)] == expected
    table = [unpack_from("<hBB", image, TABLE-BASE+4*i) for i in range(20)]
    knots, values, padding = zip(*table)
    assert all(a < b for a,b in zip(knots,knots[1:]))
    assert all(a <= b for a,b in zip(values,values[1:]))
    assert (knots[0], knots[-1], values[0], values[-1]) == (-4754,4247,16,100)
    assert not any(padding)

    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    parent = (ENTRY, STOP)
    divider = (0x635D9B28, 0x635DA034)
    mappings = [(ENTRY, u.UC_PROT_READ | u.UC_PROT_EXEC),
                (divider[0], u.UC_PROT_READ | u.UC_PROT_EXEC),
                (divider[1], u.UC_PROT_READ | u.UC_PROT_EXEC),
                (TABLE, u.UC_PROT_READ)]
    for addr, permissions in mappings:
        page = addr & ~4095
        vm.mem_map(page, 4096, permissions)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    reg = lambda number: getattr(arm, f"UC_ARM_REG_R{number}")
    divide, ended, visited_knots = [], [], []
    literal_words = {0x63B0A100,0x63B0A104,0x63B0A108}

    def code(cpu, pc, size, _):
        if pc == STOP:
            ended.append(pc)
            cpu.emu_stop()
        else:
            assert any(lo <= pc < pc+size <= hi for lo,hi in (parent,divider)), hex(pc)
        if pc == DIVIDER:
            divide.append(tuple(cpu.reg_read(reg(i)) for i in (0,1)))

    def memory(cpu, kind, addr, size, value, _):
        if STACK-72 <= addr < addr+size <= STACK:
            return
        assert kind == u.UC_MEM_READ, hex(addr)
        if size == 4 and addr in literal_words:
            return
        offset = addr-TABLE
        assert 0 <= offset < 80 and (size,offset % 4) in ((2,0),(1,2)), hex(addr)
        if cpu.reg_read(arm.UC_ARM_REG_PC) == 0x63B0A092:
            visited_knots.append(offset//4)

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE | u.UC_HOOK_MEM_READ, memory)
    totals = Counter()
    trace = []
    outside = (-2**31, -10000, knots[0]-1, knots[-1]+1, 10000, 2**31-1)
    for x in (*outside[:3], *range(knots[0],knots[-1]+1), *outside[3:]):
        index = bisect_right(knots, x)
        if index == 0:
            expect, args, kind = values[0], [], "lower"
        elif index == len(knots):
            expect, args, kind = values[-1], [], "upper"
        else:
            lower, upper = knots[index-1:index+1]
            span = upper-lower
            increase = (values[index]-values[index-1])*(x-lower)
            expect = values[index-1]+((2*increase+span)//(2*span))
            args, kind = [(increase+span//2,span)], "interior"
            totals["exact_half_ties"] += 2*(increase%span) == span
        divide.clear()
        ended.clear()
        visited_knots.clear()
        for i in range(13):
            vm.reg_write(reg(i), 0)
        vm.reg_write(arm.UC_ARM_REG_R0, x & 0xffffffff)
        vm.reg_write(arm.UC_ARM_REG_SP, STACK)
        vm.reg_write(arm.UC_ARM_REG_LR, 0x10001001)
        vm.mem_write(STACK-72, b"\xa5"*72)
        vm.emu_start(ENTRY | 1, 0, count=640)
        assert ended == [STOP] and divide == args
        assert visited_knots == list(range(min(index+1,len(knots))))
        assert tuple(vm.reg_read(reg(i)) for i in range(4)) == (1,11,100,SOURCE)
        assert vm.reg_read(arm.UC_ARM_REG_SP) == STACK-40
        assert unpack("<4I",vm.mem_read(STACK-40,16)) == (FORMAT,x&0xffffffff,expect,index)
        trace.append((x,index,expect))
        totals[kind] += 1
    return {"image_sha256": DIGEST, "table": hex(TABLE), "entry": hex(ENTRY),
            "stop": hex(STOP), "counts": totals, "trace_sha256": sha256(
                json.dumps(trace,separators=(",",":")).encode()).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2, sort_keys=True))
```

### membership.py

```python
"""Check exact corrected-index ownership and optional prior ledger addresses."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from tools.research import avcam_shards as shards

from verify import ENTRY, CALLERS, DIGEST

image, index, *ledgers = map(Path, sys.argv[1:])
assert __debug__ and image.stat().st_size == 16_674_456 and sha256(image.read_bytes()).hexdigest() == DIGEST
with shards._connect(index) as db:
    assert db.execute("SELECT size, region, origins FROM function WHERE va=?", (ENTRY,)).fetchall() == [
        (136, "code", "prologue")]
    assert {site for site, in db.execute("SELECT site_va FROM call_edge WHERE callee_va=?", (ENTRY,))} == set(CALLERS)
    signals = shards._signals(db)
    assert signals["meta"]["image_sha256"] == DIGEST
    owners = shards._propagate(shards._own_domains(signals), signals)
assert len(signals["functions"]) == 58144 and owners.get(ENTRY, "9R") == "9R"
address = re.compile(rf"(?<![\w])(?:{ENTRY:#x}|{ENTRY})(?![\w])", re.I)
for ledger in ledgers:
    assert not address.search(ledger.read_text()), f"possible overlap in {ledger}"
print(json.dumps({"entry":hex(ENTRY),"owner":"9R","indexed_bytes":136,
                  "denominator":58144,"edges":len(CALLERS),"prior_ledgers":len(ledgers)}))
```
