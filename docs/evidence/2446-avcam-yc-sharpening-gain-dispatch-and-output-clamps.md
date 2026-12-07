# E2446 — YC sharpening gain dispatch and output clamps

The two indexed photographic callers enter `CalcApgain` at `0x6399efc0`. The corrected index assigns this 1,128-byte prologue to S9R. Each caller produces the output and source addresses in its own frame before calling the stock owner. A separate replay of the final 40-byte instruction window checks the three output fields. Together they support **UNMAPPED → DECOMPILED** for the parent.

## Ordinary mode selection

The stock BLs at `0x6399fb88` and `0x6399fed0` run from their argument setup. In both paths the function initializes four local work records through the original helper. The checked counts are 4, 4, 4 and 6. The initialized word fields are 0, 1 and 1, and the final flag byte is clear. The local gain starts at zero.

| Staged mode | Behavior at the first numerical handoff |
| --- | --- |
| 1 or 2 | Copy the indexed bytes from calibration bank `0x644248a8` at offsets `0x780 + profile` and `0x770 + profile` into output bytes 2 and 3. Two paths, selected by the source word at +0x2c, reach the original gain routine at `0x6399e91c`. |
| 3, 4 or 6 | Copy bank `0x64422748` bytes +0x24 and +0x25 into output bytes 3 and 2, respectively. Pass the local gain and source to `0x6399ec98`. |
| 5 | Use the stock profile lookup at `0x63f2cc73` (0, 1, 1, 0 for the four profiles tested). Pass a four-element work record, the selected coefficient-row address and the input halfword to `0x63d40d20`. |

For modes 1–4 and 6, the tested packaged output-lane bytes are zero. Half the cases use the packaged bytes. The paired cases use labeled, distinct positive calibration bytes so a swapped output field would be detectable. Each run supplies its mode, profile, route and measurement. The test stops at the selected numerical child's first instruction. Across each extraction, there are 64 profile-pair, 96 fixed-pair and 32 coefficient-row handoffs. The longest path takes 87 instructions.

## Final publication

The suffix starting at `0x6399f3e2` accepts a staged gain word and two existing output bytes. It writes the smaller of the unsigned gain and 511 as a halfword at output offset zero. It then visits offsets 2 and 3 in order, writing 15 only to bytes above 15. The stock epilogue restores r4 through r11 and advances SP by 0x88 for the prepared frame.

The 576 fixtures per extraction include zero, midrange values, the exact limits and neighboring values. The observed run checks ordered stores, every output byte and the saved registers. During development a Unicorn 2.1.4 memory-write hook materialized stale Thumb ITSTATE, causing one case with gain 0 and byte 16 to write 16. The instrumented check uses the E0657 workaround. A separate hook-free instance verifies all 576 final buffers, stacks and restored registers per extract. The two replays start independently. They do not measure a gain from the beginning of its calculation through final publication.

## Prior evidence

E1861, E1865, E1873 and E2284 identify the caller and credit other numerical routines. E7001 credits the bank selector at `0x639978d8`, entered at `0x639978d4`. The two pinned histories, `2ed05404` and `d39fa953`, contain no prior grade for the parent or an independent fixed row for its suffix. This record adds one parent movement. Runtime calibration provenance, optical effect and a complete parent return from the measured entries remain open.

## Reproduction

Save the Python fences as `sharpen_entry.py` and `sharpen_output.py` under `PACKET`. Run from the repository root with assertions and Unicorn 2.1.4. The two extraction paths yield the same 16,674,456-byte ILCE-6400 v2.00 image at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `IMAGE_A` and `IMAGE_B` to those images.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in sharpen_entry sharpen_output; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

The entry receipts match SHA-256 `9be1de61e685f8ae5e7741eb827763d1e7c363e4daa927dd7f2601ca4463d55c`. The output receipts match `1238f9965fb0292977e02782102da13d8532657911ac5ef19b4935fc135147f8`.

## sharpen_entry.py

```python
"""Reproduce the two photographic CalcApgain callers and their first numerical handoffs."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import sys

import unicorn as u
from unicorn import arm_const as arm
from tools.research.avcam_leaf_specs import Index

BASE = 0x635c6000
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX_SHA = '14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd'
OWNER, INIT = 0x6399efc0, 0x63d40d10
CALLERS = ((0x6399fb82, 0x6399fb88, 0x6399f718), (0x6399feca, 0x6399fed0, 0x6399fbf8))
SP, RECORD = 0x22000800, 0x22100000
REG = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]


def verify(image, index):
    import sqlite3
    if not __debug__:
        raise RuntimeError('Run with assertions enabled')
    raw = image.read_bytes()
    assert u.__version__ == '2.1.4'
    assert len(raw) == 16674456 and hashlib.sha256(raw).hexdigest() == IMAGE_SHA
    assert hashlib.sha256(index.read_bytes()).hexdigest() == INDEX_SHA
    assert Index(index).shard(OWNER) == '9R'
    with sqlite3.connect(index.resolve().as_uri() + '?mode=ro', uri=True) as db:
        assert db.execute('select size,region,origins from function where va=?', (OWNER,)).fetchone() == (1128,'code','prologue')
        assert db.execute('select site_va,caller_va from call_edge where callee_va=? order by site_va', (OWNER,)).fetchall() == [(site, caller) for _,site,caller in CALLERS]
    def word(address):
        return struct.unpack_from('<I', raw, address-BASE)[0]
    def byte(address):
        return raw[address-BASE]
    got = (0x6399efe6 + word(0x6399f410)) & 0xffffffff
    def bank(offset):
        return word((got + word(offset)) & 0xffffffff)
    assert got == 0x645a21e4 and byte(bank(0x6399f414)) == 0
    pair = bank(0x6399f418)
    fixed = bank(0x6399f420)
    order_table = (0x6399f1f0 + word(0x6399f41c)) & 0xffffffff
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(raw)+4095)&~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, raw)
    vm.mem_map(SP & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(RECORD, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    trace, frames = [], []
    def observe(cpu, pc, width, _data):
        assert (start <= pc < pc+width <= site+4 or OWNER <= pc < pc+width <= 0x6399f388 or
                INIT <= pc < pc+width <= INIT+16)
        trace.append(pc)
        if pc == OWNER:
            assert [cpu.reg_read(reg) for reg in REG[:2]] == [dest, source]
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == (site+4)|1
        if pc == INIT:
            frames.append((cpu.reg_read(REG[0])-work_sp, cpu.reg_read(REG[1])))
    vm.hook_add(u.UC_HOOK_CODE, observe)
    counts, digest, maximum = Counter(), hashlib.sha256(), 0
    work_sp = SP-0x88
    for (start,site,_),mode,profile,route,overlay in product(CALLERS, range(1,7), range(4), (0,1), (False,True)):
        source, dest = (SP+4,RECORD+0x26) if site == CALLERS[0][1] else (SP+0xc,SP+0xda)
        vm.mem_write(SP & ~4095, bytes([0xcd])*4096)
        vm.mem_write(RECORD, bytes([0x9a])*4096)
        vm.mem_write(source+0x88, struct.pack('<I',mode))
        vm.mem_write(source+0x2c, struct.pack('<I',route))
        vm.mem_write(source+0xa4, bytes([profile]))
        measurement = 128 + profile*16
        vm.mem_write(source+0x94, struct.pack('<H',measurement))
        before = bytes(vm.mem_read(dest,4))
        for i,reg in enumerate(REG):
            vm.reg_write(reg, 0x53000000+i)
        vm.reg_write(REG[5], RECORD)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        values = {pair+0x780+profile: 3+profile, pair+0x770+profile: 10+profile,
                  fixed+0x25: 9, fixed+0x24: 6}
        for address, fixture in values.items():
            vm.mem_write(address, bytes([fixture if overlay else byte(address)]))
        if mode in (1,2):
            name, stop = 'profile_pair', 0x6399e91c
            addresses = (pair+0x780+profile, pair+0x770+profile)
            args = (work_sp+0x5c, source)
            expected_lr = 0x6399f08c if route==0 else 0x6399f1c2
        elif mode == 5:
            name, stop = 'coefficient_row', 0x63d40d20
            addresses = ()
            row = (byte(order_table+profile) + 0x23e) * 8
            args = (work_sp+0x48, pair+row, measurement)
            expected_lr = 0x6399f206
        else:
            name, stop = 'fixed_pair', 0x6399ec98
            addresses = (fixed+0x25, fixed+0x24)
            args = (work_sp+0x5c, source)
            expected_lr = 0x6399f388
        trace.clear()
        frames.clear()
        vm.emu_start(start|1,stop,count=200)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==work_sp
        assert vm.reg_read(arm.UC_ARM_REG_LR)==expected_lr|1
        assert tuple(vm.reg_read(reg) for reg in REG[:len(args)])==args
        assert frames==[(0x48,4),(0x34,4),(0x20,4),(0xc,6)]
        for offset,count in frames:
            block = bytes(vm.mem_read(work_sp+offset,17))
            assert block[0]==count and struct.unpack_from('<3I',block,4)==(0,1,1) and block[16]==0
        assert bytes(vm.mem_read(work_sp+0x5c,4))==bytes(4)
        lanes = bytes(values[a] if overlay else byte(a) for a in addresses)
        expected = before[:2]+lanes if addresses else before
        assert bytes(vm.mem_read(dest,4)) == expected
        if overlay:
            for address in values:
                vm.mem_write(address, bytes([byte(address)]))
        counts[name] += 1
        maximum = max(maximum,len(trace))
        digest.update(repr((site,mode,profile,route,overlay,tuple(trace),args,expected.hex())).encode())
    return {'image_sha256':IMAGE_SHA,'index_sha256':INDEX_SHA,'owner':hex(OWNER),
            'handoffs':sum(counts.values()),'by_route':counts,'max_instructions':maximum,
            'packaged_banks':[hex(pair),hex(fixed)],'order_table':hex(order_table),
            'digest':digest.hexdigest()}

if __name__ == '__main__':
    print(json.dumps(verify(*map(Path,sys.argv[1:])), indent=2))
```

## sharpen_output.py

```python
"""Replay the stock CalcApgain final publication and return."""
import hashlib
import itertools
import json
from pathlib import Path
import sqlite3
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import arm_const as arm

BASE = 0x635c6000
OWNER, ENTRY, LAST = 0x6399efc0, 0x6399f3e2, 0x6399f406
CODE, STACK, OUT, RETURN = ENTRY & ~4095, 0x21000000, 0x21001000, 0x21002000
SP = STACK + 0x700
SAVED = [arm.UC_ARM_REG_R4 + index for index in range(8)]
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX_SHA = '14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd'

if not __debug__:
    raise RuntimeError("Run with Python assertions enabled")
from unicorn import __version__ as unicorn_version
assert unicorn_version == "2.1.4"
image, index = map(Path, sys.argv[1:])
blob = image.read_bytes()
assert len(blob) == 16674456 and hashlib.sha256(blob).hexdigest() == IMAGE_SHA
assert hashlib.sha256(index.read_bytes()).hexdigest() == INDEX_SHA
with sqlite3.connect(index.resolve().as_uri() + '?mode=ro', uri=True) as db:
    assert db.execute('select count(*) from function').fetchone() == (58144,)
    row = db.execute('select va,size from function where va<=? order by va desc limit 1',
                     (ENTRY,)).fetchone()
    assert row[0] == OWNER and LAST < OWNER + row[1]
    assert db.execute('select 1 from string_ref where function_va=? and string_va=?',
                      (OWNER, 0x63f2a3b1)).fetchone()
assert blob[0x63f2a3b1-BASE:].split(b'\x00', 1)[0] == b'YC: CalcApgain: ApiIdx = 0x%x'

def make_vm():
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    vm.mem_map(CODE, 4096, 5)
    vm.mem_write(CODE, blob[CODE-BASE:CODE-BASE+4096])
    vm.mem_map(STACK, 8192, 3)
    vm.mem_map(RETURN, 4096, 5)
    return vm

vm = make_vm()
control = make_vm()
executed, stores = [], []
def observe_code(_vm, address, size, _data):
    assert ENTRY <= address and address + size <= LAST + 4
    executed.append(address)

def observe_store(_vm, _access, address, size, value, _data):
    cpsr = _vm.reg_read(arm.UC_ARM_REG_CPSR)
    if cpsr & 0x0600FC00:
        _vm.reg_write(arm.UC_ARM_REG_CPSR, cpsr & ~0x0600FC00)
    stores.append((address - OUT, size, value))

vm.hook_add(UC_HOOK_CODE, observe_code)
vm.hook_add(UC_HOOK_MEM_WRITE, observe_store)
trace = hashlib.sha256()
count = longest = 0
gains = (0, 32, 128, 256, 510, 511, 512, 640, 1024)
lanes = (0, 1, 7, 14, 15, 16, 23, 31)
for gain, a, b in itertools.product(gains, lanes, lanes):
    restored = [0x11223000 + i for i in range(8)]
    frame = bytearray(b'\x93' * 4096)
    struct.pack_into('<I', frame, 0x75c, gain)
    struct.pack_into('<9I', frame, 0x764, *restored, RETURN | 1)
    output = bytearray(b'\xa7' * 4096)
    output[2:4] = bytes((a, b))
    for machine in (vm, control):
        machine.mem_write(STACK, bytes(frame))
        machine.mem_write(OUT, bytes(output))
        machine.reg_write(arm.UC_ARM_REG_R6, OUT)
        machine.reg_write(arm.UC_ARM_REG_SP, SP)
    executed.clear()
    stores.clear()
    vm.emu_start(ENTRY | 1, RETURN, count=24)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == RETURN
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP + 0x88
    assert [vm.reg_read(reg) for reg in SAVED] == restored
    clipped = min(gain, 511), min(a, 15), min(b, 15)
    struct.pack_into('<HBB', output, 0, *clipped)
    expected_stores = [(0, 2, clipped[0])]
    expected_stores.extend((offset, 1, 15) for offset, value in ((2, a), (3, b)) if value > 15)
    assert stores == expected_stores, (gain, a, b, stores, expected_stores, list(map(hex, executed)))
    assert vm.mem_read(OUT, 4096) == output and vm.mem_read(STACK, 4096) == frame
    control.emu_start(ENTRY | 1, RETURN, count=24)
    for reg in [arm.UC_ARM_REG_PC, arm.UC_ARM_REG_SP, *SAVED]:
        assert control.reg_read(reg) == vm.reg_read(reg)
    assert control.mem_read(OUT, 4096) == output
    assert control.mem_read(STACK, 4096) == frame
    trace.update(repr((gain, a, b, stores, executed)).encode())
    count += 1
    longest = max(longest, len(executed))
print(json.dumps(dict(image_sha256=IMAGE_SHA, owner=hex(OWNER), owner_index_size=row[1],
                      entry=hex(ENTRY), returns=count, uninstrumented_returns=count, longest=longest,
                      trace_sha256=trace.hexdigest()), sort_keys=True))
```
