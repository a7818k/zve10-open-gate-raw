# E1815 — Panel extent adjustment and rectangle preparation

Input is the packaged ILCE-6400 v2.00 ORIL image at `0x635C6000`,
16,674,456 bytes, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Both exact entries occur once in the corrected 58,144-row function
index and resolve to S9R under the existing attribution rules.

| Thumb entry | Exact incoming calls | Indexed size | Maturity |
| --- | --- | ---: | --- |
| `0x63A47DB0` | `0x63A48A30/0x63A48AD6` | 72 | SPEC_READY for the local record update |
| `0x63A48264` | `0x63A489D6/0x63A48A42/0x63A48AE8` | 1,840 | LOCATED for an interior rectangle preparation slice |

## Conditional extent reduction

This helper is called immediately before the independently mapped
stride routine in [E1787](1787-avcam-display-stride-fields.md). Its input record pointer is r0, route
selector is r1, and its additional flag is the low byte at incoming
SP. Its original state reader at `0x63A43CF4` returns zero when the
byte at `0x644968B0` is zero. Otherwise it returns the byte at
`0x644968BE`. The original limit reader at `0x63A515EC` reads
the unsigned halfword at `0x6459087C`.

The helper halves the unsigned extent at input record `+0x0C` only
when the stack flag is nonzero, its state reader returns 1, the route
equals 1, the extent is at least 852 and it exceeds the limit. The
halfword store at `0x63A47DE2` uses a logical right shift by one.
The helper always clears one byte. A zero stack flag clears
`0x64496ABC`; a nonzero flag clears `0x64496AC1`. The other byte
is preserved. At return r0 retains the input pointer if the flag
was zero, the state reader result if it was the last reader, and the
limit halfword when the limit reader ran. The local fixture models
a separate writable record, readable control values and readable
flag byte at incoming SP, with 16 writable stack bytes below it.
The original returns with SP restored.

The 288 runs cross exact-one and other routes, nonzero flag values
1 and 255, active/inactive state, distinct reader results, extents
851/852/853/1023 and limits 800/852. This distinguishes both
comparisons, strict excess from equality, and truncation on odd
extents. It verifies ordered writes, the untouched sibling byte,
the retained or changed extent and the r0 value.

## Rectangle preparation

A slice inside `0x63A48264` uses four input u16 values at
`sp+0x70..0x76`. At `0x63A482A2` it checks the word at
record `+0x14`. Values other than 4 copy the four coordinates.
Value 4 reads the global display mode through original
`0x63A34DC0`. If that mode equals 12, the padding is 60.
Otherwise four distinct original calls invoke getter
`0x63A515F8`. Each invocation loads the u16 at `0x6459087A`
and shifts its returned value logically right by three for the
corresponding field. The fixture keeps that word stable across
all four invocations. The original adds the padding to the first two fields
and subtracts it from the last two, storing each result modulo
65,536 at `sp+0x84..0x8A`. The original call at `0x63A4833A`
forwards that rectangle's address in r0.

Forty-eight runs cover the copy, constant and variable branches.
The high-edge fixture confirms u16 wrap rather than clipping.
The test enters with the four input halfwords supplied and stops
before `0x63D7994A`. Their producer earlier in the method,
the consumer, physical pixel interpretation and the rest of the
method remain open.

## Reproduction

Run `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4.
The verifier checks original image identity, bounds each Thumb
slice, checks ordered stores and checks the return or call target.
Read instructions and their effective sources are decoded from the
original image. The verifier checks the resulting values and writes
with known fixtures and does not record a separate read trace.
Both runs yield receipt SHA-256
`dd8e8f3cfd35947c3ea8c2f5989db4a93eeedb18e48c8583cf960108e65feb9c`.
There are no device operations. The proposed rows are distinct
from E1787 stride and the [E1807 packed VPH tables](https://github.com/ivica00/bionz-x-research/pull/219). Exact addresses
were also checked against main `ec44286517da` and the patch
views of #218, #219, #222, #223 and #220.

### verify.py

```python
"""Replay two original panel geometry decisions against scalar expectations."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4, UC_ARM_REG_SP

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, OBJ, RETURN = 0x10000000, 0x10001000, 0x10002000
SP = STACK + 0x800
PREP, BOX = 0x63A47DB0, 0x63A482A2
CONTROL, CONTROL_KIND, LIMIT = 0x644968B0, 0x644968BE, 0x6459087C
FLAG_ZERO, FLAG_OTHER = 0x64496ABC, 0x64496AC1
DISPLAY_MODE, PADDING = 0x6439CFFC, 0x6459087A


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual, expected))


def replay(image, spans, end, fixture, registers, expected):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in {a & ~4095 for a,_ in spans} | {end & ~4095}:
        cpu.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
        if page != RETURN:
            cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in {a & ~4095 for a,_ in fixture} | {STACK,OBJ}:
        cpu.mem_map(page,4096,UC_PROT_READ|UC_PROT_WRITE)
    for a,data in fixture:
        cpu.mem_write(a,data)
    for reg,v in [(UC_ARM_REG_SP,SP),(UC_ARM_REG_LR,RETURN|1),*registers]:
        cpu.reg_write(reg,v)
    seen, writes = [], []
    def step(vm,pc,width,_):
        seen.append(pc)
        if pc == end:
            vm.emu_stop()
        elif not any(a <= pc < pc+width <= b for a,b in spans):
            raise AssertionError(f"Unexpected original instruction at {pc:#x}")
    def store(vm,kind,a,n,v,_):
        if not SP-16 <= a < a+n <= SP:
            writes.append((a,n,v & ((1 << (8*n)) - 1)))
    cpu.hook_add(UC_HOOK_CODE,step)
    cpu.hook_add(UC_HOOK_MEM_WRITE,store)
    cpu.emu_start(spans[0][0]|1,0,count=80)
    expect(seen[-1],end)
    expect(writes,expected)
    expect(cpu.reg_read(UC_ARM_REG_SP),SP)
    return cpu


def prepare(image):
    runs = 0
    for flag,route,active,kind,extent,limit in product(
        (0,1,255),(0,1,2),(0,1),(1,2),(851,852,853,1023),(800,852)):
        shrink = flag != 0 and active != 0 and kind == route == 1 and extent > limit and extent >= 852
        changed = extent//2 if shrink else extent
        output = [(OBJ+12,2,changed)] if shrink else []
        output.append((FLAG_OTHER if flag else FLAG_ZERO,1,0))
        cpu = replay(image,[(PREP,0x63A47DEE),(0x63A43CF4,0x63A43D04),(0x63A515EC,0x63A515F4)],
                     RETURN,[(SP,bytes([flag])),(CONTROL,bytes([active])),(CONTROL_KIND,bytes([kind])),
                             (OBJ+12,pack("<H",extent)),(LIMIT,pack("<H",limit)),
                             (FLAG_ZERO,b"\xa5"),(FLAG_OTHER,b"\x5a")],
                     [(UC_ARM_REG_R0,OBJ),(UC_ARM_REG_R1,route)],output)
        returned = OBJ if not flag else 0 if not active else limit if kind == route == 1 else kind
        expect(cpu.reg_read(UC_ARM_REG_R0),returned)
        expect(bytes(cpu.mem_read(OBJ+12,2)),pack("<H",changed))
        expect(bytes(cpu.mem_read(FLAG_ZERO,1)),b"\xa5" if flag else b"\0")
        expect(bytes(cpu.mem_read(FLAG_OTHER,1)),b"\0" if flag else b"\x5a")
        runs += 1
    return runs


def boxes(image):
    runs = 0
    for request, display, parameter, edges in product(
        (0,3,4),(0,12),(7,8,511,512),((10,20,1000,800),(1,65534,30,600))):
        pad = 0 if request != 4 else (60 if display == 12 else parameter//8)
        output = tuple((v+delta*pad)&0xFFFF for v,delta in zip(edges,(1,1,-1,-1)))
        cpu = replay(image,[(BOX,0x63A4833E),(0x63A34DC0,0x63A34DC8),(0x63A515F8,0x63A51600)],
                     0x63D7994A,[(OBJ+0x14,pack("<I",request)),(SP+0x70,pack("<4H",*edges)),
                                 (SP+0x84,b"\xa5"*10),(DISPLAY_MODE,pack("<I",display)),
                                 (PADDING,pack("<H",parameter))],
                     [(UC_ARM_REG_R4,OBJ)],[(SP+0x84+2*i,2,v) for i,v in enumerate(output)])
        expect(cpu.reg_read(UC_ARM_REG_R0),SP+0x84)
        expect(bytes(cpu.mem_read(SP+0x84,10)),pack("<4H",*output)+b"\xa5\xa5")
        runs += 1
    return runs


if __name__ == "__main__":
    image = Path(sys.argv[1]).read_bytes()
    expect(sha256(image).hexdigest(),DIGEST)
    print(json.dumps({"image_sha256":DIGEST,"extent_cases":prepare(image),"box_cases":boxes(image)},indent=2))
```

The membership checker takes the image, the Phase 0 SQLite index and optionally the tracked settings-function ledger, in that order. Run it with the checkout root on PYTHONPATH.

### membership.py

```python
"""Check the panel entries in the Phase 0 index and at their original call sites."""
from hashlib import sha256
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

if not __debug__:
    raise ValueError('Run without -O to check all assertions.')
image = Path(sys.argv[1]).read_bytes()
digest = sha256(image).hexdigest()
assert digest == '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
base = 0x635c6000
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro', uri=True) as db:
    signals = avcam_shards._signals(db)
    assert signals['meta']['image_sha256'] == digest and len(signals['functions']) == 58144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
    rows = ((0x63a47db0,72,(0x63a48a30,0x63a48ad6)),
            (0x63a48264,1840,(0x63a489d6,0x63a48a42,0x63a48ae8)))
    for entry, size, sites in rows:
        row = db.execute('select size,region,origins from function where va=?',(entry,)).fetchone()
        assert row == (size,'code','prologue') and owners.get(entry,'9R') == '9R'
        for site in sites:
            insn, = disasm.disasm(image[site-base:site-base+4],site)
            assert (insn.mnemonic, insn.op_str) == ('bl',f'#{entry:#x}')
            assert db.execute('select callee_va,kind from call_edge where site_va=?',(site,)).fetchone() == (entry,'bl')
for ledger in sys.argv[3:]:
    text = Path(ledger).read_text().lower()
    assert all(f'{entry:08x}' not in text and str(entry) not in text for entry,_,_ in rows)
print('Two S9R entries and five original callers verified.')
```
