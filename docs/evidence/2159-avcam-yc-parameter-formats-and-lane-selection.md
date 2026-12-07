# E2159 — Nine YC parameter formats and their numerical inputs

E1796 connected one `APL_PARM` label to its selected 4K2K flag. The original ILCE-6400 2.00 image contains nine canonical formats. Thirteen original call sites in three YC routines account for all nine. The four numerical table reports appear twice. Each occurrence reads the same source and width, with a different place supplying the lane index.

| Local path | First call | Reporting flag | Observed selector and output |
| --- | --- | --- | --- |
| Acquire group | `0x6375360e` | bit 0 | `ACQUIRE_CORE` formats r5. Four following reports read their lane index from the word at sp+0x24. `ACQUIRE_FINISH` has no substitution. |
| Release group | `0x63753870` | bit 1 | `RELEASE_CORE` formats r4. The four table reports use r4 as their lane. `RELEASE_FINISH` has no substitution. |
| APL kick label | `0x637542b8` | bit 6 | `APL KICK CORE` formats r4. |

All three report gates read the byte at `0x644124f0`. `EN_APL_TABLE` reads one full word at `0x641d6484 + 4 × lane`. `BL_4K2K_FLAG`, `HME__COUNTER` and `TIMER__COUNT` read unsigned bytes at `0x6445dfba + lane`, `0x6445e00f + lane` and `0x6445dfbc + lane` respectively. The verifier exercises lanes 0 and 1 with distinguishable values in the companion lane and the other banks. The table-word fixtures include 0x100, 0x12345678 and 0x80000000. All seven numerical labels use lowercase hexadecimal and retain their trailing space. Both finish labels produce fixed text with no trailing space.

The replay starts at each local report setup. At the three group entrances it independently varies the reporting byte to verify the first report or the quiet skip. Each enabled replay executes the original formatter and verifies the complete bytes, terminator and length at its first text handoff. Every subsequent site in the acquire and release groups has its own independent local entry. Execution stops before the first text consumer in each case. Full group execution, the origin of the staged bank values, elapsed time and image-processing effects remain open. This establishes the local report arguments and formatting at DECOMPILED.

## Reproduction

Use Capstone 5.0.7, Unicorn 2.1.4, the corrected first-party SQLite index and two independent stock extractions. Both inputs are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the following scripts together and run from the repository root.

```sh
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
python "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" cec10191 7cc4f412
python "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" cec10191 7cc4f412
```

Each extraction produced 154 complete formatted handoffs and 28 quiet skips in 182 cases. The matching receipt SHA-256 is `c8f6f5d371a922bd3f518f52ec3d5da9ceec35ac97d97bfd2359c91d109058dd`. Membership independently resolves all thirteen format loads and calls, the four numerical bases on both paths, the three gate loads, the exact nine strings in the index, and the LOCATED grade on the specified revisions.

### verify.py

```python
"""Verify the stock YC parameter report labels and their numerical operands offline."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R4,
                               UC_ARM_REG_R5, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_LR)

BASE = 0x635c6000
SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
GATE, LOGGER, FORMATTED, OUTPUT = 0x644124f0, 0x6393ff0c, 0x6393ff30, 0x6393f794
STACK, SP = 0x13000000, 0x13003c00
SCRATCH = ((0x64166578, 0x64166eb8), (0x643aa2c0, 0x643aa2f6),
           (0x6455e6d4, 0x6455e6dc), (0x6455e73c, 0x6455e740))
CODE = (0x63753000, 0x63754000, 0x6393f000, 0x63ab7000, 0x63ab8000, 0x63ab9000,
        0x63abb000, 0x63abc000, 0x63abd000, 0x63abe000, 0x63abf000, 0x63ac1000,
        0x63ac2000, 0x63ac3000, 0x63ac4000, 0x635d8000, 0x635d9000)
DATA = (0x63ee8000, 0x63dd2000, 0x63e39000, 0x63e3a000, 0x63ed8000, 0x643a9000,
        0x64166000, 0x643aa000, 0x6455e000, 0x641d6000, 0x6445d000, 0x6445e000, GATE & ~4095)
LABELS = ('ACQUIRE_CORE', 'EN_APL_TABLE', 'BL_4K2K_FLAG', 'HME__COUNTER', 'TIMER__COUNT',
          'ACQUIRE_FINISH', 'RELEASE_CORE', 'RELEASE_FINISH', 'APL KICK CORE')
FORMATS = (0x63ee86c8, 0x63ee86ec, 0x63ee8710, 0x63ee8734, 0x63ee8758, 0x63ee877c,
           0x63ee87c7, 0x63ee87eb, 0x63ee8ba5)
BANKS = {1:(0x641d6484, 4), 2:(0x6445dfba, 1), 3:(0x6445e00f, 1), 4:(0x6445dfbc, 1)}

@dataclass(frozen=True)
class Site:
    label: int
    start: int
    call: int
    phase: int

SITES = (
    Site(0, 0x63753608, 0x6375360e, 1), Site(1, 0x63753612, 0x63753620, 1),
    Site(2, 0x63753624, 0x63753630, 1), Site(3, 0x63753634, 0x63753640, 1),
    Site(4, 0x63753644, 0x63753650, 1), Site(5, 0x63753654, 0x63753658, 1),
    Site(6, 0x6375386a, 0x63753870, 2), Site(1, 0x63753874, 0x63753880, 2),
    Site(2, 0x63753884, 0x6375388e, 2), Site(3, 0x63753892, 0x6375389c, 2),
    Site(4, 0x637538a0, 0x637538aa, 2), Site(7, 0x637538ae, 0x637538b2, 2),
    Site(8, 0x637542b2, 0x637542b8, 64))
GROUPS = {1:(0x637535fc, 0x6375365c), 2:(0x6375385c, 0x637538ba), 64:(0x637542a4, 0x637542bc)}

def stock(path):
    image = Path(path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    return image

def canonical(label):
    return 'YC: [APL_PARM] ' + LABELS[label] + ('' if label in (5, 7) else ' = 0x%x ')

class Replay:
    def __init__(self, image):
        self.image = image
        self.vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for page in CODE + DATA:
            writable = any(page == lo & ~4095 for lo, hi in SCRATCH)
            self.vm.mem_map(page, 4096, (5 if page in CODE else 1) | (2 if writable else 0))
            self.vm.mem_write(page, image[page - BASE:page - BASE + 4096])
        self.vm.mem_map(STACK, 0x4000, 3)
        self.vm.hook_add(UC_HOOK_CODE, self.instruction)
        self.vm.hook_add(UC_HOOK_MEM_WRITE, self.write)
        for addr, width in BANKS.values():
            self.vm.hook_add(UC_HOOK_MEM_READ, self.read, begin=addr, end=addr+2*width-1)
        self.vm.hook_add(UC_HOOK_MEM_READ, self.read, begin=GATE, end=GATE)
        self.vm.hook_add(UC_HOOK_MEM_READ, self.read, begin=SP+0x24, end=SP+0x27)

    def read(self, vm, kind, address, size, value, data):
        self.reads.append((address, size))

    def write(self, vm, kind, address, size, value, data):
        assert STACK <= address < address+size <= SP or any(
            lo <= address < address+size <= hi for lo, hi in SCRATCH), hex(address)

    def instruction(self, vm, pc, size, data):
        if pc == LOGGER:
            assert vm.reg_read(UC_ARM_REG_R0) == FORMATS[self.site.label]
            assert vm.reg_read(UC_ARM_REG_LR) == (self.site.call + 4) | 1
            if self.value is not None:
                assert vm.reg_read(UC_ARM_REG_R1) == self.value
            self.calls += 1
        elif pc == FORMATTED:
            self.buffer = vm.reg_read(UC_ARM_REG_SP)
            assert vm.reg_read(UC_ARM_REG_R0) == len(self.expected)
        elif pc == OUTPUT:
            assert self.buffer is not None
            actual = [vm.reg_read(reg) for reg in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
            assert actual == [1, self.buffer, len(self.expected)]
            assert bytes(vm.mem_read(self.buffer, 129)) == (self.expected+b'\0').ljust(129,b'\0')
            vm.emu_stop()
        else:
            assert self.start <= pc < pc+size <= self.site.call+4 or pc & ~4095 in CODE[2:], hex(pc)

    def run(self, site, lane, sample, gate=None):
        vm = self.vm
        self.site = site
        self.calls, self.buffer, self.reads = 0, None, []
        vm.mem_write(STACK, b'\xa5'*0x4000)
        for lo, hi in SCRATCH:
            vm.mem_write(lo, self.image[lo-BASE:hi-BASE])
        vm.reg_write(UC_ARM_REG_SP, SP)
        vm.reg_write(UC_ARM_REG_R1, 0x55)
        vm.reg_write(UC_ARM_REG_R4, lane)
        vm.reg_write(UC_ARM_REG_R5, 1-lane)
        vm.mem_write(SP+0x24, lane.to_bytes(4,'little'))
        expected_reads = []
        self.value = None
        if gate is not None:
            expected_reads.append((GATE, 1))
            vm.mem_write(GATE, bytes([gate]))
        if site.label in BANKS:
            if site.phase == 1:
                expected_reads.append((SP+0x24, 4))
            for other, (addr, width) in BANKS.items():
                mask = (1 << (8*width))-1
                selected = (sample if site.label == other else (sample + other + 11)) & mask
                values = [selected if i == lane else selected ^ mask for i in (0, 1)]
                vm.mem_write(addr, b''.join(v.to_bytes(width, 'little') for v in values))
                if site.label == other:
                    self.value = selected
                    expected_reads.append((addr+lane*width, width))
        elif site.label in (0, 6, 8):
            self.value = 1-lane if site.label == 0 else lane
        pattern = canonical(site.label)
        self.expected = (pattern if self.value is None else pattern % self.value).encode()
        self.start = site.start if gate is None else GROUPS[site.phase][0]
        stop = site.call+4 if gate is None else GROUPS[site.phase][1]
        vm.emu_start(self.start | 1, stop, count=60000)
        quiet = gate is not None and not gate & site.phase
        assert vm.reg_read(UC_ARM_REG_PC) == (stop if quiet else OUTPUT)
        assert self.calls == int(not quiet)
        assert self.reads == expected_reads
        if quiet:
            assert self.buffer is None and vm.reg_read(UC_ARM_REG_SP) == SP
        return None if quiet else self.expected.decode()

def main(path):
    replay = Replay(stock(path))
    rows = []
    for site in SITES:
        values = [0, 1, 0x12, 0x7f, 0x80, 0xfe, 0xff] if site.label in BANKS else [0]
        if site.label == 1:
            values += [0x100, 0x12345678, 0x80000000]
        for lane in (0, 1):
            for value in values:
                rows.append([site.start, lane, value, None, replay.run(site, lane, value)])
    for site in (SITES[0], SITES[6], SITES[-1]):
        for gate in (0, 1, 2, 4, 0x40, 0x41, 0x42, 0xff):
            for lane in (0, 1):
                rows.append([site.start, lane, 0, gate, replay.run(site, lane, 0, gate)])
    print(json.dumps(dict(image_sha256=SHA, formats=len(FORMATS), sites=len(SITES), cases=len(rows),
                          formatted=sum(r[-1] is not None for r in rows),
                          quiet=sum(r[-1] is None for r in rows),
                          case_sha256=sha256(json.dumps(rows).encode()).hexdigest()), sort_keys=True))

if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Check the canonical tagged strings, their literal anchors and the baseline grade."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, BANKS, FORMATS, GATE, GROUPS, LOGGER, SHA, SITES, canonical, stock

SHARD = 'docs/avcam-map/shards/S9R_residue.json'
# Each pair of original instructions loads the literal and adds the PC.
FORMAT_PAIRS = ((0x63753608,0x6375360c),(0x63753618,0x6375361e),(0x6375362a,0x6375362e),
                (0x6375363a,0x6375363e),(0x6375364a,0x6375364e),(0x63753654,0x63753656),
                (0x6375386a,0x6375386e),(0x63753876,0x6375387a),(0x63753886,0x6375388a),
                (0x63753894,0x63753898),(0x637538a2,0x637538a6),(0x637538ae,0x637538b0),
                (0x637542b2,0x637542b6))
OWNERS = {1:0x637534cc, 2:0x637536b0, 64:0x63753948}

def main(path, index, *refs):
    image = stock(path)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    def op(pc):
        insn = next(decoder.disasm(image[pc-BASE:pc-BASE+4], pc))
        return insn.mnemonic, insn.op_str
    def pic(load, add):
        mnemonic, operands = op(load)
        reg, offset = operands.split(', [pc, #')
        assert mnemonic in ('ldr', 'ldr.w') and op(add) == ('add', reg+', pc')
        literal = ((load+4) & ~3) + int(offset[:-1], 0)
        return (unpack_from('<I', image, literal-BASE)[0] + add+4) & 0xffffffff
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        formats = db.execute('SELECT s.va,s.text FROM string_tag t JOIN string s ON s.va=t.string_va '
                             'WHERE t.tag=? ORDER BY s.va', ('APL_PARM',)).fetchall()
        assert formats == [(va,canonical(i)) for i,va in enumerate(FORMATS)]
        for label, va in enumerate(FORMATS):
            fmt = canonical(label).encode() + bytes(1)
            assert image[va-BASE:va-BASE+len(fmt)] == fmt
        for site, (load, add) in zip(SITES, FORMAT_PAIRS, strict=True):
            assert pic(load, add) == FORMATS[site.label]
            assert op(site.call) == ('bl', f'#{LOGGER:#x}')
            owner = OWNERS[site.phase]
            size, = db.execute('SELECT size FROM function WHERE va=?',(owner,)).fetchone()
            assert owner <= site.start <= load < add < site.call < owner+size
    for site in SITES:
        if site.label in BANKS:
            assert pic(site.start,site.start+4) == BANKS[site.label][0]
    for start,end in GROUPS.values():
        assert pic(start,start+2) == GATE
    for ref in refs or ('cec10191',):
        rows=json.loads(subprocess.check_output(['git','show',f'{ref}:{SHARD}']))['items']['tags']
        row, = [r for r in rows if r['tag']=='APL_PARM']
        assert row['strings']==9 and row['state']=='LOCATED' and 'E1796' in row['notes']
        occupied=subprocess.check_output(['git','ls-tree','-r','--name-only',ref,'docs/evidence']).splitlines()
        assert not any(Path(line.decode()).name.startswith('2159-') for line in occupied)
    print(json.dumps(dict(tag='APL_PARM', formats=9, sites=13, refs=refs or ['cec10191'])))
if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
