# E1942 — Five autofocus and parallax setting comparisons

The five S9R tags below each occur in one diagnostic format in the stock ILCE-6400 v2.00 ORIL image. The image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index has SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`. The original shard notes identify the format references. This replay establishes each local comparison, equality path and first-mismatch report boundary from its original checker entry, following the diagnostic grading used in E0771 and E0780.

| Tag | Checker entry | Saved offset and type | Request offset and type | Original compare | Format |
| --- | --- | --- | --- | --- | --- |
| `parallax_calibration_drive` | `0x63bd86a4` | +0x74f, s8 | +8, s8 | `0x63bd86ba` | `0x63f7fd3f` |
| `parallax_calibration_mode` | `0x63bd86d8` | +0x754, u32 | +8, u8 | `0x63bd86ec` | `0x63f7fd86` |
| `af_adjust_mode` | `0x63bd8844` | +0x514, u32 | +8, u8 | `0x63bd885a` | `0x63f7ff30` |
| `af_adjust_value_user` | `0x63bd8844` | +0x518, s8 | +9, s8 | `0x63bd8872` | `0x63f7ff6b` |
| `af_adjust_value_service` | `0x63bd8844` | +0x523, s8 | +0x14, s8 | `0x63bd888a` | `0x63f7ffac` |

All three checkers execute the stock getter at `0x63be0c7c` and test whether their full-width second argument is one. The getter resolves the saved-state base to `0x64407c40`. The emulator places synthetic values at that address and uses a separate private request record. Both records are read-only. With a marker other than one, the original returns without reading either record. Marker one checks the listed fields with their native widths and sign extensions. A saved word can disagree with an otherwise matching request byte solely because of its upper bits.

The AF adjustment checker examines mode, user value and service value in that order. Each run stops at the first mismatch. On the first or second mismatch the original calls the reporting routine with its own stack frame still active. On the third it restores its frame before the tail branch. Both parallax comparisons also tail-branch on mismatch. At the report boundary the replay verifies r0 (format), r1 (checker name), r2 (saved value), r3 (request value), SP and the link register. A fully equal record returns with its saved registers and SP restored.

The 3,095 cases cover every request byte separately for all five fields, equal values, sign changes, two word fields with differences confined to their upper bits, five non-one marker values per checker and all eight patterns of mismatch for the three AF fields. There were 1,296 native returns and 1,799 stops before the reporting routine. The verifier checks the ordered field reads and operand values in each case. The diagnostic contract ends at its return or first report. Report effects, later execution after a report and physical calibration behavior remain open.

These five canonical tags move from LOCATED to DECOMPILED. No command or function grade is claimed.

## Reproduction

The SQLite index records the source filename in its metadata. Membership accepts the recorded index SHA-256 or the equivalent logical contents under a different input path. The logical SHA-256 is `c7774511663c2b12c50b6933eca19b3e7e54bd1fbf29ba227bad88c6c6c11c0f`. It covers the column names and sorted rows in all eleven tables, omitting only `meta.image_path`.

Run from the repository root with Python, Unicorn 2.1.4 and Capstone 5.0.7. Save both Python blocks in one directory. The membership verifier checks the baseline tag grades on main `df6185b3`, one indexed format per tag, the original checker identities, source strings, compares and report transfers.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Both independently extracted images produce receipt SHA-256 `9df4fbf52c492100f3ba961a6f645067c991844b3fb7a0431ea43fc9914102a4`.

### verify.py

```python
"""Replay the original comparison paths for five photographic settings diagnostics."""
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16_674_456
SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
STATE, GETTER, REPORT = 0x64407c40, 0x63be0c7c, 0x6393ff0c
REQUEST, STACK, RETURN = 0x10000000, 0x11000000, 0x12000000
SP = STACK + 0x800
REGS = [getattr(arm,f'UC_ARM_REG_R{i}') for i in range(12)]
MASK = 0xffffffff


@dataclass(frozen=True)
class Field:
    tag: str
    saved: int
    offset: int
    width: int
    fmt: int
    compare: int
    transfer: int
    tail: bool

    def operand(self, value):
        return (value-256 if self.width==1 and value>=128 else value) & MASK


DRIVE, MODE, ADJUST = 0x63bd86a4, 0x63bd86d8, 0x63bd8844
FIELDS = {
    DRIVE: (Field('parallax_calibration_drive',0x74f,8,1,0x63f7fd3f,0x63bd86ba,0x63bd86ca,True),),
    MODE: (Field('parallax_calibration_mode',0x754,8,4,0x63f7fd86,0x63bd86ec,0x63bd86fc,True),),
    ADJUST: (Field('af_adjust_mode',0x514,8,4,0x63f7ff30,0x63bd885a,0x63bd8866,False),
             Field('af_adjust_value_user',0x518,9,1,0x63f7ff6b,0x63bd8872,0x63bd887e,False),
             Field('af_adjust_value_service',0x523,0x14,1,0x63f7ffac,0x63bd888a,0x63bd889a,True)),
}
NAME = {DRIVE:0x63f85fcc, MODE:0x63f8619d, ADJUST:0x63f862c4}
CODE = {DRIVE:(DRIVE,0x63bd86d0),MODE:(MODE,0x63bd8702),ADJUST:(ADJUST,0x63bd88a0)}
POOL = {DRIVE:(0x63bd86d0,0x63bd86d8),MODE:(0x63bd8704,0x63bd870c),ADJUST:(0x63bd88a0,0x63bd88b8)}


def replay(image, entry, marker, saved, requested):
    fields = FIELDS[entry]
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    for page in {entry & ~4095, GETTER & ~4095}:
        vm.mem_map(page,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(REQUEST,4096,uc.UC_PROT_READ)
    vm.mem_map((STATE+fields[0].saved)&~4095,4096,uc.UC_PROT_READ)
    vm.mem_map(STACK,4096,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    for field, old, new in zip(fields,saved,requested):
        vm.mem_write(STATE+field.saved,old.to_bytes(field.width,'little'))
        vm.mem_write(REQUEST+field.offset,bytes([new]))
    preserved = tuple(0x1701e400+i for i in range(8))
    for reg,value in zip(REGS,(REQUEST,marker,0xdf,0xbf,*preserved)):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    expected_reads,expected_comparisons=[],[]
    first=None
    if marker==1:
        for field,old,new in zip(fields,saved,requested):
            expected_reads.extend([(STATE+field.saved,field.width),(REQUEST+field.offset,1)])
            expected_comparisons.append((field.compare,field.operand(old),field.operand(new)))
            if old!=new:
                first=field
                break
    target=REPORT if first else RETURN
    reads,comparisons,pcs=[],[],[]
    compare_pcs={field.compare for field in fields}

    def step(machine,pc,size,unused):
        assert any(lo<=pc<pc+size<=hi for lo,hi in (CODE[entry],(GETTER,GETTER+6))),hex(pc)
        pcs.append(pc)
        if pc==entry+10:
            assert machine.reg_read(REGS[0])==STATE
        if pc in compare_pcs:
            comparisons.append((pc,machine.reg_read(REGS[2]),machine.reg_read(REGS[3])))

    def memory(machine,kind,address,size,value,unused):
        if SP-16<=address<address+size<=SP:
            return
        assert kind==uc.UC_MEM_READ
        if any(lo<=address<address+size<=hi for lo,hi in (POOL[entry],(GETTER+8,GETTER+12))):
            return
        reads.append((address,size))

    vm.hook_add(uc.UC_HOOK_CODE,step)
    vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,target,count=96)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==target and pcs.count(GETTER)==1
    assert reads==expected_reads and comparisons==expected_comparisons
    if first:
        _,old,new=comparisons[-1]
        assert tuple(vm.reg_read(r) for r in REGS[:4])==(first.fmt,NAME[entry],old,new)
        assert pcs[-1]==first.transfer
        assert vm.reg_read(arm.UC_ARM_REG_LR)==(RETURN|1 if first.tail else (first.transfer+4)|1)
    if not first or first.tail:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(r) for r in REGS[4:12])==preserved
    else:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-16
    return (first.tag if first else 'returned',comparisons,reads)


def run(image):
    counts=Counter()
    trace=sha256()
    def check(entry,marker,old,new):
        outcome=replay(image,entry,marker,old,new)
        counts[outcome[0]]+=1
        trace.update(json.dumps([entry,marker,old,new,outcome],separators=(',',':')).encode()+b'\n')
    for entry,fields in FIELDS.items():
        n=len(fields)
        for i,field in enumerate(fields):
            for new_value in range(256):
                values=[(75+j*37)&255 for j in range(n)]
                values[i]=new_value
                cases=(new_value,new_value^128)
                if field.width==4:
                    cases += (0x80000100|new_value,)
                for old_value in cases:
                    old=values.copy()
                    old[i]=old_value
                    check(entry,1,old,values)
        for marker in (0,2,255,0x101,0xffffffff):
            check(entry,marker,[0xea]*n,[0x13]*n)
    for mask in range(8):
        new=[0x80,0xff,0x7f]
        old=[v^int(bool(mask & (1<<i))) for i,v in enumerate(new)]
        check(ADJUST,1,old,new)
    return {'image_sha256':SHA,'cases':sum(counts.values()),'outcomes':dict(sorted(counts.items())),
            'ordered_observations_sha256':trace.hexdigest()}


if __name__=='__main__':
    data=Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(data)==SIZE and sha256(data).hexdigest()==SHA
    print(json.dumps(run(data),indent=2))
```

### membership.py

```python
"""Verify the five canonical tags, their stock text, and original checker ownership."""
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SIZE, SHA, FIELDS, NAME, DRIVE, MODE, ADJUST, GETTER, REPORT

INDEX = 'c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be'
BASELINE = 'df6185b364259e5473c51315fd71735096ee927d'
SHARD = 'docs/avcam-map/shards/S9R_residue.json'


def index_content_hash(database):
    fingerprint = sha256()
    with sqlite3.connect(database.resolve().as_uri()+'?mode=ro',uri=True) as db:
        tables = ('call_edge','command','function','literal_ref','meta','mmio_ref','region',
                  'string','string_pointer','string_ref','string_tag')
        assert tuple(row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"))==tables
        for table in tables:
            columns = [r[1] for r in db.execute(f'PRAGMA table_info("{table}")')]
            fingerprint.update(json.dumps([table,columns],separators=(',',':')).encode()+b'\n')
            order = ','.join(str(i) for i in range(1,len(columns)+1))
            condition = "WHERE key!='image_path'" if table=='meta' else ''
            for row in db.execute(f'SELECT * FROM "{table}" {condition} ORDER BY {order}'):
                fingerprint.update(json.dumps(row,separators=(',',':')).encode()+b'\n')
    return fingerprint.hexdigest()


def verify(image, database, ref):
    assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
    if sha256(database.read_bytes()).hexdigest()!=INDEX:
        assert index_content_hash(database)=="c7774511663c2b12c50b6933eca19b3e7e54bd1fbf29ba227bad88c6c6c11c0f"
    prior=json.loads(subprocess.check_output(['git','show',ref+':'+SHARD]))
    rows={r['tag']:r for r in prior['items']['tags']}
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def insn(pc):
        i=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str

    def label(pc):
        return image[pc-BASE:pc-BASE+120].split(b'\0',1)[0].decode('ascii')

    checks = {DRIVE:(0x4078,'CheckSetParallaxCalibrationDrive',52),
              MODE:(0x40b1,'CheckSetParallaxCalibrationMode',52),
              ADJUST:(0x4083,'CheckSetAfAdjust',116)}
    with avcam_shards._connect(database) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        for owner,(identifier,checker_name,size) in checks.items():
            assert db.execute('SELECT command_id FROM command WHERE checker=?',(owner|1,)).fetchall()==[(identifier,)]
            assert db.execute('SELECT size,origins FROM function WHERE va=?',(owner,)).fetchall()==[(size,'command-checker,prologue')]
            assert label(NAME[owner])==checker_name
            assert insn(owner+6)==('bl',f'#{GETTER:#x}')
            for field in FIELDS[owner]:
                assert (rows[field.tag]['strings'],rows[field.tag]['state'])==(1,'LOCATED')
                assert db.execute('SELECT string_va FROM string_tag WHERE tag=?',(field.tag,)).fetchall()==[(field.fmt,)]
                assert label(field.fmt)==f'FW: LiroSeq ParamCheckErr@%s[{field.tag}] cur:%d req:%d'
                assert insn(field.compare)==('cmp','r2, r3')
                assert insn(field.transfer)==('b.w' if field.tail else 'bl',f'#{REPORT:#x}')
    print(json.dumps({'baseline':ref,'tags':sorted(field.tag for fs in FIELDS.values() for field in fs),
                      'checker_entries':[hex(x) for x in checks]},indent=2))


if __name__=='__main__':
    verify(Path(sys.argv[1]).read_bytes(),Path(sys.argv[2]),sys.argv[3] if len(sys.argv)>3 else BASELINE)
```
