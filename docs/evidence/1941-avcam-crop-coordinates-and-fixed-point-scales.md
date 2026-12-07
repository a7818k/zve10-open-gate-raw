# E1941 — Crop-coordinate periods, dimension records and fixed-point scales

The input is the packaged ILCE-6400 v2.00 ORIL image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index has 58,144 entries and SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`.

E1883's translation ledger identifies two photographic leads. Camera-build addresses `0x6376e17c` and `0x63ce2232` correspond to updater entries `0x6375f464` and `0x63cd0866`. Two updater callers each call both entries. The latter entry calls the coordinate helper `0x63cd07e4`. The verifier executes original updater code for all three operations, including the stock unsigned division and remainder routines. The translation table supplies identity and prior context. All numerical results below come from the updater image.

| Updater entry | Indexed bytes | Evidence | S9R grade |
| --- | ---: | --- | --- |
| `0x63cd07e4` | 130 | Two coordinate words and their exact write order | SPEC_READY |
| `0x63cd0866` | 150 | Mode-dependent 32-byte dimension record | SPEC_READY |
| `0x6375f464` | 148 | Four fixed-point output words on the admitted path and a separate report boundary | DECOMPILED |

## Coordinate adjustment

The helper takes last column, row, horizontal offset and row shift in r0 through r3. Two stacked pointers receive the output words. For the tested nonzero periods, `period = last_column + 1`. If the horizontal offset is zero, the first word is zero and the second is either zero for zero shift or `row + 1 − shift` otherwise. For positive offset, the first word is `(−offset) mod period`. The second is `row − shift − floor((offset − 1) / period)` narrowed to 32 bits. On a nonzero remainder after at least one whole period, the first output receives the remainder before being overwritten by its complement. At return, r0 is the last column for offset below the period and the unsigned quotient of offset divided by period otherwise. The 342 runs exercise zero, exact multiples and intervening offsets for six periods, including one.

## Dimension record

For positive input dimensions the builder multiplies width and height by the pair in the table. Its fifth argument points to eight writable words.

| Selector | Variant | Width factor | Height factor | Flag |
| --- | --- | ---: | ---: | ---: |
| 3 or 4 | zero | 20 | 3 | 0 |
| 3 or 4 | nonzero | 14 | 1 | 0 |
| All other tested selectors | selector 6 or 8, or variant 1 | 21 | 2 | 1 |
| All remaining tested combinations | | 12 | 6 | 1 |

Let `c = scaled_width − 1` and `h = scaled_height`. The eight words are `(c << 16) + h + 2`, zero, `(c << 16) + h − 1`, zero, the same packed extent again, the packed coordinate result, the flag, and zero. The coordinate helper receives `(c, h+2, 3*flag, 0)` and writes the two values used for the sixth word. The 192 calls cover selectors 0–11, four variants and four dimension pairs. All eight stores, their order and untouched neighbors are checked. The fixture admits dimensions for which the last column and scaled height plus two both fit in 16 bits.

The first oracle expected r0 to retain the selector at return. The original stores its local output pointer over the saved r0 stack slot at `0x63cd08c0`. The corrected replay checks the observed value `entry SP − 28`, all eight record words and the restored SP. The pointer is a register observation on return. No use by a caller is attributed to it.

## Fixed-point scales

The independent model in the verifier computes four unsigned output words for the admitted positive-dimension branch. For input width and height greater than one, the initial scales divide `0x18000 × horizontal_span` by `width − 1` and `0x20000 × vertical_span` by `height − 1`. For horizontal scale x, the residual is the low word of 0x18000 minus floor(u32((width − 1) × x) / horizontal_span). For vertical scale y, use 0x20000, height and the vertical span in the corresponding formula. Here u32 retains the low 32 bits. The centered outputs use separate logical right shifts by one for the scale and its residual. The vertical result also subtracts the origin term `floor(offset × vertical_scale / vertical_span)`. Multiplication, subtraction and stores follow native word width. The original returns one after the fourth store.

Of 72 cases, 40 complete all four writes and restore the original SP and saved registers. For the other 32 cases, an offset equal to or above the vertical span reaches the reporting call at `0x6375f478`. The verifier stops before that call and checks all outputs are untouched. The behavior of that reporting route beyond this boundary and the physical interpretation of the coordinates remain open.

## Reproduction

The SQLite index records the source filename in its metadata. Membership accepts the recorded index SHA-256 or the equivalent logical contents under a different input path. The logical SHA-256 is `c7774511663c2b12c50b6933eca19b3e7e54bd1fbf29ba227bad88c6c6c11c0f`. It covers the column names and sorted rows in all eleven tables, omitting only `meta.image_path`.

Use Python, Unicorn 2.1.4 and Capstone 5.0.7 with the corrected index. Run membership from the repository root. The programs use private stack and output records. The original division routines execute normally on the tested nonzero divisors. Each replay has a 2,500-instruction limit and verifies its native return or stated stop.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Both stock extractions yielded the same 606-case receipt with SHA-256 `d382cbb65a6ee17d95ee96173b8bb9533fbba973e91672b8f69e0793afe105a4`. Main `df6185b3`, pending changes through #372 and earlier proposal ledgers contain no prior function grade for these three exact entries. E1883's two translated references remain separate provenance.

### verify.py

```python
"""Replay three stock crop-coordinate routines against independent integer models."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack, unpack
import json
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FIXED, PHASE, RECORD = 0x6375f464, 0x63cd07e4, 0x63cd0866
REJECT = 0x6375f478
STACK, DEST, RETURN = 0x10000000, 0x11000000, 0x12000000
SP = STACK + 0x800
OUTPUT = DEST + 0x20
MASK = 0xffffffff
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(12)]
CODE = ((FIXED, 0x6375f4f0), (PHASE, 0x63cd0846), (RECORD, 0x63cd08fa),
        (0x635d9b28, 0x635d9d7a), (0x635d9d84, 0x635d9d9e))
POINTERS = tuple(OUTPUT + 4*i for i in range(4))


def phase_words(last_column, row, offset, row_shift):
    period = last_column + 1
    if offset == 0:
        return (0, (row + 1 - row_shift if row_shift else 0) & MASK)
    return ((-offset) % period, (row - row_shift - (offset-1)//period) & MASK)


def record_words(mode, variant, width, height):
    if mode in (3, 4):
        xscale, yscale, flag = (14, 1, 0) if variant else (20, 3, 0)
    elif mode in (6, 8) or variant == 1:
        xscale, yscale, flag = 21, 2, 1
    else:
        xscale, yscale, flag = 12, 6, 1
    col = width*xscale - 1
    rows = height*yscale
    span = (col << 16) + rows - 1
    column_offset, row_offset = phase_words(col, rows+2, 3*flag, 0)
    return tuple(x & MASK for x in ((col << 16)+rows+2, 0, span, 0, span,
                                    (column_offset << 16)+row_offset, flag, 0))


def fixed_words(width, height, offset, hspan, vspan):
    def low(value):
        return value & MASK
    x = low(0x18000*hspan)//(width-1)
    correction_x = low(0x18000 - low((width-1)*x)//hspan)
    y = low(0x20000*vspan)//(height-1)
    correction_y = low(0x20000 - low((height-1)*y)//vspan)
    return (x, low((x>>1) + (correction_x>>1)), y,
            low((y>>1) - low(offset*y)//vspan + (correction_y>>1)))


def replay(image, entry, args, stack_args, words, expected_r0, reject=False):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    for page in sorted({a & ~4095 for lo, hi in CODE for a in (lo, hi-1)}):
        vm.mem_map(page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (STACK, DEST):
        vm.mem_map(page, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    initial = bytes([0xba])*96
    vm.mem_write(DEST, initial)
    vm.mem_write(SP, pack('<' + 'I'*len(stack_args), *stack_args))
    saved = tuple(0x18000400+i for i in range(8))
    for reg, value in zip(REGS, (*args, *saved)):
        vm.reg_write(reg, value)
    vm.reg_write(arm.UC_ARM_REG_LR, RETURN|1)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    stores = []
    stop = REJECT if reject else RETURN

    def step(machine, pc, size, unused):
        assert any(lo <= pc < pc+size <= hi for lo,hi in CODE), hex(pc)

    def memory(machine, kind, address, size, value, unused):
        if SP-128 <= address < address+size <= SP:
            return
        if SP <= address < address+size <= SP+4*len(stack_args):
            assert kind == uc.UC_MEM_READ
            return
        if address == 0x6375f4f0 and size == 4 and kind == uc.UC_MEM_READ:
            assert reject
            return
        assert kind == uc.UC_MEM_WRITE and size == 4
        assert OUTPUT <= address < OUTPUT+4*len(words)
        stores.append((address-OUTPUT, value & MASK))

    vm.hook_add(uc.UC_HOOK_CODE, step)
    vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(entry|1, stop, count=2500)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
    expected = bytearray(initial)
    for i, word in enumerate(words):
        expected[32+4*i:36+4*i] = pack('<I', word)
    assert vm.mem_read(DEST,len(initial)) == expected
    if not reject:
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(reg) for reg in REGS[4:12]] == list(saved)
        assert vm.reg_read(REGS[0]) == expected_r0, (hex(entry),args,hex(vm.reg_read(REGS[0])),hex(expected_r0))
    if entry == PHASE:
        period = args[0]+1
        first = [(0, words[0])]
        if args[2] >= period and args[2] % period:
            first.insert(0, (0,args[2] % period))
        assert stores == [*first, (4,words[1])]
    elif entry == RECORD:
        order = (0,4,12,8,16,24,28,20)
        assert stores == [(index,words[index//4]) for index in order]
    else:
        assert stores == [(4*i, w) for i,w in enumerate(words)]
    return [hex(entry),list(args),list(words),hex(stop)]


def run(image):
    results = []
    for last,row,row_shift in product((0,1,4,15,319,1919),(0,1,719),(0,1,3)):
        period = last+1
        for offset in sorted({0,1,period-1,period,period+1,2*period,2*period+3}):
            args = (last,row,offset,row_shift)
            returned = last if offset < period else offset//period
            results.append(replay(image,PHASE,args,POINTERS[:2],phase_words(*args),returned))
    for mode,variant,(width,height) in product(range(12),(0,1,2,255),((1,1),(32,27),(160,90),(300,400))):
        args = (mode,variant,width,height)
        results.append(replay(image,RECORD,args,(OUTPUT,),record_words(*args),SP-28))
    for (w,h),(hs,vs) in product(((2,2),(160,120),(1920,1080),(6000,4000)),
                                 ((1,1),(16,9),(120,80),(2999,2011))):
        for off in sorted({0, vs//2, vs-1, vs, vs+1}):
            args = (w,h,off,hs)
            reject = off >= vs
            words = () if reject else fixed_words(*args,vs)
            results.append(replay(image,FIXED,args,(vs,*POINTERS),words,1,reject))
    groups = {hex(entry):sum(row[0]==hex(entry) for row in results) for entry in (FIXED,PHASE,RECORD)}
    return {'image_sha256':SHA, 'cases':groups, 'stops_before_report':sum(row[3]==hex(REJECT) for row in results),
            'ordered_cases_sha256':sha256(json.dumps(results,separators=(',',':')).encode()).hexdigest()}


if __name__ == '__main__':
    data = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    print(json.dumps(run(data),indent=2))
```

### membership.py

```python
"""Verify stock crop entries, original direct calls and cross-build lead identities."""
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635c6000
IMAGE = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX = 'c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be'
ROWS = {0x6375f464:148, 0x63cd07e4:130, 0x63cd0866:150}
EDGES = ((0x63760744,0x637605f4,0x6375f464), (0x63cd0e50,0x63cd0dce,0x6375f464),
         (0x637607dc,0x637605f4,0x63cd0866), (0x63cd0ee4,0x63cd0dce,0x63cd0866),
         (0x63cd090c,0x63cd08fc,0x63cd0866), (0x63cd08d4,0x63cd0866,0x63cd07e4))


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


def verify(image, database, table):
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE
    if sha256(database.read_bytes()).hexdigest()!=INDEX:
        assert index_content_hash(database)=="c7774511663c2b12c50b6933eca19b3e7e54bd1fbf29ba227bad88c6c6c11c0f"
    with avcam_shards._connect(database) as db:
        signals = avcam_shards._signals(db)
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert signals['meta']['image_sha256']==IMAGE and len(signals['functions'])==58144
        for va,size in ROWS.items():
            assert owners.get(va,'9R')=='9R'
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(va,)).fetchall()==[(size,'code','prologue')]
        decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
        for site,owner,target in EDGES:
            insn,=decoder.disasm(image[site-BASE:site-BASE+4],site)
            assert (insn.mnemonic,insn.op_str)==('bl',f'#{target:#x}')
            assert db.execute('SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?',(site,)).fetchall()==[(owner,target,'bl')]
    translations={r['camera_va']:r for r in map(json.loads,table.read_text().splitlines())}
    for camera,map_va in [('0x6376e17c','0x6375f464'),('0x63ce2232','0x63cd0866')]:
        row=translations[camera]
        assert row['method']=='function-exact' and row['usable'] and row['map_va']==map_va
    assert all(f'{va:08x}' not in Path('docs/avcam-map/setting-functions.jsonl').read_text().lower() for va in ROWS)
    print(json.dumps({'shard':'9R','sizes':{hex(va):n for va,n in ROWS.items()},
                      'verified_call_sites':[hex(site) for site,_,_ in EDGES]}, indent=2))


if __name__=='__main__':
    verify(Path(sys.argv[1]).read_bytes(),Path(sys.argv[2]),Path('docs/avcam-map/camera-build-xrefs.jsonl'))
```
