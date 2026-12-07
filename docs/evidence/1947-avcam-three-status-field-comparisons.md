# E1947 — Three saved status-field comparisons

The packaged ILCE-6400 v2.00 ORIL has 16,674,456 bytes, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected S9R index associates one canonical format and one enclosing comparison with each tag. The names below come from the original format and name string references.

| Canonical tag | Checker entry | Saved record offset | Exact format | Equality or gate bypass | Mismatch stop |
| --- | --- | --- | --- | --- | --- |
| `DetectPowerOffFactor` | `0x63bd8a78` | `+0x870` | `0x63f801e4` | `0x63bd8aa0` | `0x63bd8a98` |
| `FallDetectionMode` | `0x63bd911c` | `+0x874` | `0x63f80acb` | `0x63bd9144` | `0x63bd913c` |
| `PowerStatus` | `0x63bda988` | `+0x844` | `0x63f82a6a` | `0x63bda9b0` | `0x63bda9a8` |

Each replay begins at entry+10, after the earlier native call. It stages the saved record pointer in r0, the request record pointer in r4 and the marker word in r5. A marker other than exactly one bypasses the comparison without reading either fixture. With marker one, the original compares the entire saved word with the zero-extended request byte at +8. Equality bypasses the diagnostic. Inequality loads the exact original format and checker name into r0 and r1, and preserves the saved word and request byte in r2 and r3. The original mismatch epilogue restores saved registers before the subsequent tail branch. Replay stops before either epilogue. The earlier saved record source and logger remain outside this proof.

The 5,120 fixtures per tag test every request byte and four independently staged saved words. Two differ only in high bits, which distinguishes comparison of the full 32-bit word from truncation to a byte. The five markers include 0, 1, 2, 0x10000001 and 0xffffffff. The high-bit marker with low byte one distinguishes the word gate. Each tag has 4,096 marker bypasses, 256 equal cases and 768 mismatches. The verifier checks every executed PC, exact memory-read PCs and widths, original outgoing values and zero guest writes. Code runs RX and both fixture pages are read-only.

These local comparisons support DECOMPILED for the three singleton diagnostic tags under the E0771 grading scope. No command, function, physical behavior or setting-value semantics are inferred. Main `df6185b3` lists all three as LOCATED. The checked pending topic diffs do not promote them.

Use Python with Unicorn 2.1.4. Membership additionally requires Capstone 5.0.7. From the repository root, build the corrected SQLite index in a new local output directory using the packaged image. This records the original command-table checker column. Set `PACKET` to the directory containing the two programs.

```sh
INDEX_DIR=artifacts/analysis/status-field-reproduction
python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out "$INDEX_DIR"
AVCAM_INDEX="$INDEX_DIR/avcam_map.sqlite"
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" df6185b3
```

Each original image extraction produces a 15,360-case receipt with SHA-256 `6eeaf07d64311240f143f614368468d31a02b03804c7c2ec56e3b7cf4ca1730a`.

### verify.py

```python
"""Verify three stock saved/request comparison windows in offline private RAM."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CODE0,STATE,REQUEST=0x63bd8000,0x12000000,0x12001000

@dataclass(frozen=True)
class Row:
    tag:str
    cid:int
    entry:int
    offset:int
    fmt:int
    checker_name:str

ROWS=(
    Row("DetectPowerOffFactor",0x4097,0x63bd8a78,0x870,0x63f801e4,"CheckSetPowerOffDetect"),
    Row("FallDetectionMode",0x40b4,0x63bd911c,0x874,0x63f80acb,"CheckSetFallDetectionMode"),
    Row("PowerStatus",0x410a,0x63bda988,0x844,0x63f82a6a,"CheckSetPowerStatus"),
)
def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image

def verify(image):
    vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    vm.mem_map(CODE0,0x3000,UC_PROT_READ|UC_PROT_EXEC)
    vm.mem_write(CODE0,image[CODE0-BASE:CODE0-BASE+0x3000])
    vm.mem_map(STATE,4096,UC_PROT_READ)
    vm.mem_map(REQUEST,4096,UC_PROT_READ)
    regs=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(6))
    initial=vm.context_save()
    trace=[]
    stopped=[]
    footprint=[]
    allowed=set()
    terminals=set()
    def instruction(machine,pc,size,_):
        if pc in terminals:
            stopped.append(pc)
            machine.emu_stop()
            return
        assert pc in allowed
        trace.append(pc)
    def memory(machine,kind,addr,size,value,_):
        assert kind==UC_MEM_READ
        footprint.append((machine.reg_read(arm.UC_ARM_REG_PC),addr,size))
    vm.hook_add(UC_HOOK_CODE,instruction)
    vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)
    results=[]
    for row in ROWS:
        entry=row.entry
        allowed=set(entry+i for i in (10,12,14,18,20,22,24,26,28,30))
        terminals={entry+32,entry+40}
        old_address=STATE+row.offset
        first_literal=((entry+28)&~3)+0x10
        second_literal=((entry+30)&~3)+0x14
        name_va=(int.from_bytes(image[second_literal-BASE:second_literal-BASE+4],'little')+entry+34)&0xffffffff
        name=image[name_va-BASE:].split(b'\0',1)[0].decode()
        assert name==row.checker_name
        counts=dict(bypass=0,equal=0,mismatch=0)
        digest=sha256()
        for marker in (0,1,2,0x10000001,0xffffffff):
            for new in range(256):
                for old in (new,new^1,0x12345600|new,0xffffff00|new):
                    vm.context_restore(initial)
                    for index,value in ((0,STATE),(4,REQUEST),(5,marker)):
                        vm.reg_write(regs[index],value)
                    vm.mem_write(old_address,pack('<I',old))
                    vm.mem_write(REQUEST+8,bytes((new,)))
                    expected_trace=[entry+10,entry+12]
                    expected_reads=[]
                    group='bypass'
                    if marker==1:
                        expected_trace.extend(entry+i for i in (14,18,20,22))
                        expected_reads.extend(((entry+14,old_address,4),(entry+18,REQUEST+8,1)))
                        group='equal'
                        if old!=new:
                            group='mismatch'
                            expected_trace.extend(entry+i for i in (24,26,28,30))
                            expected_reads.extend(((entry+24,first_literal,4),(entry+26,second_literal,4)))
                    trace.clear()
                    stopped.clear()
                    footprint.clear()
                    vm.emu_start((entry+10)|1,0,count=16)
                    assert stopped==[entry+(32 if group=='mismatch' else 40)]
                    assert trace==expected_trace and footprint==expected_reads
                    if marker==1:
                        assert [vm.reg_read(regs[i]) for i in (2,3)]==[old,new]
                    if group=='mismatch':
                        assert [vm.reg_read(regs[i]) for i in (0,1)]==[row.fmt,name_va]
                    assert bytes(vm.mem_read(old_address,4))==pack('<I',old)
                    assert bytes(vm.mem_read(REQUEST+8,1))==bytes((new,))
                    counts[group]+=1
                    digest.update(pack('<4I',marker,old,new,stopped[0]))
        results.append(dict(tag=row.tag,entry=hex(entry),format=hex(row.fmt),
                            checker_name=name,counts=counts,sha256=digest.hexdigest()))
    return results

if __name__=='__main__':
    print(json.dumps(dict(image_sha256=SHA,results=verify(stock(sys.argv[1]))),indent=2))
```

### membership.py

```python
"""Check canonical formats, original diagnostic boundaries and prior tag grades."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, SHA, ROWS, stock

image=stock(sys.argv[1])
db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
assert dict(db.execute('select key,value from meta'))['image_sha256']==SHA
d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def ins(address,n):
    x,=d.disasm(image[address-BASE:address-BASE+n],address)
    return x.mnemonic,x.op_str
members={}
for r in ROWS:
    fmt=r.fmt
    assert db.execute('select string_va from string_tag where tag=?',(r.tag,)).fetchall()==[(fmt,)]
    assert db.execute('select function_va from string_ref where string_va=?',(fmt,)).fetchall()==[(r.entry,)]
    assert db.execute('select checker from command where command_id=?',(r.cid,)).fetchall()==[(r.entry|1,)]
    text=image[fmt-BASE:].split(b'\0',1)[0].decode()
    assert text==f'FW: LiroSeq ParamCheckErr@%s[{r.tag}] cur:%d req:%d'
    assert ins(r.entry+14,4)==('ldr.w',f'r2, [r0, #{r.offset:#x}]')
    assert ins(r.entry+18,2)==('ldrb','r3, [r4, #8]')
    assert ins(r.entry+32,4)==('pop.w','{r4, r5, r6, lr}')
    assert ins(r.entry+36,4)==('b.w','#0x6393ff0c')
    assert ins(r.entry+40,2)==('pop','{r4, r5, r6, pc}')
    members[r.tag]=dict(format=hex(fmt),entry=hex(r.entry),checker=r.checker_name)
for ref in sys.argv[3:]:
    data=json.loads(subprocess.check_output(['git','show',
       f'{ref}:docs/avcam-map/shards/S9R_residue.json']))
    rows={r['tag']:r for r in data['items']['tags']}
    assert all(rows[t]['state']=='LOCATED' and rows[t]['strings']==1 for t in members)
print(json.dumps(dict(image_sha256=SHA,canonical=members,prior_refs=sys.argv[3:]),indent=2))
```
