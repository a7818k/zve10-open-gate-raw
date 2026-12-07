# E2163 — Subject-framing coordinates, count and four original DRT reports

The stock image contains four `[DRT]` strings. Each has an original call site that formats the complete text and returns to its caller. E1801 verified the fallback target frame. E1923 observed the arguments for the target face and human-body count, and E2152 established the count calculation separately. This study runs those original reporting paths through their formatter and identifies the fourth, fixed status string.

| Format | String | Original call | Source line | Formatted / masked returns |
| --- | --- | --- | --- | ---: |
| Target frame | `0x63f71365` | `0x63b1502e` | Driver, 0xc2 | 40 / 40 |
| Fixed timeout text | `0x63f739a6` | `0x63b22880` | Face sequence, 0x26f | 8 / 8 |
| Target face | `0x63f73b11` | `0x63b2338c` | Face sequence, 0x207 | 32 / 32 |
| Human-body count | `0x63f73ba0` | `0x63b238f8` | Face sequence, 0x24c | 288 / 288 |

The frame fallback halves the two unsigned dimensions, stores the centers and a 24-by-24 size, then reads back all four halfwords for the report. Inputs include 641 by 479 to distinguish truncation from rounding. The face site formats three previously staged coordinates and a fourth halfword from the prepared face record. Its earlier record selection remains open. The count path calls the original count adapter with a private record. Thirty-six combinations independently vary its two shifted word differences and its group count before the signed decimal report. The fixed string has no substitutions. Its observation starts after the preceding call and ends at the reporter return; the timeout trigger is outside the experiment.

Each site prepares its original source label, line, category and level. The driver uses bit 23 of category 1. The three face-sequence sites use bit 0 of category 0. The packaged words are both zero. Sixteen private pairs of mask words distinguish both category and bit selection. A masked report returns without calling the formatter. For an enabled report, the verifier checks the full byte string, its NUL, the original return length and the surviving buffer tail against its value at formatter entry. The verifier also checks the original return PC, restored stack, exact subject-record reads and ordered frame-field writes.

These observations support DECOMPILED for the S9R DRT report tag. The map entry keeps E1801 and E1923 and removes an identical second copy of the E1801 passage. No new function credit is claimed.

## Reproduction

Use Capstone 5.0.7, Unicorn 2.1.4, the corrected SQLite index and independently extracted local copies of ILCE-6400 firmware 2.00. Both images have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Place the two scripts together, then run from the repository root with assertions enabled.

```sh
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
python "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" cec10191 016e3213
python "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" cec10191 016e3213
```

Each extraction produced 736 native reporter returns, 368 formatted and 368 masked. Both receipts have SHA-256 `fd2e148ea36d191c433f5ee9f75c8445d4d135bd757cc19beec4043e0d4f3a41`. The membership check compares the raw four-string census with the corrected index, resolves every format and source literal in its original owner and verifies the prior tag grade and note.

### verify.py

```python
"""Replay four stock subject-framing texts on private numerical fixtures."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
DRIVER, SEQUENCE = 0x63f712bf, 0x63f72302
REPORTER, FORMAT_RETURN = 0x63dac866, 0x63dac88a
MASK = 0x643b65b8
FORMAT_INIT = ((0x643aa2c0,54), (0x6455e6d4,8))
STACK, SP, OBJ = 0x15000000, 0x15000d00, 0x15001000
REG = tuple(getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13))
# Start, call, format, category, channel, source line, source label, full format.
SITES = (
    (0x63b14f4e,0x63b1502e,0x63f71365,1,23,0xc2,DRIVER,'[DRT] target frame %d/%d/%d/%d.'),
    (0x63b2286e,0x63b22880,0x63f739a6,0,0,0x26f,SEQUENCE,'[DRT] Timeout!'),
    (0x63b23374,0x63b2338c,0x63f73b11,0,0,0x207,SEQUENCE,'[DRT] target face %d/%d/%d/%d.'),
    (0x63b238de,0x63b238f8,0x63f73ba0,0,0,0x24c,SEQUENCE,'[DRT] HumanBody Detect num = %d.'))
BOUNDS = ((0x63b14f4e,0x63b14f52),(0x63b14ffa,0x63b15032),(0x63b2286e,0x63b22884),
          (0x63b23374,0x63b23390),(0x63b238de,0x63b238fc),(0x63dae1fa,0x63dae232),
          (0x63d9c144,0x63d9c14a),(0x63d9bd26,0x63d9bd3a),(0x635d9b28,0x635d9b3e),
          (0x635d9d6c,0x635d9d7a),(REPORTER,0x63dac88e),(0x63b1bdc4,0x63b1bde8))
FORMAT_PAGES = (0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,0x63abd000,
                0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA = (0x63f71000,0x63f72000,0x63f73000,0x63e39000,0x63e3a000,0x63ed8000,
        0x645a5000,0x643b6000,0x643aa000,0x6455e000)

def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert unpack_from('<II',image,MASK-BASE)==(0,0)
    return image

class Replay:
    def __init__(self,image):
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        pages={page for lo,hi in BOUNDS for page in range(lo&~4095,((hi-1)&~4095)+1,4096)}
        for page in sorted(pages|set(FORMAT_PAGES)|set(DATA)):
            write=any(page==lo&~4095 for lo,n in FORMAT_INIT)
            execute=page in pages or page in FORMAT_PAGES
            vm.mem_map(page,4096,1|(2 if write else 0)|(4 if execute else 0))
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(STACK,4096,3)
        vm.mem_map(OBJ,4096,3)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.memory)

    def code(self,vm,pc,n,_):
        if pc==REPORTER:
            assert not self.visits and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert [vm.reg_read(r) for r in REG[:4]]==list(self.site[3:7])
            assert vm.reg_read(arm.UC_ARM_REG_LR)==(self.site[1]+4)|1
            values=(self.site[2],*(v&0xffffffff for v in self.args))
            assert bytes(vm.mem_read(SP,4*len(values)))==pack('<'+'I'*len(values),*values)
            self.visits.append(pc)
        elif pc==0x63abea24 and self.enabled:
            buffer=vm.reg_read(REG[0])
            assert buffer==SP-268 and vm.reg_read(REG[1])==256 and vm.reg_read(REG[2])==self.site[2]
            self.before=bytes(vm.mem_read(buffer,256))
        elif pc==FORMAT_RETURN and self.enabled:
            assert self.visits==[REPORTER]
            assert vm.reg_read(REG[0])==len(self.text)
            sp=vm.reg_read(arm.UC_ARM_REG_SP)
            assert sp==SP-272
            assert self.before is not None
            assert bytes(vm.mem_read(sp+4,256))==self.text+b'\0'+self.before[len(self.text)+1:]
            self.visits.append(pc)
        assert any(lo<=pc<pc+n<=hi for lo,hi in BOUNDS) or (
            self.visits and self.enabled and pc&~4095 in FORMAT_PAGES),hex(pc)

    def memory(self,vm,kind,address,size,value,_):
        if OBJ<=address<OBJ+4096:
            self.obj_events.append((kind,address-OBJ,size))
        if kind==u.UC_MEM_WRITE:
            if OBJ<=address<OBJ+4096:
                assert self.site==SITES[0] and 0x20<=address-OBJ<=0x26 and size==2
            else:
                assert STACK<=address<address+size<=SP+20 or any(
                    lo<=address<address+size<=lo+n for lo,n in FORMAT_INIT),hex(address)
        elif MASK<=address<MASK+8:
            self.flags.append((address,size))

    def run(self,k,fixture,flags):
        vm=self.vm
        self.site=SITES[k]
        start,call,fmt,cat,channel,line,source,pattern=self.site
        self.visits,self.flags,self.obj_events=[],[],[]
        self.before=None
        self.enabled=bool(flags[cat] & (1<<channel))
        for lo,n in FORMAT_INIT:
            vm.mem_write(lo,self.image[lo-BASE:lo-BASE+n])
        vm.mem_write(STACK,b'\xa5'*4096)
        vm.mem_write(MASK,pack('<II',*flags))
        for r in REG:
            vm.reg_write(r,0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        record=bytearray(b'\x6b'*96)
        read,write=u.UC_MEM_READ,u.UC_MEM_WRITE
        if k==0:
            width,height=fixture
            pack_into('<HH',record,0x30,width,height)
            self.args=(width//2,height//2,24,24)
            vm.reg_write(REG[4],OBJ)
            expected_events=[(read,0x30,2),(write,0x20,2),(read,0x32,2),(write,0x22,2),
                             (write,0x24,2),(write,0x26,2),*[(read,off,2) for off in (0x20,0x22,0x24,0x26)]]
        elif k==1:
            self.args=()
            expected_events=[]
        elif k==2:
            self.args=fixture
            for reg,val in zip((7,8,9),fixture[:3],strict=True):
                vm.reg_write(REG[reg],val)
            vm.reg_write(REG[0],OBJ)
            pack_into('<H',record,10,fixture[3])
            expected_events=[(read,10,2)]
        else:
            a,b,groups=fixture
            pack_into('<I',record,8,0x2000)
            pack_into('<II',record,16,0x2000+32*a,0x3000)
            pack_into('<II',record,24,0x4000+32*b,0x4000)
            pack_into('<I',record,36,0x3000+4*groups)
            self.args=(a+b+16*(groups-1),)
            vm.reg_write(REG[5],OBJ)
            expected_events=[(read,off,4) for off in (16,8,24,28,36,20)]
        self.text=(pattern%self.args).encode()
        vm.mem_write(OBJ,bytes(record))
        vm.emu_start(start|1,call+4,count=64000)
        if k==0:
            pack_into('<4H',record,0x20,*self.args)
        assert bytes(vm.mem_read(OBJ,len(record)))==bytes(record)
        assert self.obj_events==expected_events,(k,self.obj_events)
        assert self.flags==[(MASK,4),(MASK+4,4)]
        assert self.visits==([REPORTER,FORMAT_RETURN] if self.enabled else [REPORTER])
        assert vm.reg_read(arm.UC_ARM_REG_PC)==call+4 and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert bytes(vm.mem_read(STACK,32))==b'\xa5'*32
        assert bytes(vm.mem_read(SP+20,32))==b'\xa5'*32
        return self.text.decode() if self.enabled else None

def main(path):
    replay=Replay(stock(path))
    digest=sha256()
    total=Counter()
    layouts=[(320,240),(640,480),(641,479),(1920,1080),(3840,2160)]
    boxes=[(0,0,24,24),(13,17,400,320),(201,99,32,46),(320,240,640,480)]
    inputs=(layouts,[()],boxes,list(product((0,1,4,7),(-1,0,3),(1,2,3))))
    for k,fixtures in enumerate(inputs):
        for fixture,flags in product(fixtures,product((0,1,2,5),(0,1<<22,1<<23,(1<<23)|1))):
            text=replay.run(k,fixture,flags)
            result='formatted' if text is not None else 'masked'
            total[f'{k}_{result}']+=1
            digest.update(json.dumps([k,fixture,flags,text]).encode()+b'\n')
    print(json.dumps(dict(image_sha256=SHA,total=sum(total.values()),sites=dict(total),
                          transcript_sha256=digest.hexdigest()),sort_keys=True))
if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Verify the complete DRT string census and the four original formatting sites."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, DRIVER, SEQUENCE, REPORTER, SHA, SITES, stock

SHARD='docs/avcam-map/shards/S9R_residue.json'
OWNERS=((0x63b14f14,556),(0x63b2282c,122),(0x63b232b4,702),(0x63b23884,146))
FORMAT_LOADS=((0x63b1500c,0x63b15014),(0x63b2286e,0x63b22876),
              (0x63b23374,0x63b2337a),(0x63b238e4,0x63b238ea))
SOURCE_LOADS=((0x63b15010,0x63b1501a),(0x63b2287a,0x63b2287e),
              (0x63b23388,0x63b2338a),(0x63b238ee,0x63b238f0))

def main(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str
    def pic(load,add):
        name,args=op(load)
        reg,offset=args.split(', [pc, #')
        assert name in ('ldr','ldr.w') and op(add)==('add',reg+', pc')
        index=((load+4)&~3)+int(offset[:-1],0)
        return (unpack_from('<I',image,index-BASE)[0]+add+4)&0xffffffff
    def literal(va):
        pos=va-BASE
        return image[pos:image.index(b'\0',pos)].decode('ascii')
    assert [m.start()+BASE for m in re.finditer(rb'\[DRT\]',image)]==[s[2] for s in SITES]
    assert literal(DRIVER)=='FC/Drv/DRT/fc_drv_drt_impl.cpp'
    assert literal(SEQUENCE)=='FC/Seq/fc_seq_mon_face.cpp'
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        actual=db.execute('SELECT s.va,s.text FROM string_tag t JOIN string s ON t.string_va=s.va '
                          'WHERE t.tag=? ORDER BY s.va',('DRT',)).fetchall()
        assert actual==[(s[2],s[-1]) for s in SITES]
        for site,(owner,size),fmt,source in zip(SITES,OWNERS,FORMAT_LOADS,SOURCE_LOADS,strict=True):
            start,call,va,category,channel,line,label,text=site
            assert db.execute('SELECT size FROM function WHERE va=?',(owner,)).fetchall()==[(size,)]
            assert owner<=start<call<owner+size and op(call)==('bl',f'#{REPORTER:#x}')
            assert pic(*fmt)==va and literal(va)==text
            assert pic(*source)==label
    assert op(0x63b238e0)==('bl','#0x63dae226')
    assert op(0x63b14f50)==('beq','#0x63b14ffa')
    assert op(0x63b23380)==('ldrh','r3, [r0, #0xa]')
    assert op(0x63b22870)==('movs','r0, #0') and op(0x63b2287c)==('mov','r1, r0')
    for ref in refs or ('cec10191',):
        rows=json.loads(subprocess.check_output(['git','show',f'{ref}:{SHARD}']))['items']['tags']
        row,=[r for r in rows if r['tag']=='DRT']
        assert (row['strings'],row['state'])==(4,'LOCATED')
        assert sha256(row['notes'].encode()).hexdigest()=='26f13b60eb49a2867f327a0cf28a8f1f74ce4ffe5f6517c5e564b9b426f069ac'
        files=subprocess.check_output(['git','ls-tree','-r','--name-only',ref,'docs/evidence']).decode().splitlines()
        assert not any(Path(f).name.startswith('2163-') for f in files)
    print(json.dumps(dict(tag='DRT',formats=len(SITES),refs=refs or ['cec10191'])))
if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
