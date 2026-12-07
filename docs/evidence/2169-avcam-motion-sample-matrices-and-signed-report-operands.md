# E2169 — Accelerometer and gyroscope sample transforms and signed report operands

The two original motion-sample getters read the same three little-endian halfwords and publish three new halfwords through their output argument. Their arithmetic differs before the matrix multiply. The accelerometer clears the low four bits of each input and uses nine signed byte coefficients starting at record offset 0xb4. The gyroscope uses all sixteen input bits and a separate nine-byte matrix at offset 0xbd. Each result is the low halfword of one row's dot product. When the corresponding report is enabled, the original code sign-extends those stored values for the three decimal fields.

| Original producer | Direct entry / indexed prologue | Input / gate | Format and report call |
| --- | --- | --- | --- |
| Accelerometer | `0x63a615f0` / `0x63a615f2` | Sample bytes +0x91 to +0x96, flag bit 0 at +0xc7 | `0x63f5efa1` / `0x63a616b2` |
| Gyroscope | `0x63a616f0` / `0x63a616f2` | Same sample bytes, flag bit 1 at +0xc7 | `0x63f5efd4` / `0x63a6179a` |

The original direct calls at `0x63a60c72` and `0x635d37b2` land on a literal load two bytes before each indexed prologue. The subsequent PC addition computes the common record base `0x6439f890`. The verifier begins at the real call destinations. Only the S9R tag advances from LOCATED to DECOMPILED. Neither of the two later indexed prologues receives function credit.

Each fixture supplies a private emulator copy of the input record. Four coefficient matrices include identity, axis permutation and inversion, a mixed signed matrix and separate per-axis gains. Paired samples differ only in their low nibbles. Other samples distinguish the high bit, low-halfword truncation and sign extension at reporting. The unused matrix has different coefficients. All observed field reads, the three ordered output writes, the two adjacent output canaries and the preserved input record are checked.

With its flag clear, each getter returns zero and restores the stack and saved registers. With its flag set, the verifier stops at the first instruction of `0x63a6137c` after checking the original function label, source-line word, format pointer, three signed numerical arguments and return edge. The reporter body, origin of the input samples, physical units and actual camera behavior remain open.

## Reproduction

Use Capstone 5.0.7, Unicorn 2.1.4, the corrected SQLite index and two independently extracted ILCE-6400 2.00 images. Both inputs have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the following scripts together. Run from the repository root with assertions enabled.

```sh
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
python "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" cec10191 f0ff25db
python "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" cec10191 f0ff25db
```

Each extraction produced 384 cases and 1,152 halfword stores. There were 224 complete quiet returns and 160 report handoffs. Both receipts have SHA-256 `47bc7d85f7c768cd2e74b02e028c0e6c74d7ad153c6865a91f340d521d4382ab`. Membership verifies both canonical strings, both original entry and report calls, the PC-relative record and label addresses, the two offset prologue candidates and the prior tag grade.

### verify.py

```python
"""Verify the two original motion-sample transforms on private numerical fixtures."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
RECORD=0x6439f890
REPORT=0x63a6137c
STACK,OUTPUT,RETURN=0x18000000,0x18001040,0x18002000
SP=STACK+0xa00
REG=tuple(getattr(a,f'UC_ARM_REG_R{i}') for i in range(13))
# Direct entry, first matrix byte, format, original function-label string, line, report BL.
SITES=((0x63a615f0,0xb4,0x63f5efa1,0x63f5ef87,0x374,0x63a616b2),
       (0x63a616f0,0xbd,0x63f5efd4,0x63f5f006,0x3b6,0x63a6179a))
LABELS=('api_get_acc_act_sens_rsrc','api_get_gyro_act_sens_rsrc')

def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image

def transform(samples,rows,gyro):
    values=samples if gyro else [v&0xfff0 for v in samples]
    return [sum(coefficient*value for coefficient,value in zip(row,values,strict=True))&65535 for row in rows]

class Replay:
    def __init__(self,image):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page,perms in ((0x63a61000,5),(RECORD&~4095,1),(0x63f5e000,1),(0x63f5f000,1)):
            vm.mem_map(page,4096,perms)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(STACK,4096,3)
        vm.mem_map(OUTPUT&~4095,4096,3)
        vm.mem_map(RETURN,4096,5)
        vm.hook_add(u.UC_HOOK_CODE,self.instruction)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.memory)

    def instruction(self,vm,pc,width,_):
        if pc==REPORT:
            assert self.enabled
            vm.emu_stop()
        else:
            assert self.start<=pc<pc+width<=self.call+10,hex(pc)

    def memory(self,vm,kind,address,size,value,_):
        if kind==u.UC_MEM_WRITE:
            if OUTPUT<=address<OUTPUT+6:
                assert size==2
                self.stores.append((address-OUTPUT,value & 65535))
            else:
                assert SP-48<=address<address+size<=SP,hex(address)
        elif RECORD<=address<RECORD+256:
            assert size==1
            self.reads.append(address-RECORD)
        else:
            assert (self.start<=address<address+size<=0x63a617c0 or
                    SP-48<=address<address+size<=SP),hex(address)

    def run(self,channel,samples,rows,other,flags):
        vm=self.vm
        self.start,matrix,fmt,name,line,self.call=SITES[channel]
        self.enabled=bool(flags & (1<<channel))
        fixture=bytearray([0x53]*256)
        pack_into('<3H',fixture,0x91,*samples)
        for i,values in enumerate((rows,other) if channel==0 else (other,rows)):
            pack_into('<9b',fixture,0xb4+9*i,*(x for row in values for x in row))
        fixture[0xc7]=flags
        vm.mem_write(RECORD,bytes(fixture))
        vm.mem_write(OUTPUT-8,bytes([0xa5])*22)
        vm.mem_write(STACK,bytes([0x76])*4096)
        saved=[0x1230+i for i in range(8)]
        for reg,value in zip(REG[4:12],saved,strict=True):vm.reg_write(reg,value)
        vm.reg_write(REG[0],OUTPUT)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,RETURN|1)
        self.reads,self.stores=[],[]
        vm.emu_start(self.start|1,RETURN,count=120)
        words=transform(samples,rows,channel==1)
        assert self.stores==[(i*2,value) for i,value in enumerate(words)]
        assert bytes(vm.mem_read(OUTPUT-8,22))==b'\xa5'*8+pack('<3H',*words)+b'\xa5'*8
        coeffs=[0,1,2,4,3,5,6,7,8]
        expected=[0x92,0x91,0x94,0x93,0x96,0x95,*[matrix+i for i in coeffs],0xc7]
        assert self.reads==expected,(channel,self.reads,expected)
        assert bytes(vm.mem_read(RECORD,256))==bytes(fixture)
        pc=vm.reg_read(a.UC_ARM_REG_PC)
        if self.enabled:
            assert pc==REPORT and vm.reg_read(a.UC_ARM_REG_SP)==SP-48
            assert vm.reg_read(a.UC_ARM_REG_LR)==(self.call+4)|1
            assert [vm.reg_read(r) for r in REG[:4]]==[0x197,0,4,fmt]
            signed=[v-65536 if v&32768 else v for v in words]
            assert unpack('<IIiii',bytes(vm.mem_read(SP-48,20)))==(name,line,*signed)
        else:
            assert pc==RETURN and vm.reg_read(REG[0])==0 and vm.reg_read(a.UC_ARM_REG_SP)==SP
            assert [vm.reg_read(r) for r in REG[4:12]]==saved
        return words,'report' if self.enabled else 'return'

def main(path):
    replay=Replay(stock(path))
    matrices=[((1,0,0),(0,1,0),(0,0,1)),((0,-1,0),(1,0,0),(0,0,-1)),
              ((-1,2,3),(4,0,-5),(1,-2,1)),((2,0,0),(0,3,0),(0,0,4))]
    samples=[(0,0,0),(1,2,15),(16,32,48),(0x1231,0x2342,0x3453),
             (0x123f,0x234e,0x345d),(0x7ff1,0x8003,0x010e),
             (0xfffe,0x0321,0x034f),(0x0081,0x0246,0xffff)]
    totals=Counter()
    digest=sha256()
    for channel,values,idx,flags in product(range(2),samples,range(len(matrices)),(0,1,2,3,4,5)):
        words,stop=replay.run(channel,values,matrices[idx],matrices[(idx+1)%len(matrices)],flags)
        totals[f'{channel}_{stop}']+=1
        digest.update(json.dumps([channel,values,idx,flags,words,stop]).encode()+b'\n')
    print(json.dumps(dict(image_sha256=SHA,cases=sum(totals.values()),paths=totals,
                          stores=3*sum(totals.values()),transcript_sha256=digest.hexdigest()),sort_keys=True))
if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Match the two original motion labels and the complete entry of each producer."""
from pathlib import Path
import json
import re
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from verify import BASE,LABELS,RECORD,REPORT,SHA,SITES,stock

SHARD='docs/avcam-map/shards/S9R_residue.json'
FORMATS=('[ACTSENS_R_I]: %s %d accel x[%06d],y[%06d],z[%06d]',
         '[ACTSENS_R_I]: %s %d gyro x[%06d],y[%06d],z[%06d]')
CALLERS=((0x63a60c72,0x63a60c68,214),(0x635d37b2,0x635d36e8,206))
PIC=(((0x63a616a2,0x63a616aa),(0x63a6168e,0x63a61698)),
     ((0x63a6178a,0x63a61792),(0x63a61776,0x63a61780)))

def main(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str
    def pic(load,add):
        mnemonic,args=op(load)
        reg,offset=args.split(', [pc, #')
        assert mnemonic=='ldr' and op(add)==('add',reg+', pc')
        literal=((load+4)&~3)+int(offset[:-1],0)
        return (unpack_from('<I',image,literal-BASE)[0]+add+4)&0xffffffff
    def string(va):
        start=va-BASE
        return image[start:image.index(b'\0',start)].decode('ascii')
    assert [m.start()+BASE for m in re.finditer(rb'\[ACTSENS_R_I\]',image)]==[s[2] for s in SITES]
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        indexed=db.execute('SELECT s.va,s.text FROM string s JOIN string_tag t ON s.va=t.string_va '
                           'WHERE t.tag=? ORDER BY s.va',('ACTSENS_R_I',)).fetchall()
        assert indexed==[(s[2],text) for s,text in zip(SITES,FORMATS,strict=True)]
        for channel,site in enumerate(SITES):
            entry,matrix,fmt,name,line,call=site
            incoming,caller,size=CALLERS[channel]
            format_pic,name_pic=PIC[channel]
            assert pic(entry,entry+4)==RECORD
            assert pic(*format_pic)==fmt and pic(*name_pic)==name
            assert string(fmt)==FORMATS[channel] and string(name)==LABELS[channel]
            assert op(incoming)==('bl',f'#{entry:#x}') and op(call)==('bl',f'#{REPORT:#x}')
            assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?',
                              (entry,)).fetchall()==[(incoming,caller,'bl')]
            assert db.execute('SELECT va,size,origins FROM function WHERE va IN (?,?)',
                              (entry,entry+2)).fetchall()==[(entry+2,size,'prologue')]
    for ref in refs or ('cec10191',):
        tags=json.loads(subprocess.check_output(['git','show',f'{ref}:{SHARD}']))['items']['tags']
        row,=[r for r in tags if r['tag']=='ACTSENS_R_I']
        assert (row['strings'], row['state'])==(2,'LOCATED')
        assert all(format(s[2],'x') in row['notes'].lower() for s in SITES)
        paths=subprocess.check_output(['git','ls-tree','-r','--name-only',ref,'docs/evidence']).decode().splitlines()
        assert not any(Path(p).name.startswith('2169-') for p in paths)
    print(json.dumps(dict(tag='ACTSENS_R_I',formats=2,credited_functions=0,refs=refs or ['cec10191'])))
if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
