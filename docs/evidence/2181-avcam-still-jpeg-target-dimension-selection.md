# E2181 — Still-JPEG target dimension selection

[E0787](0787-avcam-2d-ratecontrol-rc-rch-rcv-located.md) traced the still-JPEG quantizer’s sizing expression. [E1855](1855-avcam-still-jpeg-quantizer-adjustment.md) verified the subsequent adjustment using prepared factors. This replay establishes where those factors come from for the supplied-height, three preset-width and packaged-ratio cases. The corrected index contains two direct calls to `0x63a83080` and one 444-byte S9R entry. Neither earlier study credited that entry. Its original return is at `0x63a83230`; the indexed extent also includes literals.

Let w and h be the unsigned halfwords at offsets +0x2c and +0x2e in the private record. The original width helper returns W = (w + 8) rounded down to a multiple of 16, taking the low halfword. The ordinary test domain uses widths between 152 and 3,848. A nonzero h returns unchanged, including when W is 1,280, 1,440 or 1,920. For a zero h, byte +0xf0 selects a dimension. The following rows returned from the full function for all five tested selectors.

| Aligned width W | 0 | 1 | 2 | 3 | 4 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 320 | 240 | 216 | 184 | 320 | 192 |
| 640 | 480 | 424 | 360 | 640 | 384 |
| 1,024 | 768 | 680 | 576 | 1,024 | 600 |

For other tested ordinary widths, selectors 0–3 fetch the packaged numerator and denominator pairs (3,4), (2,3), (9,16) and (1,1). Selector 4 uses (1,1) directly. With q = floor(2 × W × numerator / denominator), the returned height is floor((floor((q + 1) / 2) + 4) / 8) × 8. The numerical verifier compares the actual divider arguments and order of the original table reads on a private emulator. In zero-h cases for W of 1,280, 1,440 and 1,920, different call paths intervene. Those three automatic-height cases remain outside the verified domain.

A second replay starts at the original caller’s numerical section at `0x63a834be` and stops at `0x63a834e0`. It executes the original width helper, the complete dimension selector and the original divide, then verifies floor(2 × W × selected height / compression rate). Rates 17 and 63 exercise distinct numerical results. Each case checks the field-read order, retained original quantizer byte, true factor operands and untouched input record. Direct-entry cases also check all eight callee-saved general registers and the genuine native return. The caller study and the width helper receive no separate grade; the latter has no exact denominator row.

## Reproduction

Save the scripts together. Use Capstone 5.0.7, Unicorn 2.1.4, the corrected 58,144-entry SQLite index and two independent stock ILCE-6400 v2.00 extractions. The ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 75337506 a5f9b2ab
PYTHONPATH=. python "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 75337506 a5f9b2ab
```

Both extractions produced 1,340 original dimension returns and 2,680 caller-window stops. The identical receipt SHA-256 is `0ec98cbf96392eeb554126260be23fb35d4ff5f437b07f181aa806bfb0a74815`. The dimension selector advances from UNMAPPED to DECOMPILED.

### verify.py

```python
"""Check JPEG target dimensions and their numerical use in the original quantizer."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
SIZE,WIDTH,DIV=0x63a83080,0x63d831c6,0x635d9da0
CALLER,STOP=0x63a834be,0x63a834e0
STACK,RECORD,RET=0x14000000,0x14001100,0x14002000
SP=STACK+0x800
DEN,NUM=0x63f652e1,0x63f65329
RATIOS=((3,4),(2,3),(9,16),(1,1),(1,1))
PRESETS={320:(240,216,184,320,192),640:(480,424,360,640,384),1024:(768,680,576,1024,600)}
WIDE={1280,1440,1920}
REG=tuple(getattr(a,f'UC_ARM_REG_R{i}') for i in range(13))

def stock(path):
    data=Path(path).read_bytes()
    assert len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    assert data[DEN-BASE:DEN-BASE+4]==bytes(d for _,d in RATIOS[:4])
    assert data[NUM-BASE:NUM-BASE+4]==bytes(n for n,_ in RATIOS[:4])
    for literal,add,target in ((0x63a83234,0x63a831e6,DEN),(0x63a83238,0x63a831ec,NUM)):
        assert (add+4+unpack_from('<I',data,literal-BASE)[0])&0xffffffff==target
    return data

def expected(w,h,mode):
    aligned=(w+8)&0xfff0
    if h:
        return aligned,h,[]
    assert aligned not in WIDE
    if aligned in PRESETS:
        return aligned,PRESETS[aligned][mode],[]
    n,d=RATIOS[mode]
    q=(2*aligned*n)//d
    return aligned,(((q+1)//2)+4)&0xfff8,[(2*aligned*n,d)]

class Replay:
    def __init__(self,data):
        v=self.v=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.ranges=((SIZE,0x63a830c6),(0x63a8316c,0x63a83232),(WIDTH,WIDTH+14),
                     (DIV,0x635da022),(CALLER,STOP+4))
        for page in {SIZE&~4095,WIDTH&~4095,DIV&~4095,0x635da000,DEN&~4095}:
            v.mem_map(page,4096,1 if page==DEN&~4095 else 5)
            v.mem_write(page,data[page-BASE:page-BASE+4096])
        v.mem_map(STACK,4096,3)
        v.mem_map(RECORD&~4095,4096,1)
        v.mem_map(RET,4096,5)
        v.hook_add(u.UC_HOOK_CODE,self.code)
        v.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.memory)

    def code(self,v,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in self.ranges),hex(pc)
        if pc==DIV:
            self.divides.append((v.reg_read(REG[0]),v.reg_read(REG[1])))
        if pc==WIDTH:
            self.width_calls.append(v.reg_read(REG[0]))
        if pc==SIZE:
            self.size_calls.append(v.reg_read(REG[0]))

    def memory(self,v,access,p,n,value,_):
        if SP-128<=p<p+n<=SP:
            return
        assert access==u.UC_MEM_READ
        if RECORD<=p<p+n<=RECORD+0x200:
            self.fields.append((p-RECORD,n))
        elif DEN<=p<DEN+4 or NUM<=p<NUM+4:
            assert n==1
            self.tables.append(p)
        else:
            assert (p,n) in ((0x63a83234,4),(0x63a83238,4)) or any(
                table<=p<table+5 and n==1 for table in (0x63a83178,0x63a8319e,0x63a831c4)),(hex(p),n)

    def run(self,w,h,mode,rate,window):
        v=self.v
        frame=bytearray([0xa7])*0x200
        pack_into('<HH',frame,0x2c,w,h)
        frame[0xf0]=mode
        frame[0x2b]=rate
        frame[0x1d4]=117
        v.mem_write(RECORD,bytes(frame))
        for i,r in enumerate(REG[4:12]):
            v.reg_write(r,0x70001000+i)
        if window:
            v.reg_write(REG[4],RECORD)
        v.reg_write(REG[0],RECORD)
        v.reg_write(a.UC_ARM_REG_SP,SP)
        v.reg_write(a.UC_ARM_REG_LR,RET|1)
        self.divides,self.width_calls,self.size_calls,self.fields,self.tables=[],[],[],[],[]
        end=STOP if window else RET
        v.emu_start((CALLER if window else SIZE)|1,end,count=1200)
        assert v.reg_read(a.UC_ARM_REG_PC)==end and v.reg_read(a.UC_ARM_REG_SP)==SP
        aligned,value,divs=expected(w,h,mode)
        reads=[(0x2c,2),(0x2e,2)]
        if not h:
            reads.append((0xf0,1))
            if aligned<1024 and aligned not in (320,640):
                reads.append((0xf0,1))
        if window:
            reads=[(0x2c,2),(0x1d4,1)]+reads+[(0x2b,1)]
            divs=divs+[(2*aligned*value,rate)]
            result=2*aligned*value//rate
            assert v.reg_read(REG[8])==aligned and v.reg_read(REG[6])==117
        else:
            result=value
            assert [v.reg_read(r) for r in REG[4:12]]==[0x70001000+i for i in range(8)]
        assert self.width_calls==[RECORD]*(2 if window else 1) and self.size_calls==[RECORD]
        assert self.fields==reads and self.divides==divs
        assert self.tables==([DEN+mode,NUM+mode] if not h and aligned not in PRESETS and mode<4 else [])
        assert bytes(v.mem_read(RECORD,0x200))==frame and v.reg_read(REG[0])==result
        return result

def main(path):
    native=Replay(stock(path))
    widths=sorted({w+k for w in (160,288,320,384,640,720,800,960,1024,1280,1440,1920,2048,3840) for k in (-8,-7,0,7,8)})
    totals=[0,0]
    hashes=[sha256(),sha256()]
    for w in widths:
        for h in (0,240,721,1080):
            if not h and ((w+8)&0xfff0) in WIDE:
                continue
            for mode in range(5):
                for window in (False,True):
                    rates=(17,63) if window else (17,)
                    for rate in rates:
                        actual=native.run(w,h,mode,rate,window)
                        hashes[window].update(f'{w}:{h}:{mode}:{rate}:{actual}\n'.encode())
                        totals[window]+=1
    print(json.dumps(dict(image_sha256=SHA,dimension_returns=totals[0],quantizer_windows=totals[1],
                          dimension_trace=hashes[0].hexdigest(),quantizer_trace=hashes[1].hexdigest()),sort_keys=True))

if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Check the target-factor owner, both stock call sites and earlier accounting."""
import json
from pathlib import Path
import sqlite3
import subprocess as sp
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import SIZE,WIDTH,DIV,BASE,SHA,stock

def main(path,index,*refs):
    image=stock(path)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        ins=next(cs.disasm(image[pc-BASE:pc-BASE+4],pc))
        return ins.mnemonic,ins.op_str
    witnesses={0x63a833e0:SIZE,0x63a834ce:SIZE,0x63a834c0:WIDTH,0x63a83084:WIDTH,
               0x63a831fa:DIV,0x63a834dc:DIV}
    for site,target in witnesses.items():
        assert op(site)==('bl',f'#{target:#x}')
    assert op(SIZE)==('push','{r0, r1, r4, r5, r6, lr}')
    assert op(0x63a83230)==('pop','{r2, r3, r4, r5, r6, pc}')
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners.get(SIZE,'9R')=='9R'
        assert db.execute('select size,region,origins from function where va=?',(SIZE,)).fetchall()==[(444,'code','prologue')]
        assert db.execute('select site_va,caller_va,kind from call_edge where callee_va=? order by site_va',(SIZE,)).fetchall()==[
            (0x63a833e0,0x63a8323c,'bl'),(0x63a834ce,0x63a834a8,'bl')]
        assert db.execute('select size from function where va=?',(WIDTH,)).fetchall()==[]
    refs=refs or ('75337506','a5f9b2ab')
    for ref in refs:
        hits=sp.check_output(['git','grep','-in','63a83080',ref,'--','docs/evidence','docs/avcam-map'],text=True).splitlines()
        assert len(hits)==2 and '/0787-' in hits[0] and '/1855-' in hits[1]
        assert 'f(0x63a83080)' in hits[0] and 'target-size producer' in hits[1]
        for name in ('leaf-functions.jsonl','setting-functions.jsonl'):
            rows=sp.check_output(['git','show',f'{ref}:docs/avcam-map/{name}'],text=True).splitlines()
            for line in rows:
                row=json.loads(line)
                va=int(row['va'],16)
                assert va+row['index_size']<=SIZE or SIZE+444<=va
    print(json.dumps(dict(image_sha256=SHA,start=hex(SIZE),size=444,domain='S9R',prior_mentions=2,refs=refs)))

if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    main(*sys.argv[1:])
```
