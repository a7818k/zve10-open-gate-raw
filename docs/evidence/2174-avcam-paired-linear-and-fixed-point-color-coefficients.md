# E2174 — Packed linear curves and a fixed-point color coefficient

The E2166 color interpolation coordinator selects an alternate route at its original call at `0x63aed146`. In the selected code, two call sites take the same packed-coordinate operator. Two other packed color operators use the same fixed-point coefficient adjustment. The membership script checks those original call instructions against both stock extractions; the native replay exercises the arithmetic operators themselves on private curves. No camera connection is needed.

| Original S9R entry | Indexed size | Native calculation | Grade |
| --- | ---: | --- | --- |
| `0x63d94c68` | 80 | Takes two unsigned halfword coordinates packed in r0 and two four-halfword curves at r1. Returns the two interpolated halfwords in their original lanes. | DECOMPILED |
| `0x63d94cb8` | 58 | Rounds a signed displacement times unsigned gain, adds an unsigned base and clamps the result between 1 and 65,535. | SPEC_READY in the halfword caller domain |

The packed operator reads the low curve at offsets 0, 2, 6, 4 and the high curve at 10, 14, 8, 12, in that order. Each curve consists of two x endpoints followed by two y endpoints. It calls the E2166 interpolator once per lane and returns at `0x63d94ca2`, before the end of its indexed extent. Its 360 native returns cover independent rising, falling and flat curves, u16 endpoint saturation, both rounding flags, and exact child arguments on positive spans. The input record and adjacent canaries stayed intact. E2166 previously names this entry only as the indexed caller of its scalar child.

At the fixed-point entry r0 supplies x, r1 the origin, r2 the base value and r3 the unsigned Q13 gain. The displacements and bases are taken from halfwords by the verified packed callers. For signed product n = (x − origin) × gain, the original 64-bit helper divides by the fixed 8,192 and rounds to nearest, ties away from zero. The caller adds the base before the signed 64-bit clamp and returns the low halfword. The fixtures include both signs at half ties, zero displacement, full-width gains, displacement from one u16 endpoint to the other, and results below 1 or above 65,535. Every one of 432 native returns checks the full 64-bit dividend and pre-clamp sum. Both native routines restore SP and r4–r11. Only stack writes are admitted. The global slot used by the linear interpolator points to a private fixture controlling its rounding bit.

Earlier E1834 arithmetic and E2166 scalar owners keep their prior credit. The enclosing alternate-provider selection and upstream curve generation are outside the proof.

## Reproduction

Use Capstone 5.0.7, Unicorn 2.1.4, both independent ILCE-6400 v2.00 extractions, and the corrected 58,144-row index. Each av-cam.bin is 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts together. Run from the repository root.

```sh
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 32238b37 16de20fb
PYTHONPATH=. python "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 32238b37 16de20fb
```

Each extraction produces 792 complete native returns and 2,880 ordered curve reads. Both receipts have SHA-256 `7d7630ba8625d47e6ebbaa99e9d88b061301ea25371f02e30cce4f1ab267d2c6`.

### verify.py

```python
"""Replay two local photographic coefficient operators on valid numerical inputs."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
PAIR,Q13,SCALAR,ROUND,CLAMP=0x63d94c68,0x63d94cb8,0x63aecef4,0x63d90aa4,0x63d9023a
STOP,STACK,RECORD,MODE=0x18800000,0x18801000,0x18802200,0x18803200
SLOT,SP=0x645a3cb4,STACK+0xc00
REG=tuple(getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13))
PAIR_CODE=((PAIR,0x63d94ca4),(SCALAR,0x63aecf52),(0x63aecf56,0x63aecf5a),(0x63d8dcce,0x63d8dcd6),(0x63d91508,0x63d91538),(0x635d9da0,0x635da022))
Q13_CODE=((Q13,0x63d94cf2),(ROUND,0x63d90b0a),(CLAMP,0x63d90262),(0x63ac40c8,0x63ac40fe),(0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510),(0x635d9b28,0x635da034))
MASK64=(1<<64)-1

def stock(path):
    blob=Path(path).read_bytes()
    assert len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    return blob

def packed(low,high):
    assert 0<=low<=65535 and 0<=high<=65535
    return low | high<<16

def trunc(x,d):
    return (1 if x>=0 else -1)*(abs(x)//d)

def linear(x,row,mode):
    x0,x1,y0,y1=row
    n=(x-x0)*(y1-y0)
    d=x1-x0
    assert d>0 and abs(n)+d//2<=0x7fffffff
    adjustment=trunc(n+(-1 if mode and n<0 else 1)*(d//2),d)
    return max(0,min(65535,y0+adjustment))

class Native:
    def __init__(self,blob,entry):
        self.entry=entry
        self.ranges=PAIR_CODE if entry==PAIR else Q13_CODE
        pages={p for start,stop in self.ranges for p in range(start&~4095,((stop-1)&~4095)+1,4096)}
        self.vm=v=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
        for p in pages|{SLOT&~4095}:
            v.mem_map(p,4096,uc.UC_PROT_READ|(uc.UC_PROT_EXEC if p in pages else 0))
            v.mem_write(p,blob[p-BASE:p-BASE+4096])
        v.mem_map(STOP,4096,5)
        for p in (STACK,RECORD&~4095,MODE&~4095):
            v.mem_map(p,4096,3)
        v.mem_write(SLOT,pack('<I',MODE))
        v.hook_add(uc.UC_HOOK_CODE,self.code)
        v.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.memory)

    def code(self,v,pc,width,_):
        assert any(a<=pc<pc+width<=b for a,b in self.ranges),hex(pc)
        if pc==SCALAR:
            self.calls.append(('interpolate',*(v.reg_read(r) for r in REG[:3])))
        if pc==ROUND:
            low,high,d,upper=(v.reg_read(r) for r in REG[:4])
            self.calls.append(('round',low|(high<<32),d|(upper<<32)))
        if pc==CLAMP:
            hi,lo=v.reg_read(REG[0]),v.reg_read(REG[2])
            assert v.reg_read(REG[1])==v.reg_read(REG[3])==0
            candidate=unpack('<Q',bytes(v.mem_read(v.reg_read(arm.UC_ARM_REG_SP),8)))[0]
            self.calls.append(('clamp',lo,hi,candidate))

    def memory(self,v,access,p,n,value,_):
        if SP-180<=p<p+n<=SP:
            return
        assert access==uc.UC_MEM_READ
        if RECORD<=p<p+n<=RECORD+16:
            assert n==2
            self.reads.append(p-RECORD)
        else:
            assert (p,n) in {(SLOT,4),(MODE+3,1),(0x63aecf5c,4),(0x63aecf60,4)},(hex(p),n)

    def run(self,args,rows=(),mode=0):
        v=self.vm
        original=pack('<8H',*rows[0],*rows[1]) if rows else bytes(16)
        v.mem_write(RECORD-4,b'abcd'+original+b'wxyz')
        v.mem_write(MODE+3,bytes([mode<<2]))
        for reg,value in zip(REG,args):
            v.reg_write(reg,value)
        for i,reg in enumerate(REG[4:12]):
            v.reg_write(reg,0x72720000+i)
        v.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        v.reg_write(arm.UC_ARM_REG_SP,SP)
        self.calls,self.reads=[],[]
        v.emu_start(self.entry|1,STOP,count=1500)
        assert v.reg_read(arm.UC_ARM_REG_PC)==STOP and v.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [v.reg_read(reg) for reg in REG[4:12]]==[0x72720000+i for i in range(8)]
        assert bytes(v.mem_read(RECORD-4,24))==b'abcd'+original+b'wxyz'
        return v.reg_read(REG[0])

def run(path):
    image=stock(path)
    q=Native(image,Q13)
    qrows=[]
    for x,origin in ((0,65535),(197,201),(199,200),(200,200),(201,200),(203,200),(204,200),(65535,0)):
        for bias,gain in product((0,1,19,32768,65534,65535),(0,1,4095,4096,4097,8192,12288,65535,0x81010009)):
            n=(x-origin)*gain
            delta=trunc(n+(4096 if n>=0 else -4096),8192)
            candidate=bias+delta
            expected=max(1,min(65535,candidate))
            actual=q.run((x,origin,bias,gain))
            assert actual==expected and not q.reads
            assert q.calls==[('round',n&MASK64,8192),('clamp',1,65535,candidate&MASK64)]
            qrows.append([x,origin,bias,gain,actual])
    p=Native(image,PAIR)
    prows=[]
    curves=((100,104,300,306),(50,54,100,94),(25,32,65535,65521),(50,63,40,40),(80,84,0,8),(100,104,65530,65535))
    for j,left in enumerate(curves):
        right=curves[(j+1)%len(curves)]
        for i,k,mode in product((-1,0,1,2,4,6),(0,1,2,3,5),range(2)):
            x,y=left[0]+i,right[0]+k
            want=packed(linear(x,left,mode),linear(y,right,mode))
            got=p.run((packed(x,y),RECORD),(left,right),mode)
            assert got==want
            assert p.reads==[0,2,6,4,10,14,8,12]
            assert p.calls==[('interpolate',v,packed(*row[:2]),packed(*row[2:])) for v,row in ((x,left),(y,right))]
            prows.append([j,x,y,mode,got])
    def digest(rows):
        return sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest()
    print(json.dumps(dict(image_sha256=SHA,packed_returns=len(prows),q13_returns=len(qrows),
                          packed_ordered_reads=8*len(prows),packed_trace_sha256=digest(prows),
                          q13_trace_sha256=digest(qrows)),sort_keys=True))

if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    run(*sys.argv[1:])
```

### membership.py

```python
"""Check the two photographic entries against the fixed index and prior evidence."""
import json
from pathlib import Path
import sqlite3
import subprocess as sp
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

from tools.research import avcam_shards
from verify import BASE, SHA, PAIR, Q13, SCALAR, ROUND, CLAMP, stock

SIZES={PAIR:80,Q13:58}
INCOMING={PAIR:(0x63aeca12,0x63aeca76),Q13:(0x63aec94a,0x63aec970,0x63d94d08,0x63d94d20,0x63d94d42,0x63d94d6e)}
CHAIN={0x63aed146:0x63aeca2c,0x63aeca3c:0x63aec9d4,0x63aeca6a:0x63d94d2c,0x63aeca82:0x63d94cf2,
       0x63d94c80:SCALAR,0x63d94c98:SCALAR,0x63d94cd2:ROUND,0x63d94cea:CLAMP}

def verify(image_path,index,*refs):
    image=stock(image_path)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instruction(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    for site,target in {**CHAIN,**{pc:va for va,pcs in INCOMING.items() for pc in pcs}}.items():
        assert instruction(site)==('bl',f'#{target:#x}'),hex(site)
    assert instruction(0x63d94ca2)==('pop','{r3, r4, r5, r6, r7, pc}')
    assert instruction(0x63d94cf0)==('pop','{r1, r2, r3, r4, r5, pc}')
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in SIZES.items():
            assert domains.get(va,'9R')=='9R'
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(va,)).fetchall()==[(size,'code','prologue')]
            assert db.execute('SELECT site_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',(va,)).fetchall()==[(p,'bl') for p in INCOMING[va]]
    refs=refs or ('32238b37','16de20fb')
    for ref in refs:
        for path in ('leaf-functions.jsonl','setting-functions.jsonl'):
            ledger=sp.check_output(['git','show',f'{ref}:docs/avcam-map/{path}'],text=True)
            for line in ledger.splitlines():
                row=json.loads(line)
                start=int(row['va'],16)
                for va,end in ((k,k+v) for k,v in SIZES.items()):
                    assert start+row['index_size']<=va or end<=start
        matches=sp.run(['git','grep','-in','-E','63d94c68|63d94cb8',ref,'--','docs/evidence','docs/avcam-map'],capture_output=True,text=True)
        assert matches.returncode in (0,1) and not matches.stderr
        for hit in matches.stdout.splitlines():
            assert '/2166-' in hit and '(0x63d94c80,0x63d94c68),(0x63d94c98,0x63d94c68)' in hit
    print(json.dumps(dict(shard='S9R',sizes=SIZES,original_bl_edges=len(CHAIN)+sum(map(len,INCOMING.values())),refs=refs)))

if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    verify(*sys.argv[1:])
```
