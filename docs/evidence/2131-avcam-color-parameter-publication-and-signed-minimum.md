# E2131 — Color parameter publication and signed minimum

The corrected 58,144-function index for the pinned ILCE-6400 v2.00 image identifies these exact S9R Thumb starts. All three move from UNMAPPED to SPEC_READY for the bounded local data contracts below.

| Entry | Indexed span | Original call context |
|---|---:|---|
| `0x63d8db4c` | 148 bytes | Five original incoming BLs include `0x63ac6c44` in the CC caller `0x63ac6a98`. The function calls the E2120 seven-byte builder at `0x63d8db76`. |
| `0x63d92a42` | 30 bytes | The E2118 color path `0x63ae9e98` calls it at `0x63aea008`. A second caller calls it at `0x63d92bd8`. |
| `0x63d8dcd6` | 28 bytes | Two original sites in `0x63d8dcf2` pass 65,535 in the first low/high register pair and the result of division in the second. The caller takes the low halfword of the returned minimum and uses it in a coefficient multiply followed by a 15-bit shift. |

## Seven-byte publication

Given an object containing pointers to the E2120 policy and source records `P` and `T`, the original loads destination O through the pointer slot at descriptor +0x34. It writes byte zeros at O+0x3e, +0x3f, copies T+3 to O+0x40, writes zero to O+0x7a, and copies T+5 to O+0x41 in that order. It then calls the original E2120 builder on private stack storage. This child executes both gate routes and the native predicate. Its seven bytes B0–B6 are published in the original order B5, B6, B0, B1, B2, B3, B4 to the corresponding destinations at O+0x7c through +0x82.

It then writes zero bytes at +0x83, +0x84, +0x98, +0x9a, +0x99, +0xb0, followed by a zero word at +0xac and a zero byte at +0. Three final halfwords are 2047, 1023 and 2047 at +2, +4 and +6. The native r0 holds B3. The verifier stages separate aligned records at the admitted pointer locations, varies the gate, scene, mode, selector, stored and reference bytes, and checks both override lanes and every ordered store. E2120 owns the existing builder grade.

## Color-mode byte

The child at `0x63d92990` reads T+4 as a full unsigned byte. Inputs 0–28 use the original 29-entry Thumb table, while 29–255 select the default case. It writes two bytes into the original caller’s stack. The owning wrapper publishes only the first to `*(descriptor[+0x34] + 0x14)+0x1e6`, where the intermediate +0x14 field is a pointer. Native r0 retains the object pointer. For inputs 0, 3 and 16 the child also reads P+0x79. Exact equality to 0x12 changes the private second byte from 0 to 19 and leaves the published byte zero.

The first-byte mapping in selector order 0–28 is `0,3,1,0,1,10,11,12,13,14,3,15,0,255,255,255,0,4,0,0,0,0,0,0,11,1,14,3,3`. The default is zero. The verifier also checks the unexported second byte at the original stack destination. The child is outside this grade proposal.

## Signed minimum

Each register pair is a signed two’s-complement 64-bit integer, low word first. Take the smaller value from r0/r1 and r2/r3 and return it in r0/r1. The original comparison takes account of the unsigned low-word borrow and the signed high-word result. The 256 native cases compare both directions and equal cases, including equal high words with unlike unsigned low words, signed endpoints, and the parent’s 65,535 cap. This helper has no non-stack data access. The enclosing coefficient routine’s complete contract remains open.

## Reproduction

Use Capstone and Unicorn, the corrected SQLite index, and two local original stock extractions at base `0x635c6000`. Each image is 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Place both scripts under `PACKET`. The verifier is self-contained. It uses the original E2120 child instruction ranges with a separately coded output oracle and prepared fixtures. Run from the repository root. Membership defaults to merged `ffd8e757`. For the prior-grade and ID checks use the pinned pre-E2131 refs. Append integration `73d1cca5` and the locally fetched peer revisions when available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Both independently extracted inputs produce 3,633 complete returns each, split into 1,344 publications, 2,033 mode cases and 256 signed minima. The receipt SHA-256 is `3af1bd2d1f3cbe0c7c69cc18a0cf601ec2b95e6bcdbdf86b4bf98bd896d30dde`. The mode corpus crosses all selectors with five marker controls and covers the complete marker-byte domain for each marker-sensitive case. Every call checks return to its incoming link, preserved r4–r11 and SP, exact output writes, and output canaries where applicable. Original executable ranges are allowlisted and the guard limits each call to 3,200 instructions. Membership checks all nine indexed incoming calls, two additional original call edges, 29 exact table branch targets, source loads and destination stores. Earlier references name the publisher as an incoming caller of the graded builder or use the minimum start as an exclusive boundary. Physical interpretation and later consumption remain open.

### verify.py

```python
"""Original coefficient publication, color case mapping and signed pair minimum."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
CAL,GATE=0x6442d768,0x643349b8
SLOTS={0x645a6d1c:CAL,0x645a3cb4:GATE}
CODE=((0x63ad58bc,0x63ad5968),(0x63ad5884,0x63ad58b4),(0x63d1161c,0x63d11624),
      (0x63ad43b4,0x63ad440e),(0x63d91048,0x63d91056),
      (0x63ad08c8,0x63ad0928),(0x63d8dcce,0x63d8dcd6))
ORIGINAL=((0x63ad0928,0x63ad0930),(0x63ad58b4,0x63ad58bc),
          (0x63ad5968,0x63ad5970),(0x63ad4410,0x63ad4418),
          *((va,va+4) for va in SLOTS))

PUBLISH,MODE,MIN=0x63d8db4c,0x63d92a42,0x63d8dcd6
CLASSIFY=0x63d92990
OBJ,P,T,OUT,DESC,SLOT,STACK,RET=(0x1a000000+i*4096 for i in range(8))
SP=STACK+0x800
R=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(13)]
PRIMARY=(0,3,1,0,1,10,11,12,13,14,3,15,0,255,255,255,0,4,0,0,0,0,0,0,11,1,14,3,3)
SECONDARY=(0,14,0,0,5,6,0,9,8,7,14,11,0,4,4,4,0,15,0,0,17,18,0,0,0,5,0,14,0)



def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


class Machine:
    def __init__(self,image,entry,ranges,stock_ranges=()):
        self.vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.writes=[]
        self.local_writes=[]
        self.pages=set()
        self.entry=entry
        self.original=(*ranges,*stock_ranges)
        self.local=[]
        self.reads=[]
        for va in sorted({p for lo,hi in self.original for p in range(lo&~4095,(hi+4095)&~4095,4096)}):
            self.map(va,image[va-BASE:va-BASE+4096],5)
        self.map(STACK,b'\xa5'*4096,3)
        self.map(RET,b'\x00'*4096,5)
        def code(_,pc,length,__):
            assert any(lo<=pc<pc+length<=hi for lo,hi in ranges),hex(pc)
        def mem(_,kind,ptr,size,value,__):
            if SP-256<=ptr<ptr+size<=SP:
                if kind==u.UC_MEM_WRITE and entry==MODE and SP-10<=ptr<ptr+size<=SP-8:
                    self.local_writes.append((ptr-SP,size,value&255))
                return
            if kind==u.UC_MEM_WRITE:
                assert OUT<=ptr<ptr+size<=OUT+4096
                self.writes.append((ptr-OUT,size,value&((1<<(8*size))-1)))
            else:
                assert any(lo<=ptr<ptr+size<=hi for lo,hi in (*self.original,*self.local)),hex(ptr)
                self.reads.append((ptr,size))
        self.vm.hook_add(u.UC_HOOK_CODE,code)
        self.vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)

    def map(self,va,data,perm=1):
        page=va&~4095
        assert page not in self.pages and va+len(data)<=page+4096
        self.pages.add(page)
        self.vm.mem_map(page,4096,perm)
        self.vm.mem_write(va,data)

    def prepare(self,va,data,perm=1):
        self.map(va,data,perm)
        self.local.append((va,va+len(data)))

    def call(self,args,writes):
        save=[0x84900000+i for i in range(8)]
        for r,v in zip(R[:12],(*args,*save),strict=True):
            self.vm.reg_write(r,v)
        self.vm.reg_write(a.UC_ARM_REG_SP,SP)
        self.vm.reg_write(a.UC_ARM_REG_LR,RET|1)
        self.vm.emu_start(self.entry|1,RET,count=3200)
        assert self.vm.reg_read(a.UC_ARM_REG_PC)==RET and self.vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert [self.vm.reg_read(r) for r in R[4:12]]==save
        assert self.writes==writes,(self.writes,writes)
        if OUT in self.pages:
            expected=bytearray(b'\xa5'*4096)
            for offset,size,value in writes:
                expected[offset:offset+size]=value.to_bytes(size,'little')
            assert bytes(self.vm.mem_read(OUT,4096))==expected
        return tuple(self.vm.reg_read(reg) for reg in R[:2])


def publication(image,choice,gates,category,encoding,force,scene,active,override,stored,allow,ref):
    vm=Machine(image,PUBLISH,((PUBLISH,0x63d8dbe0),*CODE),ORIGINAL)
    p,t,cal,gate=(bytearray(0x220),bytearray(0x220),bytes((17*i+11)&255 for i in range(0x220)),bytearray(8))
    source5=ref^47
    t[3],t[5],t[0x14],t[0x18],t[0x1d],t[0x216]=choice,source5,scene,encoding,ref,allow
    p[0x16],p[0x30],p[1],p[0x44],p[0x162]=category,force,active,override,5
    p[0x138:0x13a]=pack('<H',0x876)
    gate[7]=gates
    cal=cal[:0x10d]+bytes([stored])+cal[0x10e:]
    for va,data in ((OBJ,pack('<II',P,T)),(P,p),(T,t),(CAL,cal),(GATE,gate),
                    (DESC,bytes(0x34)+pack('<I',SLOT)),(SLOT,pack('<I',OUT))):
        vm.prepare(va,bytes(data))
    vm.prepare(OUT,b'\xa5'*4096,3)
    if scene==25:
        pair=2
    elif not gates&1:
        pair=int(choice==0)
    elif choice==0 and category<=1:
        pair=1
    else:
        eligible=choice==1 or (choice==0 and category in (2,3))
        encoded=(encoding&0x70)==0x10
        forced=force==1 and bool(gates&2)
        pair=int(eligible and (encoded or forced))
    offset=(0x100,0x102,0x104)[pair]
    vals=[min(127,ref if active or choice or not stored else (0x876+8)//16),
          cal[0x108+bool(choice)],*cal[0x10a:0x10d],*cal[offset:offset+2]]
    if active and override==10:
        j=0xb0 if allow else 0xb1
        vals[5:7]=[cal[j],cal[j+2]]
    writes=[(i,1,n) for i,n in [(0x3e,0),(0x3f,0),(0x40,choice),(0x7a,0),(0x41,source5),
                                 (0x81,vals[5]),(0x82,vals[6]),*zip(range(0x7c,0x81),vals[:5]),
                                 *((i,0) for i in (0x83,0x84,0x98,0x9a,0x99,0xb0))]]
    writes.extend(((0xac,4,0),(0,1,0),(2,2,0x7ff),(4,2,0x3ff),(6,2,0x7ff)))
    ret=vm.call((OBJ,DESC,0,0),writes)
    assert ret[0]==vals[3]
    return [choice,gates,category,encoding,force,scene,active,override,stored,allow,ref,vals,len(writes)]


def mode(image,selector,marker):
    vm=Machine(image,MODE,((CLASSIFY,0x63d9299e),(0x63d929bc,0x63d92a60)),
               ((0x63d9299e,0x63d929bb),))
    p0,s0=(PRIMARY[selector],SECONDARY[selector]) if selector<29 else (0,0)
    consult_marker=selector in (0,3,16)
    if consult_marker and marker==0x12:
        s0=0x13
    for va,data in ((OBJ,pack('<II',P,T)),(P,bytes(0x79)+bytes([marker])),
                    (T,bytes(4)+bytes([selector])),(DESC,bytes(0x34)+pack('<I',SLOT)),
                    (SLOT,bytes(0x14)+pack('<I',OUT))):
        vm.prepare(va,data)
    vm.prepare(OUT,b'\xa5'*4096,3)
    ret=vm.call((OBJ,DESC,0,0),[(0x1e6,1,p0)])
    assert ret[0]==OBJ and vm.local_writes==[(-9,1,p0),(-10,1,s0)],(selector,marker,ret,vm.local_writes,p0,s0)
    assert ((P+0x79,1) in vm.reads)==consult_marker
    return [selector,marker,p0,s0]


def minimum(image,x,y):
    vm=Machine(image,MIN,((MIN,0x63d8dcf2),))
    words=lambda v:(v&0xffffffff,(v>>32)&0xffffffff)
    assert vm.call((*words(x),*words(y)),[])==words(min(x,y))
    return [x,y,min(x,y)]


def main(path):
    image=stock(path)
    assert all(image[s-BASE:s-BASE+4]==pack('<I',v) for s,v in SLOTS.items())
    pub=[publication(image,*v,0,0,0,0,63) for v in product(
        (0,1,2,255),(0,1,2,3),(0,1,2,3,255),(0,0x10,0x30,0xff),(0,1),(0,25))]
    pub.extend(publication(image,0,3,2,0x10,1,0,*v) for v in
        product((0,1),(0,10),(0,1),(0,1),(0,126,127,255)))
    modes=[mode(image,x,y) for x,y in product(range(256),(0,0x11,0x12,0x13,255))]
    modes.extend(mode(image,x,y) for x,y in product((0,3,16),range(256))
                 if y not in (0,0x11,0x12,0x13,255))
    values=(-2**63,-2**63+1,-2**32-1,-2**32,-2**31,-1,0,1,0xffff,0x10000,2**31-1,
            2**31,2**32-1,2**32,2**63-2,2**63-1)
    mins=[minimum(image,x,y) for x,y in product(values,repeat=2)]
    rows={'publication':pub,'mode':modes,'minimum':mins}
    print(json.dumps(dict(image_sha256=SHA,counts={k:len(v) for k,v in rows.items()},
                          case_sha256=sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest()),
                     separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Verify the three exact original color entries, calls, and prior references."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CLASSIFY, MIN, MODE, PUBLISH, SHA, stock

SIZES={PUBLISH:148,MODE:30,MIN:28}
INCOMING={PUBLISH:((0x63ac6c44,0x63ac6a98),(0x63ac6df2,0x63ac6c5c),(0x63ac84fa,0x63ac82a4),
                   (0x63ac9786,0x63ac9626),(0x63accaa4,0x63acc8bc)),
          MODE:((0x63aea008,0x63ae9e98),(0x63d92bd8,0x63d92b8a)),
          MIN:((0x63d8dd5e,0x63d8dcf2),(0x63d8dd90,0x63d8dcf2))}
PREVIOUS={PUBLISH:{'2114','2120'},MODE:set(),MIN:{'2004','2005','2065','2114','2118','2120'}}
TARGETS=(0x63d929ec,0x63d92a2a,0x63d929bc,0x63d929ec,0x63d92a1a,0x63d929c4,0x63d92a12,
         0x63d929c8,0x63d929cc,0x63d929d4,0x63d92a2a,0x63d929dc,0x63d92a3a,0x63d929e4,
         0x63d929e4,0x63d929e4,0x63d929ec,0x63d929fe,0x63d92a3a,0x63d92a3a,0x63d92a02,
         0x63d92a0a,0x63d92a3a,0x63d92a3a,0x63d92a12,0x63d92a1a,0x63d92a22,0x63d92a2a,0x63d92a32)


def main(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str
    edges=[(0x63d8db76,PUBLISH,0x63ad58bc),(0x63d92a4e,MODE,CLASSIFY)]
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        for va,size in SIZES.items():
            assert owners.get(va,'9R')=='9R' and op(va)[0] in ('push','push.w')
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(va,)).fetchall()==[
                (size,'code','prologue')]
            assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                              (va,)).fetchall()==[(site,caller,'bl') for site,caller in INCOMING[va]]
            edges.extend((site,caller,va) for site,caller in INCOMING[va])
        for site,caller,target in edges:
            assert op(site)==('bl',f'#{target:#x}')
            assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                              (site,caller,target)).fetchall()==[('bl',)]
    for pc,want in {0x63d9299a:('tbb','[pc, r3]'),0x63d92994:('ldrb','r3, [r3, #4]'),
                    0x63d929f2:('ldrb.w','r1, [r1, #0x79]'),0x63d92a5a:('strb.w','r2, [r3, #0x1e6]'),
                    0x63d8db62:('ldrb','r2, [r2, #3]'),0x63d8db6c:('ldrb','r2, [r2, #5]'),
                    0x63d8dce0:('sbcs.w','r1, r5, r3'),0x63d8dd58:('movw','r0, #0xffff'),
                    0x63d8dd8a:('movw','r0, #0xffff')}.items():
        assert op(pc)==want
    table=0x63d9299e
    assert tuple(table+2*b for b in image[table-BASE:table-BASE+29])==TARGETS
    for ref in refs or ('ffd8e757',):
        occupied=subprocess.run(['git','grep','-l','E2131',ref,'--','docs'],capture_output=True,text=True)
        assert occupied.returncode==1 and not occupied.stdout
        for va in SIZES:
            found=subprocess.run(['git','grep','-il',f'{va:x}',ref,'--','docs/avcam-map','docs/evidence'],
                                 capture_output=True,text=True)
            assert found.returncode in (0,1)
            names=[row.split(':',1)[1] for row in found.stdout.splitlines()]
            assert all(p.startswith('docs/evidence/') and Path(p).name[:4] in PREVIOUS[va] for p in names),names
    print(json.dumps(dict(image_sha256=SHA,shard='9R',rows={hex(k):v for k,v in SIZES.items()},
                          incoming=9,proven_edges=len(edges),refs=refs or ['ffd8e757'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
