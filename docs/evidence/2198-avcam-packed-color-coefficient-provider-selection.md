# E2198 — Packed Q8 and Q13 color coefficient selection

The fixed index identifies the original 116-byte S9R entry at `0x63aed010`. Two original BLs at `0x635da3ac` and `0x635da5c6` reach it. The surrounding caller stores the returned packed word at the corresponding output record offset +4. Original lower-level numerical routes link the entry to E2174, E2175 and E2185's color coefficient family. This packet proposes UNMAPPED → DECOMPILED for the exact parent only.

The parent receives low and high u16 coordinates packed in r0. The link at r1 contains a pointer at +4 to the aligned numerical record. Two packaged slots select private records in the replay. Unless bit 0 of the first record's +0 and bit 1 of the second record's +0 are both set, the parent reads the baseline Q8 parameters. The original uses one 8-byte lane record at +0x88 and the other at +0x90. Within each lane the u16 origin is at +0 and the u16 base at +4. The two signed gain words are stored separately at +0xa8 and +0xac.

A nonzero gain m multiplies the signed displacement x−origin. With a signed-word-safe product and bias, the original computes `base + (((x−origin) × m + 128) >> 8)`. It clamps the result to 0–65,535. The shift rounds down after the bias, so a negative exact half rounds toward positive infinity. A zero gain yields zero directly. Positive and negative gains, both clamps and zero gain are covered.

When both outer predicates are true, the original calls the alternate provider at `0x63aec90c`. The provider reads byte +4 of the second slot-backed record. Its low two bits determine the route:

- Values 0 and 2 use the same Q8 operation and gain words with distinct lane records at +0xb0 and +0xb8.
- Value 1 invokes the E2175 original two-lane Q13 slope operator using slope records starting at +0xc0.
- Value 3 uses the first Q13 slope for the low coordinate strictly above its center and for the high coordinate strictly below its center. Each other lane uses the alternate Q8 operation, including equality.

In each Q13 lane, the exact child takes the u16 center and base and an unsigned Q13 slope. It rounds the signed scaled displacement to nearest with ties away from zero, then adds the base and clamps to 1–65,535. The pure two-lane Q13 operator selects between the two slopes independently. Both output lanes return packed in their original order. The alternate provider executes natively for every admitted route. Its index's interior prologue and the shared arithmetic children receive no additional credit.

The verifier checks actual descendant entry and operand sequence, packed r0, restored SP and r4–r11 and unchanged private records. Audited writes are confined to private stack. The callback variant uses the E0657 stale ITSTATE correction and each fixture repeats with memory callbacks disabled. The arithmetic proof covers positive u16 coordinates and signed-safe prepared inputs. Wider Q8 intermediate wrap and runtime parameter preparation remain open.

## Reproduction

Use Python, Capstone, Unicorn and the corrected 58,144-row av-cam SQLite index. Both independent stock ILCE-6400 v2.00 ORIL images have 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts under `PACKET` and run from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction yields 450 complete native returns per replay mode. Matching receipt SHA-256 is `697b7f4dea458f6b07171e081ac1b8e8703589f71301356174d90f19c06e1386`. Membership authenticates the two incoming and ten further BLs and defaults to merged `75337506`. Both stock images also passed with explicit refs `75337506 2654002f`.

### verify.py

```python
"""Replay the original packed Q8/Q13 color coefficient selector."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
ENTRY,ALT,Q8,Q13,PAIR=0x63aed010,0x63aec90c,0x63d94f4c,0x63d94cb8,0x63d94cf2
SLOT1,SLOT2=0x645a3cb4,0x645a5c48
STOP,STACK,LINK,RECORD,F1,F2=range(0x100000,0x700000,0x100000)
SP=STACK+0x800
R=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(13)]
MASK=0xffffffff
CODE=((ENTRY,0x63aed078),(ALT,0x63aec9ca),(Q8,0x63d94f72),(Q13,0x63d94d2c),
      (0x63d8dcce,0x63d8dcd6),(0x63d90aa4,0x63d90b0a),(0x63d9023a,0x63d90262),
      (0x635d9b28,0x635da022),(0x63ac40c8,0x63ac40fe),(0x63ac412c,0x63ac415e),
      (0x63ac4194,0x63ac4510))
LITERALS={0x63aed078,0x63aed07c,0x63aed080,0x63aec9cc,0x63aec9d0}


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def oracle(xs,baseline,alternate,q8_gains,slopes,first,second,mode):
    alt=bool((first&1) and (second&2))
    paired=alt and mode&3==1
    hybrid=alt and mode&3==3
    paths=[(ALT,(xs[0]|xs[1]<<16,LINK))] if alt else []
    if paired:
        paths.append((PAIR,(xs[0]|xs[1]<<16,RECORD+0xc0)))
    lanes=[]
    for lane,x in enumerate(xs):
        center,y,m1,m2=slopes[lane]
        strict=x>center if lane==0 else x<center
        if paired or hybrid and strict:
            m=m1 if strict else m2
            n=(x-center)*m
            delta=((abs(n)+4096)//8192)*(-1 if n<0 else 1)
            paths.append((Q13,(x,center,y,m)))
            lanes.append(max(1,min(65535,y+delta)))
        else:
            x0,y0=(alternate if alt else baseline)[lane]
            m=q8_gains[lane]
            value=(x-x0)*m+128
            assert -0x80000000<=value<=0x7fffffff
            paths.append((Q8,(x,RECORD+(0xb0 if alt else 0x88)+8*lane,m&MASK)))
            lanes.append(max(0,min(65535,y0+(value//256))) if m else 0)
    return lanes[0]|lanes[1]<<16,paths


def replay(image,xs,baseline,alternate,q8_gains,slopes,flags,audit):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p&~4095 for lo,hi in CODE for p in range(lo,hi)}
    for page in pages|{SLOT1&~4095,SLOT2&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page in (STACK,LINK,RECORD,F1,F2):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    first,second,mode=flags

    def q8_parameters(rows):
        return b''.join(pack('<4H',x,0x5a5a,y,0xa5a5) for x,y in rows)

    meta={LINK+4:pack('<I',RECORD),SLOT1:pack('<I',F1),SLOT2:pack('<I',F2),
          F1:bytes((first,)),F2:bytes((second,0,0,0,mode)),
          RECORD+0x88:q8_parameters(baseline),RECORD+0xb0:q8_parameters(alternate),
          RECORD+0xa8:pack('<2i',*q8_gains),
          RECORD+0xc0:b''.join(pack('<HHII',*s) for s in slopes)}
    for address,data in meta.items():
        vm.mem_write(address,data)
    vm.reg_write(R[0],xs[0]|xs[1]<<16)
    vm.reg_write(R[1],LINK)
    for i,r in enumerate(R[4:12]):
        vm.reg_write(r,0x72360000+i)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
    stops,paths=[],[]
    signatures={ALT:2,PAIR:2,Q8:3,Q13:4}

    def code(m,pc,n,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in signatures:
            paths.append((pc,tuple(m.reg_read(r) for r in R[:signatures[pc]])))

    def memory(m,access,address,n,value,unused):
        # E0657: clear only materialized stale ITSTATE in Unicorn callbacks.
        cpsr=m.reg_read(a.UC_ARM_REG_CPSR)
        if cpsr&0x0600fc00:
            m.reg_write(a.UC_ARM_REG_CPSR,cpsr&~0x0600fc00)
        if SP-256<=address<address+n<=SP:
            return
        assert access==u.UC_MEM_READ
        assert (address in LITERALS and n==4) or any(
            p<=address<address+n<=p+len(data) for p,data in meta.items()),hex(address)

    vm.hook_add(u.UC_HOOK_CODE,code)
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,0,count=2400)
    expected,expected_paths=oracle(xs,baseline,alternate,q8_gains,slopes,first,second,mode)
    assert stops==[STOP] and paths==expected_paths,(paths,expected_paths)
    assert vm.reg_read(R[0])==expected and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in R[4:12]]==[0x72360000+i for i in range(8)]
    for address,data in meta.items():
        assert bytes(vm.mem_read(address,len(data)))==data
    return [expected,[hex(pc) for pc,_ in paths]]


def main(path):
    image=stock(path)
    fixtures=(
        (((99,301),(402,445)),((103,770),(399,990)),(384,640),
         ((100,306,12288,4096),(400,452,4096,12288))),
        (((100,1),(399,65534)),((101,5),(400,65530)),(256,1024),
         ((100,1,8192,16384),(400,65535,16384,8192))),
        (((100,300),(400,201)),((99,768),(401,1000)),(0,-384),
         ((100,30,8191,8193),(400,60,16383,16385))),
    )
    results=[]
    for baseline,alternate,gains,slopes in fixtures:
        for x in (93,99,100,101,107):
            for y in (393,399,400,401,407):
                for flags in ((0,2,3),(1,0,3),(1,2,0),(1,2,1),(1,2,2),(1,2,3)):
                    args=image,(x,y),baseline,alternate,gains,slopes,flags
                    output=replay(*args,True)
                    assert replay(*args,False)==output
                    results.append(output)
    print(json.dumps(dict(sha256=SHA,entry=hex(ENTRY),native_returns=len(results),results=results),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Check the exact indexed packed color entry, stock call sites and original flag slots."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ALT,BASE,ENTRY,PAIR,Q8,Q13,SHA,SLOT1,SLOT2,stock

INCOMING=((0x635da3ac,0x635da2e2),(0x635da5c6,0x635da2e2))
OUT=((0x63aed03e,ALT),(0x63aed056,Q8),(0x63aed068,Q8),(0x63aec94a,Q13),
     (0x63aec958,Q8),(0x63aec970,Q13),(0x63aec980,Q8),(0x63aec9a0,Q8),
     (0x63aec9b0,Q8),(0x63aec9c2,PAIR))


def main(path,index,*refs):
    image=stock(path)
    dis=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i=next(dis.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str

    def word(pc):
        return unpack_from('<I',image,pc-BASE)[0]

    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners.get(ENTRY,'9R')=='9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(ENTRY,)).fetchall()==[
            (116,'code','prologue')]
        assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                          (ENTRY,)).fetchall()==[(pc,caller,'bl') for pc,caller in INCOMING]
    assert all(op(pc)==('bl',f'#{target:#x}')
               for pc,target in tuple((pc,ENTRY) for pc,_ in INCOMING)+OUT)
    assert op(0x635da3b4)==op(0x635da5ca)==('str.w','r0, [fp, #4]')
    assert op(0x63aed01c)==('add','r5, pc') and op(0x63aec910)==('add','r3, pc')
    base=0x63aed020+word(0x63aed078)
    assert base+word(0x63aed07c)==SLOT1
    assert base+word(0x63aed080)==0x63aec914+word(0x63aec9cc)+word(0x63aec9d0)==SLOT2
    refs=refs or ('75337506',)
    for ref in refs:
        hit=subprocess.run(['git','grep','-in',f'{ENTRY:x}',ref,'--','docs/avcam-map','docs/evidence'],
                           capture_output=True,text=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr
    print(json.dumps(dict(sha256=SHA,shard='S9R',entry=hex(ENTRY),size=116,
                          direct_bl=len(INCOMING),additional_bl=len(OUT),refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
