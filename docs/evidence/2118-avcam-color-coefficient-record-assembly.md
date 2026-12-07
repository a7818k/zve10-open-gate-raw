# E2118 — Parent publication of two color coefficient records

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns the exact 776-byte entry `0x63ae8fd8` to S9R. Membership verifies all seven original incoming BLs, including `0x63aea528` from the E1987/E1991 coefficient path. Its original BL at `0x63ae8ff2` reaches E1805's matrix owner, and the two later BLs at `0x63ae9038` and `0x63ae9070` reach E2114's original color coefficient children.

The native interval begins at `0x63ae8ff6`, immediately after that matrix call. It stages the live parent r4 as the writable output record, r5 as the prepared two-pointer source object, and r7 as zero. The original sets r7 to zero before the matrix call, and the matrix code saves and restores it. Live SP points to the parent's private frame. The replay preserves the packaged pointer slots and supplies disjoint private records for the local child table and gate inputs. The first child receives SP and the source object. The second receives SP+8 and the same source object. Both execute unchanged and return to the parent, which is checked at the original call sites by their exact input registers and LR values. The second child's selector gate is clear, as in the bounded E2114 proof. The oracle independently derives both child outputs from the input records and checks every child write into the two live stack buffers.

| Source | Verified parent output |
| --- | --- |
| Second input record +0x82 and +0x4a through +0x58 | Nine halfwords at +0x2c through +0x3c |
| Second input record +0x77, +0x76, +3 and +5 | Four bytes at +0x3e through +0x41 |
| First child stack result | Seven bytes at +0x74 through +0x7a, including the native halfword store at +0x76 |
| Second child stack result | Seven bytes at +0x7c through +0x82 |
| Parent zero register value | Byte +0x83 |

The replay checks native order as well as final bytes. It verifies the gap at +0x7b and all other private-page canaries. The 720 windows each run both original children to completion, for 1,440 child returns, 19,440 ordered parent stores and 12,396 ordered child-result stores. The shared-input cases vary base-bank selection, interpolation or endpoint choices, final flag clears and the second child's record overrides.

The measured interval stops at `0x63ae90b2` with the original SP unchanged. The native study begins after the parent prologue, initial byte write and matrix call. E1805 proves its matrix leaf arithmetic and a bounded caller interval, so it supplies no complete matrix-output oracle for direct entry into this parent. The remaining fields after the stop and the parent's return are outside the verified behavior. The exact owner is previously UNMAPPED on `14eada64` and `769ff0dc`. The new original parent interval supports LOCATED. No child or physical color behavior receives credit.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. Optional trailing revisions add prior-credit checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 769ff0dc
```

Both stock extractions produce receipt SHA-256 `e832c747de495fd616416d6d8227d77042e00f8d9ec9160f76a7818e50d02223`.

### verify.py

```python
"""Replay a stock CC parent interval through both original coefficient children."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE, FIRST, SECOND=0x635c6000,0x63ad5660,0x63ad58bc
ENTRY,START,STOP=0x63ae8fd8,0x63ae8ff6,0x63ae90b2
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OBJ,P,T,OUT,STACK,RET=(0x1d000000+4096*i for i in range(6))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CAL,FLAG,GATE=0x6442d768,0x643b6360,0x643349b8
SLOTS={0x645a6d1c:CAL,0x645a4d08:FLAG,0x645a3cb4:GATE}
KNOTS=(-16,-8,0,8,16)
CODE=((START,STOP),(FIRST,0x63ad586e),(SECOND,0x63ad5968),(0x63ad5630,0x63ad5658),
      (0x63d900f4,0x63d90114),(0x63d8dcce,0x63d8dcd6),(0x63d9072c,0x63d9074a),
      (0x635d9da0,0x635da022),(0x63ad5884,0x63ad58b4),(0x63d1161c,0x63d11624),
      (0x63ad43b4,0x63ad43e2),(0x63ad4406,0x63ad440a),(0x63d91048,0x63d91056),
      (0x63ab877c,0x63ab8894),(0x63ab8098,0x63ab82d8))
ORIGINAL=(*CODE,(0x63ad5658,0x63ad5660),(0x63ad5870,0x63ad5884),(0x63ad58b4,0x63ad58bc),
          (0x63ad5968,0x63ad5970),(0x63ad4410,0x63ad4418),(0x63f6c018,0x63f6c028),
          *((va,va+4) for va in SLOTS))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def div0(n,d):
    return (abs(n)//d)*(-1 if n<0 else 1)


def interpolated(x,data):
    if x==0:
        return data[2]
    if x < -15 or x > 15:
        return data[0 if x<0 else 4]
    j=next(i for i,k in enumerate(KNOTS[1:]) if x<k)
    a,b=data[j:j+2]
    return a+div0((b-a)*(x-KNOTS[j]),8)


def setup(entry,controls):
    source=bytearray(b"\xa5"*4096)
    policy=bytearray(b"\x92"*4096)
    record=bytearray(b"\x57"*4096)
    cal=bytearray((37*i+11)&255 for i in range(0x500))
    flag,gate=bytearray(0x80),bytearray(0x20)
    pack_into("<II",source,0,P,T)
    writes=[]
    def store(offset,width,value):
        writes.append((OUT+offset,width,value))
    if entry==FIRST:
        mode,enabled,select,position,override_a,override_b,signed_a,signed_b,force,mask=controls
        record[3],record[0x15]=mode,0x1c if force&1 else 0x1e
        policy[0x44],policy[0x4c],policy[0x54]=override_a,signed_a&255,signed_b&255
        policy[3],policy[0x1a5]=int(bool(force&2)),int(bool(force&4))
        pack_into("<I",policy,0x50,override_b)
        pack_into("<H",record,0x2f8,position)
        pack_into("<HH",cal,0x408,90,31)
        cal[0x400+bool(mode)]=enabled
        cal[0x402+bool(mode)]=select
        flag[0x40]=mask
        store(0,4,0)
        store(4,4,0)
        store(6,1,enabled)
        if enabled:
            idx=0 if not select or position>=90 else 1 if position>=31 else 2
            byte,halfword,c,d,e=((0x40c,0x410,0x42a,0x42b,0x42e) if mode==0 else
                                (0x416,0x41a,0x42c,0x42d,0x42f) if mode==1 else
                                (0x420,0x424,0x42c,0x42d,0x42f))
            store(1,1,cal[byte+idx])
            if mode==0:
                store(4,1,cal[c])
                store(2,2,unpack_from("<H",cal,halfword+2*idx)[0])
            else:
                store(2,2,unpack_from("<H",cal,halfword+2*idx)[0])
                store(4,1,cal[c])
            store(5,1,cal[d])
            store(0,1,cal[e])
        for active,base,flag_off,byte_off,adjust in (
                (override_a==1,0xbc,0xb8,0xb9,signed_a),
                (override_b==2,0xc6,0xd0,0xd1,signed_b)):
            if active:
                store(6,1,cal[flag_off])
                store(1,1,cal[byte_off])
                store(2,2,interpolated(adjust,unpack_from("<5H",cal,base)))
        if force&5:
            store(6,1,0)
        if force&2 and mask&4:
            store(6,1,0)
    else:
        mode,scene,active,override,reference,allow,stored=controls
        policy[1],policy[0x44],policy[0x162]=active,override,5 if stored&1 else 4
        record[3],record[0x14],record[0x1d],record[0x216]=mode,scene,reference,allow
        pack_into("<H",policy,0x138,0x7fb if stored&2 else 0x81b)
        cal[0x10d]=stored
        level=(unpack_from("<H",policy,0x138)[0]+8)//16 if not active and not mode and stored else reference
        store(0,1,min(127,level))
        store(1,1,cal[0x108+bool(mode)])
        pair=0x104 if scene==25 else (0x102 if mode==0 else 0x100)
        store(5,1,cal[pair])
        store(6,1,cal[pair+1])
        if active and override==10:
            if allow:
                store(5,1,cal[0xb0])
                store(6,1,cal[0xb2])
            elif stored&1:
                store(5,1,cal[0xb1])
                store(6,1,cal[0xb3])
        for off in range(2,5):
            store(off,1,cal[0x10a+off-2])

    return source,policy,record,cal,flag,gate,writes


def case(image,mode,enabled,select,position,override,override_b,adjust,force,mask,
         scene,active,reference,allow,stored):
    obj,p1,t1,c1,flag,gate,w1=setup(FIRST,(mode,enabled,select,position,
                                  override,override_b,adjust,15-adjust,force,mask))
    _,p2,t2,c2,_,_,w2=setup(SECOND,(mode,scene,active,override,reference,allow,stored))
    policy=bytearray(p1)
    record=bytearray(t1)
    assert p1[0x44]==p2[0x44] and t1[3]==t2[3]
    for off in (1,0x138,0x139,0x162):
        policy[off]=p2[off]
    for off in (0x14,0x1d,0x216):
        record[off]=t2[off]
    cal=bytearray(c1)
    cal[0x10d]=c2[0x10d]
    first,second=bytearray(8),bytearray(7)
    for result,events in ((first,w1),(second,w2)):
        for a,n,v in events:
            result[a-OUT:a-OUT+n]=v.to_bytes(n,"little")
    out=bytearray(b"\xd2"*4096)
    record[0x76],record[0x77],record[5]=0x17,0x73,0xdf
    pack_into("<H",record,0x82,0x9273)
    for i in range(8):
        pack_into("<H",record,0x4a+2*i,0x9317+13*i)
    writes=[(OUT+0x2c,2,0x9273)]
    writes.extend((OUT+0x2e+2*i,2,0x9317+13*i) for i in range(8))
    writes.extend((OUT+0x3e+i,1,v) for i,v in enumerate((0x73,0x17,mode,0xdf)))
    writes.extend((OUT+a,n,int.from_bytes(first[b:b+n],"little")) for a,b,n in (
          (0x75,1,1),(0x76,2,2),(0x74,0,1),(0x78,4,1),(0x79,5,1),(0x7a,6,1)))
    writes.extend((OUT+0x7c+i,1,second[i]) for i in (0,1,5,2,3,4,6))
    writes.append((OUT+0x83,1,0))
    stack_expected=[(SP+a-OUT,n,v) for a,n,v in w1]
    stack_expected.extend((SP+8+a-OUT,n,v) for a,n,v in w2)
    calls=[]
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    addresses={p for lo,hi in ORIGINAL for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in addresses:
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,data,perm in (
         (OBJ,obj,1),(P,policy,1),(T,record,1),(OUT,out,3),
         (CAL,cal,1),(FLAG,flag,1),(GATE,gate,1),
         (STACK,b"\xa5"*4096,3),(RET,b"\xa5"*4096,5)):
        vm.mem_map(p&~4095,4096,perm)
        vm.mem_write(p,bytes(data))
    for i,reg in enumerate(REG):
        vm.reg_write(reg,{4:OUT,5:OBJ,7:0}.get(i,0x77880000+i))
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen,reads=[],[]
    private=((OBJ,OBJ+8),(P,P+0x1a6),(T,T+0x2fa),(CAL,CAL+len(cal)),
             (FLAG+0x40,FLAG+0x41),(GATE+7,GATE+8))
    stack_writes=[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (FIRST,SECOND):
            calls.append((pc,*(vm.reg_read(reg) for reg in REG[:2]),vm.reg_read(arm.UC_ARM_REG_LR)))
    def memory(_,kind,a,n,v,__):
        if SP-200<=a<a+n<=SP+40:
            if a>=SP and kind==u.UC_MEM_WRITE:
                stack_writes.append((a,n,v&((1<<(8*n))-1)))
            return
        if kind==u.UC_MEM_WRITE:
            seen.append((a,n,v&((1<<(8*n))-1)))
            assert seen[-1:]==writes[len(seen)-1:len(seen)],(mode,override,override_b,seen[-1:],writes[len(seen)-1:len(seen)])
        else:
            assert any(lo<=a<a+n<=hi for lo,hi in (*private,*ORIGINAL)),(hex(a),n)
            reads.append((a,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(START|1,STOP,count=1500)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[4])==OUT and vm.reg_read(REG[5])==OBJ
    assert seen==writes and stack_writes==stack_expected
    assert calls==[(FIRST,SP,OBJ,0x63ae903d),(SECOND,SP+8,OBJ,0x63ae9075)]
    for a,n,v in writes:
        out[a-OUT:a-OUT+n]=v.to_bytes(n,"little")
    assert vm.mem_read(OUT,4096)==out
    for a,data in ((OBJ,obj),(P,policy),(T,record),(CAL,cal),(FLAG,flag),(GATE,gate)):
        assert vm.mem_read(a,len(data))==data
    assert vm.mem_read(SP,16)==bytes(first+second)+b"\xa5"
    assert vm.mem_read(SP+16,16)==b"\xa5"*16 and vm.mem_read(STACK,32)==b"\xa5"*32
    return [mode,enabled,select,position,override,override_b,adjust,force,mask,
            scene,active,reference,allow,stored,reads,seen,stack_writes,calls]


def verify(image):
    for slot,va in SLOTS.items():
        assert unpack_from("<I",image,slot-BASE)==(va,)
    for a in (0x63f6c01a,0x63f6c01f):
        assert tuple(image[a-BASE+i]-256 if image[a-BASE+i]>127 else image[a-BASE+i] for i in range(5))==KNOTS
    rows=[case(image,mode,enabled,select,pos,ov,ob,x,f,mask,scene,active,ref,allow,stored)
          for mode,(enabled,select,pos),(ov,ob,x),(f,mask),(scene,active,ref,allow,stored) in product(
              (0,1,2),((0,0,0),(7,1,30),(7,1,31),(7,1,90)),
              ((0,0,0),(1,0,-7),(1,2,7),(10,2,-8),(10,0,0)),((0,0),(2,4),(4,0)),
              ((0,0,255,0,0),(25,0,2,0,2),(0,1,127,1,1),(25,1,0,0,1)))]
    return {"image_sha256":SHA,"complete_parent_windows":len(rows),"child_returns":2*len(rows),
            "ordered_parent_stores":sum(len(row[-3]) for row in rows),
            "ordered_child_output_stores":sum(len(row[-2]) for row in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify original coefficient record edges, exact S9R membership and overlap."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, FIRST, SECOND, SHA, stock

OWNERS={ENTRY:(776,((0x63ae9c9c,0x63ae9c84),(0x63ae9fa4,0x63ae9e98),
                   (0x63ae9ff8,0x63ae9e98),(0x63aea44c,0x63aea434),
                   (0x63aea528,0x63aea4a6),(0x63d92bb0,0x63d92b8a),
                   (0x63d92e6a,0x63d92e3a)))}


def check(data,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def branch(site,target):
        i,=cs.disasm(data[site-BASE:site-BASE+4],site)
        assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,edges) in OWNERS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,caller,"bl") for site,caller in edges]
            for site,_ in edges:
                branch(site,va)
    for site,target in ((0x63ae8ff2,0x63ae8c68),(0x63ae9038,FIRST),(0x63ae9070,SECOND)):
        branch(site,target)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in OWNERS
        found=subprocess.run(["git","grep","-il","63ae8fd8",ref,"--","docs"],
                              text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout,(ref,found.stdout,found.stderr)
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "owners":{hex(va):size for va,(size,_) in OWNERS.items()},"uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
