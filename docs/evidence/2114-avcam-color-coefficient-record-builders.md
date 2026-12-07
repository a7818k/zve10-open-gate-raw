# E2114 — Color coefficient records with slot selection and ordered overrides

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns these two starts to S9R.

| Entry | Bytes | Original incoming calls |
| --- | ---: | --- |
| `0x63ad5660` | 552 | `0x63ae9038` in `0x63ae8fd8` |
| `0x63ad58bc` | 188 | `0x63ae9070` in `0x63ae8fd8`, `0x63d8db76` in `0x63d8db4c`, `0x63d93b42` in `0x63d93b3a` |

The shared parent calls E1805's color matrix owner at `0x63ae8ff2` and is itself called at `0x63aea528` from the coefficient path discussed in E1987/E1991. This is photographic color-record provenance. The two proposed grades cover the original children only. Prior-credit inspection on `14eada64` and `769ff0dc` finds no exact maturity for either owner. An incidental reference to `0x63ad5660` in a Phase 0 correction assigns no function grade.

Both entries take a separate output in r0 and a prepared two-pointer object in r1. Its first and second pointers designate records P and T. The replay stages a private numerical table C at the address encoded by stock pointer slot `0x645a6d1c`. It also stages independent read-only records at the stock targets of `0x645a4d08` and `0x645a3cb4`. The stock pointer bytes and every executed child remain unchanged.

The first builder clears eight output bytes and selects a base bank using T+3. Zero selects the first bank, one the second and other values the third. C+0x400/0x401 supplies the base enable byte for zero/nonzero T+3. When enabled, another independent byte chooses between slot zero and an original comparison of T's +0x2f8 unsigned halfword with the two stock-addressed, privately staged bounds at C+0x408/+0x40a. Values at or above the first bound pick slot zero, values below the first and at or above the second pick one, and values below both pick two. The three banks fetch distinct slot-adjusted byte and halfword fields and fixed bytes into output +0, +1, +2, +4 and +5. The verifier records the exact offsets and native write order.

P+0x44 equal to one applies the first override using signed byte P+0x4c. P+0x50 equal to two applies the second using signed byte P+0x54. The latter takes precedence if both are set. Each replaces output +6, +1 and +2. It uses five unsigned halfword coefficients with signed knots −16, −8, 0, 8 and 16. The value at zero selects the middle coefficient, and values outside −15 through 15 select an endpoint. Within an interval the original takes the lower coefficient plus the signed change multiplied by the offset and divided by eight, truncating the change toward zero. The original clears +6 for P+0x1a5 equal to one or T+0x15 equal to 28 or 29. It can also clear +6 when P+3 is nonzero and bit 2 of the separate flag record byte is set. The two clear instructions can both write zero. The destination pointer remains in r0 at the original return.

The second builder's measured domain clears bit 0 of the packaged selector record's byte +7. It writes output +0 as the smaller of 127 and T+0x1d, unless P+1 and T+3 are both zero and C+0x10d enables the alternative. That alternative uses `floor((u16(P+0x138)+8)/16)` before the same cap. T+3 selects the byte at C+0x108 or +0x109 for output +1. Scene byte T+0x14 equal to 25 chooses the C+0x104 pair for output +5/+6. Otherwise zero T+3 chooses C+0x102 and nonzero chooses C+0x100. A nonzero P+1 and P+0x44 equal to 10 enable a later override. Nonzero T+0x216 selects bytes C+0xb0/+0xb2, with precedence over the P+0x162 equal-to-five alternative selecting C+0xb1/+0xb3. The final three stores at output +2 through +4 copy C+0x10a through +0x10c. The original returns the destination pointer. The set-bit selector continuation remains outside this replay.

Both stock copies reproduce 876 returns from the first owner and 768 from the second, with 11,952 ordered non-stack writes. The corpus covers independent base bank and slot changes, exact slot bounds, signed knot and endpoint cases, both individual overrides and their shared precedence, zeroing controls, and the byte cap. The verifier checks the exact private output footprint, read bounds and unchanged input pages, native return, stack and preserved registers. The complete first local contract supports SPEC_READY. The bounded second contract supports DECOMPILED. The fixtures use aligned disjoint records and readable staged numerical tables. They do not establish live calibration or physical color effects.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. Optional trailing refs add overlap checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 769ff0dc
```

Receipt SHA-256 `586739c8cd684a0f52aa3a51b6b20f343bb23e463f9b4f6b16a7fd415ee641ff`.

### verify.py

```python
"""Verify two original CC coefficient record builders on private data."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE, FIRST, SECOND=0x635c6000,0x63ad5660,0x63ad58bc
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OBJ,P,T,OUT,STACK,RET=(0x1d000000+4096*i for i in range(6))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CAL,FLAG,GATE=0x6442d768,0x643b6360,0x643349b8
SLOTS={0x645a6d1c:CAL,0x645a4d08:FLAG,0x645a3cb4:GATE}
KNOTS=(-16,-8,0,8,16)
CODE=((FIRST,0x63ad586e),(SECOND,0x63ad5968),(0x63ad5630,0x63ad5658),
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


def case(image,entry,controls):
    source=bytearray(b"\xa5"*4096)
    policy=bytearray(b"\x92"*4096)
    record=bytearray(b"\x57"*4096)
    out=bytearray(b"\xd2"*4096)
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

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    addresses={p for lo,hi in ORIGINAL for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in addresses:
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,data,perm in (
         (OBJ,source,1),(P,policy,1),(T,record,1),(OUT,out,3),
         (CAL,cal,1),(FLAG,flag,1),(GATE,gate,1),
         (STACK,b"\xa5"*4096,3),(RET,b"\xa5"*4096,5)):
        vm.mem_map(p&~4095,4096,perm)
        vm.mem_write(p,bytes(data))
    for i,reg in enumerate(REG):
        vm.reg_write(reg,(OUT,OBJ,0,0)[i] if i<4 else 0x77880000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen,reads=[],[]
    private=((OBJ,OBJ+8),(P,P+0x1a6),(T,T+0x2fa),(CAL,CAL+len(cal)),
             (FLAG+0x40,FLAG+0x41),(GATE+7,GATE+8))
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
    def memory(_,kind,a,n,v,__):
        if SP-200<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            seen.append((a,n,v&((1<<(8*n))-1)))
            assert seen[-1:]==writes[len(seen)-1:len(seen)],(hex(entry),controls,seen[-1:],writes[len(seen)-1:len(seen)])
        else:
            assert any(lo<=a<a+n<=hi for lo,hi in (*private,*ORIGINAL)),(hex(a),n)
            reads.append((a,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=1100)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==OUT
    assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x77880000+i for i in range(4,12)]
    assert seen==writes
    for a,n,v in writes:
        out[a-OUT:a-OUT+n]=v.to_bytes(n,"little")
    assert vm.mem_read(OUT,4096)==out
    for a,data in ((OBJ,source),(P,policy),(T,record),(CAL,cal),(FLAG,flag),(GATE,gate)):
        assert vm.mem_read(a,len(data))==data
    assert vm.mem_read(SP,32)==b"\xa5"*32 and vm.mem_read(STACK,32)==b"\xa5"*32
    return [entry,controls,reads,seen]


def verify(image):
    for slot,va in SLOTS.items():
        assert unpack_from("<I",image,slot-BASE)==(va,)
    for a in (0x63f6c01a,0x63f6c01f):
        assert tuple(image[a-BASE+i]-256 if image[a-BASE+i]>127 else image[a-BASE+i] for i in range(5))==KNOTS
    r1=[case(image,FIRST,args) for args in product((0,1,2),(0,9),(0,1),(30,31,89,90),
                                                  (0,),(0,),(0,),(0,),range(8),(0,4))]
    r1.extend(case(image,FIRST,(mode,3,1,31,a,b,x,15-x,0,0))
              for mode,(a,b),x in product((0,1,2),((1,0),(0,2),(1,2)),(-17,-16,-15,-8,-1,0,1,7,8,15,16,17)))
    r2=[case(image,SECOND,args) for args in product((0,1,2),(0,25),(0,1),(0,10),
                                                   (0,126,127,255),(0,1),(0,1,2,3))]
    rows=r1+r2
    return {"image_sha256":SHA,"first_returns":len(r1),"second_returns":len(r2),
            "ordered_writes":sum(len(r[-1]) for r in rows),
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
from verify import BASE, FIRST, SECOND, SHA, stock

OWNERS={FIRST:(552,((0x63ae9038,0x63ae8fd8),)),
        SECOND:(188,((0x63ae9070,0x63ae8fd8),(0x63d8db76,0x63d8db4c),
                     (0x63d93b42,0x63d93b3a)))}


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
    for site,target in ((0x63aea528,0x63ae8fd8),(0x63ae8ff2,0x63ae8c68),
                        (0x63ad57a8,0x63d9072c),(0x63ad5832,0x63d9072c),
                        (0x63ad58ea,0x63ad43b4),(0x63ad5928,0x63d91048)):
        branch(site,target)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in OWNERS
        found=subprocess.run(["git","grep","-inE","63ad5660|63ad58bc",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1)
        for row in found.stdout.splitlines():
            _,file,_,line=row.split(":",3)
            assert file=="docs/avcam-map/shards/S1C_memory_dma.json"
            assert "Phase 0" in line and "inside the function that starts at 0x63ad5660" in line
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "owners":{hex(va):size for va,(size,_) in OWNERS.items()},"uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
