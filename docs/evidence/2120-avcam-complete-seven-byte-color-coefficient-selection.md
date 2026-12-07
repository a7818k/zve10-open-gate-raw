# E2120 — Color coefficient pair selection with both gate states

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns the exact 188-byte S9R entry `0x63ad58bc` to the seven-byte color coefficient builder. The original incoming calls are `0x63ae9070` in `0x63ae8fd8`, `0x63d8db76` in `0x63d8db4c` and `0x63d93b42` in `0x63d93b3a`. E2114 completed the clear-gate local behavior. E2118 verified publication of the resulting record in an original parent window. This replay closes the selector-set branch through full native returns.

The original takes a separate output and a two-pointer object containing the records denoted P and T. The unchanged packaged slots `0x645a6d1c` and `0x645a3cb4` select the private calibration and gate records. Let G be byte +7 of the latter, M be byte T+3, K be byte P+0x16 and V be byte T+0x18. The selector at `0x63ad43b4` determines which adjacent calibration bytes are copied to output +5/+6.

| Condition in order | Pair | Calibration offset |
| --- | ---: | ---: |
| T+0x14 equals 25 | 2 | +0x104 |
| G bit 0 clear | 1 if M is zero, otherwise 0 | +0x102 or +0x100 |
| G bit 0 set, M zero and K at most one | 1 | +0x102 |
| G bit 0 set, remaining case | Original predicate at `0x63ad08c8` | +0x100 or +0x102 |

The predicate returns zero unless M equals one or M equals zero with K equal to two or three. In an eligible case it returns one when V has bit 4 set, bits 5 and 6 clear and V is not 255. Independently, P+0x30 equal to one and G bit 1 set force the predicate to one after the encoding check. The predicate can therefore retain pair 1 after the encoding filter would otherwise select pair 0. The original parent reaches the predicate at `0x63ad43f4`; the verifier compares its actual operands, link and returned word at the continuation. Its bit extractor and all stock callees execute unchanged. No maturity change is proposed for the helper.

After copying the selected pair, E2114's higher-precedence paths still apply. A nonzero P+1 and P+0x44 equal to 10 permit an override at +5/+6. If T+0x216 is nonzero the builder uses calibration +0xb0/+0xb2. Otherwise P+0x162 equal to five selects +0xb1/+0xb3. The other five bytes retain E2114's independent copy and cap rules. Output +0 uses T+0x1d, except that zero P+1 and T+3 with nonzero calibration +0x10d select `floor((u16(P+0x138)+8)/16)`. Both values cap at 127. Output +1 chooses calibration +0x108 or +0x109 according to T+3. Output +2 through +4 copy calibration +0x10a through +0x10c. The original returns the destination pointer.

The 8,640 complete native calls include 4,704 with G bit 0 set and 2,220 original predicate returns. The model checks all 61,344 ordered non-stack writes across selector and override combinations, preserved input and output canaries, SP, saved registers and the native return. Calibrations and gate values are privately staged, and the function's live upstream producers and physical color interpretation remain open.

On merged `14eada64` the owner is UNMAPPED. The E2114 topic head `d1e9f05d` and aggregate `edccaf55` already carry DECOMPILED for this same row. Apply the proposed DECOMPILED-to-SPEC_READY change on top of E2114, preserving the function denominator and all child grades.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Membership defaults to the merged baseline. Pass the additional revisions when their Git objects are available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 d1e9f05d edccaf55
```

Both stock extractions produce receipt SHA-256 `3d033bf35fd12431527dc68f3d36ee470adf0f46b13cfda12c9f74e6eac24027`.

### verify.py

```python
"""Replay the stock seven-byte color record across both selector gate routes."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY=0x635c6000,0x63ad58bc
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OBJ,P,T,OUT,STACK,RET=(0x1d000000+4096*i for i in range(6))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CAL,GATE=0x6442d768,0x643349b8
SLOTS={0x645a6d1c:CAL,0x645a3cb4:GATE}
CODE=((ENTRY,0x63ad5968),(0x63ad5884,0x63ad58b4),(0x63d1161c,0x63d11624),
      (0x63ad43b4,0x63ad440e),(0x63d91048,0x63d91056),
      (0x63ad08c8,0x63ad0928),(0x63d8dcce,0x63d8dcd6))
ORIGINAL=(*CODE,(0x63ad0928,0x63ad0930),(0x63ad58b4,0x63ad58bc),
          (0x63ad5968,0x63ad5970),(0x63ad4410,0x63ad4418),
          *((va,va+4) for va in SLOTS))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def case(image,controls):
    source=bytearray(b"\xa5"*4096)
    policy=bytearray(b"\x92"*4096)
    record=bytearray(b"\x57"*4096)
    out=bytearray(b"\xd2"*4096)
    cal=bytearray((37*i+11)&255 for i in range(0x500))
    gate=bytearray(0x20)
    pack_into("<II",source,0,P,T)
    writes=[]
    def store(offset,width,value):
        writes.append((OUT+offset,width,value))
    mode,scene,active,override,reference,allow,stored,gates,category,force,encoding=controls
    policy[1],policy[0x44],policy[0x162]=active,override,5 if stored&1 else 4
    record[3],record[0x14],record[0x1d],record[0x216]=mode,scene,reference,allow
    policy[0x16],policy[0x30],record[0x18],gate[7]=category,force,encoding,gates
    pack_into("<H",policy,0x138,0x7fb if stored&2 else 0x81b)
    cal[0x10d]=stored
    level=(unpack_from("<H",policy,0x138)[0]+8)//16 if not active and not mode and stored else reference
    store(0,1,min(127,level))
    store(1,1,cal[0x108+bool(mode)])
    expect_helper=[]
    if scene==25:
        selector=2
    elif not (gates&1):
        selector=int(mode==0)
    elif mode==0 and category<=1:
        selector=1
    else:
        eligible=mode==1 or (mode==0 and category in (2,3))
        encoded=int(bool(encoding&0x10) and not (encoding&0x60) and encoding!=255)
        forced=force==1 and bool(gates&2)
        selector=int(eligible and (encoded or forced))
        expect_helper=[(encoding,OBJ,0x63ad43f9,selector)]
    pair=(0x100,0x102,0x104)[selector]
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
         (CAL,cal,1),(GATE,gate,1),
         (STACK,b"\xa5"*4096,3),(RET,b"\xa5"*4096,5)):
        vm.mem_map(p&~4095,4096,perm)
        vm.mem_write(p,bytes(data))
    for i,reg in enumerate(REG):
        vm.reg_write(reg,(OUT,OBJ,0,0)[i] if i<4 else 0x77880000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen,reads,helper=[],[],[]
    private=((OBJ,OBJ+8),(P,P+0x1a6),(T,T+0x2fa),(CAL,CAL+len(cal)),
             (GATE+7,GATE+8),)
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==0x63ad08c8:
            helper.append([*(vm.reg_read(reg) for reg in REG[:2]),vm.reg_read(arm.UC_ARM_REG_LR)])
        if pc==0x63ad43f8:
            helper[-1].append(vm.reg_read(REG[0]))
    def memory(_,kind,a,n,v,__):
        if SP-200<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            seen.append((a,n,v&((1<<(8*n))-1)))
            assert seen[-1:]==writes[len(seen)-1:len(seen)],(controls,seen[-1:],writes[len(seen)-1:len(seen)])
        else:
            assert any(lo<=a<a+n<=hi for lo,hi in (*private,*ORIGINAL)),(hex(a),n)
            reads.append((a,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,RET,count=1100)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==OUT
    assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x77880000+i for i in range(4,12)]
    assert seen==writes and list(map(tuple,helper))==expect_helper
    for a,n,v in writes:
        out[a-OUT:a-OUT+n]=v.to_bytes(n,"little")
    assert vm.mem_read(OUT,4096)==out
    for a,data in ((OBJ,source),(P,policy),(T,record),(CAL,cal),(GATE,gate)):
        assert vm.mem_read(a,len(data))==data
    assert vm.mem_read(SP,32)==b"\xa5"*32 and vm.mem_read(STACK,32)==b"\xa5"*32
    return [controls,selector,helper,reads,seen]


def verify(image):
    for slot,va in SLOTS.items():
        assert unpack_from("<I",image,slot-BASE)==(va,)
    rows=[case(image,(mode,scene,0,0,255,0,3,gates,category,force,encoding))
          for mode,scene,gates,category,force,encoding in product(
              (0,1,2,255),(0,25),(0,1,2,3),(0,1,2,3,4,255),(0,1,2),
              (0,15,16,31,32,48,64,80,128,144,255))]
    rows.extend(case(image,(mode,scene,active,over,ref,allow,stored,gates,2,1,16))
                for mode,scene,active,over,ref,allow,stored,gates in product(
                    (0,1,2),(0,25),(0,1),(0,10),(0,126,127,255),(0,1),(0,1,2,3),(0,1,3)))
    return {"image_sha256":SHA,"complete_returns":len(rows),
            "gate_set_returns":sum(bool(row[0][7]&1) for row in rows),
            "selector_child_returns":sum(bool(row[2]) for row in rows),
            "pair_counts":{pair:sum(row[1]==pair for row in rows) for pair in range(3)},
            "ordered_writes":sum(len(row[-1]) for row in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify the original coefficient builder and distinguish its two baselines."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SHA, stock

EDGES=((0x63ae9070,0x63ae8fd8),(0x63d8db76,0x63d8db4c),(0x63d93b42,0x63d93b3a))
E2114="docs/evidence/2114-avcam-color-coefficient-record-builders.md"
E2118="docs/evidence/2118-avcam-color-coefficient-record-assembly.md"


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def branch(site,target):
        i,=cs.disasm(image[site-BASE:site-BASE+4],site)
        assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (188,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(site,parent,"bl") for site,parent in EDGES]
        for site,_ in EDGES:
            branch(site,ENTRY)
        assert not db.execute("SELECT 1 FROM function WHERE va=?",(0x63ad08c8,)).fetchone()
    for site,target in ((0x63ad58ea,0x63ad43b4),(0x63ad43f4,0x63ad08c8),
                        (0x63ad08ec,0x63d8dcce),(0x63ad0916,0x63d8dcce)):
        branch(site,target)
    grades={}
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        found=subprocess.run(["git","grep","-il","63ad58bc",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1),found.stderr
        mentions={row.split(":",1)[1] for row in found.stdout.splitlines()}
        assert mentions<={E2114,E2118},(ref,mentions)
        if E2114 in mentions:
            previous=subprocess.check_output(["git","show",f"{ref}:{E2114}"],text=True)
            assert "The bounded second contract supports DECOMPILED." in previous
            grades[ref]="DECOMPILED"
        else:
            assert not mentions
            grades[ref]="UNMAPPED"
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entry":hex(ENTRY),"index_size":188,"previous_grades":grades}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
