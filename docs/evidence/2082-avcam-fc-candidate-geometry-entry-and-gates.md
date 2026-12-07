# E2082 — FC candidate geometry report and rectangle preparation

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected S9R index gives exact function sizes of 424 bytes at `0x63b076bc` and 436 bytes at `0x63b07864`. Original BLs at `0x63dad9b0` and `0x63dad9aa` belong to the same caller `0x63dad974`. Each routine constructs a separate source pointer to `FC/Alg/fc_alg_cf.cpp` using its own PC-relative load and add. This identifies the source file and local geometry. The initials CF have no verified expansion here.

For `0x63b076bc`, a prepared empty list at object +0x478 takes the original comparison path to `0x63b07748`. The replay verifies report operands r0=608, r1 equal to the original source pointer, and r2 equal to a stock empty format at `0x63ed8aa6`. It stops at the call. The first nonempty-record path has a method call at `0x63b0771c` outside the admitted execution.

The second owner reads two candidate gates 64 bytes apart, starting at object +0x2fd8. With both gates zero and the same prepared empty list, the original child at `0x63d9e760` receives two zero byte flags, completes an empty walk and returns through the original parent epilogue. For the first active candidate, a nonpositive signed ratio at candidate −0x14 reaches `0x63b078e0` with the original source, line 464, text `Invalid normalize_ratio : %d` and the original signed input in r3. This is an operand stop before reporting.

With a positive ratio, original signed division adjusts each unsigned origin halfword by the signed delta multiplied by 4096 and divided by that ratio, truncating toward zero. The original stores the low halfword of each adjusted origin, retains the two extent halfwords and supplies the prepared rectangle to the next conversion at `0x63b078f0`. The replay stops at `0x63b078ec` with all four stack halfwords staged. The fixtures enable either candidate or both, exercise positive and negative coordinate adjustments for ratios 4096, 6144 and 8192, and keep the admitted coordinates in normal bounds. The nonempty continuation, published geometry and overall caller behavior remain open.

The 53 original trials comprise four quiet returns, four empty-report stops, 18 ratio-report stops and 27 prepared-rectangle stops. Inputs are private aligned records, report consumers and unresolved methods stay outside the replay, and the verifier checks read bounds and unchanged object bytes. Both indexed functions qualify for LOCATED. The shared caller, list helpers and report tags receive no credit. Prior-credit checks pass on `14eada64` and `c11afe60`.

## Reproduction

Save both scripts in `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Optional trailing revisions add prior-credit checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 c11afe60
```

The two stock extractions produce receipt SHA-256 `a66c3b27e4ae8a77ed11a8792629d4486088a1b159653992d770a7449e33eaf6`.

### verify.py

```python
"""Replay the named FC geometry prefixes and quiet two-candidate branch."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, FIRST, SECOND = 0x635c6000, 0x63b076bc, 0x63b07864
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SOURCE = 0x63f6fba4
OBJ, STACK, RET = 0x1d000000, 0x1d010000, 0x1d020000
SP = STACK+0x800
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((FIRST,0x63b0774c),(SECOND,0x63b078f0),(0x63b079dc,0x63b079fa),
        (0x63763b78,0x63763b90),(0x63763bc0,0x63763bd8),(0x635d9da0,0x635da022),
        (0x63d9e760,0x63d9e778),(0x63d9e792,0x63d9e7ba),(0x63d9e82a,0x63d9e82e),
        (0x63d9cc56,0x63d9cc80),(0x63d9c0e2,0x63d9c0e6),(0x63d9c040,0x63d9c04c))
POOLS = (0x63763b90,0x63763b94,0x63763bd8,0x63763bdc,0x645a4370,0x645a72e8,
         0x63b0785c,0x63b07860,0x63b07a10,0x63b07a14)


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def case(image, entry, first_active, second_active, ratio, dx, dy, x, y, width, height):
    obj=bytearray(b"\xa5"*0x4000)
    pack_into("<HH",obj,4,640 if any((first_active,second_active)) else width,
              480 if any((first_active,second_active)) else height)
    pack_into("<I",obj,0x478,OBJ+0x478)
    active=(first_active,second_active)
    for i,enabled in enumerate(active):
        candidate=0x2fd8+i*0x40
        obj[candidate]=enabled
        pack_into("<i",obj,candidate-0x14,ratio)
        pack_into("<4H",obj,candidate-0xc,x,y,width,height)
        pack_into("<ii",obj,candidate+0x10,dx,dy)
    stop=0x63b07748 if entry==FIRST else (
        RET if not any(active) else 0x63b078e0 if ratio<=0 else 0x63b078ec)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={page for lo,hi in CODE for page in range(lo&~4095,(hi+4095)&~4095,4096)}|{va&~4095 for va in POOLS}
    for page in sorted(pages):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    vm.mem_map(OBJ,len(obj),u.UC_PROT_READ)
    vm.mem_write(OBJ,bytes(obj))
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,OBJ if i==0 else 0x77880000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,edges=[],[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (0x63d9e760,0x635d9da0):
            edges.append((pc,*(vm.reg_read(reg) for reg in REG[:3 if pc==0x63d9e760 else 2])))
    allowed={(va,4) for va in POOLS}
    allowed.update(((OBJ+4,2),(OBJ+6,2),(OBJ+0x478,4)))
    for i in range(2):
        p=OBJ+0x2fd8+i*0x40
        allowed.update((p+offset,size) for offset,size in
                       ((0,1),(-0x14,4),(0x10,4),(0x14,4),(-0xc,2),(-0xa,2),(-8,2),(-6,2)))
    def memory(_,kind,a,n,v,__):
        if SP-192<=a<a+n<=SP:
            return
        assert kind==u.UC_MEM_READ and (a,n) in allowed,(hex(a),n)
        reads.append((a,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,stop,count=1000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    args=[vm.reg_read(reg) for reg in REG[:4]]
    frame=vm.reg_read(arm.UC_ARM_REG_SP)
    expected_edges=[]
    result=None
    if stop==RET:
        assert args[0]==0 and frame==SP
        assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x77880000+i for i in range(4,12)]
        expected_edges=[(0x63d9e760,OBJ,0,0)]
    elif stop==0x63b07748:
        assert frame==SP-48 and args[:3]==[608,SOURCE,0x63ed8aa6]
    elif stop==0x63b078e0:
        assert frame==SP-64 and args==[464,SOURCE,0x63f6fc2b,ratio&0xffffffff]
    else:
        assert stop==0x63b078ec and frame==SP-64
        expected_edges=[(0x635d9da0,(d<<12)&0xffffffff,ratio) for d in (dx,dy)]
        toward_zero=lambda n: (abs(n)//ratio)*(-1 if n<0 else 1)
        result=list(unpack("<4H",vm.mem_read(frame+0x14,8)))
        assert result==[(x+toward_zero(dx<<12))&0xffff,(y+toward_zero(dy<<12))&0xffff,width,height]
    assert edges==expected_edges
    assert vm.mem_read(OBJ,len(obj))==obj and vm.mem_read(SP,32)==b"\xa5"*32
    return [entry,first_active,second_active,ratio,dx,dy,x,y,width,height,stop,args,reads,edges,result]


def verify(image):
    for va,text in ((SOURCE,b"FC/Alg/fc_alg_cf.cpp\0"),(0x63ed8aa6,b"\0"),
                    (0x63f6fc2b,b"Invalid normalize_ratio : %d\0")):
        assert image[va-BASE:va-BASE+len(text)]==text
    rows=[case(image,entry,0,0,0,0,0,1,2,w,h) for entry,w,h in product((FIRST,SECOND),(32,640),(32,480))]
    rows.extend(case(image,SECOND,*active,ratio,dx,dy,x,y,80,64)
                for active,ratio,(dx,dy,x,y) in product(((1,0),(0,1),(1,1)),(-3,0,4096,6144,8192),
                                                        ((7,-9,11,13),(-11,17,121,131),(0,0,9,3))))
    return {"image_sha256":SHA,"cases":len(rows),"quiet_returns":sum(r[10]==RET for r in rows),
            "empty_report_stops":sum(r[10]==0x63b07748 for r in rows),
            "ratio_report_stops":sum(r[10]==0x63b078e0 for r in rows),
            "rectangle_stops":sum(r[10]==0x63b078ec for r in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check the exact two FC entries, source provenance and prior credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, FIRST, SECOND, SHA, SOURCE, stock

PARENT=0x63dad974
OWNERS={FIRST:(424,0x63dad9b0,0x63b0773c,0x63b07744,0x11c),
        SECOND:(436,0x63dad9aa,0x63b078d2,0x63b078dc,0x13c)}


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,(size,site,load,add,delta) in OWNERS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",
                              (va,)).fetchall()==[(site,PARENT,"bl")]
            assert db.execute("SELECT site_va FROM string_ref WHERE function_va=? AND string_va=?",
                              (va,SOURCE)).fetchall()==[(add,)]
            branch,=cs.disasm(image[site-BASE:site-BASE+4],site)
            assert (branch.mnemonic,branch.op_str)==("bl",f"#{va:#x}")
            first,=cs.disasm(image[load-BASE:load-BASE+2],load)
            second,=cs.disasm(image[add-BASE:add-BASE+2],add)
            assert (first.mnemonic,first.op_str)==("ldr",f"r1, [pc, #{delta:#x}]")
            assert (second.mnemonic,second.op_str)==("add","r1, pc")
            pool=((load+4)&~3)+delta
            assert (unpack_from("<I",image,pool-BASE)[0]+add+4)&0xffffffff==SOURCE
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in OWNERS
        grep=subprocess.run(["git","grep","-ilE","63b076bc|63b07864",ref,"--","docs"],
                            text=True,capture_output=True)
        assert grep.returncode==1 and not grep.stdout,(ref,grep.stdout,grep.stderr)
    return {"image_sha256":SHA,"function_denominator":58144,"domain":"9R",
            "rows":{hex(va):{"size":entry[0],"incoming_bl":hex(entry[1])} for va,entry in OWNERS.items()},
            "uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
