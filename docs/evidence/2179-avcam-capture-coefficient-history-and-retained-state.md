# E2179 — EC history averaging and cyclic coefficient update

Three exact S9R entries implement local numerical state updates. E2094 establishes the original capture blend caller `0x63b97b48`. That same owner selects the separate history adapter at two original BLs when its local mode equals two. E2176 identifies the ordinary EC retained-state caller `0x63ba6418` through its calls to a different recurrence. This study verifies the second recurrence reached from two nearby original BLs in that owner. Caller observations are static. Replay enters each original numerical prologue with private prepared records.

| Entry | Indexed bytes | Original BL sites | Result |
| --- | ---: | --- | --- |
| `0x63dbaaf8` | 110 | `0x63dbab8c` in the history adapter | Reference bypass or rounded history mean |
| `0x63dbab66` | 88 | `0x63b97cd6`, `0x63b97d32` in the capture owner | Eight-value initialization, rounded mean or bypass, equality byte |
| `0x63dbb846` | 84 | `0x63ba7382`, `0x63ba7c70` in the retained-state owner | Fixed-point update on a 1,024-value cycle |

## Halfword history

The average receives a new unsigned halfword sample x in r0, a comparison value y in r1, a history pointer in r2 and count n in r3. The low bytes of the first two incoming stack words supply enable and threshold. With a nonzero enable and `abs(y−x) ≤ threshold`, the native code returns y and leaves the history untouched. This includes enabled equality at the distance threshold. Otherwise it shifts the original halfwords in descending index order, drops the last sample and stores x at index zero. It returns `floor((sum(updated) + floor(n/2))/n)`. The original 64-bit divider receives the biased sum and count. Exact half ties round upward. The admitted domain uses n from one through eight and unsigned halfword samples. The distinct empty-count branch is outside the experiment.

The adapter always passes n=8. If the first history halfword is zero it initializes all eight entries to x before invoking the original average. Otherwise it leaves initialization alone. The adapter returns that child's native r0 and writes one byte equal to 1 when the result equals x and zero otherwise. The verifier checks the byte in both bypass and averaging cases, including unequal bypass values and initialized histories. It also checks that high bytes of the two incoming stack words do not affect either byte control.

## Cyclic fixed-point update

The original takes a sample x in 0–1023, a retained word z in `[0, 1024 × 2^s)`, and shifts t and s. The two demonstrated caller sites supply s=4 and s=2. The first caller also explicitly narrows its sample to ten bits. The replay admits t from one through seven.

Compute `delta = x − floor(z/2^s)`. Values above +512 subtract 1,024. Values below −512 add 1,024. Both exact ±512 ties preserve their sign. When t is at least s, the step is `floor(delta / 2^(t−s))`; otherwise it is `delta × 2^(s−t)`. The original adds the step to z, narrows to 16 bits and reduces modulo `1024 × 2^s` using repeated subtraction. In the declared domain that equals `(z + step) mod (1024 × 2^s)`. It stores this updated word and returns its integer part after a right shift by s. Fixtures vary coarse and fractional state independently and exercise both ties, both wrap directions, and every admitted shift pair.

All three exact starts advance from UNMAPPED to SPEC_READY for the declared local numerical domains. The replay verifies original returns, ordered reads and writes, exact unsigned divider arguments and untouched neighboring bytes. No credit is assigned to the callers or shared divider. The origins of the runtime coefficients and later use remain outside the evidence.

## Reproduction

Use Python with Unicorn 2.1.4 and Capstone 5.0.7. The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Use the corrected stock SQLite index and keep Python assertions enabled. The membership defaults are `75337506` and `a5f9b2ab`. Save the scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Each stock image reproduces 4,592 native returns: 2,688 average calls, 336 adapter calls and 1,568 cyclic updates. Matching receipt SHA-256 is `f19d869ba74279ef6176606a8376e0abc030d00e819b0cdcd11396489615bfaa`. The fixture and observation transcript hashes to `6fa11589df7361c8e51cddb7869b0c365c414fcdf2e61f8a962e5a4755819861`.

### verify.py

```python
"""Verify original EC history averaging and cyclic retained-state arithmetic."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
AVERAGE,ADAPTER,CYCLE=0x63dbaaf8,0x63dbab66,0x63dbb846
DIV64=0x63ac40c8
STACK,BANK,FLAG,RETURN=(0x1c000000+4096*i for i in range(4))
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
DIVCODE=((DIV64,0x63ac40fe),(0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510),(0x635d9b28,0x635da034))
BODY=(AVERAGE,0x63dbab66)
RANGES={AVERAGE:(BODY,*DIVCODE),ADAPTER:((ADAPTER,0x63dbab9c),BODY,*DIVCODE),
        CYCLE:((CYCLE,0x63dbb898),)}
MASK=(1<<32)-1


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def replay(image,entry,fixture):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=RANGES[entry]
    for page in sorted({p for lo,hi in ranges for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\x71"*4096)
    vm.mem_map(BANK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(BANK,b"\xb7"*4096)
    vm.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    expected_reads,expected_stores,expected_calls=[],[],[]
    if entry==CYCLE:
        x,z,t,s=fixture
        assert 0<=x<1024 and 0<=z<1024<<s and 1<=t<=7 and s in (2,4)
        delta=x-z//(1<<s)
        if delta>512:
            delta-=1024
        elif delta< -512:
            delta+=1024
        a=t-s
        step=delta//(1<<a) if a>=0 else delta*(1<<-a)
        updated=(z+step)%(1024<<s)
        result=updated//(1<<s)
        args=(x,BANK,t,s)
        source=pack("<I",z)
        final=pack("<I",updated)
        stack_words=b""
        expected_reads=[(BANK,4)]
        expected_stores=[(BANK,4,updated)]
    else:
        x,other,enable,threshold,bank=fixture
        n=len(bank)
        assert 1<=n<=8
        current=bank
        if entry==ADAPTER:
            assert n==8
            vm.mem_map(FLAG,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
            vm.mem_write(FLAG,b"\x95"*4096)
            expected_reads.append((BANK,2))
            if bank[0]==0:
                current=(x,)*n
                expected_stores.extend((BANK+2*i,2,x) for i in range(n))
            args=(FLAG,x,other,BANK)
        else:
            args=(x,other,BANK,n)
        if enable and abs(other-x)<=threshold:
            updated=current
            result=other
        else:
            updated=(x,*current[:-1])
            for i in range(n-1,0,-1):
                expected_reads.append((BANK+2*(i-1),2))
                expected_stores.append((BANK+2*i,2,current[i-1]))
            expected_stores.append((BANK,2,x))
            expected_reads.extend((BANK+2*i,2) for i in range(n))
            dividend=sum(updated)+n//2
            result=dividend//n
            expected_calls=[(DIV64,dividend,0,n,0)]
        if entry==ADAPTER:
            expected_stores.append((FLAG,1,int(x==result)))
        source=pack("<"+"H"*n,*bank)
        final=pack("<"+"H"*n,*updated)
        stack_words=pack("<II",enable|0x31421000,threshold|0x48213700)

    vm.mem_write(BANK,source)
    if stack_words:
        vm.mem_write(SP,stack_words)
    args=(*args,*[0x52ac0000+i for i in range(4,13)])
    for reg,value in zip(REG,args,strict=True):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    reads,stores,calls=[],[],[]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in ranges),hex(pc)
        if pc==DIV64:
            calls.append((pc,*(cpu.reg_read(reg) for reg in REG[:4])))

    def data(_,kind,addr,n,value,__):
        if SP-160<=addr<addr+n<=SP+8:
            return
        if kind==u.UC_MEM_READ:
            assert (addr,n) in expected_reads,(hex(addr),n)
            reads.append((addr,n))
        else:
            assert kind==u.UC_MEM_WRITE and (addr,n) in [(a,w) for a,w,_ in expected_stores],hex(addr)
            stores.append((addr,n,value&((1<<(8*n))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,data)
    vm.emu_start(entry|1,RETURN,count=2000)
    got=vm.reg_read(REG[0])
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and got==result,(entry,fixture,got,result)
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(vm.reg_read(reg) for reg in REG[4:12])==args[4:12]
    assert (reads,stores,calls)==(expected_reads,expected_stores,expected_calls),(hex(entry),fixture,reads,stores,calls,expected_reads,expected_stores,expected_calls)
    assert vm.mem_read(BANK,4096)==final+b"\xb7"*(4096-len(final))
    if entry==ADAPTER:
        assert vm.mem_read(FLAG,32)==bytes([int(x==result)])+b"\x95"*31
    assert vm.mem_read(SP-192,32)==vm.mem_read(SP+8,32)==b"\x71"*32
    if stack_words:
        assert vm.mem_read(SP,8)==stack_words
    return got,reads,stores,calls


def main(image):
    samples=((0,0),(32,32),(124,144),(144,124),(65535,65520),(65520,65535),(8192,5000))
    banks=((0,1,13,205,1500,6500,12100,65535),(10,50,150,500,1500,15000,50000,62000),
           (4,)*8,(128,257,513,1025,2049,4097,8193,16385))
    cases={
        AVERAGE:((x,y,e,h,tuple(bank[:n])) for (x,y),e,h,bank,n in product(
            samples,(0,1,255),(0,15,20,255),banks,range(1,9))),
        ADAPTER:((x,y,e,h,tuple(bank)) for (x,y),e,h,bank in product(
            samples,(0,1,255),(0,15,20,255),banks)),
        CYCLE:((x,(old<<s)+fraction,t,s) for x,old,s,t,is_tail in product(
            (0,1,127,511,512,513,1022,1023),(0,1,511,512,513,1022,1023),(2,4),range(1,8),(False,True))
            for fraction in ((1<<s)-1 if is_tail else 0,)),
    }
    counts={}
    digest=sha256()
    for entry,fixtures in cases.items():
        count=0
        for fixture in fixtures:
            result=replay(image,entry,fixture)
            digest.update(json.dumps((entry,fixture,result),separators=(",",":")).encode())
            count+=1
        counts[hex(entry)]=count
    print(json.dumps({"image_sha256":SHA,"native_returns":sum(counts.values()),"entries":counts,
                      "transcript_sha256":digest.hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify indexed history and cyclic coefficient entries and original EC callers."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ADAPTER, AVERAGE, BASE, CYCLE, DIV64, SHA, stock

CAPTURE,RETAINED=0x63b97b48,0x63ba6418
ROWS={
    AVERAGE:(110,((0x63dbab8c,ADAPTER),)),
    ADAPTER:(88,((0x63b97cd6,CAPTURE),(0x63b97d32,CAPTURE))),
    CYCLE:(84,((0x63ba7382,RETAINED),(0x63ba7c70,RETAINED))),
}


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    for va,(_,calls) in ROWS.items():
        for site,_ in calls:
            assert op(site)==("bl",f"#{va:#x}")
    for pc,want in {
        0x63b97cb0:("bl","#0x63dba66e"),0x63b97d0c:("bl","#0x63dba66e"),
        0x63b97cb6:("cmp","r3, #2"),0x63b97d12:("cmp","r3, #2"),
        0x63ba6c74:("bl","#0x63dbb774"),
        0x63ba737c:("movs","r3, #4"),0x63ba7c66:("movs","r3, #2"),
        0x63ba7380:("lsrs","r0, r0, #0x16"),
        0x63dbab56:("bl",f"#{DIV64:#x}"),0x63dbab88:("movs","r3, #8"),
    }.items():
        assert op(pc)==want,(hex(pc),op(pc),want)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,calls) in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(a,b,"bl") for a,b in calls]
    pattern="(^|[^0-9a-f])(0x)?("+"|".join(f"{va:x}" for va in ROWS)+")([^0-9a-f]|$)"
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            lines=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,lines.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in ROWS
        found=subprocess.run(["git","grep","-ilE",pattern,ref,"--","docs/evidence","docs/map/sources",
                              "docs/avcam-map/shards"],text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout and not found.stderr,(ref,found)
    return {"image_sha256":SHA,"domain":"9R","capture_caller":hex(CAPTURE),"retained_caller":hex(RETAINED),
            "rows":{hex(va):[size,[[hex(a),hex(b)] for a,b in calls]] for va,(size,calls) in ROWS.items()},
            "prior_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["75337506","a5f9b2ab"]),indent=2))
```
