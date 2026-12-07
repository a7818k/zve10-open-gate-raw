# E2168 — EC capture coefficient scaling and ordered interpolation

Four exact S9R routines share original caller `0x63b914e4`, the EC capture owner established by E2094. The new receipts enter each arithmetic routine at its own native prologue. The caller observations below are static. The routines and their native arithmetic children execute through each genuine return.

| Original entry | Index bytes | EC caller site | Returned result in the observed caller | Grade |
| --- | ---: | --- | --- | --- |
| `0x63db54fe` | 22 | `0x63b93da2` | Used in the signed adjustment written as a byte at r8+0x12e | DECOMPILED |
| `0x63dba638` | 54 | `0x63b9615e`, `0x63b961f2` | At the first site a sign-extended byte supplies the input and r0 is stored at r4+0x364 as a halfword | SPEC_READY |
| `0x63dbaaba` | 62 | `0x63b932ca` | Multiplied by a signed byte. The low halfword of that product is stored at r4+0x30c | DECOMPILED |
| `0x63db5ae6` | 76 | `0x63b95080` | The callee stores the same word it returns. The caller supplies three ordered knots and a sign-extended input halfword | SPEC_READY |

The first routine takes x, d and m in r0–r2. For the tested unsigned halfword x, positive d and positive m, it returns the low byte of `trunc(s32(x × m + floor(d/2)) / d)`. Here `s32` takes the signed representation of the low word, and `trunc` is toward zero. The native input branch for d=0 was outside the replay.

The second routine receives the sign-extended byte x and returns the low halfword of `4096 + trunc(256 × x / −6)`. The negative divisor is a constant in the original routine. The verifier checks that original dividend and divisor and exercises all 256 values of the caller's signed byte. The true return at `0x63dba64a` ends this routine. The indexed extent includes adjacent numerical code.

The third routine returns the unsigned word quotient `floor(n/d)` for the tested positive denominators. The native input branch for d=0 was outside the replay. The true return is at `0x63dbaac8`. Later instructions included in the indexed size are outside this contract.

For the table routine, r0 points to disjoint 8-byte records containing a signed word key and signed word ordinate. r1 supplies the positive count, and r2 points to a private record whose first word is signed query x. The original scans until a key is at least x or it reaches the end. Below and above the table it returns the respective endpoint ordinates. Each exact key returns its own ordinate. For a strict interior query between keys l and r with ordinates a and b, let d = r−l. The native result uses the expression below.

```text
n = (x−l) × (b−a)   if a <= b
    (r−x) × (a−b)   otherwise
y = min(a,b) + floor((n + floor(d/2)) / d)
```

The bias is applied to the fraction above the smaller ordinate. Exact half ties round toward the larger numerical ordinate in both slope directions. The routine stores y as a word at r2+4 and returns it. The tested table domain uses one or three ordered knots, strictly increasing signed keys, nonnegative ordinates and representable positive spans and biased products. The original three-knot capture caller and an additional indexed caller at `0x63bc803c` are verified. The interpolation children have no separate credit in this packet.

Each extraction reproduced 810 native returns. Those comprise 288 biased byte quotients, 256 fixed-scale returns, 56 unsigned quotients and 210 ordered-table returns. The harness checks exact native divider operands, source reads and result stores, restored SP and unchanged callee-saved registers. All inputs are prepared numerical fixtures. Runtime parameter production, coefficient units and downstream imaging effects remain outside this evidence. The two incomplete scalar alternative domains are reflected in their grades.

## Reproduction

Use Python with Unicorn 2.1.4 and Capstone 5.0.7. The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected SQLite index has observed SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`. Save both scripts together and run from the repository root with assertions enabled. Membership checks `cec10191` and `f0ff25db` by default.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching receipt SHA-256 is `12d7921d547c24fdaf10bb599ae9b94fd5f0ca7682c9bcf71049789ece47b024`. The fixture and outcome transcript hashes to `7f82907278bcb4586818a97b744115719391f71f4a5efde0220bed5bad0cfeae`.

### verify.py

```python
"""Replay four original scalar and table calculations in the EC capture lineage."""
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
BYTE,SCALE,RATIO,TABLE=0x63db54fe,0x63dba638,0x63dbaaba,0x63db5ae6
SDIV,UDIV=0x635d9da0,0x635d9b28
STACK,A,B,RETURN=(0x1c000000+4096*i for i in range(4))
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE={BYTE:((BYTE,0x63db5510),),SCALE:((SCALE,0x63dba64c),),
      RATIO:((RATIO,0x63dbaaca),),TABLE:((0x63db5a5e,0x63db5b32),)}
ENDS={BYTE:0x63db550e,SCALE:0x63dba64a,RATIO:0x63dbaac8,TABLE:0x63db5b30}


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def signed32(x):
    return (x+0x80000000)%0x100000000-0x80000000


def truncate(n,d):
    assert d
    quotient=abs(n)//abs(d)
    return -quotient if (n<0)!=(d<0) else quotient


def model(entry,fixture):
    if entry==BYTE:
        x,d,m=fixture
        assert 0<d<0x80000000
        n=signed32(x*m+d//2)
        return truncate(n,d)&255,[(SDIV,n,d)],[],[]
    if entry==SCALE:
        x,=fixture
        assert -128<=x<=127
        n=256*x
        return (4096+truncate(n,-6))&65535,[(SDIV,n,-6)],[],[]
    if entry==RATIO:
        n,d=fixture
        assert d>0
        return n//d,[(UDIV,n,d)],[],[]
    knots,x=fixture
    assert knots and all(a[0]<b[0] for a,b in zip(knots,knots[1:]))
    i=sum(k<x for k,_ in knots)
    reads=[item for j in range(min(i+1,len(knots))) for item in ((A+8*j,4),(B,4))]
    if i in (0,len(knots)):
        j=min(i,len(knots)-1)
        y=knots[j][1]
        reads.append((A+8*j+4,4))
        calls=[]
    else:
        (l,a),(r,b)=knots[i-1:i+1]
        reads.extend(((A+8*i+4,4),(B,4),(A+8*(i-1),4),(A+8*i,4),(A+8*(i-1)+4,4)))
        if x==r:
            y=b
            calls=[]
        else:
            delta=r-l
            n=(x-l)*(b-a) if a<=b else (r-x)*(a-b)
            y=min(a,b)+(n+delta//2)//delta
            calls=[(SDIV,n+delta//2,delta)]
    return y,calls,reads,[(B+4,4,y)]


def replay(image,entry,fixture):
    expected,calls,reads,writes=model(entry,fixture)
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=(*CODE[entry],(UDIV,0x635d9d7a),(SDIV,0x635da022))
    pages={page for lo,hi in ranges for page in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    for page in sorted(pages):
        cpu.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    cpu.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.mem_write(STACK,b"\x71"*4096)
    cpu.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    if entry==TABLE:
        knots,x=fixture
        cpu.mem_map(A,4096,u.UC_PROT_READ)
        cpu.mem_map(B,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        cpu.mem_write(A,b"".join(pack("<ii",*row) for row in knots))
        cpu.mem_write(B,pack("<i",x)+b"\x83"*20)
        raw=(A,len(knots),B)
    else:
        raw=fixture
    seed=tuple(0x52ac0000+i for i in range(13))
    args=(*[x&0xffffffff for x in raw],*seed[len(raw):])
    for reg,value in zip(REG,args):
        cpu.reg_write(reg,value)
    cpu.reg_write(arm.UC_ARM_REG_SP,SP)
    cpu.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    got_reads,got_writes,edges,pcs=[],[],[],[]

    def instruction(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in ranges),hex(pc)
        pcs.append(pc)
        if pc in (SDIV,UDIV):
            a,b=(cpu.reg_read(reg) for reg in REG[:2])
            edges.append((pc,signed32(a),signed32(b)) if pc==SDIV else (pc,a,b))

    def data(_,kind,addr,n,value,__):
        if SP-64<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert (addr,n) in reads,(entry,hex(addr),n)
            got_reads.append((addr,n))
        else:
            assert (addr,n)==(B+4,4)
            got_writes.append((addr,n,value&0xffffffff))

    cpu.hook_add(u.UC_HOOK_CODE,instruction)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,data)
    cpu.emu_start(entry|1,RETURN,count=1000)
    result=cpu.reg_read(REG[0])
    assert cpu.reg_read(arm.UC_ARM_REG_PC)==RETURN and result==expected,(hex(entry),fixture,result,expected)
    assert pcs[-1]==ENDS[entry]
    assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(cpu.reg_read(reg) for reg in REG[4:12])==args[4:12]
    assert (got_reads,got_writes,edges)==(reads,writes,calls),(entry,fixture,got_reads,got_writes,edges,reads,writes,calls)
    assert cpu.mem_read(SP-96,32)==b"\x71"*32 and cpu.mem_read(SP,32)==b"\x71"*32
    if entry==TABLE:
        assert cpu.mem_read(B,24)==pack("<ii",x,expected)+b"\x83"*16
    return result,got_reads,got_writes,edges,pcs[-1]


def main(image):
    corpus={
        BYTE:product((0,1,31,32,127,255,512,4095,65535),(1,2,3,7,16,255,1023,4096),(1,16,127,255)),
        SCALE:((x,) for x in range(-128,128)),
        RATIO:product((0,1,255,256,65535,0x7fffff,0xffffff),(1,2,3,7,31,256,65535,0x1000000)),
        TABLE:((knots,x) for knots in (
            ((-128,0),(0,500),(32767,1000)),((-16,1000),(0,500),(32,1)),
            ((-7,0),(0,11),(9,4)),((-7,11),(0,4),(9,11)),((-7,7),(0,7),(9,7)),((0,0),(8,4),(16,0)),((0,500),))
               for x in (-256,-129,-128,-127,-17,-16,-15,-8,-7,-6,-1,0,1,2,3,4,5,6,7,8,9,10,15,16,31,32,33,511,32766,32767)),
    }
    digest=sha256()
    counts={}
    for entry,cases in corpus.items():
        count=0
        for fixture in cases:
            result=replay(image,entry,fixture)
            digest.update(json.dumps((entry,fixture,result),separators=(",",":")).encode())
            count+=1
        counts[hex(entry)]=count
    print(json.dumps({"image_sha256":SHA,"native_returns":sum(counts.values()),
                      "entries":counts,"transcript_sha256":digest.hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify exact S9R entries and the four original EC capture uses."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BYTE, RATIO, SCALE, SHA, TABLE, stock

OWNER=0x63b914e4
ROWS={
    BYTE:(22,((0x63b93da2,OWNER),)),
    SCALE:(54,((0x63b9615e,OWNER),(0x63b961f2,OWNER))),
    RATIO:(62,((0x63b932ca,OWNER),)),
    TABLE:(76,((0x63b95080,OWNER),(0x63bc803c,0x63bc7cf4))),
}


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=cs.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    for va,(_,calls) in ROWS.items():
        for site,_ in calls:
            assert op(site)==("bl",f"#{va:#x}")
    for pc,expected in {
        0x63b93d9c:("uxth","r0, r0"),0x63b93d9e:("mov","r1, ip"),
        0x63b93da0:("ldr","r2, [sp, #0x20]"),0x63b93db0:("strb.w","r3, [r8, #0x12e]"),
        0x63b96150:("sxtb.w","r0, sl"),0x63b96164:("strh.w","r0, [r4, #0x364]"),
        0x63b932d2:("mul","sb, sb, r0"),0x63b932de:("strh.w","r1, [r4, #0x30c]"),
        0x63b9505c:("movs","r1, #3"),0x63b95076:("ldrsh.w","r3, [r3, #0x40e]"),
        0x63b9507e:("add","r0, sp, #0x78"),0x63db5b2e:("str","r0, [r4, #4]"),
        0x63b9454c:("bl","#0x63db5366"),
    }.items():
        assert op(pc)==expected,(hex(pc),op(pc),expected)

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
        assert db.execute("SELECT va FROM function WHERE va=?",(0x63db5ab4,)).fetchall()==[]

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
    return {"image_sha256":SHA,"domain":"9R","ec_capture_owner":hex(OWNER),
            "rows":{hex(va):[size,[[hex(a),hex(b)] for a,b in calls]] for va,(size,calls) in ROWS.items()},
            "prior_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["cec10191","f0ff25db"]),indent=2))
```
