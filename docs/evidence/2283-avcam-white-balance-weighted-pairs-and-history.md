# E2283 — White-balance sample averages and Q16 history update

Two indexed stock ILCE-6400 v2.00 routines compute a packed pair of weighted sample means. Their common caller separates the four resulting lanes and passes each into the same third numerical routine. The corrected S9R index and original call instructions identify all three starts. The original `CalAwbAim` owner at `0x63af3370` contains three calls to the first mean operator. Two of the owner's stock strings name `CalAwbAim`, with `exposure_id` and `AwbRawAim` fields. The replay checks a separate original window in that owner through the store of the packed result at destination +0x94. It does not execute a reporter or equate that stored word with the later diagnostic's staged operand.

| Native entry | Corrected index size | Verified operation |
| --- | ---: | --- |
| `0x63ad699c` | 124 bytes | Pack two rounded means from stock row selectors 0, 1, 2, 3. |
| `0x63ad6a18` | 176 bytes | Pack two rounded means from stock row selectors 11, 12, 13, 14. |
| `0x63d90852` | 166 bytes | Insert a sample and compute its rounded weighted Q16 update in the four-slot caller configuration. |

## Packed sample means

The original reads a backing-record pointer from input +4. Each stock selector `i` gives a record offset of `8 × (0x23 + i)`. Three unsigned halfwords at row offsets +4, +6 and +8 supply the two values and their shared weight. The two byte tables are at `0x63f6c06a` and `0x63f6c066`, resolved through the original literals. The original accumulates each weighted sum in 64 bits and shares one weight sum `W`. A nonzero weight sum yields `floor((sum(value × weight) + floor(W/2))/W)` independently for each lane. The lower and upper halfwords of the native result hold the first and second means. A zero weight sum returns zero without a divide.

The stock common caller at `0x63aedabc` invokes the sibling at `0x63aedac4` and the first operator at `0x63aedad4`. At stop `0x63aedad8`, the first result is in r0 and the second result has been separated into r6 and r8. The direct runners return natively with restored SP and preserved registers. The 176-byte index span extends beyond the native body, which ends at `0x63ad6a90`. Adjacent instructions receive no credit.

## Four-slot Q16 update

The same caller extracts lanes before calls at `0x63aedaea`, `0x63aedb06`, `0x63aedb22` and `0x63aedb3e`. These use count four. For four private history words, the original shifts the first three prior entries one slot toward the tail, then inserts the sample shifted left by 16 into slot zero. It computes a byte-width weight sum and a 64-bit weighted sum across the resulting four words. For the measured totals 1–255 it rounds the weighted mean by adding half the weight sum rounded down before the native divide, then replaces slot zero with the quotient. At weight sum zero the inserted Q16 sample remains in slot zero and the divide is skipped. An original caller window starts at `0x63aedae6` with the verified packed mean, a prepared history pointer and weights. The window runs through the actual numerical child's return and stops at `0x63aedaee`. It checks retention of the upper halfword in r7 while the lower halfword feeds the history update.

Each stock extraction verifies 256 direct packed mean returns, 128 direct history returns and 384 caller windows. The fixture corpus contains zero weights, exact half ties, maximal unsigned halfwords, accumulated products wider than 32 bits, independent table banks and independently varied prior Q16 words. The oracle checks ordered reads and stores, actual native divide operands, output fields, stop or return PC, preserved registers and stack. The history proof is limited to four entries and ordinary nonwrapping weight totals. Other count or weight-total contracts, upstream creation of sample coordinates, physical white-balance semantics and continuation beyond the local arithmetic are outside this evidence.

The packed mean operators advance UNMAPPED → SPEC_READY. The linked history owner advances UNMAPPED → DECOMPILED for the measured caller configuration. E2065 mentions the history start as the exclusive limit of a preceding helper and supplies no grade for it. The exact stock table and prior-grade audit covers `b0716cbf`, `c4b9d72e` and `f378be83`. The parent, division dependencies and the preceding history store helper receive no grade changes.

## Reproduction

Set `PACKET` to a directory containing the two Python blocks and run from the repository root. Use Python assertions, Capstone 5.0.7, Unicorn 2.1.4 and the corrected image-matched 58,144-function SQLite index. Both stock ILCE-6400 v2.00 images are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf c4b9d72e
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf c4b9d72e
```

Both receipts hash to `d0165524f374cdd0625bedf40f0600e358b22fd322dc41b4516e74719e89ccb9`. Optional trailing revision arguments extend the membership audit to other pre-credit snapshots.

### verify.py

```python
"""Check original white-balance packed averages and their fixed-point history update."""
from hashlib import sha256
from pathlib import Path
from struct import pack,unpack,pack_into
import json
import random
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
A,B,HISTORY=0x63ad699c,0x63ad6a18,0x63d90852
PAIR,PAIR_STOP,AWB,AWB_STOP=0x63aedabc,0x63aedad8,0x63af33b0,0x63af33c2
DATA,STACK,RET=0x22800000,0x22801000,0x22802000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
TABLES={A:(0x63ad6a14,0x63f6c06a,(0,1,2,3)),B:(0x63ad6a90,0x63f6c066,(11,12,13,14))}
CODE=((A,0x63ad6a14),(B,0x63ad6a90),(0x63d9084a,0x63d908e4),
      (0x63ac4100,0x63ac412c),(0x63ac4160,0x63ac4194),(0x63ac4510,0x63ac45cc),
      (0x63ac45f6,0x63ac4686),(0x63ac478e,0x63ac4816),(0x63ac4822,0x63ac4834),
      (0x635d9b28,0x635d9da0),(PAIR,PAIR_STOP),(AWB,AWB_STOP),(0x63aedae6,0x63aedaee))
PAIRED_LITERAL=0x63aedca4


def stock(path):
    b=Path(path).read_bytes()
    assert __debug__ and len(b)==16_674_456 and sha256(b).hexdigest()==SHA
    for _,t,ids in TABLES.values():
        assert b[t-BASE:t-BASE+4]==bytes(ids)
    return b


class Replay:
    def __init__(self,b):
        vm=self.vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        pages={p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}
        for page in pages|{0x63f6c000}:
            vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in pages else 0))
            vm.mem_write(page,b[page-BASE:page-BASE+4096])
        for page in (DATA,STACK):
            vm.mem_map(page,4096)
        vm.mem_map(RET,4096,u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.step)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def step(self,vm,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc==0x63ac4100:
            self.divides.append(tuple(vm.reg_read(r) for r in R[:4]))

    def access(self,_,kind,addr,size,value,__):
        if SP-0x180<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            self.reads.append((addr,size))
            assert (addr,size) in self.allow_read,(hex(addr),size)
        else:
            self.writes.append((addr,size,value))
            assert (addr,size) in self.allow_write,(hex(addr),size)

    def run(self,entry,stop,record,args,reads,writes):
        self.divides,self.reads,self.writes=[],[],[]
        self.allow_read,self.allow_write=set(reads),{w[:2] for w in writes}
        vm=self.vm
        vm.mem_write(DATA,bytes(record))
        vm.mem_write(STACK,b"\xa5"*4096)
        seeds=[0xbee71100+i for i in range(13)]
        for j,v in args.items():
            seeds[j]=v
        for r,v in zip(R,seeds,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.emu_start(entry|1,stop,count=2500)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
        expected_sp=SP-48 if entry==PAIR else SP
        assert vm.reg_read(arm.UC_ARM_REG_SP)==expected_sp
        if stop==RET:
            assert [vm.reg_read(r) for r in R[4:12]]==seeds[4:12]
        assert self.reads==reads,(hex(entry),self.reads,reads)
        assert self.writes==writes,(hex(entry),self.writes,writes)
        expected=bytearray(record)
        for address,width,value in writes:
            expected[address-DATA:address-DATA+width]=value.to_bytes(width,"little")
        assert bytes(vm.mem_read(DATA,4096))==expected
        assert vm.mem_read(STACK,0x680)==b"\xa5"*0x680 and vm.mem_read(SP,0x800)==b"\xa5"*0x800
        return tuple(vm.reg_read(r) for r in R)


def average(entry,cells,bank):
    pool,table,ids=TABLES[entry]
    reads=[(DATA+4,4)]
    total=0
    numer=[0,0]
    for k,i in enumerate(ids):
        x,y,w=cells[i]
        at=bank+8*(0x23+i)
        reads.extend(((pool,4),(table+k,1),(at+8,2),(at+4,2),(at+6,2)))
        total+=w
        numer[0]+=w*x
        numer[1]+=w*y
    divides=[]
    if total:
        rounded=[n+total//2 for n in numer]
        divides=[(n&0xffffffff,n>>32,total,0) for n in rounded]
        x,y=(n//total for n in rounded)
    else:
        x=y=0
    return x|y<<16,reads,divides


def verify(image):
    vm=Replay(image)
    rng=random.Random(2283)
    digest=sha256()
    counts=dict(direct=0,awb_windows=0,paired_windows=0,history=0,history_windows=0)
    for trial in range(128):
        cells=[(rng.randrange(65536),rng.randrange(65536),rng.choice((0,1,17,32769,65535)))
               for _ in range(15)]
        if trial==0:
            cells=[(0xffff,0xfffd,0xffff)]*15
        elif trial==1:
            cells=[(99,111,0)]*15
        elif trial==2:
            cells=[(i%2,i%2+1,1) for i in range(15)]
        bank=DATA+(0x180 if trial%2 else 0x300)
        record=bytearray(b"\xa5"*4096)
        pack_into("<I",record,4,bank)
        pack_into("<I",record,0x14,DATA+0x800)
        for i,cell in enumerate(cells):
            pack_into("<3H",record,bank-DATA+8*(0x23+i)+4,*cell)
        first,ra,da=average(A,cells,bank)
        second,rb,db=average(B,cells,bank)
        for entry,value,reads,divides in ((A,first,ra,da),(B,second,rb,db)):
            assert vm.run(entry,RET,record,{0:DATA},reads,[])[0]==value
            assert vm.divides==divides
            counts["direct"]+=1
        reads=rb+[(PAIRED_LITERAL,4)]+ra
        regs=vm.run(PAIR,PAIR_STOP,record,{0:DATA},reads,[])
        assert (regs[0],regs[6],regs[8])==(first,second&65535,second>>16)
        assert vm.divides==db+da
        counts["paired_windows"]+=1
        regs=vm.run(AWB,AWB_STOP,record,{4:DATA+8,5:DATA},
                    [(DATA+0x14,4)]+ra,[(DATA+0x894,4,first)])
        assert regs[0]==first and vm.divides==da
        counts["awb_windows"]+=1
        digest.update(pack("<II",first,second))

        buf,weights=DATA+0x900,DATA+0x940
        old=[rng.randrange(0xffffffff) for _ in range(4)]
        w=[rng.randrange(64) for _ in range(4)]
        if trial==0:
            w=[0,0,0,0]
        elif trial==1:
            w=[63,64,64,64]
        value=first&65535
        pack_into("<4I",record,buf-DATA,*old)
        pack_into("<4B",record,weights-DATA,*w)
        nxt=[value<<16,*old[:3]]
        sw=sum(w)
        numerator=(sum(x*y for x,y in zip(nxt,w,strict=True))+sw//2)
        writes=[(buf+4*i,4,nxt[i]) for i in (3,2,1,0)]
        if sw:
            writes.append((buf,4,numerator//sw))
        reads=[(buf+4*i,4) for i in (2,1,0)]+[(weights+i,1) for i in range(4)]
        reads += [(a,s) for i in range(4) for a,s in ((weights+i,1),(buf+4*i,4))]
        vm.run(HISTORY,RET,record,{0:value,1:buf,2:weights,3:4},reads,writes)
        assert vm.divides==([(numerator&0xffffffff,numerator>>32,sw,0)] if sw else [])
        counts["history"]+=1
        regs=vm.run(0x63aedae6,0x63aedaee,record,{0:first,1:buf,2:weights,3:4},reads,writes)
        assert regs[7]==first>>16
        assert vm.divides==([(numerator&0xffffffff,numerator>>32,sw,0)] if sw else [])
        counts["history_windows"]+=1
        digest.update(pack("<4I",writes[-1][2],*nxt[1:]))
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check exact white-balance rows, stock table selection and caller attribution."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import A,B,HISTORY,BASE,SHA,TABLES,stock

REFS=("b0716cbf","c4b9d72e","f378be83")
ROWS={A:124,B:176,HISTORY:166}
EDGES=((0x63aedad4,0x63aedabc,A),(0x63aedac4,0x63aedabc,B),
       (0x63af33b6,0x63af3370,A),(0x63af33d6,0x63af3370,A),
       (0x63af3a52,0x63af3370,A),(0x63aedaea,0x63aedabc,HISTORY),
       (0x63aedb06,0x63aedabc,HISTORY),(0x63aedb22,0x63aedabc,HISTORY),
       (0x63aedb3e,0x63aedabc,HISTORY))
NAMES=((0x63af38ce,0x63af38d4,0x63af3a8c,0x63f6bbd8,b"CC: CalAwbAim() [exposure_id:%d]"),
       (0x63af38dc,0x63af38e0,0x63af3a90,0x63f6bbf9,b"CC: CalAwbAim() [AwbRawAim:%x]"))


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(image,index,refs):
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        ins,=dec.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return ins.mnemonic,ins.op_str

    def resolve(load,add,pool,r):
        delta=pool-((load+4)&~3)
        assert op(load)==("ldr",f"{r}, [pc, #{delta:#x}]")
        assert op(add)==("add",f"{r}, pc")
        return ((add+4)+unpack_from("<I",image,pool-BASE)[0])&0xffffffff

    for entry,(pool,address,_) in TABLES.items():
        assert resolve(entry+24,entry+26,pool,"r2")==address
    for load,add,pool,address,text in NAMES:
        assert resolve(load,add,pool,"r0")==address
        assert image[address-BASE:address-BASE+len(text)+1]==text+b"\0"
    for site,_,target in EDGES:
        assert op(site)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
        for site,caller,target in EDGES:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(caller,target,"bl")]
    audited={}
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for ledger in ("leaf-functions","setting-functions"):
            lines=git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert not any(int(str(json.loads(line)["va"]),0) in ROWS for line in lines)
        search=subprocess.run(["git","grep","-inE","63ad699c|63ad6a18|63d90852",commit,"--",
                              "docs/evidence","docs/avcam-map","docs/map/sources"],
                             capture_output=True,text=True)
        assert search.returncode in (0,1) and not search.stderr
        for line in search.stdout.splitlines():
            _,path,_,body=line.split(":",3)
            assert Path(path).name=="2065-avcam-component-staging-and-gain-arithmetic.md"
            assert "(0x63d9084a,0x63d90852)" in body
        audited[commit]=len(search.stdout.splitlines())
    return dict(image=SHA,rows={hex(x):n for x,n in ROWS.items()},edges=len(EDGES),refs=audited)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
