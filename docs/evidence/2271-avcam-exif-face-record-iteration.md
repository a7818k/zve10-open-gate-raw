# E2271 — Populated EXIF face metadata trailers

E1868 established the zero-face branch of two original FC trailer writers. The populated branches now run through their original finite lists and return natively with a complete checked output record. E1872 separately verified isolated score-byte windows and advanced the score helper's grade. It did not advance either trailer.

The original writers receive context and destination pointers. The first list sentinel is at context+0x21c and the second at context+0xa8. Each fixture supplies a circular, doubly linked list of one to eight private nodes with a distinct generic (type zero) photographic record per node. The verified iterator loads the next pointer from node +0 and locates its payload pointer at node +8. The list's count word is at sentinel +8. Two differently laid out node orders distinguish following next pointers from incrementing addresses. The original count is written at output +0x30 as a little-endian halfword. The trailer covers precisely 296 bytes at output +94, with up to eight 37-byte slots.

## Verified local fields

The test enables only the populated type-zero branches described below. Both writers clear the trailer before filling the active slots. The other bytes, including every inactive slot, stay zero.

| Prepared output flag | Verified bytes in each active 37-byte slot |
| --- | --- |
| +0x20 bit 6 | Eight `ff` bytes starting at slot +12. |
| +0x20 bit 7 | Eight `ff` bytes starting at slot +20. |
| +0x21 bit 0 | Slot +30 receives `0x80 + (group << 4)` for the sampled unsigned groups 0–2. |
| +0x21 bit 1 | At slot +31, the sampled marker values 0, 1, 2 yield 0, 0x81, 0x80. |
| +0x21 bit 3 | At slot +32, the sampled groups 0, 1, 2 yield 0, 2, 3. |
| +0x4c bit 0 | Slot +33 through +36 receives the original bytes `04 00 01 ff`, including the type-zero score sentinel. |

The type byte differs between the two original payload layouts (+0x4d and +0x4b respectively), as does the marker (+0x4c and +0x4a). Both use group byte +4. In every populated iteration the original sentinel getter returns the embedded head address. The postincrement helper returns the old node pointer in r0 and stores the next pointer into the cursor. The last update reaches the sentinel and the writer returns the last processed node pointer. Direct null-cursor controls for the postincrements return zero and leave the cursor unchanged. The replay guards the exact local metadata reads and stops if execution could reach a virtual geometry operation or the type-two score call.

| Exact S9R entry | Index bytes | Grade after this packet |
| --- | ---: | --- |
| `0x63d9ef0a` | 1186 | DECOMPILED |
| `0x63d9f3e8` | 1180 | DECOMPILED |
| `0x63d9cd8e` | 14 | SPEC_READY |
| `0x63d9f3ba` | 34 | SPEC_READY |
| `0x63d9eefe` | 12 | SPEC_READY |
| `0x63d9f3dc` | 12 | SPEC_READY |

The two trailer grades were LOCATED under E1868. The helpers were UNMAPPED. The original `0x63d9f3ba` sentinel getter has a 14-byte body with a native return before a comparator and payload-pointer helper that occupy the remainder of its indexed span. Neither adjacent helper receives a grade. Each independent stock extraction verifies 1,280 complete populated trailer returns and 5,760 visited records. It also verifies four direct sentinel returns and 146 direct postincrement returns. Checks include the full 390-byte destination, prefix preserved outside the count, after-record canaries, exact node visit order, preserved inputs and native r0/SP/registers. Type-two scaling, virtual geometry and live metadata production remain outside scope.

## Reproduction

Save both Python fences in `PACKET`. Use Python assertions, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9), and the corrected 58,144-row SQLite index. Both stock ILCE-6400 v2.00 ORIL extractions are 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Prior refs are `92656712`, `7fc25853` and `65f60d8f`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching full receipt SHA-256 `86c10ffc88cd29589020186736aa8f76c2bc453b9b773db0302750e4ad7e7a42`.

### verify.py

```python
"""Replay populated private EXIF trailers and their original iterator helpers."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FIRST,SECOND=0x63d9ef0a,0x63d9f3e8
HEAD_A,HEAD_B,STEP_A,STEP_B=0x63d9cd8e,0x63d9f3ba,0x63d9eefe,0x63d9f3dc
TRAILERS={FIRST:(0x21c,HEAD_A,STEP_A,0x4d,0x4c),SECOND:(0xa8,HEAD_B,STEP_B,0x4b,0x4a)}
CTX,NODES,ITEMS,OUT,STACK,RET=(0x10000000+i*4096 for i in range(6))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((FIRST,0x63d9f3a6),(SECOND,0x63d9f882),(0x63d9cd5a,0x63d9cd68),
      (0x63d9cd74,0x63d9cd9c),(0x63d9eee2,FIRST),(0x63d9f3a6,SECOND),
      (0x63b08c74,0x63b08c7a),(0x63b08c96,0x63b08ca2),
      (0x63b08cac,0x63b08cb2),(0x63b08cce,0x63b08cda),
      (0x63b08c3c,0x63b08c42),(0x63b08c5e,0x63b08c6a),
      (0x63ab877c,0x63ab8898))
FORBIDDEN={0x63d9efb8,0x63d9f494,0x63d9f35a,0x63d9f836}
MOVES={STEP_A,STEP_B}
HEADS={HEAD_A,HEAD_B}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


class Replay:
    def __init__(self,image):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in {a for lo,hi in CODE for a in range(lo&~4095,(hi+4095)&~4095,4096)}:
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        for page in (CTX,NODES,ITEMS,OUT,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (OUT,STACK) else 0))
        vm.mem_map(RET,4096,u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def word(self,address):
        return unpack_from("<I",self.vm.mem_read(address,4))[0]

    def code(self,_,pc,width,__):
        assert pc not in FORBIDDEN and any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        addr=self.vm.reg_read(R[0])
        if pc in HEADS:
            self.events.append((pc,addr))
        if pc in (0x63d9f36e,0x63d9f84a):
            new_cursor=self.word(self.vm.reg_read(arm.UC_ARM_REG_SP)+0x28)
            self.events.append((pc,addr,new_cursor))
        if pc in MOVES:
            self.events.append((pc,self.word(addr)))
            assert self.vm.reg_read(R[1])==0

    def access(self,_,kind,addr,n,value,__):
        if SP-0xa0<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in self.allowed),(hex(addr),n)
            if NODES<=addr<NODES+4096:
                self.node_reads.append((addr,n))
        else:
            assert OUT<=addr<addr+n<=OUT+390
            assert 0x30<=addr-OUT<addr+n-OUT<=0x32 or addr>=OUT+94
            self.output_writes.append((addr-OUT,n,value&((1<<(8*n))-1)))

    def run(self,entry,args,fixtures,allowed,stack_seed=()):
        vm=self.vm
        self.events,self.node_reads,self.output_writes=[],[],[]
        pattern=b"\xa5"*4096
        for page in (CTX,NODES,ITEMS,OUT,STACK):
            vm.mem_write(page,pattern)
        for addr,raw in (*fixtures,*stack_seed):
            vm.mem_write(addr,raw)
        self.allowed=allowed
        for i,reg in enumerate(R):
            vm.reg_write(reg,0xabcd0000+i)
        for reg,arg in zip(R,args):
            vm.reg_write(reg,arg)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.emu_start(entry|1,RET,count=6000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==[0xabcd0000+i for i in range(4,12)]
        for page in (CTX,NODES,ITEMS):
            expected=bytearray(pattern)
            for addr,data in fixtures:
                if page<=addr<page+4096:
                    expected[addr-page:addr-page+len(data)]=data
            assert vm.mem_read(page,4096)==expected
        assert vm.mem_read(OUT+390,32)==pattern[:32]
        assert vm.mem_read(STACK,0x760)==pattern[:0x760] and vm.mem_read(SP,0x800)==pattern[:0x800]
        return vm.reg_read(R[0]),bytes(vm.mem_read(OUT,390))


def make_list(n,head,layout):
    positions=(0x280,0x80,0x160,0x400,0x100,0x220,0x4e0,0x340)
    nodes=[NODES+i for i in (positions if layout==0 else positions[::-1])[:n]]
    fixtures=[(head,pack("<3I",nodes[0],nodes[-1],n))]
    for i,node in enumerate(nodes):
        after=nodes[i+1] if i<n-1 else head
        before=nodes[i-1] if i else head
        fixtures.append((node,pack("<3I",after,before,ITEMS+i*0x80)))
    return nodes,fixtures


def replay(image):
    vm=Replay(image)
    counts=Counter()
    digest=sha256()
    for writer,n,layout,flag20,flag21,flags_score in product(
            TRAILERS,range(1,9),(0,1),(0,0x40,0x80,0xc0),(0,1,2,8,11),(0,1)):
        offset,head_func,step_func,kind_offset,mark_offset=TRAILERS[writer]
        head=CTX+offset
        nodes,fixtures=make_list(n,head,layout)
        fixtures.append((CTX+0x10,pack("<2H",641+layout,481+layout)))
        output=bytearray((i*11+37)&255 for i in range(390))
        output[0x20:0x22]=bytes((flag20,flag21))
        output[0x4c]=flags_score
        fixtures.append((OUT,bytes(output)))
        output[94:]=bytes(296)
        output[0x30:0x32]=pack("<H",n)
        for i in range(n):
            group=(i+layout)%3
            marker=(i+2*layout)%3
            item=bytearray(bytes([0x57])*0x50)
            item[4]=group
            item[kind_offset]=0
            item[mark_offset]=marker
            fixtures.append((ITEMS+i*0x80,bytes(item)))
            slot=94+37*i
            if flag20&0x40:
                output[slot+12:slot+20]=b"\xff"*8
            if flag20&0x80:
                output[slot+20:slot+28]=b"\xff"*8
            if flag21&1:
                output[slot+30]=0x80|(group<<4)
            if flag21&2:
                output[slot+31]=(0,0x81,0x80)[marker]
            if flag21&8:
                output[slot+32]=group+1 if group else 0
            if flags_score:
                output[slot+33:slot+37]=b"\x04\x00\x01\xff"
        allowed=((CTX+0x10,CTX+0x14),(head,head+12),(OUT+0x20,OUT+0x22),
                 (OUT+0x4c,OUT+0x4d),(OUT+94,OUT+390),
                 *((node,node+12) for node in nodes),
                 *((ITEMS+i*0x80+offset,ITEMS+i*0x80+offset+1)
                   for i in range(n) for offset in (4,kind_offset,mark_offset)))
        args=(CTX,OUT,320,240)
        ret,actual=vm.run(writer,args,fixtures,allowed)
        assert ret==nodes[-1] and actual==output,(
            hex(writer),n,flag20,flag21,flags_score,[(i,a,b) for i,(a,b) in enumerate(zip(actual,output)) if a!=b])
        after_step=0x63d9f36e if writer==FIRST else 0x63d9f84a
        assert vm.events==[event for old,new in zip(nodes,[*nodes[1:],head],strict=True)
                           for event in ((head_func,head),(step_func,old),(after_step,old,new))]
        assert [(p,w) for p,w in vm.node_reads if any(p==node for node in nodes)]==[(p,4) for p in nodes]
        counts[hex(writer)]+=1
        counts["populated_records"]+=n
        digest.update(pack("<8I",writer,n,layout,flag20,flag21,flags_score,ret,len(vm.output_writes))+actual)
    for entry,offset in ((HEAD_A,0x21c),(HEAD_B,0xa8)):
        for address in (CTX+offset,CTX+offset+0x30):
            result,_=vm.run(entry,(address,),[],())
            assert result==address and not vm.output_writes and vm.events==[(entry,address)]
            counts[hex(entry)]+=1
    cursor=SP-0x30
    for entry,layout,n in product(sorted(MOVES),(0,1),range(1,9)):
        head=CTX+0x21c if entry==STEP_A else CTX+0xa8
        nodes,fixtures=make_list(n,head,layout)
        for old,new in zip(nodes,[*nodes[1:],head],strict=True):
            value,_=vm.run(entry,(cursor,0),fixtures,tuple((node,node+4) for node in nodes),[(cursor,pack("<I",old))])
            assert value==old and vm.word(cursor)==new and vm.node_reads==[(old,4)]
            counts[hex(entry)]+=1
            digest.update(pack("<3I",entry,value,new))
    for entry in sorted(MOVES):
        result,_=vm.run(entry,(cursor,0),[],(),[(cursor,pack("<I",0))])
        assert result==vm.word(cursor)==0 and not vm.node_reads
        counts[hex(entry)]+=1
        digest.update(pack("<3I",entry,0,0))
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate exact EXIF trailer and iterator starts and prior grade history."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,FIRST,SECOND,HEAD_A,HEAD_B,STEP_A,STEP_B,SHA,stock

ROWS={FIRST:1186,SECOND:1180,HEAD_A:14,HEAD_B:34,STEP_A:12,STEP_B:12}
EDGES={
    FIRST:((0x63b0924a,0x63b09210),(0x63b092ba,0x63b09280)),
    SECOND:((0x63b0932a,0x63b092f0),(0x63b0939a,0x63b09360)),
    HEAD_A:((0x63b065ca,0x63b064b4),(0x63b07238,0x63b07128),(0x63b1a772,0x63b1a3e4),
            (0x63d9cf88,0x63d9cd9c),(0x63d9ef82,FIRST),(0x63daa80e,0x63daa6de),(0x63dabd44,0x63dabcd0)),
    HEAD_B:((0x63d9f45e,SECOND),),STEP_A:((0x63d9f36a,FIRST),),STEP_B:((0x63d9f846,SECOND),),
}
E1868="docs/evidence/1868-avcam-fc-exif-zero-face-trailers.md"
E1872="docs/evidence/1872-avcam-fc-exif-face-score-returns.md"
ORIGIN="30fe6f28c48d73569a7559181aea8018bc4516f4"
S9R="docs/avcam-map/shards/S9R_residue.json"


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(path,index,refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    assert op(0x63d9cd94)==("bl","#0x63d9cd7a")
    assert op(0x63d9f3c0)==("bl","#0x63d9eeec")
    assert op(0x63d9ef02)==("bl","#0x63d9cd5a")
    assert op(0x63d9f3e0)==("bl","#0x63d9eee2")
    assert op(0x63d9f3c6)[0]=="pop" and op(0x63d9f3c8)[0]=="ldr"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for addr,size in ROWS.items():
            assert owners.get(addr,"9R")=="9R"
            sql="select size,region,origins from function where va=?"
            assert db.execute(sql,(addr,)).fetchall()==[(size,"code","prologue")]
            sql="select site_va,caller_va,kind from call_edge where callee_va=? order by site_va"
            assert db.execute(sql,(addr,)).fetchall()==[(a,b,"bl") for a,b in EDGES[addr]]
            for site,_ in EDGES[addr]:
                assert op(site)==("bl",f"#{addr:#x}")
    prior=git("show",ORIGIN+":"+E1868)
    assert "LOCATED for the two 1186- and 1180-byte trailer writers" in prior
    old,new=(json.loads(git("show",ref+":"+S9R))["functions"] for ref in (ORIGIN+"^",ORIGIN))
    assert tuple(new[k]-old[k] for k in ("unmapped","located","decompiled","spec_ready"))==(-6,2,4,0)
    for ref in refs:
        assert git("show",f"{ref}:{E1868}")==prior
        score=git("show",f"{ref}:{E1872}")
        assert "advance the existing E1860 function from LOCATED to SPEC_READY" in score
        for ledger in ("leaf-functions","setting-functions"):
            rows=git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]),0) not in ROWS for row in rows)
        for addr in ROWS:
            expected={E1868,E1872} if addr in (FIRST,SECOND) else {E1868} if addr in (HEAD_A,HEAD_B) else set()
            hit=subprocess.run(["git","grep","-il",f"{addr:x}",ref,"--","docs/evidence",
                                "docs/map/sources","docs/avcam-map/shards"],capture_output=True,text=True)
            assert not hit.stderr and hit.returncode==int(not expected)
            assert {line.split(":",1)[1] for line in hit.stdout.splitlines()}==expected
    print(json.dumps(dict(entries={hex(a):s for a,s in ROWS.items()},image=SHA,shard="S9R",
                          refs=refs,prior_grade_origin=ORIGIN),sort_keys=True))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("92656712","7fc25853","65f60d8f"))
```
