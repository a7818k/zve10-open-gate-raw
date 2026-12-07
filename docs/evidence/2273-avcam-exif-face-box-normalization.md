# E2273 — EXIF box scaling and FC cursor preincrement

E2271 verified full native returns of both populated EXIF trailers for type zero. Those paths use `ffff` placeholders under the box flags. The other coordinate flag would invoke a virtual geometry callback. This replay leaves that flag clear and supplies well-formed type-two photographic records, which take two original non-virtual box paths. It verifies the exact native divide operands, complete destination and original returns. Both trailer entries retain their E2271 DECOMPILED grade.

## End-to-end coordinate records

The two layouts take widths and heights from source context halfwords +0x10 and +0x12. Target width and height arrive separately in r2 and r3. Each source axis has a positive extent. For every admitted coordinate (v) the original computes `floor((v × target_extent + floor(source_extent/2))/source_extent)`. The four calls for each box run in order x0, y0, x1, y1. The final little-endian halfwords are written in order **y0, x0, y1, x1**. The first group is written at slot +12 if output flag +0x20 bit 6 is set. The second group goes at slot +20 if bit 7 is set and the two signed extent fields are positive.

| Original trailer | First group source halfword offsets | Second group source offsets | Positive extent fields |
| --- | --- | --- | --- |
| `0x63d9ef0a` | +0x24, +0x26, +0x2a, +0x2c | +0x34, +0x36, +0x3a, +0x3c | +0x38, +0x3e |
| `0x63d9f3e8` | +0x22, +0x24, +0x28, +0x2a | +0x32, +0x34, +0x38, +0x3a | +0x36, +0x3c |

The replay uses one to eight disjoint, circular metadata nodes, with boxes fitting the declared source dimensions. It crosses all four gate combinations, two node layouts and four positive source/target size combinations. Per stock extraction, the two writers make 512 native returns, visit 2,304 nodes, and emit 2,304 normalized groups by invoking 9,216 original divisions. They preserve the non-count prefix and all inactive slots. The source records are prepared, and the replay leaves virtual geometry, score fields and runtime producers outside its contract. The E1857 halfword serializers and E2271 helpers retain their earlier grades.

## Independently attributed cursor method

The corrected index places exact 24-byte `0x63d9cd68` in S9R. The native preincrement body ends at `0x63d9cd74`, before adjacent helpers. The original FC attribute routine `0x63b064b4` and blink routine `0x63b07128` call it at `0x63b065c4` and `0x63b07232`. Their stock source strings and the other four original call edges are verified independently. This preincrement runs directly in separate trials. It advances a nonzero cursor's node pointer to the next pointer and returns the original cursor address in r0. A null current node leaves that word zero and still returns the cursor address. In contrast, E2271's postincrement methods return the old node value. Each extraction verifies 73 native preincrement returns including the end-sentinel and null controls. Only this exact owner advances from UNMAPPED to SPEC_READY.

The two score baselines are in this branch’s ancestry. The concurrent contributions at `c095888f` (PR #612) and `9b93b07e` (PR #614) were also checked separately for existing credit.

## Reproduction

Save both Python fences in `PACKET`. Use Python assertions, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9) and the corrected 58,144-row SQLite index. Both independent ILCE-6400 v2.00 ORIL files are 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Membership checks `68e4011a`, `633888a9`, `upstream/pr612` and `upstream/pr614` by default.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 68e4011a 633888a9
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 68e4011a 633888a9
```

Matching full receipt SHA-256 `542511543a917b69e9005616d8420b66bd1f71d752837308f2ac99a6ecd1f3db`.

### verify.py

```python
"""Replay native non-virtual EXIF box normalization and FC cursor preincrement."""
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
PRE,STEP,DIV=0x63d9cd68,0x63d9cd5a,0x635d9da0
COORDS={FIRST:((0x24,0x26,0x2a,0x2c),(0x34,0x36,0x3a,0x3c),(0x38,0x3e)),
        SECOND:((0x22,0x24,0x28,0x2a),(0x32,0x34,0x38,0x3a),(0x36,0x3c))}
CODE+=((PRE,0x63d9cd74),(DIV,0x635da022))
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
        if pc==DIV:
            self.divisions.append((addr,self.vm.reg_read(R[1])))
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
        self.events,self.node_reads,self.output_writes,self.divisions=[],[],[],[]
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
        vm.emu_start(entry|1,RET,count=30000)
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
    shapes=((320,240,320,240),(641,481,480,360),(4096,2160,640,480),(1023,769,320,240))
    for writer,n,layout,flag,shape in product(TRAILERS,range(1,9),(0,1),(0,0x40,0x80,0xc0),shapes):
        offset,head_func,step_func,kind_offset,_=TRAILERS[writer]
        head=CTX+offset
        nodes,fixtures=make_list(n,head,layout)
        source_w,source_h,target_w,target_h=shape
        fixtures.append((CTX+0x10,pack("<2H",source_w,source_h)))
        output=bytearray((i*11+37)&255 for i in range(390))
        output[0x20:0x22]=bytes((flag,0))
        output[0x4c]=0
        fixtures.append((OUT,bytes(output)))
        output[94:]=bytes(296)
        output[0x30:0x32]=pack("<H",n)
        expected_divisions=[]
        fields=[]
        for i in range(n):
            item=bytearray(b"\x57"*0x50)
            item[kind_offset]=2
            fields.append(kind_offset)
            groups=COORDS[writer]
            for j,offsets in enumerate(groups[:2]):
                width,height=17+i+2*j,23+2*i+j
                x,y=(source_w//3+i*7+j*5),(source_h//3+i*7+j*5)
                assert x+width<=source_w and y+height<=source_h
                coords=(x,y,x+width,y+height)
                for off,value in zip(offsets,coords,strict=True):
                    pack_into("<H",item,off,value)
                    fields.append(off)
                if flag&(0x40<<j):
                    numerators=[v*t+src//2 for v,t,src in zip(
                        coords,(target_w,target_h)*2,(source_w,source_h)*2,strict=True)]
                    quotients=[a//b for a,b in zip(numerators,(source_w,source_h)*2,strict=True)]
                    expected_divisions.extend(zip(numerators,(source_w,source_h)*2,strict=True))
                    slot=94+37*i+12+8*j
                    output[slot:slot+8]=pack("<4H",quotients[1],quotients[0],quotients[3],quotients[2])
                    counts["boxes"]+=1
                if j==1:
                    pack_into("<H",item,groups[2][0],width)
                    pack_into("<H",item,groups[2][1],height)
                    fields.extend(groups[2])
            fixtures.append((ITEMS+i*0x80,bytes(item)))
        widths={kind_offset:1,**{o:2 for o in set(fields) if o!=kind_offset}}
        allowed=((CTX+0x10,CTX+0x14),(head,head+12),(OUT+0x20,OUT+0x22),
                 (OUT+0x4c,OUT+0x4d),
                 *((node,node+12) for node in nodes),
                 *((ITEMS+i*0x80+off,ITEMS+i*0x80+off+width)
                   for i in range(n) for off,width in widths.items()))
        ret,actual=vm.run(writer,(CTX,OUT,target_w,target_h),fixtures,allowed)
        assert ret==nodes[-1] and actual==output,(
            hex(writer),n,flag,shape,[(i,a,b) for i,(a,b) in enumerate(zip(actual,output)) if a!=b])
        after_step=0x63d9f36e if writer==FIRST else 0x63d9f84a
        assert vm.events==[event for old,new in zip(nodes,[*nodes[1:],head],strict=True)
                           for event in ((head_func,head),(step_func,old),(after_step,old,new))]
        assert vm.divisions==expected_divisions
        assert [(p,w) for p,w in vm.node_reads if any(p==node for node in nodes)]==[(p,4) for p in nodes]
        counts[hex(writer)]+=1
        counts["nodes"]+=n
        digest.update(pack("<8I",writer,n,layout,flag,*shape)+actual)
    cursor=SP-0x30
    for layout,n in product((0,1),range(1,9)):
        head=CTX+0x21c
        nodes,fixtures=make_list(n,head,layout)
        for old,new in zip(nodes,[*nodes[1:],head],strict=True):
            value,_=vm.run(PRE,(cursor,),fixtures,tuple((node,node+4) for node in nodes),[(cursor,pack("<I",old))])
            assert value==cursor and vm.word(cursor)==new and vm.node_reads==[(old,4)]
            counts[hex(PRE)]+=1
            digest.update(pack("<2I",old,new))
    ret,_=vm.run(PRE,(cursor,),[],(),[(cursor,bytes(4))])
    assert ret==cursor and vm.word(cursor)==0 and not vm.node_reads
    counts[hex(PRE)]+=1
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify the original FC cursor method and the two EXIF numerical call paths."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,DIV,FIRST,PRE,SECOND,SHA,STEP,stock

PRE_CALLS=((0x63b065c4,0x63b064b4),(0x63b07232,0x63b07128),(0x63b1a76c,0x63b1a3e4),
           (0x63d9cf82,0x63d9cd9c),(0x63daa808,0x63daa6de),(0x63dabd3e,0x63dabcd0))
DIVS={FIRST:(0x63d9f0aa,0x63d9f0d2,0x63d9f100,0x63d9f132,
             0x63d9f192,0x63d9f1ba,0x63d9f1e8,0x63d9f21a),
      SECOND:(0x63d9f586,0x63d9f5ae,0x63d9f5dc,0x63d9f60e,
              0x63d9f66e,0x63d9f696,0x63d9f6c4,0x63d9f6f6)}
E1868="docs/evidence/1868-avcam-fc-exif-zero-face-trailers.md"
E2271="docs/evidence/2271-avcam-exif-face-record-iteration.md"


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(path,index,refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    assert op(0x63d9cd6c)==("bl",f"#{STEP:#x}")
    assert op(0x63d9cd70)==("mov","r0, r4") and op(0x63d9cd72)[0]=="pop"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for addr,size in ((PRE,24),(FIRST,1186),(SECOND,1180)):
            assert owners.get(addr,"9R")=="9R"
            sql="select size,region,origins from function where va=?"
            assert db.execute(sql,(addr,)).fetchall()==[(size,"code","prologue")]
        sql="select site_va,caller_va,kind from call_edge where callee_va=? order by site_va"
        assert db.execute(sql,(PRE,)).fetchall()==[(site,owner,"bl") for site,owner in PRE_CALLS]
        for site,_ in PRE_CALLS:
            assert op(site)==("bl",f"#{PRE:#x}")
        for addr,text in ((0x63b064b4,"FC/Alg/fc_alg_attribute.cpp"),(0x63b07128,"FC/Alg/fc_alg_blink.cpp")):
            sql="select s.va from string_ref r join string s on r.string_va=s.va where r.function_va=? and s.text=?"
            (va,),=db.execute(sql,(addr,text)).fetchall()
            assert image[va-BASE:va-BASE+len(text)+1]==text.encode()+b"\0"
        for writer,sites in DIVS.items():
            for pc in sites:
                assert op(pc)==("bl",f"#{DIV:#x}")
                assert db.execute("select caller_va from call_edge where site_va=? and callee_va=?",
                                  (pc,DIV)).fetchall()==[(writer,)]
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=git("show",f"{ref}:docs/avcam-map/{name}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]),0)!=PRE for row in rows)
        listed=git("ls-tree","-r","--name-only",ref,"docs/evidence").splitlines()
        hits=git("grep","-in","63d9cd68",ref,"--","docs/evidence","docs/map/sources","docs/avcam-map")
        paths=set()
        for line in hits.splitlines():
            _,record,_,body=line.split(":",3)
            paths.add(record)
            assert (record==E1868 and "(0x63d9cd64,0x63d9cd68)" in body) or (
                record==E2271 and "(0x63d9cd5a,0x63d9cd68)" in body)
        assert paths==({E1868,E2271} if E2271 in listed else {E1868})
        if E2271 in listed:
            doc=git("show",f"{ref}:{E2271}")
            assert all(f"| `{addr:#x}` | {size} | DECOMPILED |" in doc
                       for addr,size in ((FIRST,1186),(SECOND,1180)))
    print(json.dumps(dict(image=SHA,shard="S9R",entry=hex(PRE),index_size=24,prior_refs=refs),sort_keys=True))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("68e4011a","633888a9","upstream/pr612","upstream/pr614"))
```
