# E2255 — AED history append and current-record projections

E2212 identified the stock Camera::FC::aed::ResultCalculator through its table at 0x645021f8 and replayed its first history call. This study continues the authentic parent prefix through the next two native calls. It separately tests each of five exact S9R helpers through its original return, using distinct private history banks and initialized head and count fields.

| Exact entry | Index bytes | Original use |
| --- | --- | --- |
| 0x63d9a8bc | 28 | Parent BL 0x63b02eec appends the prepared 76-byte record and clears the source marker. |
| 0x63d9a7a6 | 86 | Parent BL 0x63b02ef6 builds a three-field projection from the 256-byte history. |
| 0x63d9a82c | 82 | Parent BL 0x63b02efe builds a five-field projection from the 76-byte history. |
| 0x63d9a776 | 48 | BL 0x63d9a7ba selects the current 256-byte record. |
| 0x63d9a7fc | 48 | BL 0x63d9a842 selects the current 76-byte record. |

The two history roots come from original object pointers +8 and +0xc. Their ring bases are root +0x104 and root +0x50 respectively. For valid head 0 through 9 and count 0 through 10, a reader returns zero when the count is empty and writes zero to both its result addresses. Otherwise it returns one, writes the address four bytes into the current head record, and copies that record's raw first byte to the caller's marker output. The projections store presence, payload pointer and raw marker at output +0, +4 and +8. The 76-byte projection also writes a flag at +9 when either of two private state words equals two. Its +0xa flag is one exactly when a record exists and its marker equals one. Both wrappers return the output pointer in r0. The code uses the original fixed record getter and original two-word test for +9.

The append advances the head modulo ten and increases the count up to ten. Its source record begins at root +4 and its selected destination is in the ring beginning at root +0x50. It copies half-open destination-relative ranges [0,1), [4,24), [28,36), [40,44), and [48,76). It clears the source marker and returns the destination record address in r0. The parent observes this newly appended record in the 76-byte projection. The two bank heads, counts, markers, and history locations are distinct fixtures to distinguish the routes. The 86-byte, 82-byte and 28-byte indexed spans extend past their original returns at 0x63d9a7ce, 0x63d9a878 and 0x63d9a8ce respectively.

Each stock extraction verifies 1,760 direct returns apiece for the five starts and 1,760 additional authentic parent prefixes ending at 0x63b02f02. The oracle checks head wrap, full count, empty readers, marker encodings 0, 1, 128 and 255, all combinations needed for the two-word predicate, exact private output writes, source and destination page contents, stack canaries and native return or parent stop. The replay observes the exact original BL and return sequence inside the prefix. The parent's outer frame is still live at the stop. Its prior LOCATED grade remains. E1966 already credits the two output-writing leaves 0x63d9a3ce and 0x63d9a3da. Those leaves receive no credit here.

The five wrappers/readers were UNMAPPED and qualify for SPEC_READY within the initialized ten-record numerical contracts. The study does not establish live state producers or later parent behavior.

## Reproduction

Run from the repository root with assertions enabled, Capstone and Unicorn, and the corrected 58,144-entry SQLite index. Both independent ILCE-6400 v2.00 stock ORIL extractions have 16,674,456 bytes at base 0x635c6000 and SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e. Save both scripts together under PACKET.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 95a044f7 db04b76f
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 95a044f7 db04b76f
```

Both images also pass membership on 6ff81eea and e6ea5aff. The matching receipt SHA-256 is ebac15b5656183ebebb1989ecefa40e69fa39b64508f622083f965d08d63bc91.

### verify.py

```python
"""Check stock AED history append and current-record projections."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER,STOP=0x63b02ee4,0x63b02f02
APPEND,PROJECT_A,PROJECT_B=0x63d9a8bc,0x63d9a7a6,0x63d9a82c
READ_A,READ_B=0x63d9a776,0x63d9a7fc
A,B,SELF,OUT,STACK,RET=(0x1b800000,0x1b900000,0x1ba00000,0x1bb00000,0x1bc00000,0x1bd00000)
STATE,GETTER,LITERAL=0x64166ed8,0x63b00d68,0x63b00d70
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((OWNER,STOP),(0x63d9a74c,0x63d9a8d0),(0x63d9a3ce,0x63d9a3f2),
      (0x63d9851a,0x63d98528),(GETTER,GETTER+6),(0x63d98886,0x63d9889e),
      (0x63d98254,0x63d982e0))
COPY=((0,1),(4,24),(28,36),(40,44),(48,76))
SELECTORS={READ_A:(A,0x104,256),READ_B:(B,0x50,76)}


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({lo&~4095 for lo,_ in CODE}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for lo,hi in (*CODE,(LITERAL,LITERAL+4)):
        vm.mem_write(lo,image[lo-BASE:hi-BASE])
    for page in (A,SELF,STATE&~4095):
        vm.mem_map(page,4096,u.UC_PROT_READ)
    for page in (B,OUT,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    calls,writes=[],[]
    watched=(APPEND,PROJECT_A,PROJECT_B,READ_A,READ_B)
    returns={0x63b02ef0:APPEND,0x63b02efa:PROJECT_A,0x63d9a7be:READ_A,0x63d9a846:READ_B}

    def instructions(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in watched:
            calls.append((pc,tuple(cpu.reg_read(r) for r in R[:2])))
        if pc in returns:
            calls.append((pc,(cpu.reg_read(R[0]),)))

    def memory(cpu,kind,addr,n,value,_):
        if kind==u.UC_MEM_WRITE:
            assert (SP-256<=addr<addr+n<=SP or B<=addr<addr+n<=B+4096
                    or OUT<=addr<addr+n<=OUT+16),hex(addr)
            writes.append((addr,n,value&((1<<(n*8))-1)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (
                (A,A+4096),(B,B+4096),(SELF,SELF+4096),(STATE,STATE+8),
                (SP-256,SP),(LITERAL,LITERAL+4))),hex(addr)

    vm.hook_add(u.UC_HOOK_CODE,instructions)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    seed=[0xcf148b20+i for i in range(13)]
    counts=Counter()
    digest=sha256()

    def put(buf,fmt,off,*values):
        pack_into(fmt,buf,off,*values)

    def field(buf,off,present,pointer,marker,extras=()):
        put(buf,"<B",off,present)
        put(buf,"<I",off+4,pointer)
        put(buf,"<B",off+8,marker)
        for j,value in enumerate(extras,9):
            put(buf,"<B",off+j,value)

    routes=(OWNER,APPEND,PROJECT_A,PROJECT_B,READ_A,READ_B)
    for route,head,count,marker,(mode0,mode1) in product(
            routes,range(10),range(11),(0,1,128,255),((0,0),(2,0),(0,2),(1,3))):
        raw=bytes((20+j*31)%256 for j in range(4096))
        head_a,count_a,marker_a=(head+3)%10,(count+5)%11,marker^128
        pa,pb,selfpage,out,stack=(bytearray(raw) for _ in range(5))
        put(selfpage,"<II",8,A,B)
        put(pa,"<II",0xb04,head_a,count_a)
        put(pb,"<II",0x348,head,count)
        put(pa,"<B",0x104+head_a*256,marker_a)
        put(pb,"<B",0x50+head*76,marker)
        put(pb,"<B",4,marker)
        for page,contents in zip((A,B,SELF,OUT,STACK),(pa,pb,selfpage,out,stack),strict=True):
            vm.mem_write(page,bytes(contents))
        mode=bytearray(8)
        put(mode,"<II",0,mode0,mode1)
        vm.mem_write(STATE,bytes(mode))
        regs=seed.copy()
        args=(SELF,) if route==OWNER else (B,) if route==APPEND else (
            (OUT,SELF) if route in (PROJECT_A,PROJECT_B)
            else (SELECTORS[route][0],OUT,OUT+8))
        regs[:len(args)]=args
        for r,v in zip(R,regs,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        writes.clear()
        calls.clear()
        end=STOP if route==OWNER else RET
        vm.emu_start(route|1,end,count=600)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==end
        live=SP-144 if route==OWNER else SP
        assert vm.reg_read(arm.UC_ARM_REG_SP)==live
        if route!=OWNER:
            assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]

        a=(1,A+0x108+head_a*256,marker_a) if count_a else (0,0,0)
        b=(1,B+0x54+head*76,marker) if count else (0,0,0)
        next_head=(head+1)%10
        ring=0x50+next_head*76
        if route in (OWNER,APPEND):
            for lo,hi in COPY:
                pb[ring+lo:ring+hi]=pb[4+lo:4+hi]
            put(pb,"<B",4,0)
            put(pb,"<II",0x348,next_head,min(10,count+1))
            bwrites=[(p,n) for p,n,_ in writes if B<=p<B+4096]
            covered={p+i-B for p,n in bwrites for i in range(n)}
            assert covered==({4,*range(0x348,0x350)} | {
                ring+i for lo,hi in COPY for i in range(lo,hi)})
            b=(1,B+ring+4,marker)
        flag=int(mode0==2 or mode1==2)
        extra=(flag,int(b[0] and b[2]==1))
        expected_output=[]
        if route==OWNER:
            field(stack,live-STACK+0x68,*a)
            field(stack,live-STACK+0x5c,*b,extra)
            assert vm.mem_read(live+0x5c,24)==stack[live-STACK+0x5c:live-STACK+0x74]
            assert calls==[(APPEND,(B,regs[1])),(0x63b02ef0,(B+ring,)),
                           (PROJECT_A,(live+0x68,SELF)),(READ_A,(A,live-16)),
                           (0x63d9a7be,(a[0],)),(0x63b02efa,(live+0x68,)),
                           (PROJECT_B,(live+0x5c,SELF)),(READ_B,(B,live-32)),
                           (0x63d9a846,(1,))],calls
            result=live+0x5c
        elif route==APPEND:
            result=B+ring
        elif route==PROJECT_A:
            expected_output=[(OUT,1,a[0]),(OUT+4,4,a[1]),(OUT+8,1,a[2])]
            field(out,0,*a)
            result=OUT
        elif route==PROJECT_B:
            expected_output=[(OUT,1,b[0]),(OUT+4,4,b[1]),(OUT+8,1,b[2]),
                             (OUT+9,1,extra[0]),(OUT+10,1,extra[1])]
            field(out,0,*b,extra)
            result=OUT
        else:
            present,pointer,m=a if route==READ_A else b
            put(out,"<I",0,pointer)
            put(out,"<B",8,m)
            result=present
            expected_output=[(OUT,4,pointer),(OUT+8,1,m)]
        assert [write for write in writes if OUT<=write[0]<OUT+16]==expected_output
        assert vm.reg_read(R[0])==result
        for page,want in zip((A,B,SELF,OUT),(pa,pb,selfpage,out),strict=True):
            assert vm.mem_read(page,4096)==want,(hex(route),hex(page),head,count,marker)
        assert vm.mem_read(STACK,0x700)==raw[:0x700]
        assert vm.mem_read(SP,0x800)==raw[0x800:]
        counts["parent_window" if route==OWNER else hex(route)]+=1
        digest.update(repr((route,head,count,marker,mode0,mode1,result,calls,writes)).encode())
    print(json.dumps(dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest()),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]))
```

### membership.py

```python
"""Authenticate five new indexed AED history entries and their stock callers."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import APPEND,BASE,GETTER,LITERAL,OWNER,PROJECT_A,PROJECT_B,READ_A,READ_B,SHA,STATE,stock

TABLE=0x645021f8
ROWS={
    READ_A:(48,((0x63d9a7ba,PROJECT_A),(0x63d9ade0,0x63d9ad7e))),
    READ_B:(48,((0x63d9a842,PROJECT_B),(0x63d9ae00,0x63d9ad7e))),
    PROJECT_A:(86,((0x63b02ef6,OWNER),)),
    PROJECT_B:(82,((0x63b02efe,OWNER),)),
    APPEND:(28,((0x63b02eec,OWNER),)),
}
SETTERS={0x63d9a3ce:PROJECT_A,0x63d9a3da:PROJECT_B}
PRIOR="docs/evidence/2212-avcam-aed-result-calculator-metering-history.md"


def check(path,index,*refs):
    image=stock(path)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def word(a):
        return unpack_from("<I",image,a-BASE)[0]

    def op(a):
        insn,=md.disasm(image[a-BASE:a-BASE+4],a,count=1)
        return insn.mnemonic,insn.op_str

    assert (word(TABLE-8),word(TABLE-4),word(TABLE))==(0,0x64561370,OWNER|1)
    ptr=word(0x64561374)-BASE
    name=b"N6Camera2FC3aed16ResultCalculatorE\0"
    assert image[ptr:ptr+len(name)]==name
    assert (GETTER+6+word(LITERAL))&0xffffffff==STATE
    assert op(GETTER)==("ldr","r0, [pc, #4]")
    assert op(GETTER+2)==("add","r0, pc") and op(GETTER+4)==("bx","lr")
    for pc in (0x63d9a7ce,0x63d9a878,0x63d9a8ce):
        assert op(pc)[0]=="pop"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(s),s)
        for va,(size,edges) in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(pc,caller,"bl") for pc,caller in edges]
            assert all(op(pc)==("bl",f"#{va:#x}") for pc,_ in edges)
    refs=refs or ("95a044f7",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            rows={int(str(r["va"]),0):r for r in map(json.loads,raw.splitlines())}
            assert not set(ROWS)&rows.keys()
            if ledger=="leaf-functions":
                for va,caller in SETTERS.items():
                    row=rows[va]
                    assert row["state"]=="SPEC_READY"
                    assert int(row["entry_witness"]["caller"],0)==caller
        for va in ROWS:
            hit=subprocess.run(["git","grep","-il",f"{va:x}",ref,"--","docs/evidence","docs/map/sources",
                                "docs/avcam-map/shards"],capture_output=True,text=True)
            assert not hit.stderr and hit.returncode==int(va!=APPEND)
            assert hit.stdout.splitlines()==([f"{ref}:{PRIOR}"] if va==APPEND else [])
        previous=subprocess.check_output(["git","show",f"{ref}:{PRIOR}"],text=True)
        assert "this is one UNMAPPED → LOCATED change" in previous
        assert "first helper returns naturally to" in previous
    print(json.dumps(dict(image=SHA,shard="S9R",entries=[hex(va) for va in ROWS],
                          index_sizes=[s for s,_ in ROWS.values()],refs=refs),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```
