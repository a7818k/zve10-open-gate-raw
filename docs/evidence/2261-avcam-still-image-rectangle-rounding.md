# E2261 — Still-image nested rectangle alignment and fallback

The original still-image caller at `0x638bb184` reaches the exact alignment owner `0x63d2aad8` by BL at `0x638bb400`. The corrected index has a 462-byte row, while the measured native body returns before `0x63d2ac06` and occupies 302 bytes. The original owner has four direct calls to the separate 172-byte axis helper `0x63d2aa2c`. Both rows belong to S9R. E1937 and E1983 mention the latter address only as the exclusive endpoint of the preceding helper. No wrapper, tag or support routine receives new credit.

The owner copies ten u16 words from input +0x10 to output +0x14. The layout is outer width and height, crop x and y, crop width and height, then inner x and y, width and height. The E1784 containment predicate checks the two nested rectangles with widened sums. Initial containment failure returns one after the copy. Mode 0 takes horizontal origin/extent units 4 and 16. Mode 1 uses 64 and 16. Both take vertical units 1 and 8. Other selectors return one before axis adjustment.

Original code tries horizontal alignment first, then vertical alignment. Each axis first uses the primary rounding direction and checks containment again. On failure, the fallback consumes that axis's original input coordinates, even though the output already contains the primary values. It checks containment again and returns one if this fails. The verified output retains the last attempted values on failure. A successful pair returns zero.

For each axis let c be the parent origin, i the original inner origin, n the original extent, a and b the nonzero alignment units, U the low-halfword operation and E=i+n. Using floor and ceiling multiples of the indicated unit, the native helper does:

- Primary: u = U(floor-multiple(U(c+i), a) − c), then v = U(ceil-multiple(U(E−u), b)). Store u and v.
- Fallback: u = U(ceil-multiple(U(c+i), a) − c), then v = floor-multiple(U(n−u), b). Store u and v, then overwrite the origin with U(u + floor-multiple(U(trunc((E−u−v)/2)), a)).

The signed division by two in the last expression truncates toward zero. The formula retains the original halfword narrowing and the distinct `n−u` term in the fallback. The verifier uses the stock nonzero power-of-two units, aligned disjoint private records and ordinary numerical geometry. Both shape initializers and the original unsigned division and nested-rectangle checks execute. No codec call or external provider is involved.

Both extracts reproduce 3,474 complete owner calls, with 1,464 zero and 2,010 one returns. They include 823 horizontal and 616 vertical fallback invocations. The 2,592 direct axis calls verify exact ordered intermediate stores independently, including halfword wrap at the alignment boundary. The verifier checks the caller's exact arguments to each axis call, the independent scalar output, the original return, callee-saved registers and untouched neighboring bytes. Both previously UNMAPPED rows qualify for SPEC_READY within the stated local numerical contract.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root using Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched 58,144-row index. Both original ILCE-6400 v2.00 images have 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to merged `4ce715f6`. Both independent extractions pass with explicit refs `4ce715f6 245d3dad` after the index. Matching receipt SHA-256 is `ef1506e9b6dd8bfb8f453c1d09902aeb19c4cc6f81e59a47b9057114308f84a1`.

### verify.py

```python
"""Check stock still-image two-axis rectangle alignment and inner axis helper."""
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
OWNER,AXIS,PRED=0x63d2aad8,0x63d2aa2c,0x63d2aeec
CODE=((AXIS,0x63d2ac06),(PRED,0x63d2af28),(0x63d2af9e,0x63d2afb0),
      (0x63d2afc0,0x63d2afce),(0x63d2b34e,0x63d2b370),(0x635d9b28,0x635d9b3e),
      (0x635d9d64,0x635d9d7a))
SOURCE,DEST,STACK,END=0x22500000,0x22501000,0x22502000,0x22503000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=0xffff


def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def axis(a,b,primary,outer,inner,size):
    if not a or not b:
        return None
    end=inner+size
    beginning=(outer+inner)&MASK
    if primary:
        origin=(beginning//a*a-outer)&MASK
        extent=((((end-origin)&MASK)+b-1)//b*b)&MASK
        return origin,extent
    origin=((beginning+a-1)//a*a-outer)&MASK
    extent=((size-origin)&MASK)//b*b
    remaining=end-origin-extent
    half=abs(remaining)//2*(-1 if remaining<0 else 1)
    return (origin+((half&MASK)//a*a))&MASK,extent


def axis_stores(a,b,primary,outer,inner,size):
    x,n=axis(a,b,primary,outer,inner,size)
    if primary:
        return [(0,x),(2,n)]
    beginning=(outer+inner)&MASK
    aligned=((beginning+a-1)//a*a-outer)&MASK
    return [(0,aligned),(2,n),(0,x)]


def fits(vals):
    w,h,x,y,cw,ch,dx,dy,dw,dh=vals
    return x+cw<=w and y+ch<=h and dx+dw<=cw and dy+dh<=ch


def expected_rectangle(values,mode):
    result=list(values)
    path=[]
    if not fits(result) or mode not in (0,1):
        return 1,result,path
    for dim,a,b in ((0,64 if mode else 4,16),(1,1,8)):
        for primary in (1,0):
            path.append((dim,primary))
            result[6+dim],result[8+dim]=axis(a,b,primary,values[2+dim],values[6+dim],values[8+dim])
            if fits(result):
                break
        else:
            return 1,result,path
    return 0,result,path


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+4096,4096)}
    for page in pages:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(SOURCE,4096,u.UC_PROT_READ)
    for page in DEST,STACK:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    calls,writes=[],[]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==AXIS:
            regs=[cpu.reg_read(r) for r in R[:4]]
            stack=unpack_from("<4I",cpu.mem_read(cpu.reg_read(arm.UC_ARM_REG_SP),16))
            calls.append((regs,stack))

    def write(cpu,kind,addr,size,value,_):
        if SP-160<=addr<addr+size<=SP:
            return
        assert DEST<=addr<addr+size<=DEST+0x28 and size==2
        writes.append((addr-DEST,value&MASK))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    c=Counter()
    digest=sha256()

    def execute(entry,regs,source,seed,stack_words=()):
        calls.clear()
        writes.clear()
        stack=bytearray([seed^255])*4096
        for i,word in enumerate(stack_words):
            pack_into("<I",stack,0x800+4*i,word)
        vm.mem_write(STACK,bytes(stack))
        vm.mem_write(DEST,bytes([seed])*4096)
        vm.mem_write(SOURCE,bytes(source))
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        for i,r in enumerate(R):
            vm.reg_write(r,regs[i] if i<len(regs) else 0x857a0000+i)
        vm.emu_start(entry|1,END,count=560)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==[0x857a0000+i for i in range(4,12)]
        assert vm.mem_read(SOURCE,4096)==source and vm.mem_read(STACK,0x760)==stack[:0x760]
        assert vm.mem_read(SP,0x800)==stack[0x800:]
        return vm.reg_read(R[0])

    for a,b,p,outer,inner,size,seed in product((1,4,64),(1,8,16),(0,1,255),
            (0,3,64),(0,1,23,95),(0,17,64,209),(0x4d,0xb2)):
        source=bytes([seed])*4096
        got=execute(AXIS,(a,b,p,outer),source,seed,(inner,size,DEST,DEST+2))
        x,n=axis(a,b,p,outer,inner,size)
        assert got==0
        assert writes[-1]==((2,n) if p else (0,x))
        expected=axis_stores(a,b,p,outer,inner,size)
        assert writes==expected,(a,b,p,outer,inner,size,writes,expected)
        assert vm.mem_read(DEST,4096)==pack("<2H",x,n)+bytes([seed])*4092
        c["axis_returns"]+=1
        digest.update(pack("<8H",a,b,p,outer,inner,size,x,n))

    fixtures={(128,112,0,0,128,112,0,0,112,96),(128,112,1,3,126,108,0,0,126,108),
              (128,112,1,3,126,108,1,1,125,107),(256,256,4,2,248,250,16,8,149,175),
              (112,112,0,0,112,112,1,1,111,111),(65535,65535,1,1,65534,65534,0,0,65534,65534)}
    for w,h,x,y,dx,dy in product((64,127,128,540),(40,112),(0,3),(0,5),(0,1,7,16),(0,1,7)):
        cw,ch=w-x,h-y
        fixtures.add((w,h,x,y,cw,ch,dx,dy,cw-dx,ch-dy))
        fixtures.add((w,h,x,y,cw,ch,dx,dy,cw-dx+1,ch-dy))
        fixtures.add((w,h,x,y,cw,ch,dx,dy,max(0,cw-dx-17),max(0,ch-dy-9)))
    for values,mode in product(sorted(fixtures),(0,1,2)):
        source=bytearray(bytes([0x5e])*4096)
        pack_into("<10H",source,0x10,*values)
        got=execute(OWNER,(SOURCE,DEST,0x19,mode),source,0xa3)
        result,expected,path=expected_rectangle(values,mode)
        observed=[(int(stack[2]==DEST+0x22),regs[2]) for regs,stack in calls]
        assert got==result and observed==path,(values,mode,got,result,observed,path)
        footprint=[(0x14+2*i,word) for i,word in enumerate(values)]
        for (dim,primary),(regs,args) in zip(path,calls):
            assert regs==[(64 if mode else 4) if dim==0 else 1,(16,8)[dim],
                          primary,values[2+dim]]
            assert args==((values[6+dim],values[8+dim],DEST+0x20+2*dim,DEST+0x24+2*dim))
            for reg_offset,value in axis_stores(*regs,*args[:2]):
                footprint.append((0x20+2*dim+2*reg_offset,value))
            if not primary:
                c["vertical_fallback" if dim else "horizontal_fallback"]+=1
        assert vm.mem_read(DEST,4096)==bytes([0xa3])*0x14+pack("<10H",*expected)+bytes([0xa3])*(4096-0x28)
        assert writes==footprint
        c["owner_returns"]+=1
        c["owner_zero" if result==0 else "owner_one"]+=1
        c["fallback_axis_calls"]+=sum(not p for _,p in path)
        digest.update(pack("<22H",*values,mode,result,*expected))
    return dict(image_sha256=SHA,observations=dict(sorted(c.items())),transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate both corrected S9R rows, still caller, and earlier coverage."""
from pathlib import Path
import json
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import AXIS,BASE,OWNER,PRED,SHA,stock

PRIOR={"docs/evidence/1937-avcam-panorama-sweep-admission.md":"(0x63D2AA06,0x63D2AA2C)",
       "docs/evidence/1983-avcam-panorama-alignment-clipping-and-parity.md":"(ALIGN,0x63d2aa2c)"}


def check(image,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    edges=((0x638bb400,0x638bb184,OWNER),(0x63d2ab5e,OWNER,AXIS),(0x63d2ab88,OWNER,AXIS),
           (0x63d2abbe,OWNER,AXIS),(0x63d2abe8,OWNER,AXIS),(0x63d2ab0e,OWNER,PRED),
           (0x63d2ab20,OWNER,0x63d2b35e),(0x63d2ab2e,OWNER,0x63d2b34e))
    for site,_,target in edges:
        insn,=dc.disasm(image[site-BASE:site-BASE+4],site,1)
        assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size in ((OWNER,462),(AXIS,172)):
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall()==[(site,parent,"bl") for site,parent,target in edges if target==va]
        assert not db.execute("select va from function where va in (?,?,?,?)",
                              (0x63d2b306,0x63d2b290,0x63d2b34e,0x63d2b35e)).fetchall()
        for site,parent,target in edges:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(parent,target,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0) not in (OWNER,AXIS) for line in raw.splitlines())
        hit=subprocess.run(["git","grep","-ilE",f"{OWNER:x}|{AXIS:x}",ref,"--","docs/evidence",
                            "docs/map/sources","docs/avcam-map"],capture_output=True,text=True)
        assert hit.returncode==0 and not hit.stderr
        assert {line.removeprefix(ref+":") for line in hit.stdout.splitlines()}==PRIOR.keys()
        for path,marker in PRIOR.items():
            original=subprocess.check_output(["git","show",f"{ref}:{path}"],text=True)
            assert marker in original and original.lower().count(f"{AXIS:x}")==1
    print(json.dumps(dict(image=SHA,shard="S9R",entries=[hex(OWNER),hex(AXIS)],refs=refs)))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("4ce715f6",))
```
