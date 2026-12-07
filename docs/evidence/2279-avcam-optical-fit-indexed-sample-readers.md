# E2279 — Optical fit coordinate and response sample readers

E2276 identified the paired sample records used by the stock optical fit. E2277 exercised both original fit passes continuously using those records. This record resolves two exact S9R callees in isolation and then verifies their numerical consumers in both original fit loops.

| Exact S9R entry | Indexed bytes | Native return | Optical result |
| --- | ---: | --- | --- |
| `0x63ce06d8` | 22 | `0x63ce06ec` | Address of the signed coordinate word, using stride 4 |
| `0x63cecd9e` | 44 | `0x63cecdb2` | Address of the binary64 reciprocal-score value, using stride 8 |

The second indexed row spans 44 bytes. Its independently entered body occupies the first 22. The subsequent unindexed wrappers receive no function grade. Both indexed routines read the backing base at header +0x20, add the local index offset at +0xc to the incoming index, and pass the sum plus the capacity at +4 to the accessor loaded from +0x1c. The original selector-zero path in E2276 loads Thumb word `0x63ce3c29` from packaged slot `0x645a7868` and writes it into both headers. That original accessor preserves the accepted index for capacity 60 and indices 0–59. The resulting address is `backing_base + index × stride` in the verified zero-offset headers. Neither direct resolver reads the coordinate or response payload itself.

The original first and second fit loops invoke the coordinate wrapper at BLs `0x63cece6e` and `0x63cecee6`, and the response wrapper at `0x63cece7c` and `0x63cecef2`. Those wrappers add header +0x10 and issue the original tail branches into the two exact entries. The measured stock header shape has zero at +0x10. The loops then load the signed coordinate word and two binary64 response words. At the accumulation boundaries `0x63cece8a` and `0x63cecf00`, r0 points to the local accumulator at SP+8, r1 holds the coordinate bits, and r2:r3 hold the exact reciprocal-score bits in low/high order. The tests stop at the accumulation instructions and preserve the owner's existing grade.

Each independent extraction produces 240 direct native resolver returns and 240 fit-loop windows. Two aligned placements independently vary coordinates of both signs and positive score reciprocals. Each placement tests all 60 admissible indices for each reader and each loop. The verifier checks the exact returned addresses, original accessor arguments, every ordered non-stack read, sample operands, record preservation, the original return or stop PC, restored SP and preserved registers. It constructs private full-capacity records matching the stock optical headers and uses the stock original accessor directly. Nonzero offsets, other selectors, indices beyond capacity, unwritten entries and physical optical behavior are outside the verified domain.

Both exact entries advance from UNMAPPED to SPEC_READY for the bounded selector-zero local record contract. E2277's instruction allowlist contains the coordinate reader as a dependency. Its proposals credit the two-pass fit and adapter only. Membership finds neither resolver in the leaf or setting ledgers, or as a prior independent graded claim, in the checked baseline, integration and peer revisions. No credit applies to the unindexed wrappers or the accessor.

## Reproduction

Save both Python blocks together in `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row SQLite index. The original ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The receipt SHA-256 on both extractions is `60b62b00eeb05f40da892024504fcf0829185d99446468952d13b1a6f2b9a392`. Membership defaults to `b0716cbf`, `469bb949`, `68e4011a`, `633888a9` and the pinned peer revisions `c095888f`, `9b93b07e`, `c4b60cff`. Additional pre-credit refs can be supplied after the index.

### verify.py

```python
"""Replay the original optical-sample readers and both original fit-loop read windows."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
COORD,RESPONSE,ACCESSOR,ADD=0x63ce06d8,0x63cecd9e,0x63ce3c28,0x63ce05c4
FIT=0x63cece2a
READ_WINDOWS=((0x63cece68,0x63cece8a),(0x63cecee0,0x63cecf00))
CONTEXT,STACK,RET=(0x22800000+i*4096 for i in range(3))
SP=STACK+0x800
CODE=((COORD,COORD+22),(RESPONSE,0x63cecdc4),(ACCESSOR,0x63ce3c30),
      (0x63ce3c36,0x63ce3c3a),(ADD,ADD+6),*READ_WINDOWS)
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert unpack("<I",image[0x645a7868-BASE:0x645a786c-BASE])==(ACCESSOR|1,)
    return image


class Replay:
    def __init__(self,image):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        pages={page for lo,hi in CODE for page in range(lo&~4095,(hi+4095)&~4095,4096)}
        for page in pages:
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(CONTEXT,4096,u.UC_PROT_READ)
        vm.mem_map(STACK,4096)
        vm.mem_map(RET,4096,u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.instruction)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def instruction(self,vm,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (0x63ce06e6,0x63cecdac):
            assert vm.reg_read(R[3])==ACCESSOR|1
        if pc==ACCESSOR:
            self.indices.append((vm.reg_read(R[0]),vm.reg_read(R[1])))

    def access(self,_,kind,addr,size,_value,__):
        if SP-24<=addr<addr+size<=SP:
            return
        assert kind==u.UC_MEM_READ,(hex(addr),size)
        self.reads.append((addr,size))
        assert (addr,size) in self.allowed,(hex(addr),size)

    def prepare(self,placement,values,responses):
        vm=self.vm
        base=CONTEXT+placement
        vm.mem_write(CONTEXT,b"\xa5"*4096)
        vm.mem_write(base,pack("<60i",*values))
        vm.mem_write(base+0xf0,pack("<60d",*responses))
        for off,first,stride in ((0x2d0,base,4),(0x2fc,base+0xf0,8)):
            header=pack("<11I",0,60,0,0,0,59,59,ACCESSOR|1,first,first,first+59*stride)
            vm.mem_write(base+off,header)
        self.snapshot=bytes(vm.mem_read(CONTEXT,4096))
        return base

    def run(self,entry,stop,base,i,width=0):
        vm=self.vm
        seeds=[0xbede7100+j for j in range(13)]
        self.reads,self.indices=[],[]
        halves={w:base+off for w,off in ((4,0x2d0),(8,0x2fc))}
        lane={4:base+4*i,8:base+0xf0+8*i}
        self.allowed=set()
        for w,h in halves.items():
            if width==0 or width==w:
                self.allowed.update((h+offset,4) for offset in (4,0xc,0x1c,0x20))
                if not width:
                    self.allowed.update(((h+0x10,4),(lane[w],4)))
                    if w==8:
                        self.allowed.add((lane[w]+4,4))
        vm.mem_write(STACK,b"\xa5"*4096)
        if width:
            seeds[:2]=[halves[width],i]
        else:
            seeds[4],seeds[6]=base,i
        for reg,val in zip(R,seeds,strict=True):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.emu_start(entry|1,stop,count=128)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        if width:
            preserved=range(4,12)
        elif entry==READ_WINDOWS[0][0]:
            preserved=range(4,9)
        else:
            preserved=(4,5,6,8,9,10,11)
        assert all(vm.reg_read(R[j])==seeds[j] for j in preserved)
        assert vm.mem_read(STACK,0x7e8)==b"\xa5"*0x7e8
        assert vm.mem_read(SP,0x800)==b"\xa5"*0x800
        assert bytes(vm.mem_read(CONTEXT,4096))==self.snapshot
        return tuple(vm.reg_read(r) for r in R[:4])


def verify(image):
    vm=Replay(image)
    digest=sha256()
    direct=windows=0
    for variant,place in enumerate((0,0x500)):
        values=tuple(((-1)**(i+variant))*(7*i+9) for i in range(60))
        responses=tuple(1.0/(2+i*3+variant) for i in range(60))
        base=vm.prepare(place,values,responses)
        for i,(x,y) in enumerate(zip(values,responses,strict=True)):
            for entry,width,start in ((COORD,4,base),(RESPONSE,8,base+0xf0)):
                result,_,_,_=vm.run(entry,RET,base,i,width)
                assert result==start+i*width and vm.indices==[(i,60)]
                header=base+(0x2d0 if width==4 else 0x2fc)
                assert vm.reads==[(header+off,4) for off in (0x20,0xc,0x1c,4)]
                digest.update(pack("<II",entry,result))
                direct+=1
            for entry,stop in READ_WINDOWS:
                accum,xword,lo,hi=vm.run(entry,stop,base,i)
                assert (accum,xword,lo,hi)==(SP+8,x&0xffffffff,*unpack("<2I",pack("<d",y)))
                assert vm.indices==[(i,60)]*2
                expected=[]
                for h,lane,width in ((base+0x2d0,base+4*i,4),(base+0x2fc,base+0xf0+8*i,8)):
                    expected.extend((h+off,4) for off in (0x10,0x20,0xc,0x1c,4))
                    expected.extend((lane+j,4) for j in range(0,width,4))
                assert vm.reads==expected,(entry,vm.reads,expected)
                digest.update(pack("<IiII",entry,x,lo,hi))
                windows+=1
    return dict(image=SHA,direct_returns=direct,fit_windows=windows,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify exact index rows, stock optical caller edges and pre-credit references."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,COORD,RESPONSE,FIT,ACCESSOR,stock

REFS=("b0716cbf","469bb949","68e4011a","633888a9","c095888f","9b93b07e","c4b60cff")
ROWS={COORD:22,RESPONSE:44}
LEADS=((0x63cece6e,0x63cecdbc),(0x63cecee6,0x63cecdbc),
       (0x63cece7c,0x63cecdb4),(0x63cecef2,0x63cecdb4))
TAILS=((0x63cecdc0,COORD),(0x63cecdb8,RESPONSE))


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(image,index,refs):
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        ins,=dec.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return ins.mnemonic,ins.op_str

    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    for site,target in LEADS:
        assert op(site)==("bl",f"#{target:#x}")
    for site,target in TAILS:
        assert op(site)==("b.w",f"#{target:#x}")
    for pc in (0x63ce06ec,0x63cecdb2):
        assert op(pc)==("pop","{r3, r4, r5, pc}")
    assert op(0x637a7458)==("add","r3, pc")
    assert op(0x637a7484)==("str","r3, [r0, #0x1c]")
    base=(0x637a745c+word(0x637a7488))&0xffffffff
    assert base==0x645a21e4 and base+word(0x637a7490)==0x645a7868
    assert word(0x645a7868)==ACCESSOR|1
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
        assert not db.execute("select va from function where va in (?,?,?)",
                              (0x63cecdb4,0x63cecdbc,ACCESSOR)).fetchall()
        for site,target in LEADS:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(FIT,target,"bl")]
    searched={}
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for ledger in ("leaf-functions","setting-functions"):
            rows=git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert not any(int(str(json.loads(line)["va"]),0) in ROWS for line in rows)
        found=subprocess.run(["git","grep","-inE","63ce06d8|63cecd9e",commit,"--",
                              "docs/evidence","docs/avcam-map","docs/map/sources"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1) and not found.stderr
        for line in found.stdout.splitlines():
            _,path,_,body=line.split(":",3)
            assert Path(path).name=="2277-avcam-optical-two-pass-quadratic-fit.md"
            assert "(0x63ce06d8,0x63ce06ee)" in body and "0x63cecd9e" not in body
        searched[commit]=len(found.stdout.splitlines())
    return dict(image=SHA,indexed={hex(k):v for k,v in ROWS.items()},refs=searched,
                true_returns=["0x63ce06ec","0x63cecdb2"])


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
