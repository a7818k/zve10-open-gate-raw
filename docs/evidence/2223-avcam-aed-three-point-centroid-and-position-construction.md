# E2223 — AED three-point centroid and position construction

The corrected index assigns this exact 74-byte S9R start, `0x63d986f2`, two incoming BLs. E2219's RTTI-authenticated `Camera::FC::aed::ResultConverter` route reaches it at `0x63b034ec` from `0x63b03350`. The second indexed direct call is `0x63d9a6ce` from `0x63d9a6a4`. Only the first caller is replayed here.

The helper takes an aligned 12-byte writable destination in r0 and a disjoint aligned source in r1, readable through +0x47. Three pairs of binary32 coordinates are at +0x28/+0x2c, +0x34/+0x38 and +0x40/+0x44. Its first BL calls the original local position constructor at `0x63763cc8`. The constructor resolves the stock relocation at `0x645a4ab0`, installs the `Camera::FC::PositionBase<float>` method table `0x644fa560` and initializes both coordinate words to zero.

The helper then writes two binary32 results at destination +4 and +8. For each axis, it adds the first two coordinates, adds the third coordinate and divides by 3. Under default floating-point state each operation rounds to binary32. The oracle preserves this order. For example, replacing the first two operands of (512, 2⁻¹⁷, −512) with (512, −512, 2⁻¹⁷) changes the result from zero to a positive value, though the mathematical sums are equal. Mixed signs model local coordinate offsets. The fixtures use ordinary finite inputs and finite intermediate results. Other floating-point modes and nonfinite inputs are outside the demonstrated domain.

Direct replay checks exact ordered source and relocation reads, the constructor's three initial stores, both coordinate overwrites, the original destination return in r0, restored SP and callee-saved registers, and the surrounding byte canaries. The related parent window starts at `0x63b034e2` with a prepared private frame and ends after the native centroid call at `0x63b034f0`. It prepares the source at frame +0x68 and destination at +0xbc and writes the incoming low byte to frame +0xdd. The parent window does not establish the preceding camera-state producer or the parent method's complete return.

Both stock copies reproduce 200 full helper returns and 200 parent windows. The helper moves UNMAPPED → SPEC_READY for this local numerical contract. The unindexed constructor and E2219 parent receive no additional grade.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with assertions enabled, Capstone 5.0.7, Unicorn 2.1.4 and the corrected image-matched SQLite index. Each independent ILCE-6400 v2.00 stock ORIL has 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to merged `ed4af0c6`. Both extracts also pass with `ed4af0c6 c3649228` after the index. Matching receipt SHA-256 is `8f97a78f86a7bb6c4335d7ef3e078afb7b9a71346cdaf44b7568428e4810d60b`.

### verify.py

```python
"""Verify the original three-point photographic centroid and its caller slice."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,CTOR,SLOT,TABLE=0x63d986f2,0x63763cc8,0x645a4ab0,0x644fa560
START,STOP=0x63b034e2,0x63b034f0
DATA,STACK,RETURN=0x1c100000,0x1c101000,0x1c102000
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRY,ENTRY+74),(CTOR,0x63763cdc),(START,STOP))
POINTS=((0x28,0x2c),(0x34,0x38),(0x40,0x44))


def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def f32(x):
    return unpack("<f",pack("<f",x))[0]


def centroid(values):
    a,b,c=map(f32,values)
    return f32(f32(f32(a+b)+c)/3)


def compute(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {lo&~4095 for lo,_ in CODE}|{SLOT&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page!=SLOT&~4095 else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(DATA,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    calls,reads,writes=[],[],[]

    def step(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (ENTRY,CTOR):
            calls.append((pc,cpu.reg_read(REG[0]),cpu.reg_read(REG[1])))

    def memory(cpu,kind,addr,size,value,_):
        if SP-16<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            if addr in (0x63763cdc,0x63763ce0,SLOT):
                assert size==4
            reads.append((addr,size))
        else:
            writes.append((addr,size,value&((1<<(8*size))-1)))

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    samples=((0,1,2),(16,27,81),(120.25,70.75,104.5),(439.125,275.875,13.5),
             (0.25,0.5,0.25),(-17.25,12.75,-4),(-5,0,5),
             (512,2**-17,-512),(512,-512,2**-17),(113,113,113))
    digest=sha256()
    totals=dict(native_returns=0,caller_windows=0)
    for xs,ys,seed,owner in product(samples,samples,(0x55,0xb3),(False,True)):
        data=bytearray([seed])*4096
        frame=bytearray([seed^255])*4096
        source,dst=(SP+0x68,SP+0xbc) if owner else (DATA+0x20,DATA+0x240)
        src_page,src_off=(frame,0x868) if owner else (data,0x20)
        out_page,out_off=(frame,0x8bc) if owner else (data,0x240)
        for (x,y),a,b in zip(POINTS,xs,ys):
            pack_into("<f",src_page,src_off+x,a)
            pack_into("<f",src_page,src_off+y,b)
        vm.mem_write(DATA,bytes(data))
        vm.mem_write(STACK,bytes(frame))
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        for i in range(4,12):
            vm.reg_write(REG[i],0xbf000000+i)
        vm.reg_write(REG[0],seed if owner else dst)
        vm.reg_write(REG[1],source)
        calls.clear()
        reads.clear()
        writes.clear()
        end=STOP if owner else RETURN
        vm.emu_start((START if owner else ENTRY)|1,end,count=100)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==end and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REG[0])==dst
        assert [vm.reg_read(REG[i]) for i in range(4,12)]==[
            seed if owner and i==6 else 0xbf000000+i for i in range(4,12)]
        assert [(pc,d) for pc,d,_ in calls]==[(ENTRY,dst),(CTOR,dst)]
        assert calls[0][2]==source
        assert reads==[(addr,4) for addr in (0x63763cdc,0x63763ce0,SLOT,
                       *(source+i for i in (0x34,0x28,0x40,0x2c,0x38,0x44)))]
        x,y=centroid(xs),centroid(ys)
        flags=[(SP+0xdd,1,seed)] if owner else []
        assert writes==flags+[(dst,4,TABLE),(dst+4,4,0),(dst+8,4,0),
                            (dst+4,4,unpack("<I",pack("<f",x))[0]),
                            (dst+8,4,unpack("<I",pack("<f",y))[0])]
        if owner:
            frame[0x8dd]=seed
        pack_into("<Iff",out_page,out_off,TABLE,x,y)
        assert vm.mem_read(DATA,4096)==data
        assert vm.mem_read(SP,0x100)==frame[0x800:0x900]
        digest.update(pack("<6fBBIff",*xs,*ys,seed,owner,TABLE,x,y))
        totals["caller_windows" if owner else "native_returns"]+=1
    return dict(image_sha256=SHA,**totals,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(compute(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate the original position object, centroid and direct callers."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CTOR,ENTRY,SHA,SLOT,START,TABLE,stock


def check(image,index,refs):
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    assert (0x63763cd0+word(0x63763cdc)+word(0x63763ce0))&0xffffffff==SLOT
    assert word(SLOT)+8==TABLE and word(TABLE-8)==0
    name_va=word(word(TABLE-4)+4)
    name=b"N6Camera2FC12PositionBaseIfEE\x00"
    assert image[name_va-BASE:name_va-BASE+len(name)]==name
    receiver_table,receiver_ti=0x64502228,0x64561384
    assert (word(receiver_table-8),word(receiver_table-4),word(receiver_table+8))==(
        0,receiver_ti,0x63d9abf7)
    owner_name=word(receiver_ti+4)
    name=b"N6Camera2FC3aed15ResultConverterE\x00"
    assert image[owner_name-BASE:owner_name-BASE+len(name)]==name
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    edges=((0x63b034ec,0x63b03350,ENTRY),(0x63d9a6ce,0x63d9a6a4,ENTRY),
           (0x63d986f8,ENTRY,CTOR),(0x63d9ac54,0x63d9abf6,0x63b03350))
    ops={site:("bl",f"#{target:#x}") for site,_,target in edges}
    ops.update({START:("add","r1, sp, #0x68"),0x63b034ea:("add","r0, sp, #0xbc"),
                0x63763ccc:("add","r3, pc"),0x63763cce:("ldr","r3, [r3, r1]"),
                0x63763cd0:("adds","r3, #8"),0x63763cd2:("str","r3, [r0]")})
    for pc,want in ops.items():
        op,=dc.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        assert (op.mnemonic,op.op_str)==want,(hex(pc),want)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig["functions"])==58144 and sig["meta"]["image_sha256"]==SHA
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (74,"code","prologue")]
        assert not db.execute("select va from function where va=?",(CTOR,)).fetchall()
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==[(pc,src,"bl") for pc,src,_ in edges[:2]]
        for site,caller,callee in edges:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(caller,callee,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(row)["va"]),0)!=ENTRY for row in text.splitlines())
        result=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence",
                               "docs/map/sources","docs/avcam-map"],capture_output=True)
        assert result.returncode==1 and not result.stdout and not result.stderr
    print(json.dumps(dict(entry=hex(ENTRY),size=74,shard="S9R",refs=refs)))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("ed4af0c6",))
```
