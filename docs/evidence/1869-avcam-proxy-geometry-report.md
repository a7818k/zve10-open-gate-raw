# E1869 — Proxy image geometry report operands

The original ILCE-6400 v2.00 packaged ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The canonical 9R tag `PROXYPin` has one indexed format, at `0x63f18b33`. It remains UNMAPPED in the checked main and both #278 refs. The proposed transition is LOCATED for the local original geometry operands.

The exact containing entry `0x6392add4` has an original direct caller at `0x638f922a`. The verifier starts inside that function at `0x6392bb96`, with the local selector already in r5. Original selector 2 reads the record base from an original PC-relative reference. From that base it reads four unsigned halfwords in order from +0x98, +0x9a, +0x8c and +0x8e. The first three values go to r1–r3 and the last becomes a word at current SP. Original PC-relative address formation gives r0 the format at `0x63f18b33`. The proof stops at the original BL `0x6392bbd4` before the reporter.

Selector 1 is a same-window control. It uses the distinct already-mapped `RECPin` format and fields +0x5c, +0x5e, +0x50 and +0x52. Selectors 0 and 3 reach the continuation at `0x6392bbd8` without a data read or stack write in this window. The selector-2 fixtures verify both original pointer resolutions, each field read by PC, width and address, all four forwarded words, neighboring stack bytes, and exact branch stops. Their 24 total cases comprise six proxy reports, six record controls and twelve bypasses. The replay does not execute the reporter or surrounding image delivery. It leaves the producer, selector provenance and physical meanings of the four format labels open. The evidence adds only the previously unmapped tag.

The same canonical row was UNMAPPED at main `eba703e`, PR #278 head `4d91c08`, integration review `98af4ad`, and across 44 local origin research refs. Other local proposal files name no competing contribution for this row. The official first-party dashboard computes 31.1751% overall on main, 32.4449% on the PR head and 31.7103% on the review ref, measured from each ref's tracked shard inputs. The tag maturity score on the review ref is 35.90%. This single transition contributes approximately 0.005013 weighted percentage points at the existing 748-tag denominator.

## Bounded holds

The `RECPin` control provides no new maturity because its local operand proof is already recorded on #278. The panorama resize success and retry-quantizer literals lack resolved original producer paths in the examined ranges. The JPEG sweep and resize rows name open/close or error behavior. Other candidate dimension formats examined belong to rejected-size paths. This packet stays with the verified local numeric metadata and proposes no credit for those leads.

## Repeat

Use Unicorn 2.1.4 and the pinned supplied image. Membership also uses Capstone 5.0.7 and the identity-matched index. Both scripts verify the full image hash. Run the membership script with an unchanged baseline shard file to check the exact category and prior row state.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
git show eba703e:docs/avcam-map/shards/S9R_residue.json > s9r-before.json
python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" s9r-before.json
```

The two receipts match SHA-256 `0122bf2b14cb281904bf6afade59ee61b481b091eb6c7bfbd52365e272984815`.

### replay.py

```python
"""Verify local unsigned proxy dimension operands at the original report boundary."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None,stack_pointer=SP,fence=None,stack_delta=0,trace_memory=True,read_trace=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,stack_pointer)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert stack_pointer-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            if read_trace is not None:
                read_trace.append((vm.reg_read(arm.UC_ARM_REG_PC),addr,n))
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    if trace_memory:
        vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        if fence is not None:
            vm.emu_start(entry|1,fence,count=limit)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==fence
        vm.emu_start((fence or entry)|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop], (hex(entry),regs,hex(vm.reg_read(arm.UC_ARM_REG_PC)),len(pcs),[hex(i) for i in pcs[-10:]])
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==stack_pointer+stack_delta
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


REPORT=0x6392bbd4
BYPASS=0x6392bbd8
RECORD=0x64359a08
PROXY_FMT=0x63f18b33
REC_FMT=0x63f18b0a
CODE=((0x6392bb96,BYPASS+2),)
LITERALS=((0x6392bed4,0x6392bee4),)
PROXY_OFFSETS=(0x98,0x9a,0x8c,0x8e)
REC_OFFSETS=(0x5c,0x5e,0x50,0x52)


def cases():
    rows=[]
    for tag in (PROXY_FMT,REC_FMT):
        assert orig(tag,64).split(b"\0",1)[0].endswith(b"vx[%d] vy[%d] rx[%d] ry[%d]")
    values=((1920,1080,1280,720),(1280,720,640,360),(640,480,320,240),
            (3840,2160,1920,1080),(257,513,1025,4097),(320,180,160,90))
    for proxy,selector in product(values,(0,1,2,3)):
        data=bytearray(b"\xa5"*0xa0)
        rec=(5632,3168,2816,1584)
        for offsets,pair in ((PROXY_OFFSETS,proxy),(REC_OFFSETS,rec)):
            for field,value in zip(offsets,pair):
                data[field:field+2]=pack("<H",value)
        sp=SP-0x80
        stop=REPORT if selector in (1,2) else BYPASS
        reads=[]
        _,writes,_,pcs,(stack,),registers=replay(0x6392bb96,{5:selector},CODE,original=LITERALS,
            scratch=((sp,sp+8),),readonly=tuple((RECORD+x,RECORD+x+2) for x in (*PROXY_OFFSETS,*REC_OFFSETS)),
            staged=((RECORD,data),(sp,b"\xa5"*8)),stack_pointer=sp,stack_bytes=0,stop=stop,limit=64,read_trace=reads)
        if selector in (1,2):
            fmt,dims=(PROXY_FMT,proxy) if selector==2 else (REC_FMT,rec)
            expected_offsets=PROXY_OFFSETS if selector==2 else REC_OFFSETS
            expected_pc=0x6392bbbe if selector==2 else 0x6392bb9e
            assert [r for r in reads if RECORD<=r[1]<RECORD+len(data)]==[
                (expected_pc+4*i,RECORD+off,2) for i,off in enumerate(expected_offsets)]
            assert registers[:4]==(fmt,*dims[:3])
            assert stack==pack("<I",dims[-1])+b"\xa5"*4 and writes==[(sp,4,dims[-1])]
            rows.append({"selector":selector,"stop":hex(stop),"format":hex(fmt),"words":dims})
        else:
            assert stack==b"\xa5"*8 and not writes and not reads
            rows.append({"selector":selector,"stop":hex(stop)})
    return rows


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"cases":cases()},indent=2))
```

### membership.py

```python
"""Verify one canonical photographic metadata tag in an identity-matched index."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run with assertions enabled")
image=Path(sys.argv[1]).read_bytes()
assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
assert db.execute("SELECT count(DISTINCT tag) FROM string_tag").fetchone()==(748,)
assert db.execute("SELECT string_va FROM string_tag WHERE tag='PROXYPin'").fetchall()==[(0x63f18b33,)]
assert db.execute("SELECT size,origins FROM function WHERE va=0x6392add4").fetchone()==(4464,"prologue")
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def instruction(pc):
    return next(cs.disasm(image[pc-BASE:pc-BASE+4],pc))
for pc,target in ((0x6392bbd4,0x6393ff0c),(0x638f922a,0x6392add4)):
    i=instruction(pc)
    assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    assert db.execute("SELECT callee_va,kind FROM call_edge WHERE site_va=?",(pc,)).fetchone()==(target,"bl")
for load,add,expected in ((0x6392bbba,0x6392bbbc,0x64359a08),(0x6392bbd0,0x6392bbd2,0x63f18b33)):
    inst=instruction(load)
    j=instruction(add)
    assert inst.mnemonic=="ldr" and inst.op_str.startswith("r0, [pc, #")
    assert (j.mnemonic,j.op_str)==("add","r0, pc")
    address=((load+4)&~3)+int(inst.op_str.split("#")[1].rstrip("]"),0)
    offset=unpack_from("<I",image,address-BASE)[0]
    assert (add+4+offset)&0xffffffff==expected
for item in sys.argv[3:]:
    shard=json.loads(Path(item).read_text())
    rows=[x for x in shard["items"]["tags"] if x["tag"]=="PROXYPin"]
    assert shard["domain"]=="9R" and len(rows)==1
    assert (rows[0]["strings"],rows[0]["state"])==(1,"UNMAPPED")
print(json.dumps({"image_sha256":SHA,"tag":"PROXYPin","formats":["0x63f18b33"],
                  "indexed_tag_total":748,"owner":"0x6392add4","report_site":"0x6392bbd4"},indent=2))
```
