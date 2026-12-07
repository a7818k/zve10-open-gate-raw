# E2039 — Lens correction data selectors

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 identifies these four comparisons and E1777 documents the shared local correction policy. The four canonical single-format rows belong to S2F. The diagnostic records concern scalar inputs to that policy.

| Tag | Source request byte | Saved word | Original store | Compare | Format |
| --- | --- | --- | --- | --- | --- |
| `lens_distortion_data` | +0x08 | `0x64407d90` | `0x63bdf402` | `0x63bd8f2a` | `0x63f80869` |
| `lens_shading_data` | +0x09 | `0x64407d98` | `0x63bdf40a` | `0x63bd8f40` | `0x63f808aa` |
| `lens_chroma_aberr_data` | +0x0a | `0x64407da0` | `0x63bdf410` | `0x63bd8f56` | `0x63f808e8` |
| `lens_pfr_data` | +0x0b | `0x64407da4` | `0x63bdf416` | `0x63bd8f6c` | `0x63f8092b` |

The original writer `0x63bdf3f8` zero-extends four request bytes and stores words in the listed order. It then calls original policy helper `0x63bdb02c`. The original configuration slot `0x645a6be0` points to `0x643334e8` with bit 0 of byte +0x32 already clear. The writer consequently returns 1 without a report. Its real local helper executes in all cases. The corpus keeps the packaged non-7 mode and varies the manual word, disabling byte and three paired request-enable words using private fixture state.

In the normal branch, the helper independently computes distortion, shading and chromatic-aberration policy words by requiring each saved data word and its corresponding request-enable word to equal 1. The neighboring effective byte copies the resulting chromatic-aberration decision. With manual override inactive and disabling byte 2, all four results are zero. With manual override 1 in the stock mode, all three policy words are 2 and the effective byte is exactly the result of comparing the PFR data word to 1. This links each label to a local scalar condition on a verified branch. Mode 7 and external producers of the other policy inputs remain outside this replay. E1777's existing helper evidence is distinct from the proposed tag grades.

The independent checker `0x63bd8f14` compares each full saved word with its requested byte, in table order, only for full marker word 1. It reads none of the four words at other markers. Within the verified local path, equal inputs return natively with r0=`0x64407c40` and restored SP. All 16 mismatch subsets check the first report reached. The first three sites use calls and PFR uses a tail branch. Later reports after the first consumer returns remain outside the replay.

The original formatter produces `FW: LiroSeq ParamCheckErr@CheckSetLensCorrectionData[<tag>] cur:<old> req:<new>` and a NUL terminator. Its saved word uses signed `%d`. The native writer domain is 0–255. Staged checker-only controls retain matching low bytes while changing the saved upper bits and verify the signed 32-bit extremes. The harness checks the entire 129-byte buffer, the length excluding NUL at `0x6393ff30`, and r0=1, r1=buffer and r2=min(length,128) at first consumer `0x6393f794`. The consumer body does not execute. The evidence establishes no optical table contents, physical correction or report delivery.

The two stock extractions produced 2,556 cases each, with 2,091 exact first-consumer reports, 465 native quiet checker returns and 112 policy controls. The harness checks native writer return, ordered stores, exact checker reads, full saved-page readback and private stack canaries. The four local format grades are proposed as SPEC_READY. The verifier checks exact tag baselines and original sites on merged `14eada64` and pending `a2c3c52c`. The portable default is the merged revision with no pending dependency. No function or command grade changes.

## Reproduction

Save both scripts under `PACKET`. Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index from the repository root. Additional revisions may follow the index path.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The twin receipt SHA-256 is `bfbbfd3bfe0ad111ddc36dbc74ff592d25f1251286d05d23fdbec6d814be589f`.

### verify.py

```python
"""Render the four stock lens-correction selector diagnostics from their saved and requested bytes."""
from hashlib import sha256
from pathlib import Path
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bdf3f8,0x63bd8f14,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x64407d90,0x63f865a0
GATE_SLOT, GATE=0x645a6be0,0x6433351a
FIELDS=((8,0),(9,8),(10,16),(11,20))
CTX=0x64407c40
POLICY=(0x174,0x178,0x17c,0x168)
NAMES=("lens_distortion_data","lens_shading_data","lens_chroma_aberr_data","lens_pfr_data")
FORMATS=(0x63f80869,0x63f808aa,0x63f808e8,0x63f8092b)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdf000,0x63bd8000,0x63bda000,0x63bdb000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f80000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)

class Renderer:
    def __init__(self,image):
        assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for p in CODE+DATA:
            perms=u.UC_PROT_READ
            if p in CODE: perms|=u.UC_PROT_EXEC
            if p in (SAVED&~4095,LOCALE&~4095,INIT&~4095): perms|=u.UC_PROT_WRITE
            vm.mem_map(p,4096,perms)
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(INPUT,4096,u.UC_PROT_READ)
        vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+23)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,27)==b"CheckSetLensCorrectionData\0"
        assert int.from_bytes(self.original(GATE_SLOT,4),"little")==GATE-0x32
        assert self.original(GATE,1)[0]&1==0
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if (SAVED&~4095)<=a<a+n<=(SAVED&~4095)+4096:
            assert self.writing
            self.stores.append((a,n,value&((1<<(8*n))-1)))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

    def saved_read(self,vm,kind,a,n,value,_):
        if not self.writing:
            self.reads.append((a,n))

    def enter(self,vm,pc,size,_):
        self.calls.append(tuple(vm.reg_read(r) for r in R[:4]))

    def complete(self,vm,pc,size,_):
        self.buffer=vm.reg_read(arm.UC_ARM_REG_SP)
        self.length=vm.reg_read(R[0])
        self.text=bytes(vm.mem_read(self.buffer,129))

    def handoff(self,vm,pc,size,_):
        assert self.buffer==vm.reg_read(arm.UC_ARM_REG_SP)
        assert (vm.reg_read(R[0]),vm.reg_read(R[1]),vm.reg_read(R[2]))==(1,self.buffer,min(self.length,128))
        assert self.text==bytes(vm.mem_read(self.buffer,129))
        vm.emu_stop()

    def checker(self,old,new,marker,wide=None,controls=None):
        vm=self.vm
        page_base=SAVED&~4095
        page=bytearray(self.original(page_base,4096))
        def put(a,n,v):
            page[a-page_base:a-page_base+n]=v.to_bytes(n,"little")

        # Keep the stock mode word. This corpus varies only the named software policy inputs.
        if controls is None:
            controls=tuple(int.from_bytes(self.original(CTX+offset,n),"little")
                           for offset,n in ((0x16c,4),(0x1f0,1),(0x14c,4),(0x154,4),(0x15c,4)))
        manual,disable,dist,shade,chroma=controls
        for offset,n,v in zip((0x16c,0x1f0,0x14c,0x154,0x15c),(4,1,4,4,4),controls):
            put(CTX+offset,n,v)
        assert int.from_bytes(self.original(CTX+0x90,4),"little")!=7
        vm.mem_write(page_base,bytes(page))
        for a,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,b"\xa5"*8192)
        self.reads=[];self.stores=[];self.calls=[];self.text=None;self.length=None;self.buffer=None

        def request(values):
            vm.mem_write(INPUT,b"\xa7"*8+bytes(values)+b"\xfe"*8)
            vm.reg_write(R[0],INPUT)
            vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)

        request(old)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        self.writing=True
        vm.emu_start(SET|1,RETURN,count=180)
        self.writing=False
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        if manual==1:
            policy=(2,2,2,int(old[3]==1))
        elif disable==2:
            policy=(0,0,0,0)
        else:
            chroma_enabled=int(chroma==1 and old[2]==1)
            policy=(int(dist==1 and old[0]==1),int(shade==1 and old[1]==1),chroma_enabled,chroma_enabled)
        stores=[(SAVED+delta,4,v) for (_,delta),v in zip(FIELDS,old)]
        stores.extend((CTX+offset,1 if offset==0x168 else 4,v) for offset,v in zip(POLICY,policy))
        assert self.stores==stores
        for a,n,v in stores:
            put(a,n,v)
        assert vm.mem_read(page_base,4096)==page
        expected_old=list(old)
        if wide is not None:
            lane,value=wide
            addr=SAVED+FIELDS[lane][1]
            put(addr,4,value)
            vm.mem_write(addr,value.to_bytes(4,"little"))
            expected_old[lane]=value
        request(new)
        vm.reg_write(R[1],marker)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert vm.mem_read(page_base,4096)==page and self.stores==stores
        assert vm.mem_read(SP,32)==b"\xa5"*32 and vm.mem_read(STACK,32)==b"\xa5"*32
        i=next((i for i,(a,b) in enumerate(zip(expected_old,new)) if a!=b),None)
        reads=[(SAVED+delta,4) for _,delta in FIELDS]
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==CTX
            assert self.reads==(reads if marker==1 else [])
            return "",policy
        old_value=expected_old[i]
        value=old_value-(1<<32) if old_value&(1<<31) else old_value
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetLensCorrectionData[{NAMES[i]}] cur:{value} req:{new[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,old_value,new[i])]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        assert self.reads==reads[:i+1]
        return expected.decode(),policy


def verify(image):
    renderer=Renderer(image)
    cases=[]
    for lane in range(4):
        for v in range(256):
            old=[0x52]*4
            new=old.copy()
            old[lane]=v
            for difference in (v^255,(v+1)&255):
                new[lane]=difference
                cases.append(renderer.checker(old,new,1))
    for mask in range(16):
        old=[0,127,128,255]
        new=[v^255 if mask&(1<<i) else v for i,v in enumerate(old)]
        for marker in (1,0,2,255,0x101,0x10001,0xffffffff):
            cases.append(renderer.checker(old,new,marker))
    for v in range(256):
        equal=[(v+11*i)&255 for i in range(4)]
        cases.append(renderer.checker(equal,equal,1))
    for lane in range(4):
        for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
            equal=[0x27,0x40,0xaf,0xf2]
            equal[lane]=wide&255
            cases.append(renderer.checker(equal,equal,1,wide=(lane,wide)))
    policy_cases=0
    for controls in ((0,0,1,1,1),(0,0,0,1,1),(0,0,1,0,1),(0,0,1,1,0),
                     (0,2,1,1,1),(1,0,1,1,1),(1,2,1,1,1)):
        for mask in range(16):
            old=[int(bool(mask&(1<<i))) for i in range(4)]
            cases.append(renderer.checker(old,old,1,controls=controls))
            policy_cases+=1
    formatted=sum(bool(text) for text,_ in cases)
    return {"image_sha256":SHA,"cases":len(cases),"formatted":formatted,"quiet_returns":len(cases)-formatted,
            "policy_controls":policy_cases,"result_sha256":sha256(json.dumps(cases).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check exact S9R optical data selector tag ownership and original formatting call sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FIELDS, FORMATS, LABEL, LOGGER, NAMES, SET, SHA


def verify(image_path, index, refs):
    assert __debug__
    image=Path(image_path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(address):
        i=next(cs.disasm(image[address-BASE:address-BASE+4],address))
        return i.mnemonic,i.op_str

    def pic(load,add,register):
        mnemonic,operands=instruction(load)
        assert mnemonic=="ldr" and operands.startswith(f"{register}, [pc, #")
        assert instruction(add)==("add",f"{register}, pc")
        immediate=int(operands.split("#")[1][:-1],0)
        literal=((load+4)&~3)+immediate
        return (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x40ab").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bd8f1e)==("cmp","r6, #1")
        assert instruction(0x63bd8f22)==("bne","#0x63bd8f80")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=0x63bd8f2a+0x16*i
            request,delta=FIELDS[i]
            base="r0" if i==0 else "r5"
            assert instruction(compare-6)==("ldr.w",f"r2, [{base}, #{0x150+delta:#x}]")
            store=(0x63bdf402,0x63bdf40a,0x63bdf410,0x63bdf416)[i]
            assert instruction(store-6 if i==0 else store-2)==(
                "ldrb",f"r3, [r0, #{str(request) if request<10 else hex(request)}]")
            assert instruction(store)==("str.w",f"r3, [r4, #{0x150+delta:#x}]")
            displacement=str(request) if request<10 else hex(request)
            assert instruction(compare-2)==("ldrb",f"r3, [r4, #{displacement}]")
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            indexed=db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()
            assert indexed==([(CHECK,compare+8)] if i in (1,3) else [])
            site=compare+(16 if i==3 else 12)
            assert instruction(site)==("b.w" if i==3 else "bl",f"#{LOGGER:#x}")
        assert pic(0x63bdf3fa,0x63bdf3fe,"r4")==0x64407c40
        assert instruction(0x63bdf41a)==("bl","#0x63bdb02c")
        assert instruction(0x63bdf426)==("tst.w","r3, #1")
        assert instruction(0x63bdf42a)==("beq","#0x63bdf446")
        assert instruction(0x6393ff46)==("bl","#0x6393f794")

    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S2F_peripherals_lens.json"]))
        rows={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((rows[name]["state"],rows[name]["strings"])==("DECOMPILED",1) for name in NAMES)
    return {"image_sha256":SHA,"shard":"2F","denominator":58144,"single_format_tags":len(FORMATS),
            "setting_entry":hex(SET),"comparator":hex(CHECK),"prior_revisions":refs}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or ["14eada64"]),indent=2))
```
