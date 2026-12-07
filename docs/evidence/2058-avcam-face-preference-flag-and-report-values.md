# E2058 — Four photographic face preference diagnostics

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E1795 identifies the three paired diagnostic branches and E0780 identifies the record diagnostic. This packet follows all four local preference writers and their exact stock diagnostic text.

| Canonical S2C tag | Writer | Checker | Saved byte | Format |
| --- | --- | --- | --- | --- |
| `face_det_on_internal` | 0x63bdbf04 | 0x63bda4c4 | 0x644083d6 | 0x63f8244f |
| `face_det_on_fc_internal` | 0x63bdbeb0 | 0x63bda510 | 0x644083d7 | 0x63f82490 |
| `face_priority_tracking_mode` | 0x63bdc9a8 | 0x63bd9184 | 0x64408402 | 0x63f80b47 |
| `face_record_on` | 0x63bdf004 | 0x63bd8cd0 | 0x644083e8 | 0x63f805f2 |

All four original writers load request byte +8. Each internal-detection writer stores 1 for any nonzero byte, otherwise 0. Priority and record instead store 1 for exactly one, otherwise 0. On the packaged quiet path each writer returns 1 after its one store. The replay checks the exact whole private page and unchanged neighboring settings.

The checkers require full marker word 1. The stock command table supplies marker zero for the three E1795 rows, so their marker-1 diagnostic paths are direct checker fixtures. The stock record row supplies marker 1. The first three checkers interpret the saved byte as nonzero and convert the request by the same rule as their own writers. They print those two normalized values on mismatch. The record checker instead compares the raw saved byte against the exact-one predicate on the request. It prints the raw saved and requested bytes, both zero-extended. For example, the original record writer given 255 stores byte 0, and a subsequent request of 1 reports `cur:0 req:1`. In a separate checker-only fixture, a saved byte of 255 and request 2 are compared as 255 versus 0 and report `cur:255 req:2`. The original writer never supplies that saved byte. A quiet record check under marker 1 retains request minus one in r0 as a 32-bit value. Other quiet returns retain the context pointer in r0. All quiet paths restore SP.

The four sole formats use `FW: LiroSeq ParamCheckErr@<checker>[<tag>] cur:<decimal> req:<decimal>`. Corresponding stock labels are `CheckSetInternalFaceDetectionMode`, `CheckSetInternalFcFaceDetectionMode`, `CheckSetFacePriorityTrackingMode` and `CheckSetFaceRecordMode`. Each mismatch tail-branches to the same original logger. The verifier checks the exact NUL-terminated 129-byte buffer, length and arguments and stops at first consumer entry `0x6393f794`. The consumer and all downstream photographic behavior are outside the replay.

Each lane exercises all 256 writer and requested byte values. Separate checker cases stage every raw saved byte and cross them with requests 0, 1, 2 and 255. Six alternate markers verify quiet gating. Both extractions produced 8,288 trials, including 3,334 native first-consumer stops and 4,954 quiet returns. All four rows remain DECOMPILED at `14eada64`, `a709aa0c` and `0e8d3fd3`. The original report bodies support SPEC_READY for their local diagnostic contracts.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index.

```sh
python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$ORIL_IMAGE" "$INDEX_DIR/avcam_map.sqlite"
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

Membership resolves seven original PIC preparations for four single-format tags. Two references are present in the generic index. Its default is merged `14eada64`.

Twin receipt SHA-256 is `81e573e5d103d91fc5819ace74c015ad9b74b4456058d2e9422eccac897ed7fa`.

### verify.py

```python
"""Verify the four stock photographic face preference reports setting diagnostics."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER,FORMATTED,HANDOFF=0x6393ff0c,0x6393ff30,0x6393f794
GATE_SLOT,GATE=0x645a6be0,0x6433351a
ROWS=(
    (0x40f5,0x63bdbf04,0x63bda4c4,0x644083d6,0x63f8244f,0x63f8598f,
     "face_det_on_internal","CheckSetInternalFaceDetectionMode","nonzero"),
    (0x411a,0x63bdbeb0,0x63bda510,0x644083d7,0x63f82490,0x63f86421,
     "face_det_on_fc_internal","CheckSetInternalFcFaceDetectionMode","nonzero"),
    (0x40b6,0x63bdc9a8,0x63bd9184,0x64408402,0x63f80b47,0x63f85886,
     "face_priority_tracking_mode","CheckSetFacePriorityTrackingMode","exact"),
    (0x409e,0x63bdf004,0x63bd8cd0,0x644083e8,0x63f805f2,0x63f858c8,
     "face_record_on","CheckSetFaceRecordMode","record"),
)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdb000,0x63bdc000,0x63bdf000,0x63bda000,0x63bd9000,0x63bd8000,0x63be0000,
      0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,0x63abd000,
      0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f80000,0x63f82000,0x63f85000,0x63f86000,
      0x643aa000,0x6455e000,0x64408000,0x645a6000,0x64333000)

class Renderer:
    def __init__(self,image):
        assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for p in CODE+DATA:
            perms=u.UC_PROT_READ
            if p in CODE: perms|=u.UC_PROT_EXEC
            if p in (0x64407000,0x64408000,LOCALE&~4095,INIT&~4095): perms|=u.UC_PROT_WRITE
            vm.mem_map(p,4096,perms)
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(INPUT,4096,u.UC_PROT_READ)
        vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=0x644083d6,end=0x64408402)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for _,_,_,_,fmt,label,tag,name,_ in ROWS:
            assert self.original(label,len(name)+1)==name.encode()+b"\0"
            text=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
            assert self.original(fmt,len(text))==text and image.count(f"[{tag}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if self.writing and 0x64407000<=a<a+n<=0x64409000:
            self.stores.append((a,n,value&((1<<(8*n))-1)))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

    def saved_read(self,vm,kind,a,n,value,_):
        if a==self.saved:
            self.reads.append((a,n))

    def enter(self,vm,pc,size,_):
        self.calls.append(tuple(vm.reg_read(r) for r in R[:4]))
        self.logger_lr=vm.reg_read(arm.UC_ARM_REG_LR)

    def complete(self,vm,pc,size,_):
        self.buffer=vm.reg_read(arm.UC_ARM_REG_SP)
        self.length=vm.reg_read(R[0])
        self.text=bytes(vm.mem_read(self.buffer,129))

    def handoff(self,vm,pc,size,_):
        assert self.buffer==vm.reg_read(arm.UC_ARM_REG_SP)
        assert (vm.reg_read(R[0]),vm.reg_read(R[1]),vm.reg_read(R[2]))==(1,self.buffer,min(self.length,128))
        assert self.text==bytes(vm.mem_read(self.buffer,129))
        vm.emu_stop()

    def prepare(self,values,marker):
        vm=self.vm
        vm.mem_write(STACK,b"\xa5"*8192)
        vm.mem_write(INPUT,b"\x95"*8+bytes(values)+b"\x43"*(3-len(values)))
        vm.reg_write(R[0],INPUT)
        vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        self.reads,self.stores,self.calls=[],[],[]
        self.buffer=self.length=self.text=None

    def run(self,row,old,new,marker,staged=None):
        _,writer,checker,saved,fmt,label,tag,name,kind=row
        self.saved=saved
        vm=self.vm
        page=saved&~4095
        before=bytearray(self.original(page,4096))
        before[saved-page]=0xa7
        vm.mem_write(page,bytes(before))
        self.prepare([old],marker)
        self.writing=True
        vm.emu_start(writer|1,RETURN,count=96)
        self.writing=False
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and not self.calls
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(R[0])==1
        written=int(old!=0) if kind=="nonzero" else int(old==1)
        assert self.stores==[(saved,1,written)]
        before[saved-page]=written
        assert vm.mem_read(page,4096)==before
        current=written if staged is None else staged
        if staged is not None:
            before[saved-page]=staged
            vm.mem_write(saved,bytes([staged]))
        self.prepare([new],marker)
        for a,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(a,self.original(a,n))
        vm.emu_start(checker|1,RETURN,count=48000)
        assert vm.mem_read(page,4096)==before and not self.stores
        assert self.reads==([(saved,1)] if marker==1 else [])
        left=current if kind=="record" else int(current!=0)
        right=int(new!=0) if kind=="nonzero" else int(new==1)
        if marker!=1 or left==right:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN
            wanted=(new-1)&0xffffffff if marker==1 and kind=="record" else 0x64407c40
            assert vm.reg_read(R[0])==wanted
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls and self.text is None
            return ""
        requested=new if kind=="record" else right
        assert self.calls==[(fmt,label,left,requested)]
        assert self.logger_lr==RETURN|1
        expected=f"FW: LiroSeq ParamCheckErr@{name}[{tag}] cur:{left} req:{requested}".encode()
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF
        assert self.length==len(expected) and self.text==expected.ljust(129,b"\0")
        return expected.decode()


def verify(image):
    renderer=Renderer(image)
    results=[]
    counts={}
    for row in ROWS:
        cases=[]
        for raw in range(256):
            for request in (0,1,raw,raw^255):
                cases.append(renderer.run(row,raw,request,1))
            for request in (0,1,2,255):
                cases.append(renderer.run(row,0,request,1,staged=raw))
        for marker in (0,2,255,0x101,0x10001,0xffffffff):
            for old,new in ((0,1),(1,0),(2,255),(255,2)):
                cases.append(renderer.run(row,old,new,marker))
        counts[row[6]]=[len(cases),sum(map(bool,cases)),cases.count("")]
        results.extend(cases)
    return {"image_sha256":SHA,"cases":len(results),"counts":counts,"formatted":sum(map(bool,results)),
            "quiet_returns":results.count(""),"result_sha256":sha256(json.dumps(results).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Verify stock setting records, exact S2C tags and both native report selections."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, HANDOFF, LOGGER, ROWS, SHA

SITES=((0x63bdbf1a,0x63bda4f8,((0x18,0x1e,0x1c,0x20),(0x26,0x2c,0x2a,0x2e))),
       (0x63bdbec6,0x63bda544,((0x18,0x1e,0x1c,0x20),(0x26,0x2c,0x2a,0x2e))),
       (0x63bdc9c0,0x63bd91ba,((0x1a,0x1e,0x1c,0x20),(0x26,0x2e,0x2a,0x30))),
       (0x63bdf01c,0x63bd8cfe,((0x22,0x26,0x24,0x28),)))


def verify(path,index,refs):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    def pic(load,add,reg):
        op,operands=insn(load)
        assert op=="ldr" and operands.startswith(f"{reg}, [pc, #")
        assert insn(add)==("add",f"{reg}, pc")
        offset=int(operands.split("#")[1][:-1],0)
        return (unpack_from("<I",image,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff
    hub=0x64407c40
    assert pic(0x63be0c7c,0x63be0c7e,"r0")==hub
    assert insn(0x6393ff46)==("bl",f"#{HANDOFF:#x}")
    details={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for i,(cmd,writer,checker,saved,fmt,label,tag,name,kind) in enumerate(ROWS):
            flag=int(kind=="record")
            assert db.execute("SELECT handler,checker,flag FROM command WHERE command_id=?",(cmd,)).fetchone()==(
                writer|1,checker|1,flag)
            raw=pack("<IIII",cmd,writer|1,flag,checker|1)
            assert image.count(raw)==1
            text=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d"
            assert db.execute("SELECT text FROM string WHERE va=?",(fmt,)).fetchone()==(text,)
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            assert image.count(f"[{tag}]".encode())==1
            store,tail,preparations=SITES[i]
            assert insn(store)==("strb.w",f"r1, [r2, #{saved-hub:#x}]")
            assert insn(checker+6)==("bl","#0x63be0c7c")
            assert insn(checker+10)==("cmp",f"r{5 if kind=='record' else 4}, #1")
            assert insn(checker+16)==("ldrb.w",f"r2, [r0, #{saved-hub:#x}]")
            assert insn(tail-4)==("pop.w","{r4, r5, r6, lr}")
            assert insn(tail)==("b.w",f"#{LOGGER:#x}")
            for fl,fa,ll,la in preparations:
                assert pic(checker+fl,checker+fa,"r0")==fmt
                assert pic(checker+ll,checker+la,"r1")==label
            indexed=[(checker,checker+preparations[-1][1])] if kind=="nonzero" else []
            assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()==indexed
            details[tag]={"format":hex(fmt),"original_preparations":len(preparations),"generic_xrefs":len(indexed)}
        assert insn(0x63bd8cee)==("cmp","r2, r1")
        assert insn(0x63bd8cde)==("ldrb","r3, [r4, #8]")
    for ref in refs:
        path="docs/avcam-map/shards/S2C_isp_imaging.json"
        rows=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        selected={r["tag"]:(r["state"],r["strings"]) for r in rows if r["tag"] in details}
        assert selected=={name:("DECOMPILED",1) for name in details}
    return {"shard":"2C","tags":details,"refs":refs}


if __name__=="__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
