# E2049 — White-balance shift diagnostic shared by two fields

E0771 identifies two original comparisons with the same canonical S9R tag `wb_shift_LB`. This replay verifies both stock report branches from original saved-value stores through their first formatted handoff. The source is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Comparison | Saved signed byte | Request signed byte | Original writer store | Logger transfer |
| --- | --- | --- | --- | --- |
| `0x63bd69dc` | `0x6440826e` | +8 | `0x63bdef12` | Linked call at `0x63bd69e8` |
| `0x63bd69f4` | `0x6440826f` | +9 | `0x63bdef1c` | Restored-frame tail branch at `0x63bd6a04` |

The original writer `0x63bdef08` copies both request bytes in order and returns 1 on the packaged configuration's bit-0-clear path. Its alternate writer text at `0x63f8497a` has no `wb_shift_LB` tag and is outside the replay. The checker `0x63bd69c4` requires exact marker word 1. Its first mismatch is the first reachable report, with the second field reached when the first matches. Both reports use the same sole format VA `0x63f7d572` and the same source label at `0x63f85bee`. The verifier distinguishes the two sites by the ordered saved reads and the LR observed at the original logger.

Both routes produce `FW: LiroSeq ParamCheckErr@CheckSetWBShift[wb_shift_LB] cur:<signed saved byte> req:<signed requested byte>` as native NUL-terminated ASCII. The checker sign-extends both sources. The verifier checks the exact formatter buffer and text length, then stops before the first consumer at `0x6393f794` executes. At that entry r0 is 1, r1 is the buffer and r2 is the text length capped at 128. Equal values and alternate markers return quietly to the original caller boundary with restored SP and r0=`0x64407c40`. The checker leaves the setting page unchanged. This evidence does not assign the second field a different tag or establish physical white-balance behavior or delivery.

Each comparison independently exercises all 256 encodings on both operands via complementary and adjacent unequal pairs, with all four mismatch masks, six alternate marker words and a matched-byte sweep. Both independent packaged extractions reproduced 1,308 cases: 514 linked first handoffs, 513 tail-branch first handoffs and 281 quiet returns. The sole tag retains DECOMPILED. Both first-reachable reports have an exact local contract. With both fields different, the replay ends before the first consumer executes. Whether the checker subsequently reports the second field remains open. The adjacent white-balance families are outside this proposal.

## Reproduction

Place both scripts together in `PACKET` and use Unicorn 2.1.4, Capstone 5.0.7 and the corrected SQLite index. Run membership from the repository root. Its default Git baseline is `08782a75`. Optional trailing refs add baseline checks.

```sh
python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out "$INDEX_DIR"
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$INDEX_DIR/avcam_map.sqlite"
```

The identical receipts SHA-256 is `e2a140e55391ae2cdcdb50ff5ec8394fd57d985945596efb4018d35e76bd3e2e`. Membership checks both exact original PIC references and the single canonical index row. The index heuristically identifies the first site only.

### verify.py

```python
"""Verify the both stock white-balance shift report sites setting diagnostics."""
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
WRITER,CHECKER,SAVED=0x63bdef08,0x63bd69c4,0x6440826e
LABEL,FORMAT=0x63f85bee,0x63f7d572
NAME,TAG="CheckSetWBShift","wb_shift_LB"
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bde000,0x63bd6000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7d000,0x63f85000,0x643aa000,0x6455e000,0x64407000,0x64408000,0x645a6000,0x64333000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+1)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        assert self.original(LABEL,len(NAME)+1)==NAME.encode()+b"\0"
        fmt=f"FW: LiroSeq ParamCheckErr@%s[{TAG}] cur:%d req:%d".encode()+b"\0"
        assert self.original(FORMAT,len(fmt))==fmt and image.count(f"[{TAG}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if self.writing and 0x64407000<=a<a+n<=0x64409000:
            self.stores.append((a,n,value&((1<<(8*n))-1)))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

    def saved_read(self,vm,kind,a,n,value,_):
        if a in (SAVED,SAVED+1):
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

    def run(self,old,new,marker):
        vm=self.vm
        page=SAVED&~4095
        before=bytearray(self.original(page,4096))
        before[SAVED-page:SAVED-page+2]=b"\xa7\x6d"
        vm.mem_write(page,bytes(before))
        self.prepare(old,marker)
        self.writing=True
        vm.emu_start(WRITER|1,RETURN,count=96)
        self.writing=False
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and not self.calls
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(R[0])==1
        assert self.stores==[(SAVED+i,1,v) for i,v in enumerate(old)]
        before[SAVED-page:SAVED-page+2]=bytes(old)
        assert vm.mem_read(page,4096)==before
        self.prepare(new,marker)
        self.logger_lr=None
        for a,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(a,self.original(a,n))
        vm.emu_start(CHECKER|1,RETURN,count=48000)
        assert vm.mem_read(page,4096)==before and not self.stores
        i=next((i for i in range(2) if old[i]!=new[i]),None)
        reads=[(SAVED,1),(SAVED+1,1)]
        if marker!=1 or i is None:
            assert self.reads==(reads if marker==1 else [])
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls and self.text is None
            return [None,""]
        a,b=(v if v<128 else v-256 for v in (old[i],new[i]))
        assert self.reads==reads[:i+1]
        assert self.calls==[(FORMAT,LABEL,a&0xffffffff,b&0xffffffff)]
        assert self.logger_lr==(0x63bd69ed if i==0 else RETURN|1)
        expected=f"FW: LiroSeq ParamCheckErr@{NAME}[{TAG}] cur:{a} req:{b}".encode()
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF
        assert self.length==len(expected) and self.text==expected.ljust(129,b"\0")
        return [i,expected.decode()]


def verify(image):
    renderer=Renderer(image)
    results=[]
    for lane in range(2):
        for x in range(256):
            old=[0x42]*2
            old[lane]=x
            for y in (x^255,(x+1)&255):
                new=old.copy()
                new[lane]=y
                results.append(renderer.run(old,new,1))
    for mask in range(4):
        old=[0x80,0x7f]
        new=[v^255 if mask&(1<<i) else v for i,v in enumerate(old)]
        for marker in (1,0,2,255,0x101,0x10001,0xffffffff):
            results.append(renderer.run(old,new,marker))
    for x in range(256):
        equal=[x,(x+17)&255]
        results.append(renderer.run(equal,equal,1))
    return {"image_sha256":SHA,"cases":len(results),
            "linked":sum(i==0 for i,_ in results),"tail":sum(i==1 for i,_ in results),
            "quiet_returns":sum(i is None for i,_ in results),
            "result_sha256":sha256(json.dumps(results).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check both original WB-shift report references and their canonical tag."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECKER, FORMAT, HANDOFF, LABEL, LOGGER, NAME, SAVED, SHA, TAG, WRITER

BASELINE="08782a75"


def verify(path,index,refs):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        decoded=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return decoded.mnemonic,decoded.op_str
    def pic(load,add,reg):
        op,args=insn(load)
        assert op=="ldr" and args.startswith(f"{reg}, [pc, #")
        assert insn(add)==("add",f"{reg}, pc")
        off=int(args.split("#")[1][:-1],0)
        ptr=unpack_from("<I",image,((load+4)&~3)+off-BASE)[0]
        return (ptr+add+4)&0xffffffff

    hub=0x64407c40
    assert pic(0x63be0c7c,0x63be0c7e,"r0")==hub
    assert insn(0x63be0c80)==("bx","lr")
    assert pic(0x63bdef0a,0x63bdef0e,"r4")==hub
    assert insn(0x63bdef0c)==("ldrb","r1, [r0, #8]")
    assert insn(0x63bdef18)==("ldrb","r2, [r0, #9]")
    assert insn(0x63bdef12)==("strb.w","r1, [r4, #0x62e]")
    assert insn(0x63bdef1c)==("strb.w","r2, [r4, #0x62f]")
    assert insn(0x63bdef26)==("tst.w","r3, #1")
    assert insn(0x63bdef2a)==("beq","#0x63bdef38")
    assert insn(0x63bdef3a)==("pop","{r4, pc}")
    assert insn(0x63bd69ca)==("bl","#0x63be0c7c")
    assert insn(0x63bd69ce)==("cmp","r6, #1")
    assert insn(0x63bd69d2)==("bne","#0x63bd6a08")
    for i,compare in enumerate((0x63bd69dc,0x63bd69f4)):
        assert insn(compare-8)==("ldrsb.w",f"r2, [{('r0','r5')[i]}, #{SAVED+i-hub:#x}]")
        assert insn(compare-4)==("ldrsb.w",f"r3, [r4, #{8+i}]")
        assert insn(compare)==("cmp","r2, r3")
        assert insn(compare+2)==("beq",f"#{(0x63bd69ec,0x63bd6a08)[i]:#x}")
        assert pic(compare+4,compare+8,"r0")==FORMAT
        assert pic(compare+6,compare+10,"r1")==LABEL
        assert insn(compare+(16 if i else 12))==("b.w" if i else "bl",f"#{LOGGER:#x}")
    assert insn(0x63bd6a00)==("pop.w","{r4, r5, r6, lr}")
    assert insn(0x63bd6a08)==("pop","{r4, r5, r6, pc}")
    assert insn(0x6393ff46)==("bl",f"#{HANDOFF:#x}")
    text=f"FW: LiroSeq ParamCheckErr@%s[{TAG}] cur:%d req:%d"
    for address,value in ((LABEL,NAME),(FORMAT,text)):
        raw=value.encode()+b"\0"
        assert image[address-BASE:address-BASE+len(raw)]==raw
    assert image.count(f"[{TAG}]".encode())==1

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x400d").fetchone()==(WRITER|1,CHECKER|1)
        assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(TAG,)).fetchall()==[(FORMAT,)]
        assert db.execute("SELECT text FROM string WHERE va=?",(FORMAT,)).fetchone()==(text,)
        assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(FORMAT,)).fetchall()==[
            (CHECKER,0x63bd69e4)]
    for ref in refs:
        path="docs/avcam-map/shards/S9R_residue.json"
        rows=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        assert [(r["strings"],r["state"]) for r in rows if r["tag"]==TAG]==[(1,"DECOMPILED")]
    return {"image_sha256":SHA,"tag":TAG,"shard":"9R","format":hex(FORMAT),"original_sites":2,
            "indexed_xrefs":1,"refs":refs}


if __name__=="__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or [BASELINE]),indent=2))
```
