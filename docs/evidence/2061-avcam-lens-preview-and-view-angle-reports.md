# E2061 — Lens and viewing preference diagnostic text

The ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 and E0780 identified the checked setting fields. This packet follows their original local formatting paths through the first consumer entry.

| Canonical S9R tag | Native checker label | Writer | Checker | Saved value | Format |
| --- | --- | --- | --- | --- | --- |
| `conv_lens` | CheckSetConvertLensMode | 0x63bdec88 | 0x63bd6cb4 | u32 at 0x6440849c | 0x63f7d8af |
| `optical_preview` | CheckSetOpticalPreview | 0x63bdd1e4 | 0x63bd88b8 | u32 at 0x64407ec0 | 0x63f7fff0 |
| `optical_preview` | CheckSetNoLensRelease | 0x63bdd1a8 | 0x63bd88ec | u32 at 0x6440816c | 0x63f7fff0 |
| `is_telecon_on` | CheckSetETelecon | 0x63bdf204 | 0x63bd9040 | u8 at 0x64407d78 | 0x63f809e6 |
| `view_angle_type` | CheckSetViewAngleType | 0x63bdf684 | 0x63bd9d9c | u32 at 0x64408388 | 0x63f81ab9 |

The word writers zero-extend request byte +8 into the listed word. The teleconverter writer stores 1 for any nonzero request byte, otherwise 0. Each original writer executes with the packaged report bit clear. Four writers return 1 natively. The view-angle writer is observed only through its exact store and pre-call boundary at `0x63bdf6aa`. The geometry helper `0x63bdf5e8` and its provider stay outside replay. E1802 independently verifies selected geometry-key routes up to their provider.

The original table row at `0x64578008` for `CheckSetViewAngleType` has marker byte 1 at +8. The rows for `CheckSetConvertLensMode`, `CheckSetOpticalPreview`, `CheckSetNoLensRelease` and `CheckSetETelecon` have marker 0 at `0x64577508`, `0x64577b18`, `0x64577b28` and `0x64577d38`, respectively. Membership checks all 16 bytes of each stock row, including the Thumb pointers, and confirms the corresponding corrected index flag. Every trial enters its checker directly. For the four marker-zero owners, marker-one cases supply an explicit checker-only value different from the packaged row. The view-angle marker-one cases use the packaged value.

All five checkers use exact marker 1 for comparison. The word checkers compare an unchanged saved word against a zero-extended request byte. On mismatch, the native formatter renders the saved word signed under `%d`. The teleconverter checker compares the raw saved byte against the predicate request equals one, then passes the raw saved and request bytes to the report. For example, writer input 2 stores 1, and a subsequent request of 2 compares 1 against 0 and prints `cur:1 req:2`. A fixture with staged saved byte 255 and request 2 prints `cur:255 req:2`. The latter byte cannot come from the verified writer.

Each mismatch restores the checker frame and tail-branches to the same original logger. The logger creates the exact NUL-terminated ASCII text `FW: LiroSeq ParamCheckErr@<checker>[<tag>] cur:<saved> req:<request>`. Both `optical_preview` reports share the same format but retain distinct labels and saved slots. The verifier stops at first consumer `0x6393f794` and checks the complete 129-byte buffer, exact returned length and consumer arguments before the consumer executes. Equality and alternate-marker paths return quietly, preserving the stored fields and restoring SP. Actual menu meanings, viewing behavior, geometry production and report delivery remain outside scope.

The paired byte fixtures cover every value on each side. Each word lane has seven checker-only staged same-low-byte wide values plus paired quiet marker controls. The teleconverter adds a sweep of every staged raw saved byte against requests 0, 1, 2 and 255. Six alternate full-word markers exercise the quiet checker gates.

## Reproduction

Place the scripts under `PACKET` and run from the repository root with Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$ORIL_IMAGE" "$INDEX_DIR/avcam_map.sqlite"
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

Both stock receipts contain 5,040 trials, with 3,860 first-consumer stops and 1,180 quiet checker returns. Twin SHA-256 is `b85e4a0d1d504f3603e10c15bf05e8c0c1cc3c53126305ba25321e3d6e72a585`. The corrected index has five checker references for four canonical formats. Both `14eada64` and `6796f96d` retain the four single-format rows at DECOMPILED. The local report contracts support SPEC_READY for those rows.

### verify.py

```python
"""Verify the stock photographic lens preference reports setting diagnostics."""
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
    (0x4018,0x63bdec88,0x63bd6cb4,0x6440849c,0x63f7d8af,0x63f85c88,
     "conv_lens","CheckSetConvertLensMode",4,None),
    (0x4084,0x63bdd1e4,0x63bd88b8,0x64407ec0,0x63f7fff0,0x63f85701,
     "optical_preview","CheckSetOpticalPreview",4,None),
    (0x4085,0x63bdd1a8,0x63bd88ec,0x6440816c,0x63f7fff0,0x63f86140,
     "optical_preview","CheckSetNoLensRelease",4,None),
    (0x40af,0x63bdf204,0x63bd9040,0x64407d78,0x63f809e6,0x63f85d75,
     "is_telecon_on","CheckSetETelecon",1,None),
    (0x40de,0x63bdf684,0x63bd9d9c,0x64408388,0x63f81ab9,0x63f864d1,
     "view_angle_type","CheckSetViewAngleType",4,0x63bdf6aa),
)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bde000,0x63bdd000,0x63bdf000,0x63bd6000,0x63bd9000,0x63bd8000,0x63be0000,
      0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,0x63abd000,
      0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7d000,0x63f7f000,0x63f80000,0x63f81000,
      0x63f85000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x64408000,0x645a6000,0x64333000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=0x64407d78,end=0x6440849f)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for _,_,_,_,fmt,label,tag,name,_,_ in ROWS:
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
        _,writer,checker,saved,fmt,label,tag,name,width,stop=row
        self.saved=saved
        vm=self.vm
        page=saved&~4095
        before=bytearray(self.original(page,4096))
        before[saved-page:saved-page+width]=b"\xa7"*width
        vm.mem_write(page,bytes(before))
        self.prepare([old],marker)
        self.writing=True
        vm.emu_start(writer|1,stop or RETURN,count=96)
        self.writing=False
        assert vm.reg_read(arm.UC_ARM_REG_PC)==(stop or RETURN) and not self.calls
        assert vm.reg_read(arm.UC_ARM_REG_SP)==(SP-8 if stop else SP)
        if stop is None:
            assert vm.reg_read(R[0])==1
        written=int(old!=0) if width==1 else old
        assert self.stores==[(saved,width,written)]
        before[saved-page:saved-page+width]=written.to_bytes(width,"little")
        assert vm.mem_read(page,4096)==before
        current=written if staged is None else staged
        if staged is not None:
            before[saved-page:saved-page+width]=staged.to_bytes(width,"little")
            vm.mem_write(saved,staged.to_bytes(width,"little"))
        self.prepare([new],marker)
        for a,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(a,self.original(a,n))
        vm.emu_start(checker|1,RETURN,count=48000)
        assert vm.mem_read(page,4096)==before and not self.stores
        assert self.reads==([(saved,width)] if marker==1 else [])
        left=current
        right=int(new==1) if width==1 else new
        if marker!=1 or left==right:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN
            assert vm.reg_read(R[0])==0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls and self.text is None
            return ""
        assert self.calls==[(fmt,label,left,new)]
        if left>=0x80000000:
            left-=1<<32
        assert self.logger_lr==RETURN|1
        expected=f"FW: LiroSeq ParamCheckErr@{name}[{tag}] cur:{left} req:{new}".encode()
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
            for request in (raw,raw^255,(raw+1)&255):
                cases.append(renderer.run(row,raw,request,1))
            if row[8]==1:
                for request in (0,1,2,255):
                    cases.append(renderer.run(row,0,request,1,staged=raw))
        if row[8]==4:
            for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
                for marker in (1,0x101):
                    cases.append(renderer.run(row,wide&255,wide&255,marker,staged=wide))
        for marker in (0,2,255,0x101,0x10001,0xffffffff):
            for old,new in ((0,1),(1,0),(2,255),(255,2)):
                cases.append(renderer.run(row,old,new,marker))
        counts[row[7]]=[len(cases),sum(map(bool,cases)),cases.count("")]
        results.extend(cases)
    return {"image_sha256":SHA,"cases":len(results),"counts":counts,"formatted":sum(map(bool,results)),
            "quiet_returns":results.count(""),"result_sha256":sha256(json.dumps(results).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check exact stock photo-setting sites and canonical S9R format rows."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, HANDOFF, LOGGER, ROWS, SHA


TABLE_ROWS={
    0x4018:(0x64577508,0),
    0x4084:(0x64577b18,0),
    0x4085:(0x64577b28,0),
    0x40af:(0x64577d38,0),
    0x40de:(0x64578008,1),
}


def verify(path,index,refs):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    def pic(load,add,reg):
        op,args=insn(load)
        assert op=="ldr" and args.startswith(f"{reg}, [pc, #")
        assert insn(add)==("add",f"{reg}, pc")
        offset=int(args.split("#")[1][:-1],0)
        literal=((load+4)&~3)+offset
        return (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff
    hub=0x64407c40
    assert pic(0x63be0c7c,0x63be0c7e,"r0")==hub
    assert insn(0x6393ff46)==("bl",f"#{HANDOFF:#x}")
    xrefs={}
    canonical={}
    policy={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for cid,writer,check,saved,fmt,label,tag,name,width,stop in ROWS:
            raw_va,marker=TABLE_ROWS[cid]
            assert db.execute("SELECT handler,checker,flag FROM command WHERE command_id=?",(cid,)).fetchone()==(
                writer|1,check|1,marker)
            row=pack("<H2xIB3xI",cid,writer|1,marker,check|1)
            assert image[raw_va-BASE:raw_va-BASE+16]==row and image.count(row)==1
            policy[hex(cid)]={"row":hex(raw_va),"marker":marker,"bytes":row.hex()}
            offset=saved-hub
            if width==4:
                assert pic(writer,writer+4,"r2")==hub
                assert insn(writer+6)==("ldrb","r1, [r0, #8]")
                assert insn(writer+10)==("str.w",f"r1, [r2, #{offset:#x}]")
                assert insn(check+0xe)==("ldr.w",f"r2, [r0, #{offset:#x}]")
                assert insn(check+0x12)==("ldrb","r3, [r4, #8]")
                assert insn(check+0x14)==("cmp","r2, r3")
                assert insn(writer+0x26)==(("bl","#0x63bdf5e8") if stop else ("movs","r0, #1"))
                if stop:
                    assert stop==writer+0x26
                quiet=0x28
            else:
                assert insn(writer+4)==("ldrb","r1, [r0, #8]")
                assert insn(writer+8)==("cbnz",f"r1, #{writer+0x10:#x}")
                assert insn(writer+0x16)==("strb.w",f"r1, [r2, #{offset:#x}]")
                assert insn(check+0xe)==("ldrb","r3, [r4, #8]")
                assert insn(check+0x10)==("ldrb.w",f"r2, [r0, #{offset:#x}]")
                assert insn(check+0x20)==("cmp","r2, r1")
                quiet=0x34
            assert insn(check+6)==("bl","#0x63be0c7c")
            assert insn(check+0xa)==("cmp","r5, #1")
            assert insn(check+0xc)==("bne",f"#{check+quiet:#x}")
            off=quiet-0x10
            assert pic(check+off,check+off+4,"r0")==fmt
            assert pic(check+off+2,check+off+6,"r1")==label
            assert insn(check+quiet-8)==("pop.w","{r4, r5, r6, lr}")
            assert insn(check+quiet-4)==("b.w",f"#{LOGGER:#x}")
            assert insn(check+quiet)==("pop","{r4, r5, r6, pc}")
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            assert image.count(f"[{tag}]".encode())==1
            xrefs.setdefault(fmt,[]).append((check,check+off+4))
            canonical[tag]=hex(fmt)
        for fmt,sites in xrefs.items():
            assert sorted(db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)))==sorted(sites)
    assert len(canonical)==len(xrefs)==4
    for ref in refs:
        rows=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))["items"]["tags"]
        seen={r["tag"]:(r["state"],r["strings"]) for r in rows if r["tag"] in canonical}
        assert seen=={tag:("DECOMPILED",1) for tag in canonical},seen
    return {"shard":"9R","canonical_formats":canonical,"checker_sites":sum(map(len,xrefs.values())),"table_rows":policy,"refs":refs}


if __name__=="__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
