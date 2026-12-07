# E2043 — Tc setting words and the mode report

The stock ILCE-6400 v2.00 ORIL has 16,674,456 bytes, loaded at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 identified the still, capture-mode, movie and type comparison records. E1822 identified the distinct compared and reported words for `CheckSetTcMode` up to logger entry. This study runs both original producers of those mode-report operands, in both orders, and follows all five named formats through the stock formatter.

| Record | Writer | Checker | Saved word | Report format |
| --- | --- | --- | --- | --- |
| `is_on_still` | `0x63bdee74` | `0x63bd6ad4` | `0x64408374` | `0x63f7d68c` |
| `is_cap_mode` | `0x63bdee38` | `0x63bd6b08` | `0x64408378` | `0x63f7d6c4` |
| `is_on_movie` | `0x63bdedfc` | `0x63bd6b3c` | `0x6440837c` | `0x63f7d6fc` |
| `is_mode` | `0x63bdedc0` | `0x63bd6b70` | `0x64408380` | `0x63f7d734` |
| `is_type` | `0x63bded84` | `0x63bd6ba8` | `0x64408384` | `0x63f7d768` |

Each original writer widens request byte +8 into its own word and returns 1 under the packaged configuration. Pointer slot `0x645a6be0` resolves to `0x643334e8` and bit 0 of byte +0x32 is clear. The replay checks every saved-word store in order and reads back the page after each writer. The full-word marker must equal 1 for the checker to read a setting. A different marker or an equal comparison returns the context pointer `0x64407c40` with the stack restored.

For four checkers the word that triggered the mismatch also supplies the printed current value. The mode checker first reads the **mode** word `0x64408380`. Only when it differs from the requested byte does it read the **movie** word `0x6440837c` and pass that second word to the logger. As a result, the firmware can issue a diagnostic in which the two printed decimal numbers are identical. With the movie writer given 17, the mode writer given 69 and the checker asked for 17, the native buffer contains:

```text
FW: LiroSeq ParamCheckErr@CheckSetTcMode[is_mode] cur:17 req:17
```

The 256 requested byte values are each exercised in both writer orders. When the mode differs and the movie word equals the request, both orders produce the equal-looking diagnostic. When the mode equals the request, both orders return quietly regardless of the tested movie value. These paths account for 512 identical-number reports after genuine original writes. Separate wide-word fixtures distinguish the compared high bits from the reported high bits and check signed decimal at the 32-bit endpoints. The five ordinary writers themselves produce values in 0–255.

The original checker tail-branches to the logger. The verifier checks the diagnostic title pointer, full format and operand registers, all 129 buffer bytes including the NUL terminator and padding, formatter length, and the first consumer's selector, address and bounded length. It stops at `0x6393f794` before that consumer executes. Application of these settings to recording, delivery of diagnostics and runtime producers of wide saved values remain open.

Two independent stock extractions yielded 7,143 native writer returns and 5,579 checker cases each, including 3,139 first-consumer stops and 2,440 quiet returns. The test includes all 25 writer/reader pairings and six alternate marker words. Membership confirms five unique one-format S9R tags and the original code that constructs all five format pointers. Four are also present in the generic string-reference index. The five local report records qualify for SPEC_READY.

## Reproduction

Place the two scripts under PACKET. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected SQLite index. The default prior grade reference is merged commit `14eada64`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp receipt.json repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Both receipts have SHA-256 `2b249a34219490423e7869d7174ffdfa197e32ed679cb21e766efb0f93bfc793`.

### verify.py

```python
"""Replay five original Tc setting writers and the distinct mode report operand."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER, FORMATTED=0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED=0x64408374
GATE_SLOT, GATE=0x645a6be0,0x6433351a
ROWS=(
    (0x4010,0x63bdee74,0x63bd6ad4,"is_on_still","CheckSetTcOnStill",0x63f86098,0x63f7d68c),
    (0x4011,0x63bdee38,0x63bd6b08,"is_cap_mode","CheckSetTcCapMode",0x63f86086,0x63f7d6c4),
    (0x4012,0x63bdedfc,0x63bd6b3c,"is_on_movie","CheckSetTcOnMovie",0x63f85d38,0x63f7d6fc),
    (0x4013,0x63bdedc0,0x63bd6b70,"is_mode","CheckSetTcMode",0x63f865bb,0x63f7d734),
    (0x4014,0x63bded84,0x63bd6ba8,"is_type","CheckSetTcType",0x63f85b16,0x63f7d768),
)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bde000,0x63bd6000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7d000,0x63f85000,0x63f86000,0x643aa000,0x6455e000,0x64408000,0x645a6000,0x64333000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+19)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for _,_,_,name,label,label_va,fmt_va in ROWS:
            assert self.original(label_va,len(label)+1)==label.encode()+b"\0"
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(fmt_va,len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if SAVED<=a<a+n<=SAVED+20:
            self.stores.append((a,n,value))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

    def saved_read(self,vm,kind,a,n,value,_):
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

    def trial(self, writers, reader, request, marker=1, staged=()):
        # Each pair is (writer index, request byte). In particular the movie and
        # mode setting writers can supply both inputs of the mode diagnostic.
        vm = self.vm
        page = bytearray(self.original(SAVED & ~4095,4096))
        slots = [17,41,65,89,113]
        def remember(lane, value):
            start = (SAVED & 4095) + 4*lane
            slots[lane] = value
            page[start:start+4] = value.to_bytes(4,"little")
        for lane,v in enumerate(slots):
            remember(lane,v)
        vm.mem_write(SAVED & ~4095, bytes(page))
        for where,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(where,self.original(where,n))
        self.calls, self.reads, self.stores = [], [], []
        self.text = self.length = self.buffer = None

        def enter(value, entry, limit):
            vm.mem_write(INPUT,b"\x97"*8+bytes([value])+b"\xfe"*7)
            vm.mem_write(STACK,b"\xa5"*8192)
            for i,reg in enumerate(R):
                vm.reg_write(reg,0x47470000+i)
            vm.reg_write(R[0],INPUT)
            vm.reg_write(R[1],marker)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
            vm.emu_start(entry|1,RETURN,count=limit)

        expected_stores = []
        for lane,value in writers:
            enter(value,ROWS[lane][1],32)
            expected_stores.append((SAVED+4*lane,4,value))
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.reads and not self.calls
            assert self.stores==expected_stores
            remember(lane,value)
            assert vm.mem_read(SAVED & ~4095,4096)==page
        for lane,word in staged:
            vm.mem_write(SAVED+4*lane,word.to_bytes(4,"little"))
            remember(lane,word)
        _,_,checker,tag,label,label_va,fmt = ROWS[reader]
        enter(request,checker,48000)
        assert self.stores==expected_stores and vm.mem_read(SAVED & ~4095,4096)==page
        assert vm.mem_read(SP,32)==b"\xa5"*32 and vm.mem_read(STACK,32)==b"\xa5"*32
        compared = slots[reader]
        expected_reads = [(SAVED+4*reader,4)] if marker==1 else []
        report = marker==1 and compared!=request
        if report and reader==3:
            expected_reads.append((SAVED+8,4))
        assert self.reads==expected_reads
        if not report:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert vm.reg_read(R[0])==0x64407c40 and not self.calls and self.text is None
            return ""
        current = slots[2] if reader==3 else compared
        decimal = current-(1<<32) if current&(1<<31) else current
        expected = f"FW: LiroSeq ParamCheckErr@{label}[{tag}] cur:{decimal} req:{request}".encode()
        assert self.calls==[(fmt,label_va,current,request)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected.ljust(129,b"\0")
        return expected.decode()


def verify(image):
    renderer = Renderer(image)
    results = []
    writer_calls = 0
    def run(writers, reader, request, marker=1, staged=()):
        nonlocal writer_calls
        writer_calls += len(writers)
        result = renderer.trial(writers,reader,request,marker,staged)
        results.append(result)
        return result
    for lane in range(5):
        for old in range(256):
            for request in (old,old^255,(old+1)&255):
                run([(lane,old)],lane,request)
        for marker in (0,2,255,0x101,0x10001,0xffffffff):
            for old,request in ((0,1),(255,254),(128,128)):
                run([(lane,old)],lane,request,marker)
    for w in range(5):
        for r in range(5):
            for req in (0x88,(17,41,65,89,113)[r]):
                run([(w,0x88)],r,req)
    identical_text = 0
    for v in range(256):
        for mv,mode in ((v,v^255),(v^255,v),(v,v)):
            for writers in ([(2,mv),(3,mode)],[(3,mode),(2,mv)]):
                text = run(writers,3,v)
                if text:
                    assert text.endswith(f"cur:{v} req:{v}")
                    identical_text += 1
    wide_values=(0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff)
    for lane in range(5):
        for wide in wide_values:
            req = wide & 255
            run([(lane,req)],lane,req,staged=[(lane,wide)])
    for wide in wide_values:
        req = wide & 255
        for mode in (req, req^255):
            for marker in (1,0x101):
                run([(2,req),(3,mode)],3,req,marker,[(2,wide)])
    return {"image_sha256":SHA,"writer_returns":writer_calls,"cases":len(results),
            "formatted":sum(bool(s) for s in results),"quiet_returns":results.count(""),
            "same_printed_values_after_two_native_writers":identical_text,
            "result_sha256":sha256(json.dumps(results).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Authenticate the five stock Tc setting diagnostics and their canonical S9R rows."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, FORMATTED, GATE, GATE_SLOT, HANDOFF, LOGGER, ROWS, SAVED, SHA

HUB, GETTER = 0x64407c40, 0x63be0c7c
DEFAULT_REFS = ("14eada64",)


def verify(image_path,index,refs):
    image=Path(image_path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def insn(va):
        op=next(decoder.disasm(image[va-BASE:va-BASE+4],va))
        return op.mnemonic,op.op_str

    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    def pic(load,add,reg):
        mnemonic,operands=insn(load)
        assert mnemonic=="ldr" and operands.startswith(f"{reg}, [pc, #")
        assert insn(add)==("add",f"{reg}, pc")
        offset=int(operands.split("#")[1][:-1],0)
        return (word(((load+4)&~3)+offset)+add+4)&0xffffffff

    assert pic(GETTER,GETTER+2,"r0")==HUB
    assert insn(GETTER+4)==("bx","lr")
    assert word(GATE_SLOT)==GATE-0x32 and image[GATE-BASE]&1==0
    assert insn(FORMATTED-4)==("bl","#0x63abea24")
    assert insn(FORMATTED)==("cmp","r0, #0")
    assert insn(0x6393ff40)==("movs","r0, #1")
    assert insn(0x6393ff44)==("mov","r1, sp")
    assert insn(0x6393ff46)==("bl",f"#{HANDOFF:#x}")

    details={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for lane,(command,writer,checker,tag,label,label_va,format_va) in enumerate(ROWS):
            assert db.execute("SELECT handler,checker FROM command WHERE command_id=?",(command,)).fetchone()==(
                writer|1,checker|1)
            text=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d"
            assert db.execute("SELECT text FROM string WHERE va=?",(format_va,)).fetchall()==[(text,)]
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(format_va,)]
            for address,value in ((label_va,label),(format_va,text)):
                raw=value.encode("ascii")+b"\0"
                assert image[address-BASE:address-BASE+len(raw)]==raw
            assert image.count(f"[{tag}]".encode())==1

            offset=SAVED+4*lane-HUB
            assert pic(writer,writer+4,"r2")==HUB
            assert insn(writer+6)==("ldrb","r1, [r0, #8]")
            assert insn(writer+0xa)==("str.w",f"r1, [r2, #{offset:#x}]")
            assert insn(checker+2)==("mov","r5, r1")
            assert insn(checker+4)==("mov","r4, r0")
            assert insn(checker+6)==("bl",f"#{GETTER:#x}")
            assert insn(checker+0xa)==("cmp","r5, #1")
            if tag=="is_mode":
                quiet=checker+0x2e
                assert offset==0x740
                assert insn(checker+0xc)==("mov","r2, r0")
                assert insn(checker+0xe)==("bne",f"#{quiet:#x}")
                assert insn(checker+0x10)==("ldrb","r3, [r4, #8]")
                assert insn(checker+0x12)==("ldr.w","r1, [r0, #0x740]")
                assert insn(checker+0x16)==("cmp","r1, r3")
                assert insn(checker+0x18)==("beq",f"#{quiet:#x}")
                assert insn(checker+0x20)==("ldr.w","r2, [r2, #0x73c]")
                format_load,format_add,label_load,label_add,tail=(0x1a,0x1e,0x1c,0x24,0x2a)
                reported=HUB+0x73c
                indexed=[]
            else:
                quiet=checker+0x28
                assert insn(checker+0xc)==("bne",f"#{quiet:#x}")
                assert insn(checker+0xe)==("ldr.w",f"r2, [r0, #{offset:#x}]")
                assert insn(checker+0x12)==("ldrb","r3, [r4, #8]")
                assert insn(checker+0x14)==("cmp","r2, r3")
                assert insn(checker+0x16)==("beq",f"#{quiet:#x}")
                format_load,format_add,label_load,label_add,tail=(0x18,0x1c,0x1a,0x1e,0x24)
                reported=HUB+offset
                indexed=[(checker,checker+format_add)]
            assert pic(checker+format_load,checker+format_add,"r0")==format_va
            assert pic(checker+label_load,checker+label_add,"r1")==label_va
            assert insn(checker+tail-4)==("pop.w","{r4, r5, r6, lr}")
            assert insn(checker+tail)==("b.w",f"#{LOGGER:#x}")
            assert insn(quiet)==("pop","{r4, r5, r6, pc}")
            assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(format_va,)).fetchall()==indexed
            details[tag]={"command":hex(command),"format":hex(format_va),"label":hex(label_va),
                          "compared":hex(HUB+offset),"reported":hex(reported),"generic_xrefs":len(indexed)}
    assert len(details)==5 and len({row["format"] for row in details.values()})==5
    for ref in refs:
        path="docs/avcam-map/shards/S9R_residue.json"
        rows=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        selected=[(row["tag"],row["state"],row["strings"]) for row in rows if row["tag"] in details]
        assert sorted(selected)==sorted((tag,"DECOMPILED",1) for tag in details)
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,"tags":details,
            "generic_xrefs":sum(row["generic_xrefs"] for row in details.values()),"refs":list(refs)}


if __name__=="__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or DEFAULT_REFS),indent=2))
```
