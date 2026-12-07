# E2024 — Still-format diagnostic records

This packet uses the packaged 16,674,456-byte ILCE-6400 v2.00 ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 gives the original comparison sites and E0781 the local writer boundary. This replay follows each comparison through its original local formatter.

| Tag, in checker order | Saved word | Request byte | Original writer store | Comparison | Format VA |
| --- | --- | --- | --- | --- | --- |
| stl_aspect | 0x64407cb0 | +0x09 | 0x63be0a8e | 0x63bd76b0 | 0x63f7e649 |
| stl_jpg_quality | 0x64407cb4 | +0x0a | 0x63be0a90 | 0x63bd76c4 | 0x63f7e680 |
| stl_size_type | 0x64407ca4 | +0x08 | 0x63be0a94 | 0x63bd76d8 | 0x63f7e6bc |
| stl_raw_format | 0x64407cbc | +0x0b | 0x63be0aba | 0x63bd76ec | 0x63f7e6f6 |

The quiet stock path through the original writer `0x63be0a7c` saves each request byte zero-extended to a word, in the order above. The packaged configuration pointer at `0x645a6be0` addresses `0x643334e8`. Bit 0 of its byte +0x32 is clear. Under that gate both writer log sites are skipped. The writer replay stops at the entry to the helper `0x63bdf5e8`, after the original call at `0x63be0ace` and before the callee executes. The helper separately consumes the already stored size type and aspect as inputs to geometry calls. These calls and the rest of the writer remain outside replay. Size type itself is the direct zero-extended +8 byte in the measured writer window. It has just one comparison and one tag in this checker.

The checker replay starts at its normal entry with the saved words from that writer prefix and its private stack pointer reset to the entry value. A separate geometry result requires a runtime provider (E1802). No dimension or full writer return is inferred.

The checker at `0x63bd769c` compares only at exact full-word marker 1. It compares the four saved words in table order with zero-extended request bytes. The first three mismatch sites call the logger, while RAW format restores the checker frame and tail branches to it. The original formatter produces `FW: LiroSeq ParamCheckErr@CheckSetStillFormat[<tag>] cur:<saved> req:<request>`, with signed decimal conversion of the saved word, trailing NUL, and no newline. Its result is the ASCII length excluding NUL. The original first consumer at `0x6393f794` receives r0=1, r1=buffer and r2=min(length,128). The verifier stops before that consumer executes. Equal and marker-disabled paths return natively with restored SP, r0=`0x64407c40`, and no report. The checker leaves the saved record and its neighbors unchanged.

Complementary and adjacent unequal pairs exercise every byte encoding on both sides of each comparison. The corpus also tests all 16 mismatch masks, six alternate marker words per mask, and an equal-byte sweep. Twenty-eight supplemental checker fixtures stage a wide saved word after verifying native writer stores, with the request matching its low byte. They verify the full saved-word comparison and signed formatting at extreme values. The local writer's admitted input remains a byte. The evidence covers first-reachable text, with later reports, capture behavior and delivery outside scope.

## Reproduction

Place both scripts together under `PACKET`. Use Unicorn 2.1.4 and Capstone 5.0.7 with the corrected 58,144-function SQLite index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" fe028e27
```

The two receipts have SHA-256 `8700e76743e527f7acb2b375549528e923e8463ac149176d0e61b2e08a269f52`. Each contains 2,444 cases, with 2,091 native first-consumer stops and 353 quiet checker returns. All four tags are canonical single-format S9R rows graded DECOMPILED at `fe028e27`. This packet supports SPEC_READY for the four local diagnostic outputs.

### verify.py

```python
"""Verify the four local still-format setting diagnostics."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63be0a7c,0x63bd769c,0x6393ff0c,0x6393ff30
HANDOFF, SET_STOP=0x6393f794,0x63bdf5e8
SAVED, LABEL=0x64407ca4,0x63f86270
GATE_SLOT, GATE=0x645a6be0,0x6433351a
FIELDS=(0x64407cb0,0x64407cb4,0x64407ca4,0x64407cbc)
OFFSETS=(9,10,8,11)
WIDTHS=(4,)*4
NAMES=("stl_aspect","stl_jpg_quality","stl_size_type","stl_raw_format")
FORMATS=(0x63f7e649,0x63f7e680,0x63f7e6bc,0x63f7e6f6)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdf000,0x63bd6000,0x63bd7000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7e000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+27)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,20)==b"CheckSetStillFormat\0"
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if SAVED<=a<a+n<=SAVED+28:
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

    def run(self, saved, requested, marker, staged=None):
        vm = self.vm
        vm.mem_write(STACK, b"\xa5" * 8192)
        for address, length in ((INIT, 8), (LOCALE, 54)):
            vm.mem_write(address, self.original(address, length))
        expected_record = bytearray(b"\x6b" * 28)
        vm.mem_write(SAVED, bytes(expected_record))
        self.stores, self.reads, self.calls = [], [], []
        self.text = self.length = self.buffer = None
        inputs=bytearray(12)
        for offset,value in zip(OFFSETS,saved):
            inputs[offset]=value
        vm.mem_write(INPUT,bytes(inputs))
        vm.reg_write(R[0], INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        vm.emu_start(SET | 1, SET_STOP, count=64)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == SET_STOP
        assert vm.reg_read(arm.UC_ARM_REG_LR) == 0x63be0ad3
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP-40 and not self.calls
        stores = [(address,4,value) for address,value in zip(FIELDS,saved)]
        assert self.stores == stores
        for j,address in enumerate(FIELDS):
            relative=address-SAVED
            expected_record[relative:relative+4] = saved[j].to_bytes(4, "little")
        assert vm.mem_read(SAVED,28) == expected_record
        effective = list(saved)
        if staged is not None:
            j, word = staged
            effective[j] = word
            raw = word.to_bytes(4, "little")
            relative=FIELDS[j]-SAVED
            expected_record[relative:relative+4] = raw
            vm.mem_write(FIELDS[j],raw)
        for offset,value in zip(OFFSETS,requested):
            inputs[offset]=value
        vm.mem_write(INPUT,bytes(inputs))
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(R[0], INPUT)
        vm.reg_write(R[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        vm.emu_start(CHECK | 1, RETURN, count=48000)
        assert self.stores == stores and vm.mem_read(SAVED,28) == expected_record
        for address in (SAVED-8, SAVED+28):
            assert vm.mem_read(address,8) == self.original(address,8)
        for address in (STACK, SP):
            assert vm.mem_read(address,32) == b"\xa5"*32
        differing = next((j for j in range(4) if effective[j] != requested[j]), None)
        reads = [(address,4) for address in FIELDS]
        if marker != 1 or differing is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == RETURN
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and vm.reg_read(R[0]) == 0x64407c40
            assert not self.calls and self.text is None
            assert self.reads == (reads if marker == 1 else [])
            return ""
        j = differing
        assert self.reads == reads[:j+1]
        assert self.calls == [(FORMATS[j], LABEL, effective[j], requested[j])]
        assert vm.reg_read(arm.UC_ARM_REG_PC) == HANDOFF
        old = effective[j] - (1 << 32) if effective[j] >= (1 << 31) else effective[j]
        text = f"FW: LiroSeq ParamCheckErr@CheckSetStillFormat[{NAMES[j]}] cur:{old} req:{requested[j]}"
        assert self.length == len(text) and self.text == text.encode("ascii").ljust(129,b"\0")
        return text


def verify(image):
    renderer = Renderer(image)
    results = []
    for j in range(4):
        for value in range(256):
            old = [85]*4
            old[j] = value
            for replacement in (255-value, (value+1) % 256):
                new = old.copy()
                new[j] = replacement
                results.append(renderer.run(old, new, 1))
    for mask in range(16):
        old = [0,127,128,255]
        new = [v ^ 255 if mask & (1<<j) else v for j,v in enumerate(old)]
        for marker in (1,0,2,255,0x101,0x10001,0xffffffff):
            results.append(renderer.run(old,new,marker))
    for value in range(256):
        equal = [(value+11*j) % 256 for j in range(4)]
        results.append(renderer.run(equal,equal,1))
    wide = (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff)
    for j in range(4):
        for word in wide:
            equal = [0]*4
            equal[j] = word & 255
            results.append(renderer.run(equal,equal,1,(j,word)))
    sizes = {name: [len(s) for s in results if f"[{name}]" in s] for name in NAMES}
    return {"image_sha256":SHA,"cases":len(results),"formatted":sum(map(bool,results)),
            "quiet_returns":results.count(""),"staged_wide_cases":4*len(wide),
            "formats":{name:[len(values),min(values),max(values)] for name,values in sizes.items()},
            "result_sha256":sha256(json.dumps(results).encode()).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check exact S9R still-format tag ownership and original formatting call sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FORMATS, LABEL, LOGGER, NAMES, SET, SHA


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
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x4036").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bd76a6)==("cmp","r6, #1")
        assert instruction(0x63bd76aa)==("bne","#0x63bd7700")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=0x63bd76b0+20*i
            base_register="r0" if i==0 else "r5"
            saved_offset=(0x70,0x74,0x64,0x7c)[i]
            assert instruction(compare-4)==("ldr",f"r2, [{base_register}, #{saved_offset:#x}]")
            assert instruction(compare-2)==("ldrb",f"r3, [r4, #{('9','0xa','8','0xb')[i]}]")
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            indexed=db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()
            assert indexed in ([],[(CHECK,compare+8)])
            site=compare+(16 if i==3 else 12)
            assert instruction(site)==("b.w" if i==3 else "bl",f"#{LOGGER:#x}")
        for address,operand in ((0x63be0a8e,"r1, [r0, #0x70]"),(0x63be0a90,"r2, [r0, #0x74]"),
                                (0x63be0a94,"r3, [r0, #0x64]"),(0x63be0aba,"r2, [r3, #0x7c]")):
            assert instruction(address)==("str",operand)
        assert instruction(0x63be0ace)==("bl","#0x63bdf5e8")
        assert instruction(0x6393ff46)==("bl","#0x6393f794")

    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        rows={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((rows[name]["state"],rows[name]["strings"])==("DECOMPILED",1) for name in NAMES)
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,"single_format_tags":len(FORMATS),
            "setter":hex(SET),"comparator":hex(CHECK),"prior_revisions":refs}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or ["14eada64","fe028e27"]),indent=2))
```
