# E2016 — Exposure-bracketing diagnostic records

E0771 identifies five named comparisons in the ILCE-6400 v2.00 image. E0774 covers the surrounding bracket setting. This replay follows each comparison through the first complete output record. Its input is the 16,674,456-byte stock ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Tag | Request byte | Saved field | Comparison | Format |
| --- | ---: | --- | --- | --- |
| `bracket_mode` | +8 | word at `0x64407cd8` | `0x63bd700e` | `0x63f7dc7f` |
| `bracket_ev_width` | +9 | word at `0x64407cdc` | `0x63bd7024` | `0x63f7dcb8` |
| `bracket_ev_step` | +10 | byte at `0x64407ce0` | `0x63bd703a` | `0x63f7dcf5` |
| `bracket_level` | +11 | word at `0x64407ce4` | `0x63bd7050` | `0x63f7dd31` |
| `bracket_order` | +12 | word at `0x64407ce8` | `0x63bd7066` | `0x63f7dd6b` |

The original writer at `0x63bde5bc` reads five unsigned bytes. It stores EV step first, then mode, width, level and order. The step store touches one byte and preserves all three adjacent padding bytes. The other four stores each write a zero-extended word. With the packaged configuration bit clear, the writer returns 1 and restores its stack. Every run checks the five writes, their order and the complete 20-byte saved record.

The original checker at `0x63bd6ff8` reads fields in the table order when its marker word equals 1. With marker 1 and all values equal, it reads all five fields and returns `0x64407c40`. Marker-disabled cases return the same pointer without reading a saved operand. Six alternatives include `0x101` and `0x10001` to distinguish a full-word marker from comparisons of the low byte or halfword.

On the first mismatch the stock formatter produces the following ASCII bytes and a NUL terminator.

```text
FW: LiroSeq ParamCheckErr@CheckSetBracketMode[<tag>] cur:<old> req:<new>
```

The original first consumer receives `r0=1`, `r1` pointing to the local buffer, and `r2` equal to its length excluding NUL. Every admitted record fits the 128-byte limit. The formatter writes its local stack and uses its stock working state. The checker preserves the saved record. The verifier compares all 129 buffer bytes, with the unused suffix zero-filled, at formatter return and at handoff. Earlier comparisons call the logger. Order tail-calls it. Execution stops before the consumer. Delivery, any later reports and exposure sequencing remain open.

All fields exercise every byte encoding independently on both operands. The suite also includes all 32 mismatch subsets and 256 equal records. For each word-width field, seven additional fixtures replace the saved word after verifying the original writer. With the same low byte in the request, each reports a difference. The original `%d` conversion prints the signed 32-bit value, including both signed extrema. These 28 staged cases establish the checker's behavior for wider inputs. The writer shown here produces only values 0–255. Distinct sentinel bytes after EV step verify its byte-width read and write.

## Reproduction

Save the scripts together under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Membership checks both original direct comparison operands, five format and checker-name pointer computations, and canonical single-format tag rows at the two pinned revisions. Two sites also have cross-references in the generic index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp receipt.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Both extractions yielded 3,068 cases with 2,619 first-consumer handoffs and 449 direct quiet returns. Their receipt SHA-256 is `fcbbdd689662eb33b5d9d2b960d9efcd081e7a4ce8aa2172d3dc155c1bc0c4b9`. Each of the five grades covers the single local text record belonging to that tag.

### verify.py

```python
"""Verify the five local exposure-bracketing setting diagnostics."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bde5bc,0x63bd6ff8,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x64407cd8,0x63f85ab6
GATE_SLOT, GATE=0x645a6be0,0x6433351a
ORDER=(2,0,1,3,4)
WIDTHS=(4,4,1,4,4)
NAMES=("bracket_mode","bracket_ev_width","bracket_ev_step","bracket_level","bracket_order")
FORMATS=(0x63f7dc7f,0x63f7dcb8,0x63f7dcf5,0x63f7dd31,0x63f7dd6b)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bde000,0x63bd6000,0x63bd7000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7d000,0x63f85000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)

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
        assert self.original(LABEL,20)==b"CheckSetBracketMode\0"
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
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

    def run(self, saved, requested, marker, staged=None):
        vm = self.vm
        vm.mem_write(STACK, b"\xa5" * 8192)
        for address, length in ((INIT, 8), (LOCALE, 54)):
            vm.mem_write(address, self.original(address, length))
        # Unequal sentinels in the padding distinguish the EV step byte from a word.
        expected_record = bytearray(b"\x6b" * 20)
        expected_record[9:12] = b"\x87\x93\xab"
        vm.mem_write(SAVED, bytes(expected_record))
        self.stores, self.reads, self.calls = [], [], []
        self.text = self.length = self.buffer = None
        vm.mem_write(INPUT+8, bytes(saved))
        vm.reg_write(R[0], INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        vm.emu_start(SET | 1, RETURN, count=64)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and vm.reg_read(R[0]) == 1 and not self.calls
        stores = [(SAVED + 4*j, WIDTHS[j], saved[j]) for j in ORDER]
        assert self.stores == stores
        for j, width in enumerate(WIDTHS):
            expected_record[4*j:4*j+width] = saved[j].to_bytes(width, "little")
        assert vm.mem_read(SAVED, 20) == expected_record
        effective = list(saved)
        if staged is not None:
            j, word = staged
            assert WIDTHS[j] == 4
            effective[j] = word
            raw = word.to_bytes(4, "little")
            expected_record[4*j:4*j+4] = raw
            vm.mem_write(SAVED+4*j, raw)
        vm.mem_write(INPUT+8, bytes(requested))
        vm.reg_write(R[0], INPUT)
        vm.reg_write(R[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        vm.emu_start(CHECK | 1, RETURN, count=48000)
        assert self.stores == stores and vm.mem_read(SAVED,20) == expected_record
        for address in (SAVED-8, SAVED+20):
            assert vm.mem_read(address,8) == self.original(address,8)
        for address in (STACK, SP):
            assert vm.mem_read(address,32) == b"\xa5"*32
        differing = next((j for j in range(5) if effective[j] != requested[j]), None)
        reads = [(SAVED+4*j, width) for j,width in enumerate(WIDTHS)]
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
        text = f"FW: LiroSeq ParamCheckErr@CheckSetBracketMode[{NAMES[j]}] cur:{old} req:{requested[j]}"
        assert self.length == len(text) and self.text == text.encode("ascii").ljust(129,b"\0")
        return text


def verify(image):
    renderer = Renderer(image)
    results = []
    for j in range(5):
        for value in range(256):
            old = [85]*5
            old[j] = value
            for replacement in (255-value, (value+1) % 256):
                new = old.copy()
                new[j] = replacement
                results.append(renderer.run(old, new, 1))
    for mask in range(32):
        old = [0,1,127,128,255]
        new = [v ^ 255 if mask & (1<<j) else v for j,v in enumerate(old)]
        for marker in (1,0,2,255,0x101,0x10001,0xffffffff):
            results.append(renderer.run(old,new,marker))
    for value in range(256):
        equal = [(value+11*j) % 256 for j in range(5)]
        results.append(renderer.run(equal,equal,1))
    wide = (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff)
    for j in (0,1,3,4):
        for word in wide:
            equal = [0]*5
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
"""Check exact S9R exposure-bracketing tag ownership and original formatting call sites."""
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
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x401c").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bd7002)==("cmp","r6, #1")
        assert instruction(0x63bd7006)==("bne","#0x63bd707a")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=0x63bd700e+22*i
            base_register="r0" if i==0 else "r5"
            saved_offset=0x98+4*i
            assert instruction(compare-6)==("ldrb.w" if i==2 else "ldr.w",f"r2, [{base_register}, #{saved_offset:#x}]")
            assert instruction(compare-2)==("ldrb",f"r3, [r4, #{i+8:#x}]" if i+8>9 else f"r3, [r4, #{i+8}]")
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            indexed=db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()
            assert indexed==([(CHECK,compare+8)] if i%2 else [])
            site=compare+(16 if i==4 else 12)
            assert instruction(site)==("b.w" if i==4 else "bl",f"#{LOGGER:#x}")
        assert instruction(0x6393ff46)==("bl","#0x6393f794")

    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        rows={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((rows[name]["state"],rows[name]["strings"])==("DECOMPILED",1) for name in NAMES)
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,"single_format_tags":len(FORMATS),
            "setter":hex(SET),"comparator":hex(CHECK),"prior_revisions":refs}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or ["14eada64","863803cf"]),indent=2))
```
