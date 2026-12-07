# E2245 — Parallax calibration preference reports

E1942 established which saved and requested values the two stock parallax checkers compare. This experiment obtains the saved values from their original writers, checks the writers' native returns, and follows each mismatch through its complete formatted text. All runs use private records on two independent extractions of the ILCE-6400 v2.00 stock image.

| Tag | Writer | Checker | Saved field | Mismatch transfer |
| --- | --- | --- | --- | --- |
| `parallax_calibration_drive` | `0x63bdcf58` | `0x63bd86a4` | signed byte at `0x6440838f` | `0x63bd86ca` |
| `parallax_calibration_mode` | `0x63bdcf1c` | `0x63bd86d8` | full word at `0x64408394` | `0x63bd86fc` |

The drive writer copies request byte +8 to the saved byte, then increments the adjacent counter at `0x64408390` modulo 256. All 256 initial counter encodings occur, including the 255-to-zero transition. The mode writer zero-extends byte +8 into the saved word and leaves the counter alone. With the stock trace bit clear, both writers return one with their registers and stack frame restored. The verifier retains their stores when it independently enters the corresponding checker with a new request.

The checker compares only when its full marker word equals 1. An equal value or any of the six tested alternative markers returns quietly with the original state base in r0. A mismatch restores the checker frame and tail-branches to the original formatter. Drive interprets both operands as signed bytes. A saved byte of 128 and a request of 127 prints `cur:-128 req:127`. Mode compares its full saved word against a zero-extended byte. A separately staged saved word of 0xffffffff prints `cur:-1 req:255`, even though the low bytes match. The mode writer itself only produces words in 0 through 255.

Each extraction reproduced 796 drive writer/checker trials (514 reports and 282 quiet returns) and 810 mode trials (521 reports and 289 quiet returns). Every trial checks the ordered saved-field reads and writes, neighboring bytes, and native writer return. Report cases check the original format and owner pointers, both argument words, length, all 129 buffer bytes and the arguments at the first handoff. The consumer at `0x6393f794` does not execute. The two original primary flags are zero and the separate policy suffix is `00 00 01 00` in each row. The experiment establishes the local preference fields and their diagnostics. Physical parallax adjustment and subsequent report delivery remain open.

Both canonical S9R tags advance from DECOMPILED to SPEC_READY for this contract. The corrected index has one format string for each. It records the mode string reference but omits the drive reference. The membership check independently resolves both Thumb literal-load and PC-add pairs at their actual reporting sites and verifies their native tail branches. The change awards no function or command grades.

## Reproduction

The stock flat image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Run with assertions enabled, Unicorn 2.1.4 and Capstone 5. Save the two fences together. From the repository root, supply two independent extractions and the matching first-party SQLite index.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 8acf50fd b90eccb0
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 8acf50fd b90eccb0
```

Both complete receipts have SHA-256 `ac3a1a2bdcb07029f75166cb11eeda721599f8e127ca4360317d75e11bfe76b8`.

### verify.py

```python
"""Replay two stock parallax preference writers and their first numeric diagnostics."""
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SHARED, GETTER = 0x64407c40, 0x63be0c7c
COUNTER, TRACE = SHARED + 0x750, 0x6433351a
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
LOGGER, FORMATTED, HANDOFF = 0x6393ff0c, 0x6393ff30, 0x6393f794
STACK, SP, INPUT, END = 0x16000000, 0x16001e00, 0x16002000, 0x16003000
REG = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
FORMAT_PAGES = (0x6393f000, 0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000,
                0x63abc000, 0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000,
                0x63ac4000, 0x635d9000)


@dataclass(frozen=True)
class Field:
    tag: str
    label: str
    writer: int
    checker: int
    format_ptr: int
    label_ptr: int
    offset: int
    width: int


DRIVE = Field("parallax_calibration_drive", "CheckSetParallaxCalibrationDrive",
              0x63bdcf58, 0x63bd86a4, 0x63f7fd3f, 0x63f85fcc, 0x74f, 1)
MODE = Field("parallax_calibration_mode", "CheckSetParallaxCalibrationMode",
             0x63bdcf1c, 0x63bd86d8, 0x63f7fd86, 0x63f8619d, 0x754, 4)


def signed(value, bits):
    return value - (1 << bits) if value >= 1 << (bits-1) else value


class Replay:
    def __init__(self, image):
        assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
        self.image = image
        vm = self.vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        self.bounds = ((DRIVE.writer, 0x63bdcf90), (MODE.writer, 0x63bdcf46),
                       (DRIVE.checker, 0x63bd86d0), (MODE.checker, 0x63bd8702), (GETTER, GETTER+6))
        code_pages = {a & ~4095 for a, _ in self.bounds} | set(FORMAT_PAGES)
        data_pages = {0x63e39000, 0x63e3a000, 0x63f7f000, 0x63f85000, 0x63f86000, 0x645a6000,
                      TRACE & ~4095, LOCALE & ~4095, INIT & ~4095, COUNTER & ~4095}
        for page in code_pages | data_pages:
            writable = page in {LOCALE & ~4095, INIT & ~4095, COUNTER & ~4095}
            vm.mem_map(page, 4096, uc.UC_PROT_READ | (uc.UC_PROT_EXEC if page in code_pages else 0)
                       | (uc.UC_PROT_WRITE if writable else 0))
            vm.mem_write(page, self.original(page,4096))
        vm.mem_map(STACK,8192,uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        vm.mem_map(INPUT,4096,uc.UC_PROT_READ)
        for field in (DRIVE, MODE):
            fmt = f"FW: LiroSeq ParamCheckErr@%s[{field.tag}] cur:%d req:%d"
            for pointer, string in ((field.format_ptr, fmt), (field.label_ptr, field.label)):
                assert self.original(pointer,len(string)+1) == string.encode() + b"\0"
        assert self.original(TRACE,1)[0] & 1 == 0
        vm.hook_add(uc.UC_HOOK_MEM_WRITE,self.write)
        for lo, hi in ((COUNTER-8,COUNTER+15),(TRACE,TRACE),(INPUT,INPUT+31)):
            vm.hook_add(uc.UC_HOOK_MEM_READ,self.read,begin=lo,end=hi)
        # Check every local store and comparison instruction against the selected code spans.
        for page in code_pages - set(FORMAT_PAGES):
            vm.hook_add(uc.UC_HOOK_CODE,self.local,begin=page,end=page+4095)
        for pc in (LOGGER, FORMATTED, HANDOFF):
            vm.hook_add(uc.UC_HOOK_CODE,self.report,begin=pc,end=pc)

    def original(self,addr,size):
        return self.image[addr-BASE:addr-BASE+size]

    def local(self,vm,pc,size,_):
        assert any(lo <= pc < pc+size <= hi for lo,hi in self.bounds), hex(pc)

    def read(self,vm,kind,addr,size,value,_):
        self.reads.append((addr,size))

    def write(self,vm,kind,addr,size,value,_):
        if COUNTER-8 <= addr < addr+size <= COUNTER+16:
            self.stores.append((addr,size,value & ((1 << (size*8))-1)))
        else:
            assert any(a <= addr < addr+size <= b for a,b in
                       ((STACK,SP),(LOCALE,LOCALE+54),(INIT,INIT+8))), hex(addr)

    def report(self,vm,pc,size,_):
        if pc == LOGGER:
            assert not self.writer and not self.calls
            assert vm.reg_read(arm.UC_ARM_REG_LR) == END | 1 and vm.reg_read(arm.UC_ARM_REG_SP) == SP
            self.calls.append(tuple(vm.reg_read(reg) for reg in REG[:4]))
        elif pc == FORMATTED:
            self.length = vm.reg_read(REG[0])
            self.buf = vm.reg_read(arm.UC_ARM_REG_SP)
            self.text = bytes(vm.mem_read(self.buf,129))
        else:
            assert pc == HANDOFF and vm.reg_read(arm.UC_ARM_REG_SP) == self.buf
            assert tuple(vm.reg_read(reg) for reg in REG[:3]) == (1,self.buf,min(128,self.length))
            assert vm.mem_read(self.buf,129) == self.text
            vm.emu_stop()

    def run(self,field,old,new,counter,marker,wide=None):
        vm = self.vm
        start = COUNTER-8
        record = bytearray((37*i+17)&255 for i in range(24))
        record[8] = counter
        vm.mem_write(start,bytes(record))
        for address,n in ((LOCALE,54),(INIT,8)):
            vm.mem_write(address,self.original(address,n))
        vm.mem_write(STACK,b"\xa5"*8192)
        seeds = tuple(0x40002300+i for i in range(13))

        def enter(pc,byte,second):
            vm.mem_write(INPUT,b"\x97"*8 + bytes([byte]) + b"\x97"*23)
            for reg,value in zip(REG,(INPUT,second,*seeds[2:])):
                vm.reg_write(reg,value)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,END|1)
            vm.emu_start(pc|1,END,count=40000)

        self.reads, self.stores, self.calls = [], [], []
        self.text = self.length = self.buf = None
        self.writer = True
        enter(field.writer,old,0)
        address = SHARED+field.offset
        expected_reads = [(INPUT+8,1)] + ([(COUNTER,1)] if field == DRIVE else []) + [(TRACE,1)]
        stores = [(address,field.width,old)]
        if field == DRIVE:
            stores.append((COUNTER,1,(counter+1)&255))
        assert self.reads == expected_reads and self.stores == stores
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REG[0]) == 1 and not self.calls
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and tuple(vm.reg_read(r) for r in REG[4:12]) == seeds[4:12]
        for a,n,v in stores:
            record[a-start:a-start+n] = v.to_bytes(n,"little")
        assert vm.mem_read(start,len(record)) == record
        current = old
        if wide is not None:
            assert field == MODE
            vm.mem_write(address,wide.to_bytes(4,"little"))
            record[address-start:address-start+4] = wide.to_bytes(4,"little")
            current = wide
        self.reads.clear()
        self.writer = False
        enter(field.checker,new,marker)
        active = marker == 1
        assert self.reads == ([(address,field.width),(INPUT+8,1)] if active else [])
        assert self.stores == stores and vm.mem_read(start,len(record)) == record
        assert all(vm.mem_read(x,32) == b"\xa5"*32 for x in (STACK,SP))
        if not active or current == new:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REG[0]) == SHARED
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and tuple(vm.reg_read(r) for r in REG[4:12]) == seeds[4:12]
            assert not self.calls and self.text is None
            return ""
        left = signed(current,8 if field == DRIVE else 32)
        right = signed(new,8) if field == DRIVE else new
        assert self.calls == [(field.format_ptr,field.label_ptr,left&0xffffffff,right&0xffffffff)]
        expected = f"FW: LiroSeq ParamCheckErr@{field.label}[{field.tag}] cur:{left} req:{right}"
        assert vm.reg_read(arm.UC_ARM_REG_PC) == HANDOFF
        assert self.length == len(expected) and self.text == expected.encode().ljust(129,b"\0")
        return expected


def verify(path):
    replay = Replay(Path(path).read_bytes())
    transcript = sha256()
    counts = {}
    for field in (DRIVE, MODE):
        outcomes = Counter()
        def trial(old,new,counter,marker,wide=None):
            text = replay.run(field,old,new,counter,marker,wide)
            outcomes["reports" if text else "quiet"] += 1
            transcript.update(repr((field.tag,old,new,counter,marker,wide,text)).encode())
        for byte in range(256):
            for new in (byte,byte^255,(byte+1)&255):
                trial(byte,new,(byte*17+13)&255,1)
        for marker in (0,1,2,255,0x101,0x10001,0xffffffff):
            for old,new in ((0,0),(127,128),(128,127),(255,255)):
                trial(old,new,255,marker)
        if field == MODE:
            for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
                for marker in (1,0x101):
                    trial(wide&255,wide&255,0,marker,wide)
        counts[field.tag] = dict(outcomes)
    return {"image_sha256":SHA,"outcomes":counts,"transcript_sha256":transcript.hexdigest()}


if __name__ == "__main__":
    assert __debug__
    print(json.dumps(verify(sys.argv[1]),sort_keys=True))
```

### membership.py

```python
"""Match the two preference rows, original stores, comparison sites and prior grades."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, SHA, SHARED, GETTER, LOGGER, DRIVE, MODE

ROWS = {
    DRIVE: (0x4078,0x64577a78,0x63bd86ba,0x63bd86ca),
    MODE: (0x40b1,0x64577a88,0x63bd86ec,0x63bd86fc),
}


def check(image_path, index_file, *refs):
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(address):
        inst, = md.disasm(image[address-BASE:address-BASE+4],address,count=1)
        return inst.mnemonic, inst.op_str

    def pointer(load,add,reg):
        mnemonic, operands = op(load)
        assert mnemonic == "ldr" and operands.startswith(reg+", [pc, #")
        assert op(add) == ("add",reg+", pc")
        literal = ((load+4)&~3) + int(operands.split("#")[1][:-1],0)
        return (unpack_from("<I",image,literal-BASE)[0]+add+4) & 0xffffffff

    assert pointer(GETTER,GETTER+2,"r0") == SHARED and op(GETTER+4) == ("bx","lr")
    assert pointer(0x63bdcf5c,0x63bdcf60,"r0") == SHARED
    assert pointer(0x63bdcf1c,0x63bdcf20,"r2") == SHARED
    for address,expected in (
        (0x63bdcf64,("ldrb.w","r2, [r0, #0x750]")),
        (0x63bdcf68,("strb.w","r1, [r0, #0x74f]")),
        (0x63bdcf70,("strb.w","r2, [r0, #0x750]")),
        (0x63bdcf26,("str.w","r1, [r2, #0x754]")),
        (0x63bd86b2,("ldrsb.w","r2, [r0, #0x74f]")),
        (0x63bd86b6,("ldrsb.w","r3, [r4, #8]")),
        (0x63bd86e6,("ldr.w","r2, [r0, #0x754]")),
        (0x63bd86ea,("ldrb","r3, [r4, #8]")),
    ):
        assert op(address) == expected
    with sqlite3.connect(Path(index_file).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        for f,(cid,row,compare,tail) in ROWS.items():
            record = (cid,f.writer|1,0,f.checker|1)
            assert unpack_from("<4I",image,row-BASE) == record
            assert db.execute("SELECT command_id,handler,flag,checker FROM command WHERE command_id=?",
                              (cid,)).fetchall() == [record]
            policy = 0x63f8683e + 6*(cid-0x4000)-BASE
            assert image[policy:policy+6] == pack("<HBBBB",cid,0,0,1,0)
            assert op(f.checker+6) == ("bl", f"#{GETTER:#x}")
            assert op(f.checker+10) == ("cmp","r5, #1")
            assert op(compare) == ("cmp","r2, r3")
            assert op(compare+2) == ("beq",f"#{tail+4:#x}")
            assert pointer(compare+4,compare+8,"r0") == f.format_ptr
            assert pointer(compare+6,compare+10,"r1") == f.label_ptr
            assert op(tail) == ("b.w",f"#{LOGGER:#x}")
            expected = f"FW: LiroSeq ParamCheckErr@%s[{f.tag}] cur:%d req:%d".encode() + b"\0"
            assert image.count(expected) == 1 and image[f.format_ptr-BASE:].startswith(expected)
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(f.tag,)).fetchall() == [(f.format_ptr,)]
            xrefs = db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",
                               (f.format_ptr,)).fetchall()
            assert xrefs == ([] if f == DRIVE else [(f.checker,compare+8)])
    for ref in refs or ("8acf50fd","b90eccb0"):
        path = f"{ref}:docs/avcam-map/shards/S9R_residue.json"
        tags = {r["tag"]:r for r in json.loads(subprocess.check_output(["git","show",path]))["items"]["tags"]}
        for f in ROWS:
            row = tags[f.tag]
            assert row["state"] == "DECOMPILED" and row["strings"] == 1 and "E1942" in row["notes"]
    print(json.dumps({"image":SHA,"original_checker_targets":{f.tag:hex(f.checker) for f in ROWS}}))


if __name__ == "__main__":
    assert __debug__
    check(*sys.argv[1:])
```
