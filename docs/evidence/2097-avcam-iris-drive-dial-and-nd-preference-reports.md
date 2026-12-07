# E2097 — Native iris and ND preferences and first formatted diagnostics

E0771 and E0780 identify eight single-format S9R diagnostics in three original numeric settings records. All eight have grade DECOMPILED at `14eada64` and `d62591af`. Here the stock writers and exact first-report paths are reproduced, supporting SPEC_READY at the local diagnostic boundary of E2087. E0767, E0769, E0774 and E1777 cover related handler or dispatch contracts. Their command grades are separate.

| Owner | ID | Primary row | Original writer / checker |
| --- | ---: | ---: | --- |
| `CheckSetIrisDrive` | `0x4031` | `0x64577638` | `0x63bde3dc` / `0x63bd7204` |
| `CheckSetNDMode` | `0x405d` | `0x645778d8` | `0x63bde900` / `0x63bd7cf8` |
| `CheckSetIrisDial` | `0x40e0` | `0x64577ff8` | `0x63bdad34` / `0x63bd9d24` |

| Tag | Request | Saved field | Compare | Format |
| --- | --- | --- | ---: | ---: |
| `sc_IrisDrive` | +8 s8 | `0x64407e65` s8 | `0x63bd721c` | `0x63f7df4e` |
| `iris_switch` | +9 u8 | `0x64407e68` u32 | `0x63bd7232` | `0x63f7df87` |
| `us_iris_abs_no` | +10..+11 LE u16 | `0x64407e6c` u16 | `0x63bd724e` | `0x63f7dfbf` |
| `us_iris_cont` | +12..+13 LE u16 | `0x64407e6e` u16 | `0x63bd726a` | `0x63f7dffa` |
| `uc_NDMode` | +8 u8 | `0x64407eae` u8 | `0x63bd7d0c` | `0x63f7eded` |
| `us_iris_dial_no` | +8..+9 LE u16 | `0x64407ee8` u16 | `0x63bd9d40` | `0x63f819fd` |
| `uc_iris_dial_enable` | +10 u8 | `0x64407eec` u32 | `0x63bd9d56` | `0x63f81a39` |
| `uc_iris_dial_backup` | +11 u8 | `0x64407ef0` u32 | `0x63bd9d6c` | `0x63f81a79` |

All three primary records contain the stock ID, both odd Thumb pointers and a zero flag word. Each separate row at `0x63f8683e + 6*(id-0x4000)` has its little-endian ID followed by `00 00 01 00`. Full marker one is supplied directly to the checker. The harness does not exercise dispatch.

The iris-drive writer reads the old byte at `0x64407e66`, saves the raw drive byte, increments the old byte modulo 256, then stores the zero-extended switch and the two assembled halfwords in order. The ND writer stores one raw byte. Both writers take the stock clear-bit path at `0x6433351a` and return 1. The iris-dial writer assembles the dial halfword from its two bytes, then zero-extends enable and backup into their own words and returns 1 directly. The verifier checks exact state read and write widths, ordered stores, and all surrounding bytes in the private state record. Trace-enabled writer behavior remains outside the fixture.

Only full marker one reads the compared fields. The iris-drive checker visits drive, switch, absolute number and continuous value in that order. The iris-dial checker visits dial number, enable and backup. A later field can supply the first report only when each preceding field equals its requested value. The single ND comparison has no earlier field. With equal values or alternate full markers, the original checkers return saved base `0x64407c40` with the frame restored. On mismatch, earlier fields call the original formatter with BL and an exact Thumb continuation LR. Each last field restores its frame and branches with the original caller LR. The replay verifies the native format and owner pointers, numeric arguments, output text, NUL, length and padding before the first consumer executes at `0x6393f794`. Any comparisons after a consumer return are outside this evidence.

The drive arguments use signed s8. The three byte-to-word fields compare the full saved word and format it as signed s32, with the zero-extended request displayed as nonnegative. The unsigned byte and halfword pairs display as nonnegative decimal in both positions. The membership script resolves all checked format and label pointers from original PC-relative instructions. Four exact format owners are absent from the generic string-xref pass. Each has one canonical indexed string.

Native fixtures cover all 256 encodings for the single-byte inputs and all prior iris counter bytes, including wrap. For each unsigned halfword, each byte is swept independently and sign-bit and width endpoints are included. The corpus uses equality, adjacent inputs and complements. It covers all 16 iris-drive and eight iris-dial mismatch masks, with marker one and six alternate markers. The three word lanes whose writers take byte input also have seven staged wider saved values each with low-byte matching requests. These staged words distinguish the checker width and signed rendering from the writer's output domain.

Both ILCE-6400 v2.00 extractions contain 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each verifies 8,964 writer returns and 8,964 checker trials, with 5,700 formatted stops and 3,264 quiet returns. Twin receipt SHA-256 is `e14b04402428a3a052101e7a455219d95e1ce8d6ac2c66b4eec772bfe2fc74c5`. These are local numeric record and report contracts. Physical aperture position, filtration and other downstream effects remain open.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save both Python blocks under `PACKET` and run from the repository root. Build the corrected index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/aperture-r47-index`. Membership defaults to merged `14eada64`. Append `14eada64 d62591af` to include the integration baseline where its Git object is available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay eight local iris and ND preference diagnostics on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
import json
from itertools import product
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x64407e65, 0x64407ef4
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bda000, 0x63bde000, 0x63bd7000, 0x63bd9000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7d000, 0x63f7e000, 0x63f81000,
        0x63f85000, 0x63f86000, 0x643aa000, 0x6455e000, 0x64407000, 0x645a6000, 0x64333000)
STACK, INPUT, END = 0x13000000, 0x13002000, 0x13003000
SP = STACK + 0x1f00
REGS = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)


@dataclass(frozen=True)
class Field:
    tag: str
    format_va: int
    compare: int
    saved: int
    state_width: int
    input_offset: int
    input_width: int
    signed_byte: bool = False


@dataclass(frozen=True)
class Setting:
    command_id: int
    label: str
    label_va: int
    writer: int
    checker: int
    row: int
    fields: tuple
    order: tuple
    counter: int = 0
    trace: bool = True


SETTINGS = (
    Setting(0x4031,"CheckSetIrisDrive",0x63f85535,0x63bde3dc,0x63bd7204,0x64577638,(
        Field("sc_IrisDrive",0x63f7df4e,0x63bd721c,0x64407e65,1,8,1,True),
        Field("iris_switch",0x63f7df87,0x63bd7232,0x64407e68,4,9,1),
        Field("us_iris_abs_no",0x63f7dfbf,0x63bd724e,0x64407e6c,2,10,2),
        Field("us_iris_cont",0x63f7dffa,0x63bd726a,0x64407e6e,2,12,2)),(0,-1,1,2,3),0x64407e66),
    Setting(0x405d,"CheckSetNDMode",0x63f85a4b,0x63bde900,0x63bd7cf8,0x645778d8,(
        Field("uc_NDMode",0x63f7eded,0x63bd7d0c,0x64407eae,1,8,1),),(0,)),
    Setting(0x40e0,"CheckSetIrisDial",0x63f8575b,0x63bdad34,0x63bd9d24,0x64577ff8,(
        Field("us_iris_dial_no",0x63f819fd,0x63bd9d40,0x64407ee8,2,8,2),
        Field("uc_iris_dial_enable",0x63f81a39,0x63bd9d56,0x64407eec,4,10,1),
        Field("uc_iris_dial_backup",0x63f81a79,0x63bd9d6c,0x64407ef0,4,11,1)),(0,1,2),trace=False),
)


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits-1)) else value


class Replay:
    def __init__(self, image):
        assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
        self.image = image
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in CODE + DATA:
            perms = u.UC_PROT_READ
            if page in CODE:
                perms |= u.UC_PROT_EXEC
            if page in (LOCALE & ~4095, INIT & ~4095, SAVED & ~4095, SAVED_END & ~4095):
                perms |= u.UC_PROT_WRITE
            vm.mem_map(page, 4096, perms)
            vm.mem_write(page, self.original(page, 4096))
        vm.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(INPUT, 4096, u.UC_PROT_READ)
        vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.read, begin=SAVED, end=SAVED_END-1)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.gate_read, begin=0x6433351a, end=0x6433351a)
        for addr in (LOGGER, FORMATTED, CONSUMER):
            vm.hook_add(u.UC_HOOK_CODE, self.stop, begin=addr, end=addr)
        assert int.from_bytes(self.original(0x645a6be0, 4), "little") == 0x643334e8
        assert self.original(0x6433351a, 1)[0] & 1 == 0
        for setting in SETTINGS:
            for field in setting.fields:
                for addr, text in ((setting.label_va, setting.label),
                                   (field.format_va, f"FW: LiroSeq ParamCheckErr@%s[{field.tag}] cur:%d req:%d")):
                    raw = text.encode("ascii") + b"\0"
                    assert self.original(addr, len(raw)) == raw

    def original(self, address, length):
        return self.image[address-BASE:address-BASE+length]

    def write(self, vm, kind, addr, size, value, _):
        if SAVED <= addr < addr+size <= SAVED_END:
            self.stores.append((addr, size, value & ((1 << (8*size))-1)))
        else:
            assert any(a <= addr < addr+size <= b for a, b in (
                (STACK, SP), (LOCALE, LOCALE+54), (INIT, INIT+8)))

    def read(self, vm, kind, addr, size, value, _):
        self.reads.append((addr, size))

    def gate_read(self, vm, kind, addr, size, value, _):
        self.gate_reads.append((addr, size))

    def stop(self, vm, pc, size, _):
        if pc == LOGGER:
            self.calls.append(tuple(vm.reg_read(r) for r in REGS))
            self.call_lr = vm.reg_read(arm.UC_ARM_REG_LR)
        elif pc == FORMATTED:
            self.length = vm.reg_read(REGS[0])
            self.buffer = vm.reg_read(arm.UC_ARM_REG_SP)
            self.text = bytes(vm.mem_read(self.buffer, 129))
        else:
            assert pc == CONSUMER and vm.reg_read(arm.UC_ARM_REG_SP) == self.buffer
            assert tuple(vm.reg_read(r) for r in REGS[:3]) == (1, self.buffer, min(128, self.length))
            assert vm.mem_read(self.buffer, 129) == self.text
            vm.emu_stop()

    def run(self, setting, old, new, marker, counter=0, staged=None):
        vm = self.vm
        fields = setting.fields
        for addr, size in ((LOCALE, 54), (INIT, 8)):
            vm.mem_write(addr, self.original(addr, size))
        vm.mem_write(STACK, b"\xa5"*8192)
        start = SAVED-4
        record = bytearray((0x47 + i*13) & 255 for i in range(SAVED_END-start+4))
        if setting.counter:
            record[setting.counter-start] = counter
        vm.mem_write(start, bytes(record))

        def request(values):
            body = bytearray(b"\x97"*32)
            for f,v in zip(fields,values):
                body[f.input_offset:f.input_offset+f.input_width] = v.to_bytes(f.input_width,"little")
            vm.mem_write(INPUT, bytes(body))
            vm.reg_write(REGS[0], INPUT)

        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        self.text = self.buffer = self.length = None
        request(old)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.writer|1, END, count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls
        stores = []
        for i in setting.order:
            if i == -1:
                stores.append((setting.counter,1,(counter+1)&255))
            else:
                stores.append((fields[i].saved,fields[i].state_width,old[i]))
        assert self.stores == stores
        assert self.reads == ([(setting.counter,1)] if setting.counter else [])
        self.reads.clear()
        assert self.gate_reads == ([(0x6433351a,1)] if setting.trace else [])
        for address,width,value in stores:
            at = address-start
            record[at:at+width] = value.to_bytes(width,"little")
        assert vm.mem_read(start, len(record)) == record

        if staged is not None:
            slot, word = staged
            field = fields[slot]
            assert field.state_width == 4 and field.input_width == 1
            vm.mem_write(field.saved, word.to_bytes(4,"little"))
            at = field.saved-start
            record[at:at+4] = word.to_bytes(4,"little")
            old = list(old)
            old[slot] = word
        request(new)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.checker|1, END, count=48000)
        index = next((i for i,(a,b) in enumerate(zip(old,new)) if a != b), None) if marker == 1 else None
        examined = fields if index is None else fields[:index+1]
        assert self.reads == ([(f.saved,f.state_width) for f in examined] if marker == 1 else [])
        assert vm.mem_read(start, len(record)) == record and self.stores == stores
        assert self.gate_reads == ([(0x6433351a,1)] if setting.trace else [])
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        if index is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        f = fields[index]
        assert self.call_lr == (END|1 if index == len(fields)-1 else (f.compare+16)|1)
        lhs = signed(old[index],8 if f.signed_byte else 32)
        rhs = signed(new[index],8 if f.signed_byte else 32)
        assert self.calls == [(f.format_va, setting.label_va, lhs&0xffffffff, rhs&0xffffffff)]
        expected = (f"FW: LiroSeq ParamCheckErr@{setting.label}[{f.tag}] "
                    f"cur:{lhs} req:{rhs}")
        assert vm.reg_read(arm.UC_ARM_REG_PC) == CONSUMER
        assert self.length == len(expected) and self.text == expected.encode().ljust(129, b"\0")
        return expected


def verify(image):
    replay = Replay(image)
    counts = {}
    digest = sha256()
    for setting in SETTINGS:
        results = []
        limits = [(1 << (8*f.input_width))-1 for f in setting.fields]
        anchors = tuple(0x1234ab83 & limit for limit in limits)
        for i,limit in enumerate(limits):
            anchor = anchors[i]
            values = range(256) if limit==255 else sorted({
                0,1,limit//2,limit//2+1,limit,
                *(anchor & ~(255 << (8*j)) | value << (8*j)
                  for j,value in product(range(setting.fields[i].input_width),range(256))),
            })
            for value in values:
                old = list(anchors)
                old[i] = value
                for proposed in (value,value^limit,(value+1)&limit):
                    new = old.copy()
                    new[i] = proposed
                    results.append(replay.run(setting,old,new,1))
        for marker,mask in product((0,1,2,255,0x101,0x10001,0xffffffff), range(1<<len(limits))):
            new = tuple(value ^ limit if mask & 1<<i else value
                        for i,(value,limit) in enumerate(zip(anchors,limits)))
            results.append(replay.run(setting,anchors,new,marker))
        for i,f in enumerate(setting.fields):
            if f.input_width == 1 and f.state_width == 4:
                words = (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff)
                for word,marker in product(words,(1,0x101)):
                    old = list(anchors)
                    old[i] = word&255
                    results.append(replay.run(setting,old,old,marker,staged=(i,word)))
        if setting.counter:
            for counter in range(256):
                results.append(replay.run(setting,anchors,anchors,1,counter=counter))
        digest.update(json.dumps(results).encode())
        counts[hex(setting.command_id)] = [len(results), sum(map(bool,results)), results.count("")]
    return {"image_sha256":SHA, "counts":counts, "cases":sum(v[0] for v in counts.values()),
            "formatted":sum(v[1] for v in counts.values()), "quiet_returns":sum(v[2] for v in counts.values()),
            "result_sha256":digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Authenticate the stock iris and ND preference rows and first-report owners."""
from pathlib import Path
from hashlib import sha256
import json
import sqlite3
from struct import unpack_from, pack
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

from verify import BASE, LOGGER, SETTINGS, SHA


def verify(image_path, index, refs):
    image = Path(image_path).read_bytes()
    assert __debug__ and sha256(image).hexdigest() == SHA and len(image) == 16674456
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def insn(address):
        op = next(decoder.disasm(image[address-BASE:address-BASE+4], address))
        return op.mnemonic, op.op_str

    def literal(load, register):
        op, args = insn(load)
        assert op == "ldr" and args.startswith(f"{register}, [pc, #")
        immediate = int(args.split("#")[1][:-1], 0)
        off = ((load+4)&~3)+immediate-BASE
        return unpack_from("<I",image,off)[0]

    def pointer(load, add, register):
        assert insn(add) == ("add", f"{register}, pc")
        return (literal(load,register)+add+4)&0xffffffff

    stores = (
        ((0x63bde3e6,"ldrb.w","r2, [r5, #0x226]"),
         (0x63bde3ec,"strb.w","r1, [r5, #0x225]"),
         (0x63bde3f0,"adds","r2, #1"),
         (0x63bde3f2,"uxtb","r2, r2"),
         (0x63bde3f4,"strb.w","r2, [r5, #0x226]"),
         (0x63bde3fa,"str.w","r3, [r5, #0x228]"),
         (0x63bde406,"strh.w","r6, [r5, #0x22c]"),
         (0x63bde412,"strh.w","r0, [r5, #0x22e]")),
        ((0x63bde90a,"strb.w","r1, [r2, #0x26e]"),),
        ((0x63bdad40,"strh.w","r2, [r3, #0x2a8]"),
         (0x63bdad46,"str.w","r2, [r3, #0x2ac]"),
         (0x63bdad4e,"str.w","r2, [r3, #0x2b0]"),
         (0x63bdad52,"bx","lr")),
    )
    trace = (
        (0x63bde3e4,0x63bde3ea,0x63bde416,0x63bde41a,0x63bde41e,0x63bde432,"r4","r5"),
        (0x63bde908,0x63bde90e,0x63bde910,0x63bde914,0x63bde918,0x63bde926,"r3","r2"),
        None,
    )
    saved_pointer = ((0x63bde3de,0x63bde3e2,"r5"),(0x63bde900,0x63bde904,"r2"),
                     (0x63bdad34,0x63bdad3a,"r3"))
    reads = (
        (0x63bd7214,0x63bd722c,0x63bd7246,0x63bd7262),
        (0x63bd7d06,),
        (0x63bd9d38,0x63bd9d50,0x63bd9d66),
    )
    generic_xrefs = {"sc_IrisDrive","uc_NDMode","us_iris_dial_no","uc_iris_dial_backup"}
    fields = {f.tag for s in SETTINGS for f in s.fields}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert pointer(0x63be0c7c,0x63be0c7e,"r0") == 0x64407c40
        assert insn(0x63be0c80) == ("bx","lr")
        for setting, store_list, gate, base_load, read_list in zip(SETTINGS,stores,trace,saved_pointer,reads):
            row = (setting.command_id,setting.writer|1,0,setting.checker|1)
            assert db.execute(
                "SELECT command_id,handler,flag,checker FROM command WHERE command_id=?",
                (setting.command_id,)
            ).fetchall() == [row]
            assert unpack_from("<4I",image,setting.row-BASE) == row
            offset = 0x63f8683e + 6*(setting.command_id-0x4000)-BASE
            assert image[offset:offset+6] == pack("<HBBBB",setting.command_id,0,0,1,0)
            assert pointer(*base_load) == 0x64407c40
            for address,mnemonic,args in store_list:
                assert insn(address) == (mnemonic,args)
            if gate is not None:
                load,add,offset,read,test,done,register,offset_register = gate
                assert (pointer(load,add,register)+literal(offset,offset_register))&0xffffffff == 0x645a6be0
                trace_reg = register
                assert insn(read) == ("ldrb.w",f"{trace_reg}, [{trace_reg}, #0x32]")
                assert insn(test) == ("tst.w",f"{trace_reg}, #1")
                assert insn(test+4) == ("beq",f"#{done:#x}")
                assert insn(done) == ("movs","r0, #1")
            assert insn(setting.checker+6) == ("bl","#0x63be0c7c")
            gate_reg = "r6" if len(setting.fields)>1 else "r5"
            assert insn(setting.checker+10) == ("cmp",f"{gate_reg}, #1")
            gate_branch = setting.checker+(14 if gate_reg=="r6" else 12)
            assert insn(gate_branch) == ("bne",f"#{setting.fields[-1].compare+20:#x}")
            for i, f in enumerate(setting.fields):
                saved_load = "ldrsb.w" if f.signed_byte else {1:"ldrb.w",2:"ldrh.w",4:"ldr.w"}[f.state_width]
                base_register = "r0" if i == 0 else "r5"
                assert insn(read_list[i]) == (saved_load,f"r2, [{base_register}, #{f.saved-0x64407c40:#x}]")
                if f.input_width == 1:
                    assert insn(read_list[i]+4) == ("ldrsb.w" if f.signed_byte else "ldrb",
                                                     f"r3, [r4, #{hex(f.input_offset) if f.input_offset >= 10 else f.input_offset}]")
                else:
                    read = read_list[i]
                    assert insn(read-4) == ("ldrb",f"r1, [r4, #{hex(f.input_offset+1) if f.input_offset+1 >= 10 else f.input_offset+1}]")
                    assert insn(read-2) == ("ldrb",f"r3, [r4, #{hex(f.input_offset) if f.input_offset >= 10 else f.input_offset}]")
                    assert insn(read+4) == ("orr.w","r3, r3, r1, lsl #8")
                site = f.compare
                terminal = i == len(setting.fields)-1
                assert insn(site) == ("cmp","r2, r3")
                assert insn(site+2) == ("beq", f"#{site+(20 if terminal else 16):#x}")
                assert pointer(site+4,site+8,"r0") == f.format_va
                assert pointer(site+6,site+10,"r1") == setting.label_va
                if terminal:
                    assert insn(site+12) == ("pop.w","{r4, r5, r6, lr}")
                assert insn(site+(16 if terminal else 12)) == (
                    "b.w" if terminal else "bl", f"#{LOGGER:#x}")
                assert db.execute(
                    "SELECT string_va FROM string_tag WHERE tag=?",(f.tag,)).fetchall() == [(f.format_va,)]
                generic = db.execute(
                    "SELECT function_va,site_va FROM string_ref WHERE string_va=?",(f.format_va,)
                ).fetchall()
                assert generic == ([(setting.checker,site+8)] if f.tag in generic_xrefs else [])
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        observed = {row["tag"]: (row["state"],row["strings"]) for row in rows if row["tag"] in fields}
        assert observed == dict.fromkeys(fields,("DECOMPILED",1))
    return {"prior_revisions":refs,"tags":sorted(fields)}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
