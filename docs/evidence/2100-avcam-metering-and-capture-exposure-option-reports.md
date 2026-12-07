# E2100 — Native AE metering and capture exposure preferences

Eight single-format S9R tags in seven local photographic settings records have grade DECOMPILED at merged `14eada64` and integration `d62591af`. E0771 establishes their original comparisons. E0767, E0768, E0769 and E1777 cover related handler or dispatch evidence. This replay verifies the original writers and exact first formatted diagnostics or quiet returns. The proposed SPEC_READY grades cover those eight local first-report contracts only.

| Tag | ID | Primary row | Writer / checker | Request | Saved field | Format |
| --- | ---: | ---: | --- | --- | --- | ---: |
| `AeMeter` | `0x4038` | `0x64577708` | `0x63bddf1c` / `0x63bd7758` | +8 u8 | `0x64407ea0` u32 | `0x63f7e766` |
| `AeMeterSpotSize` | `0x4038` | `0x64577708` | `0x63bddf1c` / `0x63bd7758` | +9 u8 | `0x64407ea4` u32 | `0x63f7e79a` |
| `ForceCapLevelOn` | `0x40ed` | `0x64578118` | `0x63bdc130` / `0x63bda30c` | +8 u8 | `0x64407f00` u32 | `0x63f82210` |
| `us_ForceCapLevel` | `0x40ee` | `0x64578128` | `0x63bdc0f0` / `0x63bda340` | +8..+9 LE u16 | `0x64407f04` u16 | `0x63f8224c` |
| `us_ForceCapLevelID` | `0x40ef` | `0x64578138` | `0x63bdc0b0` / `0x63bda378` | +8..+9 LE u16 | `0x64407f06` u16 | `0x63f82289` |
| `uc_CapAESmoothingEnable` | `0x410f` | `0x645782e8` | `0x63bdb924` / `0x63bda9f0` | +8 u8 | `0x644083d4` u8 | `0x63f82ae6` |
| `s1aelock` | `0x40d5` | `0x64577f78` | `0x63bdd48c` / `0x63bd9b00` | +8 u8 | `0x64407ee0` u32 | `0x63f8176d` |
| `uc_AutoLockMode` | `0x406d` | `0x645779c8` | `0x63bde710` / `0x63bd8518` | +8 u8 | `0x64407e5c` u8 | `0x63f7fb51` |

Each primary row contains its stock ID, odd writer pointer, zero flag word and odd checker pointer. The separate policy row at `0x63f8683e + 6*(id-0x4000)` contains the little-endian ID followed by `00 00 01 00`. The corrected index matches these primary rows. Full marker one is supplied directly in the checker fixtures. The run does not exercise dispatch.

The writers zero-extend byte inputs to the widths shown or assemble the two halfword inputs in little-endian order. The metering writer stores three zero-extended words in input order. Its third byte at +10 is written to `0x64407ea8`. The checker compares only the first two words. A distinct control writes all 256 third-byte values and supplies a complementary third request byte with the first two fields equal. The checker returns quietly at both tested full markers. All seven writers read the packaged trace flag at `0x6433351a`, take the clear-bit path and return 1 with SP restored. The harness verifies ordered stores, widths and all surrounding private state bytes. The trace-enabled writer branch remains outside the replay.

Only full marker one reads the saved comparison fields. The metering checker compares mode before spot size. Its mode report uses BL with the original Thumb continuation LR `0x63bd777f`. Its later report can be first only on mode equality. That report and the other six owners' single reports restore the checker frame and tail-branch with the caller LR. Equal compared values and alternate markers return the saved base `0x64407c40` quietly and restore SP. The original formatter displays a saved word as signed decimal and unsigned byte or halfword operands as nonnegative decimal. Each mismatch verifies exact original format and owner pointers, both numeric arguments, text length, NUL and padding before first consumer `0x6393f794` executes. No consumer is substituted. Later reports after a consumer return remain open. The membership check verifies all eight original PIC pairs and canonical one-format rows. Three owners are omitted by the generic string-xref pass.

The replay checks every original byte encoding and independently varies both bytes of each halfword lane. Each primary value has equal, complementary and adjacent comparisons. All metering mismatch masks are tested at marker one and the six alternate full marker values. Separately staged wide saved words with matching low request bytes distinguish full-word comparison and signed printing from the zero-extending byte writers.

Both original ILCE-6400 v2.00 extractions have 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each verifies 8,384 writer returns and 8,384 checker trials, with 5,173 first formatted stops and 3,211 quiet returns. Identical receipt SHA-256 is `e169667087bc4c3f863e475cbb0f5c8a65b6488eef3b54edd7bd90fe726de944`. Physical exposure and metering behavior, settings units and enclosing command grades are outside this evidence.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the two Python blocks under `PACKET` as `verify.py` and `membership.py`. From the repository root build the corrected index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/photo-options-r47-index`. Membership defaults to merged `14eada64`. Append `14eada64 d62591af` to also check the integration baseline where available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay eight local AE metering and capture exposure preference diagnostics on the identity-checked stock image."""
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
SAVED, SAVED_END = 0x64407e5c, 0x644083d5
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bda000, 0x63bdb000, 0x63bdc000, 0x63bdd000, 0x63bde000, 0x63bd7000, 0x63bd8000, 0x63bd9000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7e000, 0x63f7f000, 0x63f81000, 0x63f82000,
        0x63f85000, 0x63f86000, 0x643aa000, 0x6455e000, 0x64407000, 0x64408000, 0x645a6000, 0x64333000)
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


@dataclass(frozen=True)
class Setting:
    command_id: int
    label: str
    label_va: int
    writer: int
    checker: int
    row: int
    fields: tuple
    extra_saved: int = 0


SETTINGS = (
    Setting(0x4038,"CheckSetAeMeterMode",0x63f854f0,0x63bddf1c,0x63bd7758,0x64577708,(
        Field("AeMeter",0x63f7e766,0x63bd776e,0x64407ea0,4,8,1),
        Field("AeMeterSpotSize",0x63f7e79a,0x63bd7784,0x64407ea4,4,9,1)),0x64407ea8),
    Setting(0x40ed,"CheckSetForceCapLevelControl",0x63f862e5,0x63bdc130,0x63bda30c,0x64578118,(
        Field("ForceCapLevelOn",0x63f82210,0x63bda320,0x64407f00,4,8,1),)),
    Setting(0x40ee,"CheckSetForceCapLevel",0x63f86175,0x63bdc0f0,0x63bda340,0x64578128,(
        Field("us_ForceCapLevel",0x63f8224c,0x63bda35a,0x64407f04,2,8,2),)),
    Setting(0x40ef,"CheckSetForceCapLevelID",0x63f8603e,0x63bdc0b0,0x63bda378,0x64578138,(
        Field("us_ForceCapLevelID",0x63f82289,0x63bda392,0x64407f06,2,8,2),)),
    Setting(0x410f,"CheckSetCapAeSmoothing",0x63f86589,0x63bdb924,0x63bda9f0,0x645782e8,(
        Field("uc_CapAESmoothingEnable",0x63f82ae6,0x63bdaa04,0x644083d4,1,8,1),)),
    Setting(0x40d5,"CheckSetS1AELock",0x63f856f0,0x63bdd48c,0x63bd9b00,0x64577f78,(
        Field("s1aelock",0x63f8176d,0x63bd9b14,0x64407ee0,4,8,1),)),
    Setting(0x406d,"CheckSetAutoLockMode",0x63f855f1,0x63bde710,0x63bd8518,0x645779c8,(
        Field("uc_AutoLockMode",0x63f7fb51,0x63bd852c,0x64407e5c,1,8,1),)),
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

    def run(self, setting, old, new, marker, extra=0, staged=None):
        vm = self.vm
        fields = setting.fields
        for addr, size in ((LOCALE, 54), (INIT, 8)):
            vm.mem_write(addr, self.original(addr, size))
        vm.mem_write(STACK, b"\xa5"*8192)
        start = SAVED-4
        record = bytearray((0x47 + i*13) & 255 for i in range(SAVED_END-start+4))
        vm.mem_write(start, bytes(record))

        def request(values, extra_byte):
            body = bytearray(b"\x97"*32)
            for f,v in zip(fields,values):
                body[f.input_offset:f.input_offset+f.input_width] = v.to_bytes(f.input_width,"little")
            if setting.extra_saved:
                body[10] = extra_byte
            vm.mem_write(INPUT, bytes(body))
            vm.reg_write(REGS[0], INPUT)

        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        self.text = self.buffer = self.length = None
        request(old, extra)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.writer|1, END, count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls
        stores = [(f.saved,f.state_width,value) for f,value in zip(fields,old)]
        if setting.extra_saved:
            stores.append((setting.extra_saved,4,extra))
        assert self.stores == stores and not self.reads
        assert self.gate_reads == [(0x6433351a,1)]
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
        request(new, extra ^ 255)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.checker|1, END, count=48000)
        index = next((i for i,(a,b) in enumerate(zip(old,new)) if a != b), None) if marker == 1 else None
        examined = fields if index is None else fields[:index+1]
        assert self.reads == ([(f.saved,f.state_width) for f in examined] if marker == 1 else [])
        assert vm.mem_read(start, len(record)) == record and self.stores == stores
        assert self.gate_reads == ([(0x6433351a,1)])
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        if index is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        f = fields[index]
        assert self.call_lr == (END|1 if index == len(fields)-1 else (f.compare+16)|1)
        lhs = signed(old[index],32)
        rhs = signed(new[index],32)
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
        if setting.extra_saved:
            for value,marker in product(range(256),(1,0x101)):
                results.append(replay.run(setting,anchors,anchors,marker,extra=value))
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
"""Authenticate the stock AE metering and capture exposure preference rows and first-report owners."""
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

    meter_stores = (
        (0x63bddf22,"ldrb","r1, [r0, #8]"),
        (0x63bddf24,"ldrb","r4, [r0, #9]"),
        (0x63bddf26,"ldrb","r0, [r0, #0xa]"),
        (0x63bddf2a,"str.w","r1, [r2, #0x260]"),
        (0x63bddf2e,"str.w","r4, [r2, #0x264]"),
        (0x63bddf34,"str.w","r0, [r2, #0x268]"),
    )
    generic_xrefs = {"AeMeterSpotSize","ForceCapLevelOn","uc_CapAESmoothingEnable","s1aelock","uc_AutoLockMode"}
    fields = {f.tag for s in SETTINGS for f in s.fields}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert pointer(0x63be0c7c,0x63be0c7e,"r0") == 0x64407c40
        assert insn(0x63be0c80) == ("bx","lr")
        for setting in SETTINGS:
            row = (setting.command_id,setting.writer|1,0,setting.checker|1)
            assert db.execute(
                "SELECT command_id,handler,flag,checker FROM command WHERE command_id=?",
                (setting.command_id,)
            ).fetchall() == [row]
            assert unpack_from("<4I",image,setting.row-BASE) == row
            offset = 0x63f8683e + 6*(setting.command_id-0x4000)-BASE
            assert image[offset:offset+6] == pack("<HBBBB",setting.command_id,0,0,1,0)
            writer = setting.writer
            first = setting.fields[0]
            delta = first.saved-0x64407c40
            if setting.extra_saved:
                assert pointer(writer,writer+4,"r2") == 0x64407c40
                for address,mnemonic,args in meter_stores:
                    assert insn(address) == (mnemonic,args)
                gate = (writer+12,writer+22,writer+28,writer+32,writer+36,writer+50)
            elif first.input_width == 2:
                assert pointer(writer+12,writer+16,"r2") == 0x64407c40
                assert insn(writer+2) == ("ldrb","r1, [r0, #9]")
                assert insn(writer+4) == ("ldrb","r2, [r0, #8]")
                assert insn(writer+8) == ("orr.w","r1, r2, r1, lsl #8")
                assert insn(writer+18) == ("strh.w",f"r1, [r2, #{delta:#x}]")
                gate = (writer+6,writer+14,writer+22,writer+26,writer+30,writer+44)
            else:
                assert pointer(writer,writer+4,"r2") == 0x64407c40
                assert insn(writer+6) == ("ldrb","r1, [r0, #8]")
                store = "str.w" if first.state_width == 4 else "strb.w"
                assert insn(writer+10) == (store,f"r1, [r2, #{delta:#x}]")
                gate = (writer+8,writer+14,writer+16,writer+20,writer+24,writer+38)
            load,add,offset,read,test,done = gate
            assert (pointer(load,add,"r3")+literal(offset,"r2"))&0xffffffff == 0x645a6be0
            assert insn(read) == ("ldrb.w","r3, [r3, #0x32]")
            assert insn(test) == ("tst.w","r3, #1")
            assert insn(test+4) == ("beq",f"#{done:#x}")
            assert insn(done) == ("movs","r0, #1")
            assert insn(setting.checker+6) == ("bl","#0x63be0c7c")
            gate_reg = "r6" if len(setting.fields)>1 else "r5"
            assert insn(setting.checker+10) == ("cmp",f"{gate_reg}, #1")
            gate_branch = setting.checker+(14 if gate_reg=="r6" else 12)
            assert insn(gate_branch) == ("bne",f"#{setting.fields[-1].compare+20:#x}")
            for i, f in enumerate(setting.fields):
                site = f.compare
                read = site-6 if f.input_width == 1 else site-8
                saved_load = {1:"ldrb.w",2:"ldrh.w",4:"ldr.w"}[f.state_width]
                base_register = "r0" if i == 0 else "r5"
                assert insn(read) == (saved_load,f"r2, [{base_register}, #{f.saved-0x64407c40:#x}]")
                if f.input_width == 1:
                    assert insn(read+4) == ("ldrb",f"r3, [r4, #{f.input_offset}]")
                else:
                    assert insn(read-4) == ("ldrb","r1, [r4, #9]")
                    assert insn(read-2) == ("ldrb","r3, [r4, #8]")
                    assert insn(read+4) == ("orr.w","r3, r3, r1, lsl #8")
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
