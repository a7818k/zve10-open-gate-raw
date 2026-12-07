# E2090 — Native shutter and ISO preference storage and first diagnostics

E0771 establishes the comparison operands for nine single-format S9R tags in five original settings records. Each tag is DECOMPILED on merged `14eada64` and integration `8b4bdc91`. As in E2087, the proposed SPEC_READY grade covers each tag's complete local **first** report, including its eligibility and exact formatting.

| Owner | ID | Primary row | Original writer / checker |
| --- | ---: | ---: | --- |
| `CheckSetIsoAutoMinShutSpeed` | `0x4104` | `0x64578248` | `0x63bdbb48` / `0x63bda844` |
| `CheckSetAgcLimit` | `0x406a` | `0x64577998` | `0x63bde7c4` / `0x63bd845c` |
| `CheckSetPShiftDrive` | `0x4022` | `0x64577548` | `0x63bdeb48` / `0x63bd6dc4` |
| `CheckSetShutDriveMode` | `0x406c` | `0x645779b8` | `0x63bde74c` / `0x63bd84e4` |
| `CheckSetShutLowLimit` | `0x40ce` | `0x64577ef8` | `0x63bdc4e0` / `0x63bd9824` |

| Tag | Request | Saved | Compare | Format |
| --- | --- | --- | ---: | ---: |
| `isoAutoMinShutSpeedMode` | +8 u8 | `0x64407f2c` u32 | `0x63bda85a` | `0x63f828bc` |
| `ul_IsoAutoMinShutSpeedDenom` | +9..+12 LE u32 | `0x64407f30` u32 | `0x63bda882` | `0x63f82900` |
| `us_IsoAutoMinShutSpeedNumer` | +13..+14 LE u16 | `0x64407f34` u16 | `0x63bda89e` | `0x63f82948` |
| `sc_AgcLimit` | +8 s8 | `0x64407e8c` s8 | `0x63bd8474` | `0x63f7fa63` |
| `uc_AgcLimitMode` | +9 u8 | `0x64407e8d` u8 | `0x63bd848a` | `0x63f7fa9b` |
| `sc_PShiftDrive` | +8 s8 | `0x64407e4b` s8 | `0x63bd6ddc` | `0x63f7d9fe` |
| `uc_PShiftTimeout` | +9 u8 | `0x64407e4e` u8 | `0x63bd6df2` | `0x63f7da39` |
| `uc_ShutDriveMode` | +8 u8 | `0x64407e70` u8 | `0x63bd84f8` | `0x63f7fb14` |
| `ul_ShutLowLimit` | +8..+11 LE u32 | `0x64407edc` u32 | `0x63bd984a` | `0x63f81502` |

The primary rows hold the matching ID, odd writer pointer, zero flag word and odd checker pointer. The corrected index preserves the zero flags. The separate policy row at `0x63f8683e + 6*(id-0x4000)` holds the little-endian ID followed by `00 00 01 00`. Marker one is supplied directly in the checker fixtures. Dispatch remains outside the evidence.

The ISO writer zero-extends the mode byte, then assembles and stores the denominator word and numerator halfword in order. The AGC writer reads the byte at `0x64407e8e`, saves the raw limit, stores the incremented byte modulo 256, then saves the mode. The P Shift writer reads byte `0x64407e4c`, saves the raw drive byte, clears byte `0x64407e4d`, saves timeout, then stores the counter increment modulo 256. The shutter drive mode writes a single byte. The shutter low limit assembles four bytes and writes one word. Each quiet writer reads the packaged flag at `0x6433351a`, where bit 0 is clear, and returns 1. The harness checks exact read and write widths, store order and the full surrounding private record. The optional writer trace paths remain outside the replay.

Each checker uses full marker one to authorize the local comparisons. ISO visits mode, denominator and numerator in that order. AGC compares limit before mode. P Shift compares drive before timeout. These rules determine which tag can appear first, including simultaneous differences. Equal records and all tested alternate markers return saved base `0x64407c40` quietly with restored SP. A mismatch reaches the stock formatter with the exact PIC-resolved format and label pointers, and with both raw word operands as appropriate. The AGC limit and P Shift drive operands are sign-extended s8. Full words are displayed as signed s32, while byte and halfword unsigned operands are nonnegative decimal. The mode and denominator reporters in the ISO checker, and the limit and drive reporters in the other shared checkers, use BL with exact original continuation LR. Each last report restores the checker frame and tail-branches using the incoming caller LR. The harness stops at the first consumer `0x6393f794` and verifies complete formatter text, length, NUL and padding. The consumer never executes in this replay. Subsequent reports after return are open. All nine tags have one canonical string, and six missing generic string-xref entries are independently anchored by the original PIC calculations.

The corpus covers every byte encoding for each 8-bit field and all old counter bytes for both wrapping updates. It varies every byte lane of each packed word or halfword independently and adds explicit endpoint encodings. Equal, complementary and adjacent pairs are checked. All mismatch masks occur for each of the three multi-field owners, with marker one and six alternate full marker values. Seven separate wider ISO mode words are staged after the native writer returns, paired with matching low request bytes and alternate-marker controls. Those staged words distinguish full-width checking and signed rendering from the quiet writer's zero-extended byte output.

Both stock images are 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each receipt records 12,978 writer returns and 12,978 checker trials, comprising 8,230 formatted stops and 4,748 quiet returns. Twin receipt SHA-256 is `928b96504c0a526c106bb78b4ee1a4b9da7015fbd3ab0f1c6ba19d9fcdceb2b2`. Credit applies only to the listed local diagnostics. Numeric interpretation as a user-facing exposure, downstream behavior, and physical shutter or sensor effects remain open.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the Python blocks as `verify.py` and `membership.py` together in `PACKET`. Build the corrected SQLite index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/shutter-iso-r46-index` and run from the repository root. Membership defaults to merged `14eada64`. Append `14eada64 8b4bdc91` to also verify the integration baseline if its object is available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay nine local shutter and ISO preference diagnostics on the identity-checked stock image."""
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
SAVED, SAVED_END = 0x64407e4b, 0x64407f36
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdb000, 0x63bd8000, 0x63bda000, 0x63bdc000, 0x63bde000, 0x63bd6000, 0x63bd9000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7d000, 0x63f7f000, 0x63f81000, 0x63f82000,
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
    clear: int = 0


SETTINGS = (
    Setting(0x4104,"CheckSetIsoAutoMinShutSpeed",0x63f86299,0x63bdbb48,0x63bda844,0x64578248,(
        Field("isoAutoMinShutSpeedMode",0x63f828bc,0x63bda85a,0x64407f2c,4,8,1),
        Field("ul_IsoAutoMinShutSpeedDenom",0x63f82900,0x63bda882,0x64407f30,4,9,4),
        Field("us_IsoAutoMinShutSpeedNumer",0x63f82948,0x63bda89e,0x64407f34,2,13,2)),(0,1,2)),
    Setting(0x406a,"CheckSetAgcLimit",0x63f85965,0x63bde7c4,0x63bd845c,0x64577998,(
        Field("sc_AgcLimit",0x63f7fa63,0x63bd8474,0x64407e8c,1,8,1,True),
        Field("uc_AgcLimitMode",0x63f7fa9b,0x63bd848a,0x64407e8d,1,9,1)),(0,-1,1),0x64407e8e),
    Setting(0x4022,"CheckSetPShiftDrive",0x63f8563e,0x63bdeb48,0x63bd6dc4,0x64577548,(
        Field("sc_PShiftDrive",0x63f7d9fe,0x63bd6ddc,0x64407e4b,1,8,1,True),
        Field("uc_PShiftTimeout",0x63f7da39,0x63bd6df2,0x64407e4e,1,9,1)),(0,-2,1,-1),0x64407e4c,0x64407e4d),
    Setting(0x406c,"CheckSetShutDriveMode",0x63f85d0b,0x63bde74c,0x63bd84e4,0x645779b8,(
        Field("uc_ShutDriveMode",0x63f7fb14,0x63bd84f8,0x64407e70,1,8,1),),(0,)),
    Setting(0x40ce,"CheckSetShutLowLimit",0x63f857dc,0x63bdc4e0,0x63bd9824,0x64577ef8,(
        Field("ul_ShutLowLimit",0x63f81502,0x63bd984a,0x64407edc,4,8,4),),(0,)),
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
            elif i == -2:
                stores.append((setting.clear,1,0))
            else:
                stores.append((fields[i].saved,fields[i].state_width,old[i]))
        assert self.stores == stores
        assert self.reads == ([(setting.counter,1)] if setting.counter else [])
        self.reads.clear()
        assert self.gate_reads == [(0x6433351a,1)]
        for address,width,value in stores:
            at = address-start
            record[at:at+width] = value.to_bytes(width,"little")
        assert vm.mem_read(start, len(record)) == record

        if staged is not None:
            field = fields[0]
            assert field.state_width == 4 and field.input_width == 1
            vm.mem_write(field.saved, staged.to_bytes(4,"little"))
            at = field.saved-start
            record[at:at+4] = staged.to_bytes(4,"little")
            old = (staged,*old[1:])
        request(new)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.checker|1, END, count=48000)
        index = next((i for i,(a,b) in enumerate(zip(old,new)) if a != b), None) if marker == 1 else None
        examined = fields if index is None else fields[:index+1]
        assert self.reads == ([(f.saved,f.state_width) for f in examined] if marker == 1 else [])
        assert vm.mem_read(start, len(record)) == record and self.stores == stores
        assert self.gate_reads == [(0x6433351a,1)]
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
        if len(limits) == 3:
            for word,marker in product((0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff),(1,0x101)):
                old = (word&255,*anchors[1:])
                results.append(replay.run(setting,old,old,marker,staged=word))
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
"""Authenticate the stock shutter and ISO preference rows and first-report owners."""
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
        ((0x63bdbb52,"str.w","r1, [r5, #0x2ec]"),
         (0x63bdbb6c,"str.w","r2, [r5, #0x2f0]"),
         (0x63bdbb7a,"strh.w","r3, [r5, #0x2f4]")),
        ((0x63bde7ce,"ldrb.w","r3, [r5, #0x24e]"),
         (0x63bde7d4,"strb.w","r1, [r5, #0x24c]"),
         (0x63bde7da,"adds","r3, #1"),
         (0x63bde7e0,"strb.w","r3, [r5, #0x24e]"),
         (0x63bde7e4,"strb.w","r2, [r5, #0x24d]")),
        ((0x63bdeb52,"ldrb.w","r3, [r5, #0x20c]"),
         (0x63bdeb58,"strb.w","r1, [r5, #0x20b]"),
         (0x63bdeb5e,"movs","r0, #0"),
         (0x63bdeb60,"strb.w","r0, [r5, #0x20d]"),
         (0x63bdeb64,"adds","r3, #1"),
         (0x63bdeb68,"strb.w","r2, [r5, #0x20e]"),
         (0x63bdeb6e,"strb.w","r3, [r5, #0x20c]")),
        ((0x63bde756,"strb.w","r1, [r2, #0x230]"),),
        ((0x63bdc4fe,"str.w","r1, [r2, #0x29c]"),),
    )
    trace = (
        (0x63bdbb50,0x63bdbb56,0x63bdbb78,0x63bdbb80,0x63bdbb84,0x63bdbb92,"r4","r0"),
        (0x63bde7cc,0x63bde7d2,0x63bde7dc,0x63bde7ea,0x63bde7ee,0x63bde7fe,"r4","r0"),
        (0x63bdeb50,0x63bdeb56,0x63bdeb66,0x63bdeb74,0x63bdeb78,0x63bdeb88,"r4","r0"),
        (0x63bde754,0x63bde75a,0x63bde75c,0x63bde760,0x63bde764,0x63bde772,"r3","r2"),
        (0x63bdc4e6,0x63bdc4ee,0x63bdc502,0x63bdc506,0x63bdc50a,0x63bdc518,"r3","r2"),
    )
    saved_pointer = ((0x63bdbb4a,0x63bdbb4e,"r5"),(0x63bde7c6,0x63bde7ca,"r5"),
                     (0x63bdeb4a,0x63bdeb4e,"r5"),(0x63bde74c,0x63bde750,"r2"),
                     (0x63bdc4fa,0x63bdc4fc,"r2"))
    reads = (
        (0x63bda854,0x63bda86e,0x63bda896),
        (0x63bd846c,0x63bd8484),
        (0x63bd6dd4,0x63bd6dec),
        (0x63bd84f2,),
        (0x63bd9836,),
    )
    generic_xrefs = {"sc_AgcLimit","sc_PShiftDrive","uc_ShutDriveMode"}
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
            load,add,offset,read,test,done,register,offset_register = gate
            assert (pointer(load,add,register)+literal(offset,offset_register))&0xffffffff == 0x645a6be0
            trace_reg = "r0" if register == "r4" else "r3"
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
                                                     f"r3, [r4, #{f.input_offset}]")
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
