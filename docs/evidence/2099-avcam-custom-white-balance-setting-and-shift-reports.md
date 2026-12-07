# E2099 — Native custom white-balance display preference and two bounded channel reports

E0771 identifies the three comparison formats on the packaged ILCE-6400 v2.00 ORIL. E1902 already identifies the Request Custom WB Data local stores and comparison. This replay observes the same saved-field origins and checks the complete native first formatted handoff for all three checkers. The three canonical tags are single-format DECOMPILED on both `14eada64` and `d62591af`. The display preference is proposed for SPEC_READY. The two channel reports retain their prior grade because their writers reach an outbound call after the observed local stores. E2049 already verifies both signed-byte sites for `wb_shift_LB` and documents its remaining continuation boundary.

| Tag | Writer | Checker | Compare | Saved word | Format |
| --- | --- | --- | --- | --- | --- |
| `custom_wb_save_ch` | `0x63be0230` | `0x63bd7614` | `0x63bd7628` | `0x644082b0` | `0x63f7e596` |
| `custom_wb_req_data_ch` | `0x63be0328` | `0x63bd7b8c` | `0x63bd7ba0` | `0x644082b8` | `0x63f7ec4d` |
| `custom_wb_setting_display` | `0x63bdcd0c` | `0x63bd8c9c` | `0x63bd8cb0` | `0x644082c0` | `0x63f805ac` |

Each writer zero-extends request byte +8 into its own saved word. On the packaged trace-clear branch the display writer returns 1 with restored SP. The save-channel writer stores byte 1 at `0x644082ac` before the channel word and stops at its first outgoing BL instruction `0x63be0260`. The request-channel writer stores byte 1 at `0x644082bc`, copies the original packaged byte at `0x644d1358` (0) to `0x644082bd`, stores the channel word and stops at outgoing BL instruction `0x63be0362`. Each bounded stop has R0 pointing to the input record and SP 16 bytes below entry. The subsequent direct checker invocation independently supplies its own SP, LR, marker and request while retaining the original local stores. The verifier never executes either outgoing BL. It checks the exact ordered stores and surrounding bytes. The packaged trace byte `0x6433351a` has bit 0 clear.

The primary rows for save and request have flag 1 and policy suffix `00 00 01 01`. The display row has flag 0 and suffix `00 00 01 00`. The checker marker is an independently supplied full word. Exact 1 enables the comparison. Alternate markers return quietly without a saved-field read. The checker reads the full saved word and the unsigned request byte. Equal values return with R0=`0x64407c40` and restored SP. Each single mismatch takes a restored-frame tail branch. At logger entry the verifier checks the original format and owner pointers, both raw operands and the unchanged incoming LR. Signed decimal formatting applies to the saved word, so a separately staged `0xffffffff` prints `-1`, while all request values print nonnegative. Every mismatch is checked through native formatting at `0x6393ff30` to the first handoff at `0x6393f794`, including the full 129-byte buffer, length and handoff arguments. That consumer does not execute.

## Reproduction

Use Python in assertion mode with Unicorn 2.1.4 and Capstone 5.0.7. Save both scripts together and run from the repository root. Use two independently extracted copies of the 16,674,456-byte stock ORIL, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python membership.py "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite"
python membership.py "$IMAGE_B" "$INDEX_DIR/avcam_map.sqlite"
python verify.py "$IMAGE_A" > receipt.json
python verify.py "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

Each extraction reproduces 2,388 cases, comprising 1,560 complete first formatted handoffs and 828 quiet returns. Each setting sweeps all 256 writer bytes with equal, adjacent and complemented requests, checks both comparison masks against seven marker words, and samples independently staged wide saved words at active and inactive markers. The matching receipt SHA-256 is `b3e1c164376b8ecea22fc849caa9c6475d60e0b69d8caa5387106a40a5bed9ea`. The display grade applies only to the local preference storage and format. Subsequent display, calibration, capture and persistent storage behavior lie outside these experiments.

### verify.py

```python
"""Replay three original local white-balance preference checkers on the identity-checked stock image."""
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
SAVED, SAVED_END = 0x644082ac, 0x644082c4
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdc000, 0x63bd7000, 0x63bd8000, 0x63bd6000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7e000, 0x63f80000, 0x644d1000,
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
    signed_bits: int = 0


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


SETTINGS = (
    Setting(0x4035,"CheckSetCustomWBSave",0x63f85f83,0x63be0230,0x63bd7614,0x645776c8,(
        Field("custom_wb_save_ch",0x63f7e596,0x63bd7628,0x644082b0,4,8,1),),(0,)),
    Setting(0x4052,"CheckSetReqCustomWBData",0x63f8652c,0x63be0328,0x63bd7b8c,0x64577858,(
        Field("custom_wb_req_data_ch",0x63f7ec4d,0x63bd7ba0,0x644082b8,4,8,1),),(0,)),
    Setting(0x409c,"CheckSetCWBSettingDisplay",0x63f85b53,0x63bdcd0c,0x63bd8c9c,0x64577c38,(
        Field("custom_wb_setting_display",0x63f805ac,0x63bd8cb0,0x644082c0,4,8,1),),(0,)),
)
WRITER_STOP = {0x4035:0x63be0260, 0x4052:0x63be0362}
PACKAGED_BYTE = 0x644d1358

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

    def run(self, setting, old, new, marker, staged=None):
        vm = self.vm
        fields = setting.fields
        for addr, size in ((LOCALE, 54), (INIT, 8)):
            vm.mem_write(addr, self.original(addr, size))
        vm.mem_write(STACK, b"\xa5"*8192)
        start = SAVED-4
        record = bytearray((0x47 + i*13) & 255 for i in range(SAVED_END-start+4))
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
        stop = WRITER_STOP.get(setting.command_id,END)
        vm.emu_start(setting.writer|1, stop, count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop and not self.calls
        stores = [(fields[i].saved,fields[i].state_width,old[i]) for i in setting.order]
        if setting.command_id == 0x4035:
            stores.insert(0,(0x644082ac,1,1))
        elif setting.command_id == 0x4052:
            assert self.original(PACKAGED_BYTE,1) == b"\0"
            stores[:0] = [(0x644082bc,1,1),(0x644082bd,1,0)]
        if stop == END:
            assert vm.reg_read(REGS[0]) == 1 and vm.reg_read(arm.UC_ARM_REG_SP) == SP
        else:
            assert vm.reg_read(REGS[0]) == INPUT and vm.reg_read(arm.UC_ARM_REG_SP) == SP-16
        saved = tuple(old)
        assert self.stores == stores
        assert not self.reads
        self.reads.clear()
        assert self.gate_reads == [(0x6433351a,1)]
        for address,width,value in stores:
            at = address-start
            record[at:at+width] = value.to_bytes(width,"little")
        assert vm.mem_read(start, len(record)) == record

        if staged is not None:
            lane, word = staged
            field = fields[lane]
            assert field.state_width == 4 and field.input_width == 1
            vm.mem_write(field.saved, word.to_bytes(field.state_width,"little"))
            at = field.saved-start
            record[at:at+field.state_width] = word.to_bytes(field.state_width,"little")
            saved = tuple(word if i == lane else value for i,value in enumerate(saved))
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        request(new)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.checker|1, END, count=48000)
        index = next((i for i,(a,b) in enumerate(zip(saved,new)) if a != b), None) if marker == 1 else None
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
        lhs = signed(saved[index], f.signed_bits or 32)
        rhs = signed(new[index], f.signed_bits or 32)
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
        anchors = tuple(0x83 if limit==255 else 0x2404ab78 for limit in limits)
        for i,limit in enumerate(limits):
            values = range(256) if limit==255 else sorted({
                0,1,0x7fffffff,0x80000000,0xffffffff,
                *(0x2404ab78 & ~(255 << (8*j)) | value << (8*j)
                  for j,value in product(range(4),range(256))),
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
        for lane, field in enumerate(setting.fields):
            if field.state_width == 4 and field.input_width == 1:
                for word,marker in product(
                    (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff),(1,0x101)
                ):
                    old = tuple(word&255 if i==lane else value for i,value in enumerate(anchors))
                    results.append(replay.run(setting,old,old,marker,staged=(lane,word)))
        digest.update(json.dumps(results).encode())
        counts[hex(setting.command_id)] = [len(results), sum(map(bool,results)), results.count("")]
    return {"image_sha256":SHA,"counts":counts,"cases":sum(v[0] for v in counts.values()),
            "formatted":sum(v[1] for v in counts.values()), "quiet_returns":sum(v[2] for v in counts.values()),
            "result_sha256":digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Check canonical rows, local original sites, and pre-existing grades."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

from verify import BASE, LOGGER, PACKAGED_BYTE, SETTINGS, SHA, WRITER_STOP

WRITER_STORES = (
    ((14, "strb.w", "r1, [r0, #0x66c]"), (20, "str.w", "r2, [r0, #0x670]")),
    ((18, "strb.w", "r1, [r0, #0x67c]"), (24, "strb.w", "r2, [r0, #0x67d]"),
     (30, "str.w", "r2, [r0, #0x678]")),
    ((10, "str.w", "r1, [r2, #0x680]"),),
)


def verify(image, index, refs):
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def insn(pc):
        i = next(decoder.disasm(image[pc-BASE:pc-BASE+4], pc))
        return i.mnemonic, i.op_str

    def pc_pointer(load, add, reg):
        op, args = insn(load)
        assert op == "ldr" and args.startswith(reg + ", [pc, #")
        assert insn(add) == ("add", reg + ", pc")
        literal = ((load+4)&~3)+int(args.split("#")[1][:-1], 0)
        return (unpack_from("<I", image, literal-BASE)[0]+add+4)&0xffffffff

    observed = {}
    assert pc_pointer(0x63be0c7c, 0x63be0c7e, "r0") == 0x64407c40
    assert insn(0x63be0c80) == ("bx","lr")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        for s, stores in zip(SETTINGS, WRITER_STORES):
            flag = int(s.command_id in WRITER_STOP)
            row = (s.command_id,s.writer|1,flag,s.checker|1)
            assert unpack_from("<4I",image,s.row-BASE) == row
            assert db.execute("SELECT command_id,handler,flag,checker FROM command WHERE command_id=?",
                              (s.command_id,)).fetchall() == [row]
            policy = 0x63f8683e+6*(s.command_id-0x4000)-BASE
            assert image[policy:policy+6] == pack("<HBBBB",s.command_id,0,0,1,flag)
            load,add,register = {
                0x4035:(4,10,"r0"), 0x4052:(10,14,"r0"), 0x409c:(0,4,"r2")
            }[s.command_id]
            assert pc_pointer(s.writer+load,s.writer+add,register) == 0x64407c40
            for offset, mnemonic, args in stores:
                assert insn(s.writer+offset) == (mnemonic,args)
            if flag:
                assert insn(WRITER_STOP[s.command_id]) == ("bl","#0x63dc41e0")
            else:
                assert insn(s.writer+38) == ("movs","r0, #1")
                assert insn(s.writer+40) == ("pop","{r3, pc}")
            if s.command_id == 0x4052:
                assert pc_pointer(0x63be0328,0x63be032e,"r2") == PACKAGED_BYTE
                assert insn(0x63be0334) == ("ldrb","r2, [r2]")
                assert image[PACKAGED_BYTE-BASE] == 0
            assert insn(s.checker+6) == ("bl","#0x63be0c7c")
            compound = len(s.fields) > 1
            assert insn(s.checker+10) == ("cmp","r6, #1" if compound else "r5, #1")
            assert insn(s.checker+(14 if compound else 12)) == ("bne",f"#{s.fields[-1].compare+20:#x}")
            for n,f in enumerate(s.fields):
                pc = f.compare
                terminal = n == len(s.fields)-1
                assert insn(pc) == ("cmp","r2, r3")
                assert insn(pc+2) == ("beq",f"#{pc+(20 if terminal else 16):#x}")
                assert pc_pointer(pc+4,pc+8,"r0") == f.format_va
                assert pc_pointer(pc+6,pc+10,"r1") == s.label_va
                site = pc+(16 if terminal else 12)
                assert insn(site) == ("b.w" if terminal else "bl",f"#{LOGGER:#x}")
                for va, value in ((f.format_va, f"FW: LiroSeq ParamCheckErr@%s[{f.tag}] cur:%d req:%d"),
                                  (s.label_va, s.label)):
                    raw = value.encode("ascii")+b"\0"
                    assert image[va-BASE:va-BASE+len(raw)] == raw
                assert insn(pc-2) == ("ldrb",f"r3, [r4, #{f.input_offset}]")
                assert insn(pc-6) == ("ldr.w",f"r2, [r0, #{f.saved-0x64407c40:#x}]")
                assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",
                                  (f.tag,)).fetchall() == [(f.format_va,)]
                observed[f.tag] = {"owner":hex(s.checker),"site":hex(site),"format":hex(f.format_va)}
    for ref in refs:
        rows = json.loads(subprocess.check_output(
            ["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))["items"]["tags"]
        assert {r["tag"]:(r["state"],r["strings"]) for r in rows if r["tag"] in observed} == (
            dict.fromkeys(observed,("DECOMPILED",1)))
    return {"tags":observed,"prior_revisions":refs}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes(),sys.argv[2],
                            sys.argv[3:] or ["14eada64","d62591af"]),indent=2))
```
