# E2096 — Six local flash exposure preference diagnostics in ILCE-6400

E0771 and E0780 located the comparison operands and format strings. E2063 verified the separate manual flash level and long-flash mode. This replay follows six other canonical formats through their first complete stock formatter handoff. It uses private byte records on a local ARM emulator.

| Tag | Writer | Checker | Compare | Saved storage | Request byte | Format |
|---|---|---|---|---|---|---|
| `StrobeMode` | `0x63bdeb9c` | `0x63bd6d70` | `0x63bd6d86` | `0x64408064`, word | `+8` u8 | `0x63f7d988` |
| `sc_StrobeEvShift` | `0x63bdea38` | `0x63bd6e4c` | `0x63bd6e64` | `0x64408074`, s8 | `+8` s8 | `0x63f7daaf` |
| `StrobeEvStep` | `0x63bdea38` | `0x63bd6e4c` | `0x63bd6e7a` | `0x64408078`, word | `+9` u8 | `0x63f7daec` |
| `b_StrobeChargeEnable` | `0x63bde540` | `0x63bd70d8` | `0x63bd70f2` | `0x6440807c`, boolean byte | `+8` raw u8 | `0x63f7dde1` |
| `b_StrobePopup` | `0x63bde500` | `0x63bd7110` | `0x63bd712a` | `0x6440807d`, boolean byte | `+8` raw u8 | `0x63f7de22` |
| `StrobeControlMode` | `0x63bdd3cc` | `0x63bd8774` | `0x63bd8788` | `0x6440809c`, word | `+8` u8 | `0x63f7fe38` |

The five original writers return 1 with the stock trace byte at `0x6433351a` bit 0 clear. The active writes are ordered and neighboring fixture bytes are checked. The mode writer stores a second byte as a zero-extended word at `0x64408068`, then increments the byte at `0x6440806c` modulo 256. The EV writer stores the raw signed-shift representation and zero-extends the step. The two boolean writers store 0 or 1 according to whether their raw input is zero. Their checkers compare the saved byte to the same normalized request, but the formatted request is the original unsigned byte. Thus saved 0 and request 255 reports `cur:0 req:255`. Saved 1 and request 255 returns quietly. The other word checkers compare the full word against a zero-extended byte and render the saved word as signed decimal. Wide words and noncanonical saved boolean bytes are explicitly staged checker tests.

All five stock primary row flags are zero. The separately stored policy bytes after each little-endian ID are `00 00 01 00`. Direct checker marker 1 was supplied explicitly; seven markers (0, 1, 2, 255, 0x101, 0x10001, and 0xffffffff) were tested against every mismatch mask. Equal/inactive paths return to the sentinel with the original shared base in R0. In the compound checkers, Mode precedes its second raw mode field, and EV shift precedes EV step. Both mismatch masks produce the first field's report. The second report is proven independently with the first field equal. The wireless-named field is solely a numeric control for priority, with its existing grade preserved.

Reporter entry `0x6393ff0c` checks the original format and checker-name pointers, values and link register. Native formatting produces the full text, length and zero tail at `0x6393ff30`. The run stops at the first formatted handoff `0x6393f794` on the original argument triple. First-field continuations after a report and any subsequent behavior lie beyond this bound. The proposed tag grades apply to the local setting diagnostics, with no grade for a writer, command, flash operation, or external accessory. Both of the independently extracted images matched the pinned 16,674,456-byte SHA-256.

The portable scripts require Python with Unicorn and Capstone, and a corrected Phase-0 index for the same image for membership. Use normal Python assertion mode. Membership checks both published ledger baselines by default. Run the native verifier on each independent extraction and compare the receipts.

```sh
python membership.py "$IMAGE_A" "$INDEX"
python membership.py "$IMAGE_B" "$INDEX"
python verify.py "$IMAGE_A" > receipt.json
python verify.py "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

Each run has 6,834 cases, including 3,139 first formatted reports and 3,695 quiet returns. Cases cover every writer input byte, every initial counter byte, equality and first-mismatch masks, zero/nonzero normalization across every raw byte, and sampled independently staged wide/current values. The common receipt SHA-256 is `ded6af17ce2d356b79c3d78ff1d14bfada50d1eb21a6c34fe90d20779ccc6ab0`.

### verify.py

```python
"""Replay five original local flash preference checkers on the identity-checked stock image."""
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
SAVED, SAVED_END = 0x64408064, 0x644080a0
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bde000, 0x63bdd000, 0x63bd7000, 0x63bd8000, 0x63bd6000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7d000, 0x63f7f000,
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


COUNTER = 0x6440806c
SETTINGS = (
    Setting(0x4021,"CheckSetStrobeMode",0x63f86519,0x63bdeb9c,0x63bd6d70,0x64577538,(
        Field("StrobeMode",0x63f7d988,0x63bd6d86,0x64408064,4,8,1),
        Field("StrobeWirelessMode",0x63f7d9bf,0x63bd6d9c,0x64408068,4,9,1)),(0,1)),
    Setting(0x4024,"CheckSetStrobeEvShift",0x63f85820,0x63bdea38,0x63bd6e4c,0x64577568,(
        Field("sc_StrobeEvShift",0x63f7daaf,0x63bd6e64,0x64408074,1,8,1,8),
        Field("StrobeEvStep",0x63f7daec,0x63bd6e7a,0x64408078,4,9,1)),(0,1)),
    Setting(0x402c,"CheckSetStrobeChargeEnable",0x63f86056,0x63bde540,0x63bd70d8,0x645775e8,(
        Field("b_StrobeChargeEnable",0x63f7dde1,0x63bd70f2,0x6440807c,1,8,1),),(0,)),
    Setting(0x402d,"CheckSetStrobePopup",0x63f86445,0x63bde500,0x63bd7110,0x645775f8,(
        Field("b_StrobePopup",0x63f7de22,0x63bd712a,0x6440807d,1,8,1),),(0,)),
    Setting(0x407c,"CheckSetStrobeControlMode",0x63f85d5b,0x63bdd3cc,0x63bd8774,0x64577ac8,(
        Field("StrobeControlMode",0x63f7fe38,0x63bd8788,0x6440809c,4,8,1),),(0,)),
)
BOOLEAN = {0x402c,0x402d}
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

    def run(self, setting, old, new, marker, staged=None, counter=0):
        vm = self.vm
        fields = setting.fields
        for addr, size in ((LOCALE, 54), (INIT, 8)):
            vm.mem_write(addr, self.original(addr, size))
        vm.mem_write(STACK, b"\xa5"*8192)
        start = SAVED-4
        record = bytearray((0x47 + i*13) & 255 for i in range(SAVED_END-start+4))
        record[COUNTER-start] = counter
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
        boolean = setting.command_id in BOOLEAN
        saved = tuple(int(bool(value)) for value in old) if boolean else tuple(old)
        stores = [(fields[i].saved,fields[i].state_width,saved[i]) for i in setting.order]
        count_reads = []
        if setting.command_id == 0x4021:
            stores.append((COUNTER,1,(counter+1)&255))
            count_reads.append((COUNTER,1))
        assert self.stores == stores
        assert self.reads == count_reads
        self.reads.clear()
        assert self.gate_reads == [(0x6433351a,1)]
        for address,width,value in stores:
            at = address-start
            record[at:at+width] = value.to_bytes(width,"little")
        assert vm.mem_read(start, len(record)) == record

        if staged is not None:
            lane, word = staged
            field = fields[lane]
            assert field.state_width == (1 if boolean else 4) and field.input_width == 1
            vm.mem_write(field.saved, word.to_bytes(field.state_width,"little"))
            at = field.saved-start
            record[at:at+field.state_width] = word.to_bytes(field.state_width,"little")
            saved = tuple(word if i == lane else value for i,value in enumerate(saved))
        request(new)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.checker|1, END, count=48000)
        index = next((i for i,(a,b) in enumerate(zip(saved,new)) if a != (int(bool(b)) if boolean else b)), None) if marker == 1 else None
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
        if setting.command_id == 0x4021:
            for counter in range(256):
                results.append(replay.run(setting,anchors,anchors,1,counter=counter))
        if setting.command_id in BOOLEAN:
            for value in range(256):
                results.append(replay.run(setting,[0],[value],1))
                results.append(replay.run(setting,[1],[value],1))
            for raw, requested in product((2,127,128,255),(0,1,255)):
                results.append(replay.run(setting,[0],[requested],1,staged=(0,raw)))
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

from verify import BASE, BOOLEAN, COUNTER, LOGGER, SETTINGS, SHA

CONTROL = "StrobeWirelessMode"
WRITER_STORES = (
    ((22, "str.w", "r1, [r5, #0x424]"), (26, "str.w", "r2, [r5, #0x428]"),
     (32, "strb.w", "r3, [r5, #0x42c]")),
    ((10, "strb.w", "r1, [r4, #0x434]"), (20, "str.w", "r2, [r4, #0x438]")),
    ((16, "strb.w", "r1, [r2, #0x43c]"),),
    ((16, "strb.w", "r1, [r2, #0x43d]"),),
    ((10, "str.w", "r1, [r2, #0x45c]"),),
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
            row = (s.command_id,s.writer|1,0,s.checker|1)
            assert unpack_from("<4I",image,s.row-BASE) == row
            assert db.execute("SELECT command_id,handler,flag,checker FROM command WHERE command_id=?",
                              (s.command_id,)).fetchall() == [row]
            policy = 0x63f8683e+6*(s.command_id-0x4000)-BASE
            assert image[policy:policy+6] == pack("<HBBBB",s.command_id,0,0,1,0)
            writer_base = ("r5",2,6) if s.command_id == 0x4021 else (
                ("r4",2,6) if s.command_id == 0x4024 else ("r2",0,4))
            register,load,add = writer_base
            assert pc_pointer(s.writer+load,s.writer+add,register) == 0x64407c40
            for offset, mnemonic, args in stores:
                assert insn(s.writer+offset) == (mnemonic,args)
            done = (56,46,44,44,38)[SETTINGS.index(s)]
            assert insn(s.writer+done) == ("movs","r0, #1")
            assert insn(s.writer+done+2)[0] == "pop"
            assert insn(s.checker+6) == ("bl","#0x63be0c7c")
            compound = len(s.fields) > 1
            assert insn(s.checker+10) == ("cmp","r6, #1" if compound else "r5, #1")
            assert insn(s.checker+(14 if compound else 12)) == ("bne",f"#{s.fields[-1].compare+20:#x}")
            for n,f in enumerate(s.fields):
                pc = f.compare
                boolean = s.command_id in BOOLEAN
                terminal = n == len(s.fields)-1
                assert insn(pc) == ("cmp","r2, r1" if boolean else "r2, r3")
                assert insn(pc+2) == ("beq",f"#{pc+(20 if terminal else 16):#x}")
                assert pc_pointer(pc+4,pc+8,"r0") == f.format_va
                assert pc_pointer(pc+6,pc+10,"r1") == s.label_va
                site = pc+(16 if terminal else 12)
                assert insn(site) == ("b.w" if terminal else "bl",f"#{LOGGER:#x}")
                for va, value in ((f.format_va, f"FW: LiroSeq ParamCheckErr@%s[{f.tag}] cur:%d req:%d"),
                                  (s.label_va, s.label)):
                    raw = value.encode("ascii")+b"\0"
                    assert image[va-BASE:va-BASE+len(raw)] == raw
                if boolean:
                    assert insn(pc-12) == ("ldrb","r3, [r4, #8]")
                    assert insn(pc-6) == ("subs","r1, r3, #0")
                    assert insn(pc-2) == ("movs","r1, #1")
                elif f.signed_bits:
                    assert insn(pc-4) == ("ldrsb.w",f"r3, [r4, #{f.input_offset}]")
                else:
                    assert insn(pc-2) == ("ldrb",f"r3, [r4, #{f.input_offset}]")
                assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",
                                  (f.tag,)).fetchall() == [(f.format_va,)]
                observed[f.tag] = {"owner":hex(s.checker),"site":hex(site),"format":hex(f.format_va)}
    for ref in refs:
        rows = json.loads(subprocess.check_output(
            ["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))["items"]["tags"]
        assert {r["tag"]:(r["state"],r["strings"]) for r in rows if r["tag"] in observed} == (
            dict.fromkeys(observed,("DECOMPILED",1)))
    return {"tags":observed,"prior_revisions":refs,"ungraded_control":CONTROL,"counter":hex(COUNTER)}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes(),sys.argv[2],
                            sys.argv[3:] or ["14eada64","d62591af"]),indent=2))
```
