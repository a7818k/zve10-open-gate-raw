# E2103 — Native focus adjustment and background-defocus preference diagnostics

E1942 identifies the three focus adjustment comparison sites and their first mismatch operands at logger entry. E0771 identifies the background-defocus comparison. This study verifies their original local writer stores and the complete first native formatted text. Each single-format S9R tag is DECOMPILED on merged `14eada64` and integration `7b676e10`.

| Tag | Writer | Checker | Request | Saved | Compare | Format |
| --- | --- | --- | --- | --- | --- | --- |
| `af_adjust_mode` | `0x63bdd220` | `0x63bd8844` | +8 u8 | `0x64408154` u32 | `0x63bd885a` | `0x63f7ff30` |
| `af_adjust_value_user` | same | same | +9 s8 | `0x64408158` s8 | `0x63bd8872` | `0x63f7ff6b` |
| `af_adjust_value_service` | same | same | +0x14 s8 | `0x64408163` s8 | `0x63bd888a` | `0x63f7ffac` |
| `defocus_cont` | `0x63bdd390` | `0x63bd87a8` | +8 u8 | `0x6440814c` u32 | `0x63bd87bc` | `0x63f7fe76` |

The focus adjustment writer first stores +9 as a byte, then stores +8 as a zero-extended word. It copies +0xa through +0x14 into consecutive bytes at `0x64408159` through `0x64408163`. The checker ignores the ten intervening bytes and reads the three listed fields in mode, user, service order. The two value comparisons sign-extend both bytes before comparison and formatting. Both mode and defocus compare the whole saved word to a zero-extended request byte. Their stock formatter prints the current word as signed decimal and the request byte as nonnegative decimal. Staged wide words are checker-only controls. On the packaged bit-0-clear trace setting at `0x6433351a`, both writers return 1. Ordered writes and neighboring byte canaries are checked on every run.

Primary rows `0x64577b08` and `0x64577ad8` contain IDs `0x4083` and `0x407d`, both with primary flag 0 and separate policy suffix `00 00 01 00`. Full marker 1 is a direct checker fixture. Equality or any tested alternate marker returns natively with R0=`0x64407c40` and restored SP. The comparison uses exact marker equality. The first two focus mismatches transfer via linked calls, preserving the exact original Thumb continuation at logger entry. Third focus mismatch and defocus mismatch restore the checker frame and tail-branch with incoming LR. Original format and checker-name addresses, raw operand registers, full 129-byte rendered buffer and length are checked through the first native formatted handoff at `0x6393f794`. The consumer never executes. Reports after a first mismatch and actual photographic adjustment lie outside this proof. The service-named byte is only a stored numeric value in this experiment. `focus_hold_mode` remains held at E1902's state-dependent external call boundary.

Both independently extracted stock images are 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each run checks 3,426 native writer returns and checker trials, including 2,070 complete first formatted reports and 1,356 native quiet returns. Fixtures cover all encodings of every writer byte, equal/adjacent/complemented operands, all mismatch masks at seven independently supplied marker values, and sampled wide current words. Each of the ten unrelated focus-bank bytes differs between saved and requested data in every checker run. The identical receipt SHA-256 is `75a945a66e6bcd794496c4c815188cc01fcdd2cca29da4fb8abdc0ff30ad4d96`. The four grades apply to first-report diagnostics only.

## Reproduction

Place both Python scripts together and use Unicorn 2.1.4 and Capstone 5.0.7 with assertions enabled. Run from the repository root.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python membership.py "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite"
python membership.py "$IMAGE_B" "$INDEX_DIR/avcam_map.sqlite"
python verify.py "$IMAGE_A" > receipt.json
python verify.py "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

### verify.py

```python
"""Replay two original local AF and defocus preference checkers on the identity-checked stock image."""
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
SAVED, SAVED_END = 0x6440814c, 0x64408164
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


SETTINGS = (
    Setting(0x4083,"CheckSetAfAdjust",0x63f862c4,0x63bdd220,0x63bd8844,0x64577b08,(
        Field("af_adjust_mode",0x63f7ff30,0x63bd885a,0x64408154,4,8,1),
        Field("af_adjust_value_user",0x63f7ff6b,0x63bd8872,0x64408158,1,9,1,8),
        Field("af_adjust_value_service",0x63f7ffac,0x63bd888a,0x64408163,1,20,1,8)),(1,0,2)),
    Setting(0x407d,"CheckSetBackgroundDefocusControl",0x63f86459,0x63bdd390,0x63bd87a8,0x64577ad8,(
        Field("defocus_cont",0x63f7fe76,0x63bd87bc,0x6440814c,4,8,1),),(0,)),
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

    def run(self, setting, old, new, marker, staged=None, controls=bytes(range(10))):
        vm = self.vm
        fields = setting.fields
        for addr, size in ((LOCALE, 54), (INIT, 8)):
            vm.mem_write(addr, self.original(addr, size))
        vm.mem_write(STACK, b"\xa5"*8192)
        start = SAVED-4
        record = bytearray((0x47 + i*13) & 255 for i in range(SAVED_END-start+4))
        vm.mem_write(start, bytes(record))

        def request(values, unrelated):
            body = bytearray(b"\x97"*32)
            if setting.command_id == 0x4083:
                body[10:20] = unrelated
            for f,v in zip(fields,values):
                body[f.input_offset:f.input_offset+f.input_width] = v.to_bytes(f.input_width,"little")
            vm.mem_write(INPUT, bytes(body))
            vm.reg_write(REGS[0], INPUT)

        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        self.text = self.buffer = self.length = None
        request(old, controls)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.writer|1, END, count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls
        saved = tuple(old)
        stores = [(fields[i].saved,fields[i].state_width,old[i]) for i in setting.order]
        if setting.command_id == 0x4083:
            stores[2:2] = [(0x64408159+i,1,value) for i,value in enumerate(controls)]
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
        request(new, bytes(b^255 for b in controls))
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
        if setting.command_id == 0x4083:
            for value in range(256):
                controls = bytes((value+17*i)&255 for i in range(10))
                results.append(replay.run(setting,anchors,anchors,1,controls=controls))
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

from verify import BASE, LOGGER, SETTINGS, SHA

WRITER_STORES = (
    ((0x10,"strb.w","r4, [r2, #0x518]"),(0x1a,"str.w","r1, [r2, #0x514]"),
     (0x1e,"strb.w","r4, [r2, #0x519]"),(0x28,"strb.w","sl, [r2, #0x51a]"),
     (0x30,"strb.w","sb, [r2, #0x51b]"),(0x38,"strb.w","r8, [r2, #0x51c]"),
     (0x40,"strb.w","ip, [r2, #0x51d]"),(0x46,"strb.w","r7, [r2, #0x51e]"),
     (0x4c,"strb.w","r6, [r2, #0x51f]"),(0x52,"strb.w","r5, [r2, #0x520]"),
     (0x58,"strb.w","r4, [r2, #0x521]"),(0x60,"strb.w","fp, [r2, #0x522]"),
     (0x66,"strb.w","r0, [r2, #0x523]")),
    ((10,"str.w","r1, [r2, #0x50c]"),),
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
            add = 6 if s.command_id==0x4083 else 4
            assert pc_pointer(s.writer,s.writer+add,"r2") == 0x64407c40
            for offset, mnemonic, args in stores:
                assert insn(s.writer+offset) == (mnemonic,args)
            done = 0xba if s.command_id==0x4083 else 38
            assert insn(s.writer+done) == ("movs","r0, #1")
            assert insn(s.writer+done+(4 if s.command_id==0x4083 else 2))[0] in ("pop","pop.w")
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
                assert insn(pc-(4 if f.signed_bits else 2)) == (
                    "ldrsb.w" if f.signed_bits else "ldrb",f"r3, [r4, #{f.input_offset:#x}]" if f.input_offset>=10 else f"r3, [r4, #{f.input_offset}]")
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
                            sys.argv[3:] or ["14eada64","7b676e10"]),indent=2))
```
