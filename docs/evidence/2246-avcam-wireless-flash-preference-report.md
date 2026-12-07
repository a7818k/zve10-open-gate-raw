# E2246 — Local StrobeWirelessMode preference report

E2096 verified the two-field writer and used the second format as an unscored priority control. The sole canonical S9R `StrobeWirelessMode` row is DECOMPILED on both `8acf50fd` and `b90eccb0`. The companion `StrobeMode` row already has SPEC_READY credit.

The original writer at `0x63bdeb9c` reads unsigned bytes +8 and +9 from a private record. It saves them as zero-extended words at `0x64408064` and `0x64408068` in that order, then writes the increment of byte `0x6440806c` modulo 256. The stock trace bit is clear. The original reaches its own return with r0=1 and SP restored before every checker invocation. The checker enters separately with the writer output still in private memory. The test checks ordered store widths, original counter and trace reads, and surrounding bytes.

The original checker at `0x63bd6d70` compares the full marker with 1. Other markers bypass both storage reads and return quietly. With marker 1 it compares the first saved word to request byte +8. If that pair differs, the first report wins, including when both fields differ. Its linked report continuation is outside the first-handoff replay. With the first pair equal, the original compares the complete second saved word to the zero-extended +9 byte at `0x63bd6d9c`. Equality returns the saved-record base in r0 and restores SP. A mismatch restores its frame and tail-branches at `0x63bd6dac` with the original caller LR and format `0x63f7d9bf`. The format resolves the original name `CheckSetStrobeMode`. The corrected index associates the sole target format with the PC-relative addition at `0x63bd6da4`.

The replay checks all 65,536 saved/request second-byte pairs, keeping the first pair equal and using all 256 initial counter values, including wrap. Independent controls cover all four mismatch masks, six alternate markers including words with low byte 1, and wide checker-only words staged separately at either lane. A wide saved word can disagree while its low byte equals the request. Its text uses signed decimal, while the zero-extended request remains nonnegative. Each report checks the actual pointer/value registers and link register, complete 129-byte native formatted buffer with NUL, text length and first handoff arguments at `0x6393f794`. The consumer does not execute.

The result supports DECOMPILED → SPEC_READY for the single local diagnostic. The tag spelling is the stock label. Flash operation, wireless behavior, delivery beyond the first formatted handoff and other grades are outside the verified scope.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Both independent ILCE-6400 v2.00 stock ORIL extractions contain 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to `8acf50fd`, and both stock images also pass explicit refs `8acf50fd b90eccb0` after the index. The packaged callback metadata has primary flag zero and policy suffix `00 00 01 00`. Marker-one runs are direct comparison fixtures.

Each extraction reproduces 65,852 writer/checker trials: 65,305 target first reports, 34 companion priority reports and 513 quiet native checker returns. The matching receipt SHA-256 is `984d0fadb979b26f7221abc5d3ced33c3077f5c51d80ebd527fdefebc002eb2f`.

### verify.py

```python
"""Verify the original two-field flash-preference reporter on private numeric records."""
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
)
BOOLEAN = set()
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
    setting, = SETTINGS
    counts = dict(exhaustive_pairs=0, wireless_reports=0, priority_reports=0, quiet_returns=0)
    digest = sha256()

    def check(old, new, marker, counter, staged=None, exhaustive=False):
        result = replay.run(setting,old,new,marker,staged=staged,counter=counter)
        matches = [field.tag for field in setting.fields if f"[{field.tag}]" in result]
        counts["exhaustive_pairs"] += exhaustive
        counts["wireless_reports"] += matches == ["StrobeWirelessMode"]
        counts["priority_reports"] += matches == ["StrobeMode"]
        counts["quiet_returns"] += not result
        digest.update(result.encode("ascii")+b"\0")

    for saved, request in product(range(256),repeat=2):
        first = (17*saved+request)&255
        check((first,saved),(first,request),1,request,exhaustive=True)
    for marker, mask, sample, counter in product(
            (0,1,2,255,0x101,0x10001,0xffffffff),range(4),(0,128,255),(0,254,255)):
        old=(sample,sample^0x55)
        new=tuple(value^255 if mask&(1<<i) else value for i,value in enumerate(old))
        check(old,new,marker,counter)
    words=(0x100,0x1ff,0x10000,0x12345678,0x7fffffff,0x80000000,0xffffff00,0xffffffff)
    for lane, word, marker, second_diff in product(range(2),words,(1,0x101),(False,True)):
        old=(17,33)
        old=tuple(word&255 if i==lane else value for i,value in enumerate(old))
        new=(old[0],old[1]^255 if second_diff else old[1])
        check(old,new,marker,255,staged=(lane,word))
    return {"image_sha256":SHA,**counts,"total":sum(counts[k] for k in (
            "wireless_reports","priority_reports","quiet_returns")),"transcript_sha256":digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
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

    assert insn(0x63bdeba4) == ("ldrb","r1, [r0, #8]")
    assert insn(0x63bdeba6) == ("ldrb","r2, [r0, #9]")
    assert insn(0x63bdebaa) == ("ldrb.w","r3, [r5, #0x42c]")
    assert insn(0x63bd6d80) == ("ldr.w","r2, [r0, #0x424]")
    assert insn(0x63bd6d96) == ("ldr.w","r2, [r5, #0x428]")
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
        assert db.execute("SELECT function_va,site_va,via FROM string_ref WHERE string_va=?",
                          (0x63f7d9bf,)).fetchall() == [(0x63bd6d70,0x63bd6da4,"base")]
    for ref in refs:
        rows = json.loads(subprocess.check_output(
            ["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))["items"]["tags"]
        assert {r["tag"]:(r["state"],r["strings"]) for r in rows if r["tag"] in observed} == (
            {"StrobeMode":("SPEC_READY",1),CONTROL:("DECOMPILED",1)})
    return {"tags":observed,"prior_revisions":refs,"proposed_tag":CONTROL,"counter":hex(COUNTER)}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes(),sys.argv[2],
                            sys.argv[3:] or ["8acf50fd"]),indent=2))
```
