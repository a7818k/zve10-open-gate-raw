# E2060 — Eye autofocus selection and tracking preference diagnostics

Four settings have separate word-sized storage. Eye AF mode, eye selection, and tracking-eye selection occupy three consecutive words. Eye-start AF is stored separately. The original writers and checkers use request byte +8. Each table entry has marker zero. Marker-one cases below exercise the named checker directly.

| Tag | Writer | Checker | Saved word | Format |
| --- | --- | --- | --- | --- |
| `eye_start_af` | 0x63bddc4c | 0x63bd7ab0 | 0x64408130 | 0x63f7eb26 |
| `eye_select_mode` | 0x63bdb34c | 0x63bdab60 | 0x64408418 | 0x63f82d37 |
| `eye_af_mode` | 0x63bdb310 | 0x63bdabc8 | 0x6440841c | 0x63f82db3 |
| `tracking_eye_select` | 0x63bdb2d4 | 0x63bdab94 | 0x64408420 | 0x63f82d73 |

The input was the 16,674,456-byte packaged ILCE-6400 v2.00 ORIL at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 and E0780 give the comparison sites. This replay follows the native writes and reads and checks each complete diagnostic through its first consumer.

Each writer zero-extends the request byte into a word and returns 1 with the packaged writer trace bit clear. All 24 writer orders preserve the four chosen values and the surrounding bytes across the private span. Each checker obtains the original context address. A full marker of 1 admits the comparison. Equality and six other sampled markers return quietly with the stack restored. A mismatch tail-branches to the native reporter. The original formatter renders the signed saved word and unsigned request byte in decimal and passes the complete 129-byte buffer to the first consumer at `0x6393f794`, where the replay stops before execution.

The corpus covers every byte in equal, adjacent and complementary pairs. It also stages seven wider saved words after a real writer and pairs each with a same-low-byte request. For example, a staged saved word of `0xffffffff` and request 255 produce `cur:-1 req:255`. Every local preference therefore has separate evidence for the comparison width, the printed operands, and the quiet path. The replay measures storage and reporting. Eye detection, focusing behavior, menu-value assignments, trace-enabled writer output and later report delivery remain open.

## Reproduction

Use Python with Capstone 5.0.7 and Unicorn 2.1.4. Save both scripts below under `PACKET` and run from the repository root.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" 14eada64
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

Both stock extractions reproduced 3,272 writer/checker pairs per image, including 2,076 formatted handoffs and 1,196 quiet checker returns. The additional permutation corpus ran 96 native writes and 96 quiet reads per image. Twin receipt SHA-256 is `10d1b7c5e54f4842049f8230fc69fe69892ab552114faf533c6560d825240118`. Membership checks the four raw marker-zero records, singleton format strings, four original references and prior DECOMPILED grades on both revisions.

### verify.py

```python
"""Replay four eye autofocus preference writers and checker records on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED = 0x64408130
SAVED_END = 0x64408424
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdb000, 0x63bdd000, 0x63bda000, 0x63bd7000, 0x63be0000, 0x6393f000, 0x63ab7000,
        0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000, 0x63abd000,
        0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f82000, 0x63f7e000, 0x63f85000,0x63f86000,
        0x643aa000, 0x6455e000, 0x64408000, 0x645a6000, 0x64333000)
STACK, INPUT, END = 0x13000000, 0x13002000, 0x13003000
SP = STACK + 0x1f00
REGS = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)


@dataclass(frozen=True)
class Setting:
    command_id: int
    tag: str
    label: str
    label_va: int
    format_va: int
    writer: int
    checker: int
    compare: int
    saved: int


SETTINGS = (
    Setting(0x4054, "eye_start_af", "CheckSetEyeStartAF", 0x63f85efa, 0x63f7eb26, 0x63bddc4c, 0x63bd7ab0, 0x63bd7ac4, 0x64408130),
    Setting(0x4133, "eye_select_mode", "CheckSetEyeSelectMode", 0x63f85e63, 0x63f82d37, 0x63bdb34c, 0x63bdab60, 0x63bdab74, 0x64408418),
    Setting(0x4138, "eye_af_mode", "CheckSetEyeAfMode", 0x63f85953, 0x63f82db3, 0x63bdb310, 0x63bdabc8, 0x63bdabdc, 0x6440841c),
    Setting(0x4135, "tracking_eye_select", "CheckSetTrackingEyeSelectMode", 0x63f85504, 0x63f82d73, 0x63bdb2d4, 0x63bdab94, 0x63bdaba8, 0x64408420),
)


def signed_word(value):
    return value - (1 << 32) if value & (1 << 31) else value


class Replay:
    def __init__(self, image):
        assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
        self.image = image
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in CODE + DATA:
            perms = u.UC_PROT_READ
            if page in CODE:
                perms |= u.UC_PROT_EXEC
            if page in (LOCALE & ~4095, INIT & ~4095, SAVED & ~4095, (SAVED_END-1) & ~4095):
                perms |= u.UC_PROT_WRITE
            vm.mem_map(page, 4096, perms)
            vm.mem_write(page, self.original(page, 4096))
        vm.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(INPUT, 4096, u.UC_PROT_READ)
        vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.read, begin=SAVED, end=SAVED_END-1)
        for addr in (LOGGER, FORMATTED, CONSUMER):
            vm.hook_add(u.UC_HOOK_CODE, self.stop, begin=addr, end=addr)
        assert int.from_bytes(self.original(0x645a6be0, 4), "little") == 0x643334e8
        assert self.original(0x6433351a, 1)[0] & 1 == 0
        for field in SETTINGS:
            for addr, text in ((field.label_va, field.label),
                               (field.format_va, f"FW: LiroSeq ParamCheckErr@%s[{field.tag}] cur:%d req:%d")):
                raw = text.encode("ascii") + b"\0"
                assert self.original(addr, len(raw)) == raw

    def original(self, address, length):
        return self.image[address-BASE:address-BASE+length]

    def write(self, vm, kind, addr, size, value, _):
        if SAVED <= addr < addr+size <= SAVED_END:
            self.stores.append((addr, size, value))
        else:
            assert any(a <= addr < addr+size <= b for a, b in (
                (STACK, SP), (LOCALE, LOCALE+54), (INIT, INIT+8)))

    def read(self, vm, kind, addr, size, value, _):
        self.reads.append((addr, size))

    def stop(self, vm, pc, size, _):
        if pc == LOGGER:
            self.calls.append(tuple(vm.reg_read(r) for r in REGS))
        elif pc == FORMATTED:
            self.length = vm.reg_read(REGS[0])
            self.buffer = vm.reg_read(arm.UC_ARM_REG_SP)
            self.text = bytes(vm.mem_read(self.buffer, 129))
        else:
            assert pc == CONSUMER and vm.reg_read(arm.UC_ARM_REG_SP) == self.buffer
            assert tuple(vm.reg_read(r) for r in REGS[:3]) == (1, self.buffer, min(128, self.length))
            assert vm.mem_read(self.buffer, 129) == self.text
            vm.emu_stop()

    def run(self, field, old, new, marker, staged=None):
        vm = self.vm
        for addr, size in ((LOCALE, 54), (INIT, 8)):
            vm.mem_write(addr, self.original(addr, size))
        vm.mem_write(STACK, b"\xa5"*8192)
        start = field.saved-4
        record = bytearray((0x47 + i*13) & 255 for i in range(17))
        vm.mem_write(start, bytes(record))
        self.reads, self.stores, self.calls = [], [], []
        self.text = self.buffer = self.length = None
        vm.mem_write(INPUT+8, bytes([old]))
        vm.reg_write(REGS[0], INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(field.writer|1, END, count=64)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and not self.reads
        assert self.stores == [(field.saved, 4, old)]
        offset = field.saved-start
        record[offset:offset+4] = old.to_bytes(4, "little")
        assert vm.mem_read(start, len(record)) == record
        if staged is not None:
            assert new == staged & 255
            record[offset:offset+4] = staged.to_bytes(4, "little")
            vm.mem_write(field.saved, staged.to_bytes(4, "little"))
        vm.mem_write(INPUT+8, bytes([new]))
        vm.reg_write(REGS[0], INPUT)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(field.checker|1, END, count=48000)
        assert vm.mem_read(start, len(record)) == record
        assert self.stores == [(field.saved, 4, old)]
        assert self.reads == ([(field.saved, 4)] if marker == 1 else [])
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        lhs = old if staged is None else staged
        if marker != 1 or lhs == new:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        lhs = signed_word(lhs)
        rhs = new
        assert self.calls == [(field.format_va, field.label_va, lhs&0xffffffff, rhs&0xffffffff)]
        expected = f"FW: LiroSeq ParamCheckErr@{field.label}[{field.tag}] cur:{lhs} req:{rhs}"
        assert vm.reg_read(arm.UC_ARM_REG_PC) == CONSUMER
        assert self.length == len(expected) and self.text == expected.encode().ljust(129, b"\0")
        return expected


    def joint_writers(self, order):
        vm = self.vm
        span = SAVED_END - SAVED
        model = bytearray([0xa5]) * span
        vm.mem_write(SAVED, bytes(model))
        self.reads, self.stores, self.calls = [], [], []
        values = {}
        for position, field in enumerate(order):
            value = (position*47 + field.command_id) & 255
            vm.mem_write(INPUT+8, bytes([value]))
            vm.reg_write(REGS[0], INPUT)
            vm.reg_write(arm.UC_ARM_REG_SP, SP)
            vm.reg_write(arm.UC_ARM_REG_LR, END|1)
            vm.emu_start(field.writer|1, END, count=64)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(REGS[0])==1
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert self.stores==[(field.saved,4,value)] and not self.calls and not self.reads
            self.stores.clear()
            offset = field.saved-SAVED
            model[offset:offset+4] = value.to_bytes(4, "little")
            assert vm.mem_read(SAVED,span)==model
            values[field] = value
        for field in SETTINGS:
            vm.mem_write(INPUT+8, bytes([values[field]]))
            vm.reg_write(REGS[0], INPUT)
            vm.reg_write(REGS[1], 1)
            vm.reg_write(arm.UC_ARM_REG_LR, END|1)
            vm.emu_start(field.checker|1, END, count=64)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(REGS[0])==0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and self.reads==[(field.saved,4)]
            assert not self.calls and not self.stores and vm.mem_read(SAVED,span)==model
            self.reads.clear()


def verify(image):
    replay = Replay(image)
    counts = {}
    digest = sha256()
    for field in SETTINGS:
        results = []
        for value in range(256):
            results.append(replay.run(field, value, value, 1))
            results.append(replay.run(field, value, value^255, 1))
            results.append(replay.run(field, value, (value+1)%256, 1))
        for marker in (0,2,255,0x101,0x10001,0xffffffff):
            for value in (0,1,127,128,254,255):
                results.append(replay.run(field, value, value^255, marker))
        for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
            for marker in (1,0x101):
                results.append(replay.run(field, wide&255, wide&255, marker, staged=wide))
        digest.update(json.dumps(results).encode())
        counts[field.tag] = [len(results), sum(map(bool,results)), results.count("")]
    orders = 0
    for order in permutations(SETTINGS):
        replay.joint_writers(order)
        orders += 1
    return {"image_sha256":SHA, "joint_writer_orders":orders, "joint_writer_returns":orders*len(SETTINGS),
            "joint_quiet_checker_returns":orders*len(SETTINGS), "counts":counts, "cases":sum(v[0] for v in counts.values()),
            "formatted":sum(v[1] for v in counts.values()), "quiet_returns":sum(v[2] for v in counts.values()),
            "result_sha256":digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Check canonical tags, original command entries, typed accesses and format ownership."""
from pathlib import Path
from hashlib import sha256
import json
import sqlite3
import struct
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

    def pointer(load, add, register):
        op, args = insn(load)
        assert op == "ldr" and args.startswith(f"{register}, [pc, #")
        assert insn(add) == ("add", f"{register}, pc")
        immediate = int(args.split("#")[1][:-1], 0)
        off = ((load+4)&~3) + immediate - BASE
        return (int.from_bytes(image[off:off+4], "little")+add+4) & 0xffffffff

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert pointer(0x63be0c7c, 0x63be0c7e, "r0") == 0x64407c40
        assert insn(0x63be0c80) == ("bx", "lr")
        for field in SETTINGS:
            assert db.execute("SELECT handler,checker,flag FROM command WHERE command_id=?", (field.command_id,)).fetchone() == (field.writer|1, field.checker|1, 0)
            table_record = struct.pack("<IIII", field.command_id, field.writer | 1, 0, field.checker | 1)
            assert image.count(table_record) == 1
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?", (field.tag,)).fetchall() == [(field.format_va,)]
            site, writer = field.compare, field.writer
            delta = field.saved-0x64407c40
            assert pointer(writer, writer+4, "r2") == 0x64407c40
            assert insn(writer+6) == ("ldrb", "r1, [r0, #8]")
            assert insn(writer+10) == ("str.w", f"r1, [r2, #{delta:#x}]")
            assert insn(writer+20) == ("ldrb.w", "r3, [r3, #0x32]")
            assert insn(writer+24) == ("tst.w", "r3, #1")
            assert insn(writer+28) == ("beq", f"#{writer+38:#x}")
            assert insn(writer+38) == ("movs", "r0, #1")
            assert insn(writer+40) == ("pop", "{r3, pc}")
            assert insn(field.checker+6) == ("bl", "#0x63be0c7c")
            assert insn(field.checker+10) == ("cmp", "r5, #1")
            assert insn(field.checker+12) == ("bne", f"#{site+20:#x}")
            assert insn(field.checker+14) == ("ldr.w", f"r2, [r0, #{delta:#x}]")
            assert insn(field.checker+18) == ("ldrb", "r3, [r4, #8]")
            assert insn(site) == ("cmp", "r2, r3")
            assert insn(site+2) == ("beq", f"#{site+20:#x}")
            assert pointer(site+4, site+8, "r0") == field.format_va
            assert pointer(site+6, site+10, "r1") == field.label_va
            assert insn(site+16) == ("b.w", f"#{LOGGER:#x}")
            refs_in_index = db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?", (field.format_va,)).fetchall()
            assert refs_in_index == [(field.checker,site+8)]
            assert image.count(f"[{field.tag}]".encode())==1
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        selected = [(r["tag"], r["state"], r["strings"]) for r in rows if r["tag"] in {f.tag for f in SETTINGS}]
        assert sorted(selected) == sorted((f.tag, "DECOMPILED", 1) for f in SETTINGS)
    return {"prior_revisions":refs, "tags":[f.tag for f in SETTINGS]}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1], sys.argv[2], sys.argv[3:] or ["14eada64"]), indent=2))
```
