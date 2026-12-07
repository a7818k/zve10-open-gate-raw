# E2066 — Capture and scene preference diagnostics

Six named S9R settings use separate words for anti-blink mode, automatic framing, motion shots, cinematone, background defocus and super resolution. E0771 and E0780 identified their original comparison sites. This study replays their original writers and the formatted diagnostic for each checked setting, through the first consumer.

| Canonical tag | Packaged table row | Marker | Writer | Checker | Saved word | Format |
| --- | --- | ---: | --- | --- | --- | --- |
| `anti_blink_mode` | `0x64577778` | 1 | `0x63bddd00` | `0x63bd78e4` | `0x64407cf0` | `0x63f7e917` |
| `auto_framing_mode` | `0x64577d88` | 0 | `0x63bdca00` | `0x63bd9150` | `0x64408464` | `0x63f80b09` |
| `motion_shot_mode` | `0x645781f8` | 0 | `0x63bdf144` | `0x63bda660` | `0x64407d14` | `0x63f8260f` |
| `cinematone_mode` | `0x64577908` | 0 | `0x63bdd9b4` | `0x63bd7d2c` | `0x64408288` | `0x63f7ee23` |
| `bg_focus_level` | `0x645778a8` | 1 | `0x63bdda68` | `0x63bd7c90` | `0x64408440` | `0x63f7ed71` |
| `super_resolution` | `0x64577c58` | 0 | `0x63bdccd0` | `0x63bd8d0c` | `0x6440839c` | `0x63f8062d` |

All six writers take the unsigned byte at request +8 and store it in their own word. With the original writer trace bit clear, each completes that single store and returns 1. The permutation test writes six distinct byte values in all 720 orders. After each store, it checks the full span from the lowest through the highest saved word. After each order, all six original checkers read back their assigned values and return quietly.

The packaged table has marker one for anti-blink and background defocus. It has marker zero for the four other entries. The verifier calls each checker directly. With exact marker one, the checker compares its full saved word against the zero-extended request byte. Equality and six sampled alternate markers return with the stack restored. A mismatch restores the frame, passes the original label and format pointers to the stock reporter, and prints signed saved decimal and unsigned request decimal. The verifier inspects the entire 129-byte buffer, including the terminator, return length and consumer arguments. It stops before the first consumer at `0x6393f794` executes.

Each setting has equal, complementary and adjacent test pairs for every byte. The seven extra full-width saved inputs are explicit checker fixtures staged after the writer. For example, with saved `0xffffffff` and request 255, the report ends in `cur:-1 req:255`. The comparison and local report contracts end at the first handoff. The physical image effects, menu enumeration and later report delivery remain open.

## Reproduction

Use the packaged 16,674,456-byte ILCE-6400 v2.00 ORIL at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Both independent stock extractions were checked with Unicorn 2.1.4 and Capstone 5.0.7. Place the following scripts under `PACKET` and run from the repository root.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" 14eada64
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

For each stock extraction, 4,908 individual writer/checker pairs produced 3,114 first formatted handoffs and 1,794 quiet returns. The separate permutation corpus adds 4,320 native writer returns and 4,320 quiet checker returns. Twin receipt SHA-256 is `40aaf3d1afa9b5582cb07d4175523614d9f2697bbff551e7658810a587873658`. All six raw table records and single-format references matched the stock index. All six tag grades were DECOMPILED on `14eada64` and `bccdfd28`.

### verify.py

```python
"""Replay six photographic capture preference writers and checker records on the identity-checked stock image."""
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
SAVED = 0x64407cf0
SAVED_END = 0x64408468
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdc000, 0x63bdd000, 0x63bdf000, 0x63bda000, 0x63bd7000, 0x63bd8000, 0x63bd9000, 0x63be0000, 0x6393f000, 0x63ab7000,
        0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000, 0x63abd000,
        0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f82000, 0x63f7e000, 0x63f80000, 0x64407000, 0x63f85000,0x63f86000,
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
    marker: int
    table: int


SETTINGS = (
    Setting(0x403f, "anti_blink_mode", "CheckSetAntiBlinkMode", 0x63f85836, 0x63f7e917, 0x63bddd00, 0x63bd78e4, 0x63bd78f8, 0x64407cf0, 0x1, 0x64577778),
    Setting(0x40b5, "auto_framing_mode", "CheckSetAutoFramingMode", 0x63f859ce, 0x63f80b09, 0x63bdca00, 0x63bd9150, 0x63bd9164, 0x64408464, 0x0, 0x64577d88),
    Setting(0x40fd, "motion_shot_mode", "CheckSetMotionShotMode", 0x63f864a2, 0x63f8260f, 0x63bdf144, 0x63bda660, 0x63bda674, 0x64407d14, 0x0, 0x645781f8),
    Setting(0x4060, "cinematone_mode", "CheckSetCinematoneMode", 0x63f85c33, 0x63f7ee23, 0x63bdd9b4, 0x63bd7d2c, 0x63bd7d40, 0x64408288, 0x0, 0x64577908),
    Setting(0x4056, "bg_focus_level", "CheckSetBackgroundDefocusLevel", 0x63f86345, 0x63f7ed71, 0x63bdda68, 0x63bd7c90, 0x63bd7ca4, 0x64408440, 0x1, 0x645778a8),
    Setting(0x40a0, "super_resolution", "CheckSetSuperResolution", 0x63f8572c, 0x63f8062d, 0x63bdccd0, 0x63bd8d0c, 0x63bd8d20, 0x6440839c, 0x0, 0x64577c58),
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
            value = (position + 1) * 31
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
            assert db.execute("SELECT handler,checker,flag FROM command WHERE command_id=?", (field.command_id,)).fetchone() == (field.writer|1, field.checker|1, field.marker)
            table_record = struct.pack("<IIII", field.command_id, field.writer | 1, field.marker, field.checker | 1)
            assert image.count(table_record) == 1
            assert image[field.table-BASE:field.table-BASE+16] == table_record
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
