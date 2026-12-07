# E2068 — Local zoom ring and drive preference diagnostics

The ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 and E0780 locate the original comparisons. E1928 verifies the quiet ring-direction writer as a separate function. This packet extends the four distinct S9R diagnostic tags through native first formatted handoff.

| Canonical tag | Stock table row | Writer | Checker | Saved word | Format |
| --- | --- | --- | --- | --- | --- |
| `ring_zoom_direction` | 0x645781e8 | 0x63bdae30 | 0x63bda62c | 0x644081f0 | 0x63f825cf |
| `stepzoom_ring_mode` | 0x645780b8 | 0x63bdc224 | 0x63bd9fd8 | 0x644081d4 | 0x63f81d70 |
| `zm_speed_setting` | 0x64577ea8 | 0x63bdc670 | 0x63bd96e8 | 0x644081a8 | 0x63f81399 |
| `uc_zoom_drive_asign` | 0x64577fd8 | 0x63bdc634 | 0x63bd9c5c | 0x644081c4 | 0x63f818f4 |

All original writers zero-extend request byte +8 to the listed word and return 1 on the packaged quiet path. StepZoom first clears the separate adjacent word at `0x644081d8`, then writes its preference. The ring-direction writer is a direct leaf. The other three quiet paths use the packaged writer-report bit clear. The verifier checks the exact ordered stores, neighboring bytes, and every writer permutation across the four local fields. It preserves the original spelling `uc_zoom_drive_asign` and verifies its source label `CheckSetZoomDriveAssign`.

All four packaged 16-byte table rows have marker byte +8 equal to zero. The checker calls in this packet are direct local executions. Marker 1 is a private checker fixture that enables the full saved-word comparison with the zero-extended request byte. Equality and the six alternate full-word markers return quietly with restored SP and the original context pointer in r0. On mismatch each checker restores its frame and tail-branches to the original logger. The logger interprets the unchanged saved word as signed decimal and formats the unsigned requested byte as 0–255. The verifier checks the exact text, NUL, length, and original consumer arguments at `0x6393f794`, before that consumer executes.

The corpus exercises every byte on both sides with equal, complementary and adjacent values. Seven separately staged words per tag share the requested low byte, exercising full-width comparison and signed formatting with a paired alternate-marker quiet control. The writer itself produces a byte-valued word. The 24 original writer permutations give 96 extra writer returns and 96 quiet checker returns. Menu values, zoom actuation and external report delivery remain outside scope. The paired or multi-field ezoom and zoom-drive-speed checkers remain outside this packet.

## Reproduction

Place the two scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$ORIL_IMAGE" "$INDEX_DIR/avcam_map.sqlite"
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

Both packaged extractions reproduce 3,272 individual checker trials with 2,076 first formatted handoffs and 1,196 quiet returns, plus the permutation controls. Twin SHA-256 is `bc8f1baa3b82a2280c364588efffe895607bbab1935a8f5a5725336198410214`. Membership defaults to merged `14eada64` and also passes at `bccdfd28`. It checks each sole indexed format, its exact confirmed checker reference, stock table bytes and original writer and report instruction sites. All four local tag contracts support SPEC_READY. No function or command grade is proposed.

### verify.py

```python
"""Replay tone and noise-reduction setting records on the identity-checked stock image."""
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
SAVED = 0x644081a8
SAVED_END = 0x644081f4
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdc000, 0x63bde000, 0x63bd9000,0x63bda000,  0x63be0000, 0x6393f000, 0x63ab7000,
        0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000, 0x63abd000,
        0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f81000,0x63f82000, 0x63f85000,0x63f86000,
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
    Setting(0x40fc,"ring_zoom_direction","CheckSetRingZoomDirection",0x63f86722,0x63f825cf,0x63bdae30,0x63bda62c,0x63bda640,0x644081f0),
    Setting(0x40e7,"stepzoom_ring_mode","CheckSetStepZoomMode",0x63f85da6,0x63f81d70,0x63bdc224,0x63bd9fd8,0x63bd9fec,0x644081d4),
    Setting(0x40c9,"zm_speed_setting","CheckSetZoomSpeedSetting",0x63f86223,0x63f81399,0x63bdc670,0x63bd96e8,0x63bd96fc,0x644081a8),
    Setting(0x40dc,"uc_zoom_drive_asign","CheckSetZoomDriveAssign",0x63f85ca0,0x63f818f4,0x63bdc634,0x63bd9c5c,0x63bd9c70,0x644081c4),
)


def writer_stores(field,value):
    retained=(field.saved,4,value)
    if field.command_id==0x40e7:
        return [(field.saved+4,4,0),retained]
    return [retained]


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
        assert self.stores == writer_stores(field,old)
        offset = field.saved-start
        for address,width,value in writer_stores(field,old):
            record[address-start:address-start+width]=value.to_bytes(width,"little")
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
        assert self.stores == writer_stores(field,old)
        assert self.reads == ([(field.saved, 4)] if marker == 1 else [])
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        lhs = old if staged is None else staged
        if marker != 1 or lhs == new:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        lhs = signed(lhs, 4*8)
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
            assert self.stores==writer_stores(field,value) and not self.calls and not self.reads
            self.stores.clear()
            for address,width,written in writer_stores(field,value):
                offset=address-SAVED
                model[offset:offset+width]=written.to_bytes(width,"little")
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
from struct import pack
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, LOGGER, SAVED, SETTINGS, SHA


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

    rows_found={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert pointer(0x63be0c7c, 0x63be0c7e, "r0") == 0x64407c40
        assert insn(0x63be0c80) == ("bx", "lr")
        for field in SETTINGS:
            cid=field.command_id
            assert db.execute("SELECT handler,checker,flag FROM command WHERE command_id=?", (cid,)).fetchone()==(
                field.writer|1,field.checker|1,0)
            row=pack("<H2xIB3xI",cid,field.writer|1,0,field.checker|1)
            assert image.count(row)==1
            rows_found[field.tag]={"table_row":hex(BASE+image.index(row)),"marker":0,"bytes":row.hex()}
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?", (field.tag,)).fetchall() == [(field.format_va,)]
            site, writer = field.compare, field.writer
            delta = field.saved-0x64407c40
            if cid==0x40fc:
                assert pointer(writer,writer+6,"r3")==0x64407c40
                assert insn(writer+2)==("ldrb","r2, [r0, #8]")
                assert insn(writer+8)==("str.w",f"r2, [r3, #{delta:#x}]")
                assert insn(writer+12)==("bx","lr")
            else:
                assert pointer(writer, writer+4, "r2") == 0x64407c40
                assert insn(writer+6) == ("ldrb", "r1, [r0, #8]")
                store=16 if cid==0x40e7 else 10
                assert insn(writer+store)==("str.w",f"r1, [r2, #{delta:#x}]")
                if cid==0x40e7:
                    assert insn(writer+12)==("str.w","r0, [r2, #0x598]")
                    assert insn(writer+0x34)==("beq","#0x63bdc26a")
                    assert insn(writer+0x48)==("pop","{r4, pc}")
                else:
                    assert insn(writer+28)==("beq",f"#{writer+38:#x}")
                    assert insn(writer+40)==("pop","{r3, pc}")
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
            assert refs_in_index in ([],[(field.checker,site+8)])
            assert image.count(f"[{field.tag}]".encode())==1
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        selected = [(r["tag"], r["state"], r["strings"]) for r in rows if r["tag"] in {f.tag for f in SETTINGS}]
        assert sorted(selected) == sorted((f.tag, "DECOMPILED", 1) for f in SETTINGS)
    return {"prior_revisions":refs,"tags":rows_found}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1], sys.argv[2], sys.argv[3:] or ["14eada64"]), indent=2))
```
