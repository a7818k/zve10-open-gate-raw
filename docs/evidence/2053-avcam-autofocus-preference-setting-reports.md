# E2053 — Autofocus preference diagnostic text

The packaged ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 establishes the original comparisons. This packet verifies five distinct local preference reports.

| Canonical tag | Writer | Checker | Saved word | Format |
| --- | --- | --- | --- | --- |
| `af_drive_speed` | 0x63bde258 | 0x63bd73d4 | 0x64408100 | 0x63f7e224 |
| `movie_af_sensibility` | 0x63bdc468 | 0x63bd9900 | 0x644081ac | 0x63f815ba |
| `still_af_sensibility` | 0x63bdc2c4 | 0x63bd9f70 | 0x644081b0 | 0x63f81cee |
| `pre_af` | 0x63bdc1e8 | 0x63bda00c | 0x644081e0 | 0x63f81daf |
| `movie_af_drive_speed` | 0x63bdc16c | 0x63bda074 | 0x644081e4 | 0x63f81e1d |

Each original writer zero-extends the unsigned byte at request +8 to its own word. On the packaged writer-report-bit-clear path it returns 1 after that one store. The generic drive-speed tag and the movie drive-speed tag have separate writers, fields and checkers. “Sensibility” is the original spelling in both labels and tags. The script exercises all 120 permutations of the five native writers, checking the entire private span after each store and independently reading the result through the matching checker. These controls retain all five distinct values across 600 writer returns and 600 quiet checker returns.

Each checker obtains the original context pointer and reads its saved word only for exact marker word 1. It compares the full word with the zero-extended request byte. Equality and all six sampled alternate markers return quietly with restored SP and r0=`0x64407c40`. A mismatch restores the frame and tail-branches to the original logger with the stock format and source-name pointers. The full saved word is passed unchanged and is rendered as signed decimal by `%d`. The request prints as a nonnegative byte value. The verifier compares the exact 129-byte buffer including NUL, returned length, and the original first consumer arguments. It stops before `0x6393f794` executes.

Each lane covers all 256 byte values in equal, adjacent and complementary pairs. Seven wide saved words per lane are staged after its normal writer, and their low bytes equal the requests. Each has an alternate-marker quiet control. This distinguishes the full-word comparison and signed formatter from the writer's byte-valued state. The individual corpus yields 4,090 native writer calls and the same number of checker trials, with 2,595 first formatted handoffs and 1,495 quiet returns. The permutation corpus is additional. Physical focusing behavior, supported menu enums and later report delivery remain outside the measured contract.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Place both scripts in `PACKET` and run from the repository root.

```sh
python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$ORIL_IMAGE" "$INDEX_DIR/avcam_map.sqlite"
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

Twin SHA-256 is `f64a0df405feb435b2fc6ef852eae85c9c3f3a39661f8f309510a340351fd506`. Both images independently reproduce the observations. Membership confirms five distinct single-format S9R rows graded DECOMPILED at merged default `14eada64` and checked integration `a709aa0c`. It reconstructs the exact Thumb format pointers and logger edges. This packet supports five local SPEC_READY tag grades.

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
SAVED = 0x64408100
SAVED_END = 0x644081e8
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdc000, 0x63bde000, 0x63bd9000,0x63bda000, 0x63bd7000, 0x63be0000, 0x6393f000, 0x63ab7000,
        0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000, 0x63abd000,
        0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f81000,0x63f7e000, 0x63f85000,0x63f86000,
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
    Setting(0x4028,"af_drive_speed","CheckSetAfDriveSpeed",0x63f86388,0x63f7e224,0x63bde258,0x63bd73d4,0x63bd73e8,0x64408100),
    Setting(0x40d1,"movie_af_sensibility","CheckSetMovieAFSensibility",0x63f85a9b,0x63f815ba,0x63bdc468,0x63bd9900,0x63bd9914,0x644081ac),
    Setting(0x40e5,"still_af_sensibility","CheckSetStillAFSensibility",0x63f85a30,0x63f81cee,0x63bdc2c4,0x63bd9f70,0x63bd9f84,0x644081b0),
    Setting(0x40e8,"pre_af","CheckSetPreAf",0x63f85787,0x63f81daf,0x63bdc1e8,0x63bda00c,0x63bda020,0x644081e0),
    Setting(0x40ea,"movie_af_drive_speed","CheckSetMovieAfDriveSpeed",0x63f85e49,0x63f81e1d,0x63bdc16c,0x63bda074,0x63bda088,0x644081e4),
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

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert pointer(0x63be0c7c, 0x63be0c7e, "r0") == 0x64407c40
        assert insn(0x63be0c80) == ("bx", "lr")
        for field in SETTINGS:
            assert db.execute("SELECT handler,checker FROM command WHERE command_id=?", (field.command_id,)).fetchone() == (field.writer|1, field.checker|1)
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
            assert refs_in_index in ([],[(field.checker,site+8)])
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
