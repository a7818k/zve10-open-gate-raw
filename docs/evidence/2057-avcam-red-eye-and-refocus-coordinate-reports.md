# E2057 — Red Eye Reduction and Movie AF Refocus Point diagnostic text

E0771 maps three single-format S2A tags to their comparisons. E1904
establishes the Refocus Point setter's local stores and its distinct
nonzero-flag boundary. The present replay takes the native local
completion and verifies each fixed diagnostic through the first
native formatted handoff.

| Tag | Writer | Checker compare | Format | Saved value |
| --- | ---: | ---: | ---: | ---: |
| `RedEyeReductionMode` | `0x63bde9fc` | `0x63bd6eb4` | `0x63f7db25` | word `0x64408070` |
| `RefocusPoint_X` | `0x63bdf6c4` | `0x63bd9984` | `0x63f81644` | halfword `0x64408204` |
| `RefocusPoint_Y` | `0x63bdf6c4` | `0x63bd99a0` | `0x63f8167f` | halfword `0x64408206` |

Red Eye Reduction zero-extends the input byte at `+8` to the saved
word. The stock configuration byte `0x6433351a` has bit 0 clear,
and the native store path returns 1. The optional writer trace is
outside this experiment. Full marker 1 compares all saved bits to
the unsigned request byte. Equality and other markers return the
saved-record base `0x64407c40` quietly. The mismatch restores the checker
frame and tail-branches to the reporter. The request uses nonnegative
decimal. The saved word uses signed decimal, demonstrated with seven
representative staged wide words in addition to the native byte outputs.
The matrix samples six alternate markers and exercises every byte
encoding using matching, complementary and adjacent pairs.

For Refocus Point, the original getter `0x63921cc0` supplies fixed
object address `0x6434ca54`. A prepared object pointer at `+0x2c` refers
to a private zero-flag subrecord. The original writer receives X/Y as
little-endian fields at offsets `+0x08/+0x0a`, writes both halfwords and increments
the byte `0x64408208` modulo 256. The stock report flag again selects
the quiet native return of 1. Nonzero object flags and the optional
writer trace are excluded. The checker itself compares unsigned
halfwords and reports both operands as nonnegative decimal. Fixtures
include 0, 255/256, 32767/32768 and 65535; increment fixtures include
255 → 0. The checker leaves coordinates and counter unchanged.

In simultaneous mismatch tests the first diagnostic is X. At that
handoff the checker has yet to read the saved Y. The native X `BL`
at `0x63bd9990` leaves LR `0x63bd9995` and resumes at the Y path
if its reporter returns. Y reaches its terminal report when X matches,
using the original caller LR. The path to Y after an X report remains
outside the first-consumer boundary. Both Refocus Point grades stay
`DECOMPILED`. Red Eye Reduction's closed local diagnostic supports
`DECOMPILED` → `SPEC_READY`. Neither report nor byte storage establishes
flash behavior, autofocus motion or a downstream camera state.

At `0x6393ff0c` the verifier checks the native format and label pointers
and the two numeric operands. At the original first consumer
`0x6393f794` it checks every byte of the formatted buffer, its NUL
terminator and handoff length, then stops before the consumer executes.
No service or simulated return is needed. The candidate `rev_af_mode`
has two earlier reporter calls in its checker and offers no independent
terminal diagnostic. No additional S2A tag is credited.

Each independent stock extraction has 16,674,456 bytes at base
`0x635c6000` and SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The matching receipts contain 1,418 cases each, with one native writer
return per case. The 818 Red Eye cases produced 519 handoffs and 299
quiet checks. The 600 Refocus cases produced 60 first X handoffs
(including 30 simultaneous mismatches), 30 first Y handoffs and
510 quiet checks. Receipt SHA-256
`4b32cc640e65e1f6db38d078206c84debb161b533d4360f9af1a955485bd0bb5`.
The three tags each have one indexed format and remained `DECOMPILED`
on `14eada64`, `a709aa0c` and `0e8d3fd3`.

From the repository root, set `PACKET` to the two Python scripts'
directory, `IMAGE_A` and `IMAGE_B` to the independent stock extractions
and `INDEX_DIR` to a fresh output directory. Membership defaults to merged `14eada64`; optional trailing Git revisions select other baselines. Use Capstone 5.0.7 and
Unicorn 2.1.4.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite"
python "$PACKET/verify.py" "$IMAGE_A" > "$PACKET/receipt.json"
python "$PACKET/verify.py" "$IMAGE_B" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
shasum -a 256 "$PACKET/receipt.json"
```

### verify.py

```python
"""Replay three optical setting diagnostics on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x64408070, 0x64408209
XY, OBJECT, SUB = 0x64408204, 0x6434ca54, 0x13004000
REF_WRITER, REF_CHECKER = 0x63bdf6c4, 0x63bd9968
REF_LABEL = 0x63f85b37
REF = (("RefocusPoint_X", 0x63f81644), ("RefocusPoint_Y", 0x63f8167f))
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bde000, 0x63bdf000, 0x63bd6000, 0x63921000, 0x63bd9000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7d000, 0x63f81000, 0x63f85000, 0x63f86000, 0x6434c000,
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


SETTINGS = (Setting(0x4025, "RedEyeReductionMode", "CheckSetRedEyeReductionMode",
                    0x63f86758, 0x63f7db25, 0x63bde9fc, 0x63bd6ea0, 0x63bd6eb4, SAVED),)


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
            if page in (LOCALE & ~4095, INIT & ~4095, SAVED & ~4095):
                perms |= u.UC_PROT_WRITE
            vm.mem_map(page, 4096, perms)
            vm.mem_write(page, self.original(page, 4096))
        vm.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(SUB, 4096, u.UC_PROT_READ)
        vm.mem_write(OBJECT+0x2c, SUB.to_bytes(4, "little"))
        vm.mem_write(SUB+0x2f1, b"\0")
        for tag, fmt in REF:
            raw = f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
            assert self.original(fmt, len(raw)) == raw
        assert self.original(REF_LABEL, len(b"CheckSetMovieAFRefocusPoint\0")) == b"CheckSetMovieAFRefocusPoint\0"
        vm.mem_map(INPUT, 4096, u.UC_PROT_READ)
        vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.read, begin=SAVED, end=SAVED_END-1)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.gate_read, begin=0x6433351a, end=0x6433351a)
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

    def gate_read(self, vm, kind, addr, size, value, _):
        self.gate_reads.append((addr, size))

    def stop(self, vm, pc, size, _):
        if pc == LOGGER:
            self.calls.append(tuple(vm.reg_read(r) for r in REGS))
            self.logger_lr = vm.reg_read(arm.UC_ARM_REG_LR)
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
        start = SAVED-4
        record = bytearray((0x47 + i*13) & 255 for i in range(SAVED_END-start+4))
        vm.mem_write(start, bytes(record))
        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        self.text = self.buffer = self.length = None
        stores = []
        offset = field.saved-start
        order = SETTINGS if old % 2 == 0 else tuple(reversed(SETTINGS))
        for index, setting in enumerate(order):
            value = old if setting == field else (old+(index+1)*37)&255
            vm.mem_write(INPUT+8, bytes([value]))
            vm.reg_write(REGS[0], INPUT)
            vm.reg_write(arm.UC_ARM_REG_SP, SP)
            vm.reg_write(arm.UC_ARM_REG_LR, END|1)
            vm.emu_start(setting.writer|1, END, count=64)
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and not self.reads
            stores.append((setting.saved, 4, value))
            assert self.stores == stores
            assert self.gate_reads == [(0x6433351a, 1)] * (index+1)
            at = setting.saved-start
            record[at:at+4] = value.to_bytes(4, "little")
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
        assert self.stores == stores
        assert self.gate_reads == [(0x6433351a, 1)] * len(SETTINGS)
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

    def refocus(self, old, new, marker, count):
        vm = self.vm
        for addr, size in ((LOCALE, 54), (INIT, 8)):
            vm.mem_write(addr, self.original(addr, size))
        vm.mem_write(STACK, b"\xa5"*8192)
        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        self.text = self.buffer = self.length = None
        start = XY-3
        prior = bytes((1,2,3,4,5,6,7,count,8,9,10))
        vm.mem_write(start, prior)
        vm.mem_write(INPUT+8, b"".join(v.to_bytes(2, "little") for v in old))
        vm.reg_write(REGS[0], INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(REF_WRITER|1, END, count=64)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls
        assert self.gate_reads == [(0x6433351a, 1)] and self.reads == [(XY+4, 1)]
        next_count = (count+1)&255
        stores = [(XY, 2, old[0]), (XY+2, 2, old[1]), (XY+4, 1, next_count)]
        assert self.stores == stores
        state = prior[:3] + b"".join(v.to_bytes(2, "little") for v in old) + bytes([next_count]) + prior[8:]
        assert vm.mem_read(start, len(state)) == state
        vm.mem_write(INPUT+8, b"".join(v.to_bytes(2, "little") for v in new))
        vm.reg_write(REGS[0], INPUT)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        self.reads.clear()
        vm.emu_start(REF_CHECKER|1, END, count=48000)
        assert self.stores == stores and vm.mem_read(start, len(state)) == state
        first = next((i for i in range(2) if old[i] != new[i]), None) if marker == 1 else None
        reads = [] if marker != 1 else [(XY, 2)] if first == 0 else [(XY, 2), (XY+2, 2)]
        assert self.reads == reads
        if first is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return "quiet", ""
        tag, fmt = REF[first]
        assert self.calls == [(fmt, REF_LABEL, old[first], new[first])]
        assert self.logger_lr == (0x63bd9995 if first == 0 else END|1)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == CONSUMER
        text = f"FW: LiroSeq ParamCheckErr@CheckSetMovieAFRefocusPoint[{tag}] cur:{old[first]} req:{new[first]}"
        assert self.length == len(text) and self.text == text.encode().ljust(129, b"\0")
        return tag, text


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
    ref_counts = {"quiet": 0, **{tag: 0 for tag, _ in REF}}
    for value in (0, 1, 127, 128, 255, 256, 32767, 32768, 65534, 65535):
        other = value ^ 65535
        next_value = (value+1)&65535
        for pair in ((value, other), (next_value, other), (value, value), (other, value)):
            for marker in (1, 0, 2, 0x101, 0xffffffff):
                for count in (0, 254, 255):
                    old = (value, other)
                    kind, report = replay.refocus(old, pair, marker, count)
                    ref_counts[kind] += 1
                    digest.update(json.dumps((old, pair, marker, count, kind, report)).encode())
    return {"image_sha256": SHA, "red_eye": counts, "refocus": ref_counts,
            "cases": sum(v[0] for v in counts.values()) + sum(ref_counts.values()),
            "result_sha256": digest.hexdigest()}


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
from verify import BASE, LOGGER, OBJECT, REF, REF_CHECKER, REF_LABEL, REF_WRITER, SETTINGS, SHA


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
        off = ((load+4)&~3) + immediate - BASE
        return int.from_bytes(image[off:off+4], "little")

    def pointer(load, add, register):
        assert insn(add) == ("add", f"{register}, pc")
        return (literal(load, register)+add+4) & 0xffffffff

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert pointer(0x63be0c7c, 0x63be0c7e, "r0") == 0x64407c40
        assert insn(0x63be0c80) == ("bx", "lr")
        for field in SETTINGS:
            assert db.execute("SELECT handler,checker FROM command WHERE command_id=?", (field.command_id,)).fetchone() == (field.writer|1, field.checker|1)
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?", (field.tag,)).fetchall() == [(field.format_va,)]
            site, writer = field.compare, field.writer
            delta = field.saved-0x64407c40
            assert pointer(writer+8, writer+14, "r3") + literal(writer+16, "r2") == 0x645a6be0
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
            assert insn(site-6) == ("ldr.w", f"r2, [r0, #{delta:#x}]")
            assert insn(site-8) == ("bne", f"#{site+20:#x}")
            assert insn(site-2) == ("ldrb", "r3, [r4, #8]")
            assert insn(site) == ("cmp", "r2, r3")
            assert insn(site+2) == ("beq", f"#{site+20:#x}")
            assert pointer(site+4, site+8, "r0") == field.format_va
            assert pointer(site+6, site+10, "r1") == field.label_va
            assert insn(site+16) == ("b.w", f"#{LOGGER:#x}")
            refs_in_index = db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?", (field.format_va,)).fetchall()
            assert refs_in_index == [(field.checker,site+8)]
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x4122").fetchone() == (REF_WRITER|1, REF_CHECKER|1)
        for (tag, fmt), start in zip(REF, (0x63bd9988, 0x63bd99a4)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?", (tag,)).fetchall() == [(fmt,)]
            assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?", (fmt,)).fetchall() == [(REF_CHECKER,start+4)]
            assert pointer(start, start+4, "r0") == fmt
            assert pointer(start+2, start+6, "r1") == REF_LABEL
    assert pointer(0x63921cc0, 0x63921cc2, "r0") == OBJECT
    assert insn(0x63921cc4) == ("bx", "lr")
    for pc, op, args in (
        (0x63bdf6c8, "bl", "#0x63921cc0"), (0x63bdf6d6, "ldrb.w", "r3, [r3, #0x2f1]"),
        (0x63bdf6da, "cbz", "r3, #0x63bdf72e"), (0x63bdf73a, "strh.w", "r1, [r0, #0x5c4]"),
        (0x63bdf74a, "strh.w", "r2, [r0, #0x5c6]"), (0x63bdf750, "uxtb", "r3, r3"),
        (0x63bdf752, "strb.w", "r3, [r0, #0x5c8]"), (0x63bdf75e, "beq", "#0x63bdf768"),
        (0x63bd9972, "cmp", "r6, #1"), (0x63bd9976, "bne", "#0x63bd99b4"),
        (0x63bd997c, "ldrh.w", "r2, [r0, #0x5c4]"), (0x63bd9980, "orr.w", "r3, r3, r1, lsl #8"),
        (0x63bd9986, "beq", "#0x63bd9994"), (0x63bd9990, "bl", f"#{LOGGER:#x}"),
        (0x63bd9998, "ldrh.w", "r2, [r5, #0x5c6]"), (0x63bd999c, "orr.w", "r3, r3, r1, lsl #8"),
        (0x63bd99a2, "beq", "#0x63bd99b4"), (0x63bd99b0, "b.w", f"#{LOGGER:#x}"),
    ):
        assert insn(pc) == (op, args)
    tags = [f.tag for f in SETTINGS] + [tag for tag, _ in REF]
    for ref in refs:
        path = "docs/avcam-map/shards/S2A_mode_sequencer.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        selected = [(r["tag"], r["state"], r["strings"]) for r in rows if r["tag"] in tags]
        assert sorted(selected) == sorted((tag, "DECOMPILED", 1) for tag in tags)
    return {"prior_revisions": refs, "tags": tags}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1], sys.argv[2], sys.argv[3:] or ["14eada64"]), indent=2))
```
