# E2067 — Native iris and exposure preference diagnostics

E0771 identified the comparisons for these four original single-format
S9R tags. Each remains `DECOMPILED` at integration `bccdfd28` and
upstream `14eada64`. This replay adds the typed native writer, quiet
checker paths and the complete first formatted handoff for each tag.

| Tag | Writer | Checker | Saved field | Format | Native checker label address |
| --- | ---: | ---: | --- | ---: | ---: |
| `uc_AutoBacklightMode` | `0x63bde93c` | `0x63bd7cc4` | u8 at `0x64407ead` | `0x63f7edac` | `0x63f8584c` |
| `uc_IrisDriveMode` | `0x63bde788` | `0x63bd84b0` | u8 at `0x64407e64` | `0x63f7fad7` | `0x63f863c8` |
| `uc_ManualExposureMode` | `0x63bdcb68` | `0x63bd8fa4` | u8 at `0x64407ed4` | `0x63f80965` | `0x63f85ec3` |
| `PushAutoIrisMode` | `0x63bdc89c` | `0x63bd92cc` | u32 at `0x64407ed8` | `0x63f80c7c` | `0x63f85795` |

The inputs are unsigned bytes at record offset `+8`. The writers
store one byte each for Auto Backlight, Iris Drive Mode and Manual
Exposure. Push Auto Iris zero-extends into a word. Every writer then
reads the same stock flag byte at `0x6433351a` through the pointer at
`0x645a6be0`. The stock bit 0 is clear and the native writers return 1.
Each checker case executes all four writers on one private saved
record, checks each exact write and flag read, and verifies that
neighboring bytes and the other saved fields survive. The optional
trace-enabled writer branch is outside the replay.

The stock primary rows at `0x645778b8`, `0x645779a8`, `0x64577d08`,
and `0x64577e38` have a zero flag word at `+8`. The independent
stock policy rows contain each ID followed by `00 00 01 00`.
The verifier enters the native checkers directly. Marker 1 is
supplied explicitly and is separate from those stock values.

Only full marker 1 reads and compares the appropriate saved field.
Equality and alternate marker cases return the saved-record base
`0x64407c40` quietly. Each mismatch unwinds the checker frame and
tail-branches to `0x6393ff0c`, keeping the original caller LR. Both
numeric operands for the byte-backed settings are nonnegative in the
original output. Push Auto Iris compares the full word and formats
it as signed decimal, while its request remains nonnegative. The
probe verifies original pointers, exact text, NUL and length and
stops before the first consumer executes at `0x6393f794`.

Cases cover all 256 byte encodings in equal, complementary and
adjacent pairs, and six alternate markers with representative byte
encodings. Seven staged wider words in Push Auto Iris cases check
full-width comparisons and signed formatting separately from native
byte-produced values. `iris_switch` and `us_iris_abs_no` are held.
The compound Iris Drive checker issues original BL reports at
`0x63bd723e` and `0x63bd725a` and can continue to later fields.
The verifier does not enter those paths or supply a report return.
The four proposed `SPEC_READY` grades cover the fixed local reports.
Physical iris motion and exposure behavior are outside the proof.

Both original ILCE-6400 v2.00 extractions have 16,674,456 bytes,
base `0x635c6000` and SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Each matching receipt covers 12,920 native writer returns and 3,230
checker cases, including 2,055 first handoffs and 1,175 quiet returns.
Receipt SHA-256
`4fbd189d67bbfad215807ccf09d3496d9e53013afabfedb47dceaedacad72ecf`.

From the repository root, use Capstone 5.0.7 and Unicorn 2.1.4.
Set `PACKET` to the directory with both scripts, `IMAGE_A` and `IMAGE_B`
to independent stock extractions and `INDEX_DIR` to a fresh output.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" bccdfd28 14eada64
python "$PACKET/verify.py" "$IMAGE_A" > "$PACKET/receipt.json"
python "$PACKET/verify.py" "$IMAGE_B" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
shasum -a 256 "$PACKET/receipt.json"
```

### verify.py

```python
"""Replay four local exposure and iris preference diagnostics on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x64407e64, 0x64407edc
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bde000, 0x63bdc000, 0x63bd7000, 0x63bd8000, 0x63bd9000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7e000, 0x63f7f000, 0x63f80000, 0x63f85000, 0x63f86000,
        0x643aa000, 0x6455e000, 0x64407000, 0x645a6000, 0x64333000)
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
    width: int


SETTINGS = (
    Setting(0x405b, "uc_AutoBacklightMode", "CheckSetAutoBacklightMode",
            0x63f8584c, 0x63f7edac, 0x63bde93c, 0x63bd7cc4, 0x63bd7cd8, 0x64407ead, 1),
    Setting(0x406b, "uc_IrisDriveMode", "CheckSetIrisDriveMode",
            0x63f863c8, 0x63f7fad7, 0x63bde788, 0x63bd84b0, 0x63bd84c4, 0x64407e64, 1),
    Setting(0x40ac, "uc_ManualExposureMode", "CheckSetManualExposureMode",
            0x63f85ec3, 0x63f80965, 0x63bdcb68, 0x63bd8fa4, 0x63bd8fb8, 0x64407ed4, 1),
    Setting(0x40be, "PushAutoIrisMode", "CheckSetPushAutoIrisMode",
            0x63f85795, 0x63f80c7c, 0x63bdc89c, 0x63bd92cc, 0x63bd92e0, 0x64407ed8, 4),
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
            if page in (LOCALE & ~4095, INIT & ~4095, SAVED & ~4095):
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
            assert vm.reg_read(arm.UC_ARM_REG_LR) == END|1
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
        gate_count = 0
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
            stores.append((setting.saved, setting.width, value))
            assert self.stores == stores
            gate_count += 1
            assert self.gate_reads == [(0x6433351a, 1)] * gate_count
            at = setting.saved-start
            record[at:at+setting.width] = value.to_bytes(setting.width, "little")
            assert vm.mem_read(start, len(record)) == record
        if staged is not None:
            assert field.width == 4 and new == staged & 255
            record[offset:offset+4] = staged.to_bytes(4, "little")
            vm.mem_write(field.saved, staged.to_bytes(4, "little"))
        vm.mem_write(INPUT+8, bytes([new]))
        vm.reg_write(REGS[0], INPUT)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(field.checker|1, END, count=48000)
        assert vm.mem_read(start, len(record)) == record
        assert self.stores == stores
        assert self.gate_reads == [(0x6433351a, 1)] * gate_count
        assert self.reads == ([(field.saved, field.width)] if marker == 1 else [])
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
        if field.width == 4:
            for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
                for marker in (1,0x101):
                    results.append(replay.run(field, wide&255, wide&255, marker, staged=wide))
        digest.update(json.dumps(results).encode())
        counts[field.tag] = [len(results), sum(map(bool,results)), results.count("")]
    return {"image_sha256":SHA, "counts":counts, "cases":sum(v[0] for v in counts.values()),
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
from struct import unpack_from, pack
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
            assert insn(writer+10) == ("str.w" if field.width == 4 else "strb.w", f"r1, [r2, #{delta:#x}]")
            assert insn(writer+20) == ("ldrb.w", "r3, [r3, #0x32]")
            assert insn(writer+24) == ("tst.w", "r3, #1")
            assert insn(writer+28) == ("beq", f"#{writer+38:#x}")
            assert insn(writer+38) == ("movs", "r0, #1")
            assert insn(writer+40) == ("pop", "{r3, pc}")
            assert insn(field.checker+6) == ("bl", "#0x63be0c7c")
            assert insn(field.checker+10) == ("cmp", "r5, #1")
            assert insn(site-6) == ("ldr.w" if field.width == 4 else "ldrb.w", f"r2, [r0, #{delta:#x}]")
            assert insn(site-8) == ("bne", f"#{site+20:#x}")
            assert insn(site-2) == ("ldrb", "r3, [r4, #8]")
            assert insn(site) == ("cmp", "r2, r3")
            assert insn(site+2) == ("beq", f"#{site+20:#x}")
            assert pointer(site+4, site+8, "r0") == field.format_va
            assert pointer(site+6, site+10, "r1") == field.label_va
            assert insn(site+16) == ("b.w", f"#{LOGGER:#x}")
            refs_in_index = db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?", (field.format_va,)).fetchall()
            assert refs_in_index == [(field.checker,site+8)]
    rows = (
        (0x4031, 0x64577638, 0x63bde3dd, 0x63bd7205),
        (0x405b, 0x645778b8, 0x63bde93d, 0x63bd7cc5),
        (0x406b, 0x645779a8, 0x63bde789, 0x63bd84b1),
        (0x40ac, 0x64577d08, 0x63bdcb69, 0x63bd8fa5),
        (0x40be, 0x64577e38, 0x63bdc89d, 0x63bd92cd),
    )
    for cid, address, writer, checker in rows:
        assert unpack_from("<4I", image, address-BASE) == (cid, writer, 0, checker)
        offset = 0x63f8683e + 6*(cid-0x4000)-BASE
        assert image[offset:offset+6] == pack("<HBBBB", cid, 0, 0, 1, 0)
    assert insn(0x63bd723e) == ("bl", f"#{LOGGER:#x}")
    assert insn(0x63bd725a) == ("bl", f"#{LOGGER:#x}")
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        selected = [(r["tag"], r["state"], r["strings"]) for r in rows if r["tag"] in {f.tag for f in SETTINGS}]
        assert sorted(selected) == sorted((f.tag, "DECOMPILED", 1) for f in SETTINGS)
    return {"prior_revisions":refs, "tags":[f.tag for f in SETTINGS]}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1], sys.argv[2], sys.argv[3:] or ["bccdfd28", "14eada64"]), indent=2))
```
