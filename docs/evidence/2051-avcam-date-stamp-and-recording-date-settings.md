# E2051 — Native date-stamp and date-recording setting diagnostics

E0771 identified the comparisons and E1777 provides prior local storage
evidence for DateRec. This replay verifies three single-format S9R settings
diagnostics in the original ILCE-6400 v2.00 updater image. All three rows
are `DECOMPILED` at merged `14eada64` and at both submitted trees `08782a75` and `52fe28f6`. Membership defaults to the merged revision.

| Tag | Writer | Checker | Saved word | Format | Checker label |
| --- | ---: | ---: | ---: | ---: | ---: |
| `still_date_stamp_mode` | `0x63bdda2c` | `0x63bd854c` | `0x64408470` | `0x63f7fb8d` | `0x63f86774` |
| `still_date_stamp_style` | `0x63bdd9f0` | `0x63bd8580` | `0x64408474` | `0x63f7fbcf` | `0x63f8673c` |
| `date_rec_mode` | `0x63bdcdc4` | `0x63bd8a44` | `0x644084ac` | `0x63f801aa` | `0x63f8623c` |

Each original writer zero-extends the unsigned input byte at `+8` into one
word. All three writers read bit 0 of the same configuration byte
`0x6433351a`, reached through the stock pointer at `0x645a6be0`.
The stock bit is clear, and each writer then returns 1. The stamp
writers store before their optional trace call. DateRec stores after its
optional trace call. The stock quiet path completes natively for all
three. The trace-enabled writer path is outside the replay.

The three checkers obtain the same saved-record base `0x64407c40` using
the original accessor at `0x63be0c7c`. Marker 1 enables each saved-word
load and full-word comparison against the unsigned input byte. DateRec
loads the input byte before its marker branch. Equality and alternate
markers return the saved-record base quietly. Each mismatch tail-branches
to `0x6393ff0c`, with the exact indexed format and label, the full saved
word, and the requested byte. The formatter uses signed decimal for the
saved word and renders the request as a nonnegative decimal. The replay
checks all arguments, exact text, NUL terminator, lengths, and first
consumer handoff at `0x6393f794` before that consumer runs.

Each case runs all three writers in one private record before executing
the selected checker. The writer order alternates with input parity. The
replay checks every store and each read of the shared flag, retaining
neighboring bytes and the other settings across writes. For each tag,
the matrix covers every input-byte encoding with equality, complement
and adjacent pairs. Six sampled alternate markers and seven staged wide
words distinguish marker width and signed display from byte-writer
behavior. The wider words are checker-only fixtures.

The two stock extractions matched SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`,
size 16,674,456 bytes, base `0x635c6000`. Each receipt covers 2,454
checker cases following 7,362 native writer returns. Of those checker
cases, 1,557 reached the formatted handoff and 897 returned quietly.
The receipts are byte-identical (SHA-256
`d25230b2b19fd6b3219b0d37ead0e20e8ad00463566cde47d3e7aa2a26e23670`).
The proposed `SPEC_READY` grades apply to the three complete fixed
diagnostic paths. The meaning of the UI encodings and any rendering,
metadata insertion or delivery after the handoff are outside the proof.

From the repository root, use Python with Capstone 5.0.7 and Unicorn
2.1.4. Set `PACKET` to the directory with both scripts, `IMAGE_A` and
`IMAGE_B` to the two local stock extractions, and `INDEX_DIR` to a fresh
output directory. Membership checks the pinned image, unique indexed
formats, concrete Thumb code paths and both baseline revisions.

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
"""Replay three local date setting diagnostics on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x64408470, 0x644084b0
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdd000, 0x63bdc000, 0x63bd8000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7f000, 0x63f80000, 0x63f86000,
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
    Setting(0x406e, "still_date_stamp_mode", "CheckSetStillDateStampMode",
            0x63f86774, 0x63f7fb8d, 0x63bdda2c, 0x63bd854c, 0x63bd8560, 0x64408470),
    Setting(0x406f, "still_date_stamp_style", "CheckSetStillDateStampStyle",
            0x63f8673c, 0x63f7fbcf, 0x63bdd9f0, 0x63bd8580, 0x63bd8594, 0x64408474),
    Setting(0x4096, "date_rec_mode", "CheckSetDateRecMode",
            0x63f8623c, 0x63f801aa, 0x63bdcdc4, 0x63bd8a44, 0x63bd8a58, 0x644084ac),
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
            is_date_rec = field.tag == "date_rec_mode"
            load, add, offset, register = (0, 4, 2, "r2") if is_date_rec else (8, 14, 16, "r2")
            got_base = pointer(writer+load, writer+add, "r3")
            assert got_base + literal(writer+offset, register) == 0x645a6be0
            if is_date_rec:
                assert pointer(writer+32, writer+36, "r3") == 0x64407c40
                assert insn(writer+10) == ("ldrb", "r4, [r0, #8]")
                assert insn(writer+38) == ("str.w", f"r4, [r3, #{delta:#x}]")
                assert insn(writer+12) == ("ldrb.w", "r3, [r3, #0x32]")
                assert insn(writer+16) == ("tst.w", "r3, #1")
                assert insn(writer+20) == ("beq", f"#{writer+32:#x}")
                assert insn(writer+28) == ("bl", f"#{LOGGER:#x}")
                assert insn(writer+34) == ("movs", "r0, #1")
                assert insn(writer+42) == ("pop", "{r4, pc}")
            else:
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
            assert insn(site-(4 if is_date_rec else 6)) == ("ldr.w", f"r2, [r0, #{delta:#x}]")
            gate, request = (site-6, site-8) if is_date_rec else (site-8, site-2)
            assert insn(gate) == ("bne", f"#{site+20:#x}")
            assert insn(request) == ("ldrb", "r3, [r4, #8]")
            assert insn(site) == ("cmp", "r2, r3")
            assert insn(site+2) == ("beq", f"#{site+20:#x}")
            assert pointer(site+4, site+8, "r0") == field.format_va
            assert pointer(site+6, site+10, "r1") == field.label_va
            assert insn(site+16) == ("b.w", f"#{LOGGER:#x}")
            refs_in_index = db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?", (field.format_va,)).fetchall()
            assert refs_in_index == [(field.checker,site+8)]
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        selected = [(r["tag"], r["state"], r["strings"]) for r in rows if r["tag"] in {f.tag for f in SETTINGS}]
        assert sorted(selected) == sorted((f.tag, "DECOMPILED", 1) for f in SETTINGS)
    return {"prior_revisions":refs, "tags":[f.tag for f in SETTINGS]}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1], sys.argv[2], sys.argv[3:] or ["14eada64"]), indent=2))
```
