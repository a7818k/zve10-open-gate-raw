# E2021 — Standalone color and tone diagnostic text

In the ILCE-6400 v2.00 image, six consecutive command records have independent settings writers, checkers and diagnostic labels. E0771 located their comparisons and first logger arguments. The replay here measures the complete text passed to the first consumer. The stock ORIL has 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Tag | Command | Saved field | Writer | Checker | Format |
| --- | --- | --- | --- | --- | --- |
| color_mode | 0x4039 | word at 0x64408274 | 0x63bdde68 | 0x63bd77ac | 0x63f7e7d6 |
| contrast | 0x403a | signed byte at 0x64408278 | 0x63bdde2c | 0x63bd77e0 | 0x63f7e80d |
| saturation | 0x403b | signed byte at 0x64408279 | 0x63bdddf0 | 0x63bd7814 | 0x63f7e842 |
| sharpness | 0x403c | signed byte at 0x6440827a | 0x63bdddb4 | 0x63bd7848 | 0x63f7e879 |
| brightness | 0x403d | signed byte at 0x6440827b | 0x63bddd78 | 0x63bd787c | 0x63f7e8af |
| zone | 0x403e | signed byte at 0x6440827c | 0x63bddd3c | 0x63bd78b0 | 0x63f7e8e6 |

Each setter takes the request byte at +8. Color mode zero-extends it to a word. Each other setter preserves the raw byte encoding in its own slot. Under the packaged configuration (the byte at `0x6433351a` has bit 0 clear) the original setter stores exactly once, returns 1 and restores its stack. Different sentinel values fill the surrounding 17-byte record so the verifier can check the selected field and untouched neighbors after each setter and checker.

Each checker reads its saved operand only with marker word 1. Marker-disabled and equal-input cases return `0x64407c40` without a diagnostic. For the five signed controls, byte `0x80` prints as −128 in either operand. Color mode compares the full saved word to a zero-extended request byte. Its writer produces values 0–255. Seven supplemental checker fixtures stage wider words after verifying the setter, each with a matching low request byte. Their active-marker cases detect the difference and print the saved value as a signed 32-bit integer. Their disabled-marker counterparts return quietly.

On a mismatch, each checker restores its frame and tail-branches to the original logger. The stock formatter produces `FW: LiroSeq ParamCheckErr@<checker>[<tag>] cur:<old> req:<new>` as NUL-terminated ASCII. At first consumer entry, r0 is 1, r1 points to the stack buffer and r2 is the length excluding NUL (capped at 128). Every admitted string fits. The verifier checks logger arguments, all 129 buffer bytes and the passed length, then stops before consumer execution. The evidence establishes local setting storage and diagnostic text. Photographic units, image changes and report delivery remain open.

## Reproduction

Save the two scripts under `PACKET`. From the repository root use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected SQLite index for the pinned stock image. Membership verifies each canonical tag, original entry pair, operand widths, writer storage address, equality and marker branches, both original string pointers and the final tail branch. One of the six format references also appears in the generic cross-reference table.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp receipt.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Each setting exercises all 256 byte encodings independently on both operands, equal as well as complementary and successor pairs, and six alternate marker words. Two independent stock extractions reproduced 4,838 cases with 3,079 formatted handoffs and 1,759 direct returns. Receipt SHA-256 is `bf2be965b50d0c9f31f7edb16f04e4b5b5cdbe4f611a84d720493fa1a14a56be`.

### verify.py

```python
"""Replay six scalar photographic settings on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED = 0x64408274
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdd000, 0x63bd7000, 0x63be0000, 0x6393f000, 0x63ab7000,
        0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000, 0x63abd000,
        0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7e000, 0x63f85000,
        0x643aa000, 0x6455e000, 0x64408000, 0x645a6000, 0x64333000)
STACK, INPUT, END = 0x13000000, 0x13002000, 0x13003000
SP = STACK + 0x1f00
REGS = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)


@dataclass(frozen=True)
class Setting:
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
    Setting("color_mode", "CheckSetColorMode", 0x63f8555c, 0x63f7e7d6, 0x63bdde68, 0x63bd77ac, 0x63bd77c0, SAVED, 4),
    Setting("contrast", "CheckSetContrast", 0x63f85c22, 0x63f7e80d, 0x63bdde2c, 0x63bd77e0, 0x63bd77f6, SAVED+4, 1),
    Setting("saturation", "CheckSetSaturation", 0x63f85f43, 0x63f7e842, 0x63bdddf0, 0x63bd7814, 0x63bd782a, SAVED+5, 1),
    Setting("sharpness", "CheckSetSharpness", 0x63f8562c, 0x63f7e879, 0x63bdddb4, 0x63bd7848, 0x63bd785e, SAVED+6, 1),
    Setting("brightness", "CheckSetBrightness", 0x63f85a88, 0x63f7e8af, 0x63bddd78, 0x63bd787c, 0x63bd7892, SAVED+7, 1),
    Setting("zone", "CheckSetZone", 0x63f85c7b, 0x63f7e8e6, 0x63bddd3c, 0x63bd78b0, 0x63bd78c6, SAVED+8, 1),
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
        vm.hook_add(u.UC_HOOK_MEM_READ, self.read, begin=SAVED, end=SAVED+8)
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
        if SAVED <= addr < addr+size <= SAVED+9:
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
        start = SAVED-4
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
        assert self.stores == [(field.saved, field.width, old)]
        offset = field.saved-start
        record[offset:offset+field.width] = old.to_bytes(field.width, "little")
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
        assert self.stores == [(field.saved, field.width, old)]
        assert self.reads == ([(field.saved, field.width)] if marker == 1 else [])
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        lhs = old if staged is None else staged
        if marker != 1 or lhs == new:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        lhs = signed(lhs, field.width*8)
        rhs = signed(new,8) if field.width == 1 else new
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
        for j, field in enumerate(SETTINGS):
            assert db.execute("SELECT handler,checker FROM command WHERE command_id=?", (0x4039+j,)).fetchone() == (field.writer|1, field.checker|1)
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?", (field.tag,)).fetchall() == [(field.format_va,)]
            site, writer = field.compare, field.writer
            delta = field.saved-0x64407c40
            assert pointer(writer, writer+4, "r2") == 0x64407c40
            assert insn(writer+6) == ("ldrb", "r1, [r0, #8]")
            assert insn(writer+10) == ("str.w" if field.width == 4 else "strb.w", f"r1, [r2, #{delta:#x}]")
            assert insn(field.checker+10) == ("cmp", "r5, #1")
            assert insn(field.checker+12) == ("bne", f"#{site+20:#x}")
            assert insn(field.checker+14) == ("ldr.w" if field.width == 4 else "ldrsb.w", f"r2, [r0, #{delta:#x}]")
            assert insn(field.checker+18) == ("ldrb" if field.width == 4 else "ldrsb.w", "r3, [r4, #8]")
            assert insn(site) == ("cmp", "r2, r3")
            assert insn(site+2) == ("beq", f"#{site+20:#x}")
            assert pointer(site+4, site+8, "r0") == field.format_va
            assert pointer(site+6, site+10, "r1") == field.label_va
            assert insn(site+16) == ("b.w", f"#{LOGGER:#x}")
            refs_in_index = db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?", (field.format_va,)).fetchall()
            assert refs_in_index == ([(field.checker,site+8)] if j == 0 else [])
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        selected = [(r["tag"], r["state"], r["strings"]) for r in rows if r["tag"] in {f.tag for f in SETTINGS}]
        assert sorted(selected) == sorted((f.tag, "DECOMPILED", 1) for f in SETTINGS)
    return {"prior_revisions":refs, "tags":[f.tag for f in SETTINGS]}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1], sys.argv[2], sys.argv[3:] or ["14eada64", "fe028e27"]), indent=2))
```
