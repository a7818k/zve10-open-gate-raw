# E2050 — Native OU Crank Mode and Frame Rate diagnostic paths

This study extends E0771 for two distinct single-format S9R tags on the
16,674,456-byte stock ILCE-6400 v2.00 `av-cam.bin`, base `0x635c6000`,
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Both rows retain `DECOMPILED` at aggregate `08782a75`.

| Tag | Received record | Saved byte | Compare | Logger edge | Format |
| --- | --- | --- | --- | --- | --- |
| `uc_OUCrankMode` | `+8` | `0x64407ec4` | `0x63bd8a06` | BL `0x63bd8a12` | `0x63f8012f` |
| `uc_OUCrankFrameRate` | `+9` | `0x64407ec5` | `0x63bd8a1c` | tail `0x63bd8a2c` | `0x63f8016a` |

The original local writer at `0x63bdd0b4` stores both unsigned bytes in
order, leaves the neighboring bytes untouched, and returns 1 with the
stock writer-report flag clear. The original checker at `0x63bd89f0`
uses the saved-record accessor at `0x63be0c7c` and only compares the
fields for marker 1. Matching fields and sampled alternate markers
return quietly with R0 equal to the saved-record base `0x64407c40`.
All four compared loads zero-extend bytes. At the original logger entry
`0x6393ff0c`, R0–R3 hold the exact format, native label pointer
`0x63f8620f` (`CheckSetOUCrankMode`), saved byte and requested byte.
The stock formatter renders both values as nonnegative decimal and the
probe checks the resulting text, NUL terminator, handoff arguments and
exact length at the first local consumer `0x6393f794`.

On simultaneous mismatch, the captured first handoff reports Mode.
The read hook confirms the rate field has yet to be loaded at that stop.
The original Mode reporter is a call and its return address is
`0x63bd8a16`, exactly the rate load. The rate report is a terminal tail
from the checker. Its complete first handoff was reproduced with Mode
equal. The path from a returning Mode report into the second comparison
is established statically at the call site, with no execution of the
consumer or observation of a secondary report. This route prevents a
full local contract from being claimed for either row.

The native logger calls the formatter at `0x6393ff2c` before testing
its signed return value at `0x6393ff30`. Only a negative value branches
directly to the return epilogue at `0x6393ff6a`, before the first consumer.
The formatter has already been called on that branch, but a negative
status cannot establish a successfully formatted report. Each nominal
trace here produced the expected positive length and reached the
unconditional first-consumer call at `0x6393ff46`. The direct instruction
path contains no configuration gate between positive formatting and that
call. E1968 stops at the print helper for its own specific report and
provides no native return configuration for this helper. No continuation
case was added. Frame scheduling,
physical effects, and report delivery are outside the experiment.

Both stock extractions independently gave identical receipts. Each ran
3,072 cases, including 1,792 quiet returns, 768 first Mode handoffs and 512
first rate handoffs. The Mode set includes 256 simultaneous mismatches.
Every byte encoding appears in each saved field and as a requested field.
The pairs include equality, complements and adjacent values. Six other
32-bit markers, including values whose low byte is 1, exercise the quiet gate.
The receipt SHA-256 is
`3ae730e945b18a84c24f989882f06d81d31e6e1645ae899325b2aa7625dc02a8`.

From the repository root, use Python with Capstone 5.0.7 and Unicorn
2.1.4, point `PACKET` to the supplied scripts, `IMAGE_A` and `IMAGE_B`
to the stock extractions, and `INDEX_DIR` to a fresh output directory.
The membership script validates image identity, canonical format counts,
both stock PC-relative references and exact native edges. The index's
automatic reference resolves the rate format. Membership independently
resolves the Mode format from its native PIC pair.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" 08782a75
python "$PACKET/verify.py" "$IMAGE_A" > "$PACKET/receipt.json"
python "$PACKET/verify.py" "$IMAGE_B" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
shasum -a 256 "$PACKET/receipt.json"
```

### verify.py

```python
"""Replay two adjacent numeric recording-setting diagnostics on the identity-checked stock image."""
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x64407ec4, 0x64407ec6
WRITER, CHECKER = 0x63bdd0b4, 0x63bd89f0
LABEL = 0x63f8620f
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdd000, 0x63bd8000, 0x63be0000, 0x6393f000, 0x63ab7000,
        0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000, 0x63abd000,
        0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f80000, 0x63f86000,
        0x643aa000, 0x6455e000, 0x64407000, 0x645a6000, 0x64333000)
STACK, INPUT, END = 0x13000000, 0x13002000, 0x13003000
SP = STACK + 0x1f00
REGS = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)


SETTINGS = (("uc_OUCrankMode", 0x63f8012f), ("uc_OUCrankFrameRate", 0x63f8016a))
NAME = "CheckSetOUCrankMode"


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
        for addr in (LOGGER, FORMATTED, CONSUMER):
            vm.hook_add(u.UC_HOOK_CODE, self.stop, begin=addr, end=addr)
        assert int.from_bytes(self.original(0x645a6be0, 4), "little") == 0x643334e8
        assert self.original(0x6433351a, 1)[0] & 1 == 0
        assert self.original(LABEL, len(NAME)+1) == NAME.encode() + b"\0"
        for tag, address in SETTINGS:
            raw = f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode() + b"\0"
            assert self.original(address, len(raw)) == raw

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

    def run(self, old, new, marker):
        vm = self.vm
        for addr, size in ((LOCALE, 54), (INIT, 8)):
            vm.mem_write(addr, self.original(addr, size))
        vm.mem_write(STACK, b"\xa5"*8192)
        guard = bytes(range(12))
        start = SAVED - 5
        vm.mem_write(start, guard)
        self.reads, self.stores, self.calls = [], [], []
        self.text = self.buffer = self.length = None
        vm.mem_write(INPUT+8, bytes(old))
        vm.reg_write(REGS[0], INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(WRITER|1, END, count=64)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and not self.reads
        stores = [(SAVED+i, 1, value) for i, value in enumerate(old)]
        assert self.stores == stores
        expected_record = guard[:5] + bytes(old) + guard[7:]
        assert vm.mem_read(start, len(guard)) == expected_record
        vm.mem_write(INPUT+8, bytes(new))
        vm.reg_write(REGS[0], INPUT)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(CHECKER|1, END, count=48000)
        assert self.stores == stores and vm.mem_read(start, len(guard)) == expected_record
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        first = next((i for i in range(2) if old[i] != new[i]), None) if marker == 1 else None
        read_count = 0 if marker != 1 else 1 if first == 0 else 2
        assert self.reads == [(SAVED+i, 1) for i in range(read_count)]
        if first is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END
            assert vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return "quiet", ""
        tag, address = SETTINGS[first]
        assert self.calls == [(address, LABEL, old[first], new[first])]
        expected = f"FW: LiroSeq ParamCheckErr@{NAME}[{tag}] cur:{old[first]} req:{new[first]}"
        assert vm.reg_read(arm.UC_ARM_REG_PC) == CONSUMER
        assert self.length == len(expected) and self.text == expected.encode().ljust(129, b"\0")
        return tag, expected


def verify(image):
    replay = Replay(image)
    digest = sha256()
    counts = {"quiet": 0, **{tag: 0 for tag, _ in SETTINGS}}
    for value in range(256):
        other = value ^ 0xff
        nxt = (value + 1) & 255
        cases = [((value, other), pair, 1) for pair in
                 ((value, other), (other, other), (nxt, other), (value, value),
                  (value, (other+1)&255), (other, value))]
        cases += [((value, other), (other, value), marker)
                  for marker in (0, 2, 255, 0x101, 0x10001, 0xffffffff)]
        for old, new, marker in cases:
            kind, report = replay.run(old, new, marker)
            counts[kind] += 1
            digest.update(json.dumps((old, new, marker, kind, report)).encode())
    return {"image_sha256": SHA, "cases": sum(counts.values()),
            "counts": counts, "result_sha256": digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Check both canonical formats, the original stock instruction paths, and prior grades."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECKER, LABEL, LOGGER, SETTINGS, SHA, WRITER


def membership(image_path, index, refs):
    image = Path(image_path).read_bytes()
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def insn(va):
        op = next(decoder.disasm(image[va-BASE:va-BASE+4], va))
        return op.mnemonic, op.op_str

    def pic(load, add, reg):
        op, args = insn(load)
        assert op == "ldr" and args.startswith(f"{reg}, [pc, #")
        assert insn(add) == ("add", f"{reg}, pc")
        literal = ((load+4)&~3) + int(args.split("#")[1][:-1], 0) - BASE
        return (int.from_bytes(image[literal:literal+4], "little")+add+4)&0xffffffff

    assert pic(WRITER+2, WRITER+6, "r4") == 0x64407c40
    for offset, op, args in (
        (4, "ldrb", "r1, [r0, #8]"), (10, "strb.w", "r1, [r4, #0x284]"),
        (16, "ldrb", "r2, [r0, #9]"), (20, "strb.w", "r2, [r4, #0x285]"),
        (26, "ldrb.w", "r3, [r3, #0x32]"), (30, "tst.w", "r3, #1"),
        (34, "beq", "#0x63bdd0e0"), (44, "movs", "r0, #1"),
        (46, "pop", "{r4, pc}"),
    ):
        assert insn(WRITER+offset) == (op, args)
    assert pic(0x63be0c7c, 0x63be0c7e, "r0") == 0x64407c40
    assert insn(0x63be0c80) == ("bx", "lr")
    for address, op, args in (
        (0x63bd89f6, "bl", "#0x63be0c7c"), (0x63bd89fa, "cmp", "r6, #1"),
        (0x63bd89fe, "bne", "#0x63bd8a30"),
        (0x63bd8a00, "ldrb.w", "r2, [r0, #0x284]"),
        (0x63bd8a04, "ldrb", "r3, [r4, #8]"), (0x63bd8a06, "cmp", "r2, r3"),
        (0x63bd8a08, "beq", "#0x63bd8a16"), (0x63bd8a12, "bl", f"#{LOGGER:#x}"),
        (0x63bd8a16, "ldrb.w", "r2, [r5, #0x285]"),
        (0x63bd8a1a, "ldrb", "r3, [r4, #9]"), (0x63bd8a1c, "cmp", "r2, r3"),
        (0x63bd8a1e, "beq", "#0x63bd8a30"), (0x63bd8a2c, "b.w", f"#{LOGGER:#x}"),
        (0x63bd8a30, "pop", "{r4, r5, r6, pc}"),
    ):
        assert insn(address) == (op, args)
    for address, op, args in (
        (0x6393ff2c, "bl", "#0x63abea24"), (0x6393ff30, "cmp", "r0, #0"),
        (0x6393ff32, "blt", "#0x6393ff6a"), (0x6393ff46, "bl", "#0x6393f794"),
        (0x6393ff6a, "add", "sp, #0x8c"),
    ):
        assert insn(address) == (op, args)
    for (_, va), start in zip(SETTINGS, (0x63bd8a0a, 0x63bd8a20)):
        assert pic(start, start+4, "r0") == va
        assert pic(start+2, start+6, "r1") == LABEL
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x408f").fetchone() == (WRITER|1, CHECKER|1)
        for tag, address in SETTINGS:
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?", (tag,)).fetchall() == [(address,)]
            rows = db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?", (address,)).fetchall()
            assert rows == ([(CHECKER, 0x63bd8a24)] if address == SETTINGS[1][1] else [])
    expected = sorted((tag, 1, "DECOMPILED") for tag, _ in SETTINGS)
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git", "show", f"{ref}:{path}"]))["items"]["tags"]
        assert sorted((r["tag"], r["strings"], r["state"]) for r in rows if r["tag"] in dict(SETTINGS)) == expected
    return {"refs": refs, "tags": [tag for tag, _ in SETTINGS]}


if __name__ == "__main__":
    print(json.dumps(membership(sys.argv[1], sys.argv[2], sys.argv[3:] or ["08782a75"]), indent=2))
```
