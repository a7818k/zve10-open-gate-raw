# E2059 — Native shutter and exposure preference diagnostics

E0771 and E0780 identified four S9R comparisons. E1928 already proved
the native Hyper Gain and Silent Shutter stores as function contracts.
This replay adds the actual formatting for four canonical single-format
tags. Each was `DECOMPILED` at `6796f96d` and upstream `14eada64`.

| Tag | Writer | Checker | Saved word | Format | Checker label |
| --- | ---: | ---: | ---: | ---: | ---: |
| `MovieAutoSlowshutMode` | `0x63bdd450` | `0x63bd9c28` | `0x64407ee4` | `0x63f818b2` | `0x63f8566e` |
| `HyperGainMode` | `0x63bdad0c` | `0x63bd9ed4` | `0x64407ef4` | `0x63f81c37` | `0x63f857c6` |
| `SilentShutterMode` | `0x63bdad20` | `0x63bd9f08` | `0x64407ef8` | `0x63f81c71` | `0x63f85a6e` |
| `shutterType` | `0x63bdbb0c` | `0x63bda8cc` | `0x64407efc` | `0x63f82990` | `0x63f861bd` |

All four original writers zero-extend input byte `+8` into their own
word and return 1. Hyper Gain and Silent Shutter are direct leaf
writers. Movie Auto Slow Shutter and Shutter Type store before
reading bit 0 of `0x6433351a` via stock pointer `0x645a6be0`. The
bit is clear in the stock image. The corresponding trace-enabled
writer path is outside this replay. Each case executes all four writers
in the same private record in forward or reverse order. The exact
store addresses, widths, values, stock flag reads and surrounding
record bytes are checked before the selected checker runs.

All four packaged command rows have marker zero. Marker-one cases enter each checker directly.

Each checker obtains the saved-record base `0x64407c40` from original
`0x63be0c7c`. Only the full marker value 1 compares the full saved word
to the unsigned requested byte. Equality and alternate markers return
the original base quietly. A mismatch restores the frame and
tail-branches to the native reporter `0x6393ff0c`, preserving the
caller LR and passing the exact named format, label pointer, and both
numeric operands. The saved word uses signed decimal. The request is
nonnegative decimal. The replay checks the complete ASCII report,
length and NUL at `0x6393f794` and stops before that consumer runs.

The matrix tests all 256 byte encodings via equal, complementary and
adjacent pairs, six alternate markers with six representative byte
values, and seven staged wider words on two marker paths per setting.
Staged wide words establish signed formatting and full comparison width
independently of the native writer's byte domain. The proposed
`SPEC_READY` grades apply to the four fixed diagnostic paths. No
function grade or physical exposure, noise or shutter effect is inferred.

`front_eshutter` is held. E0771 lists three users of its shared format
`0x63f8025c`; the corrected index and stock PC-relative load also show
a fourth reference associated with `0x63bd9248`, at `0x63bd92a4`.
This packet executes none of those shared-format paths.

Both independent stock ILCE-6400 v2.00 extractions are 16,674,456 bytes
at base `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Each matching receipt covers 13,088 native writer returns and 3,272
checker cases, including 2,076 terminal formatted handoffs and 1,196
quiet returns. Receipt SHA-256
`5c1270f490d2d208aaa7610c548d0931611f9c58bcc52ccc8ba6d95378e51eae`.

From the repository root, use Python with Capstone 5.0.7 and Unicorn
2.1.4. Set `PACKET` to the scripts' directory, `IMAGE_A` and `IMAGE_B`
to the local stock extractions, and `INDEX_DIR` to a fresh index output.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" 6796f96d 14eada64
python "$PACKET/verify.py" "$IMAGE_A" > "$PACKET/receipt.json"
python "$PACKET/verify.py" "$IMAGE_B" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
shasum -a 256 "$PACKET/receipt.json"
```

### verify.py

```python
"""Replay four local exposure and shutter diagnostics on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x64407ee4, 0x64407f00
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdd000, 0x63bdb000, 0x63bda000, 0x63bd9000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f81000, 0x63f82000, 0x63f85000, 0x63f86000,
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
    trace_gate: bool


SETTINGS = (
    Setting(0x40db, "MovieAutoSlowshutMode", "CheckSetMovieAutoSlowShutMode",
            0x63f8566e, 0x63f818b2, 0x63bdd450, 0x63bd9c28, 0x63bd9c3c, 0x64407ee4, True),
    Setting(0x40e2, "HyperGainMode", "CheckSetHyperGainMode",
            0x63f857c6, 0x63f81c37, 0x63bdad0c, 0x63bd9ed4, 0x63bd9ee8, 0x64407ef4, False),
    Setting(0x40e3, "SilentShutterMode", "CheckSetSilentShutterMode",
            0x63f85a6e, 0x63f81c71, 0x63bdad20, 0x63bd9f08, 0x63bd9f1c, 0x64407ef8, False),
    Setting(0x4105, "shutterType", "CheckSetShutterType",
            0x63f861bd, 0x63f82990, 0x63bdbb0c, 0x63bda8cc, 0x63bda8e0, 0x64407efc, True),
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
            stores.append((setting.saved, 4, value))
            assert self.stores == stores
            gate_count += int(setting.trace_gate)
            assert self.gate_reads == [(0x6433351a, 1)] * gate_count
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
        assert self.gate_reads == [(0x6433351a, 1)] * gate_count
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
import struct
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
            assert db.execute("SELECT handler,checker,flag FROM command WHERE command_id=?", (field.command_id,)).fetchone() == (field.writer|1, field.checker|1, 0)
            row = struct.pack("<IIII", field.command_id, field.writer | 1, 0, field.checker | 1)
            assert image.count(row) == 1
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?", (field.tag,)).fetchall() == [(field.format_va,)]
            site, writer = field.compare, field.writer
            delta = field.saved-0x64407c40
            if field.trace_gate:
                assert pointer(writer+8, writer+14, "r3") + literal(writer+16, "r2") == 0x645a6be0
                assert pointer(writer, writer+4, "r2") == 0x64407c40
                assert insn(writer+6) == ("ldrb", "r1, [r0, #8]")
                assert insn(writer+10) == ("str.w", f"r1, [r2, #{delta:#x}]")
                assert insn(writer+20) == ("ldrb.w", "r3, [r3, #0x32]")
                assert insn(writer+24) == ("tst.w", "r3, #1")
                assert insn(writer+28) == ("beq", f"#{writer+38:#x}")
                assert insn(writer+38) == ("movs", "r0, #1")
                assert insn(writer+40) == ("pop", "{r3, pc}")
            else:
                assert pointer(writer, writer+6, "r3") == 0x64407c40
                assert insn(writer+2) == ("ldrb", "r2, [r0, #8]")
                assert insn(writer+4) == ("movs", "r0, #1")
                assert insn(writer+8) == ("str.w", f"r2, [r3, #{delta:#x}]")
                assert insn(writer+12) == ("bx", "lr")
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
        front_refs = db.execute(
            "SELECT function_va,site_va FROM string_ref WHERE string_va=0x63f8025c ORDER BY site_va"
        ).fetchall()
        assert front_refs == [(0x63bd8ae0, 0x63bd8afc), (0x63bd8e78, 0x63bd8e94),
                              (0x63bd900c, 0x63bd9028), (0x63bd9248, 0x63bd92a4)]
        assert pointer(0x63bd92a0, 0x63bd92a4, "r0") == 0x63f8025c
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        selected = [(r["tag"], r["state"], r["strings"]) for r in rows if r["tag"] in {f.tag for f in SETTINGS}]
        assert sorted(selected) == sorted((f.tag, "DECOMPILED", 1) for f in SETTINGS)
    return {"prior_revisions":refs, "tags":[f.tag for f in SETTINGS]}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1], sys.argv[2], sys.argv[3:] or ["6796f96d", "14eada64"]), indent=2))
```
