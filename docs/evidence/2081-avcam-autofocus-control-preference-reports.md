# E2081 — Native focus preference storage and terminal diagnostics

E0771 identified the original comparisons for these six single-format S9R tags. All six have grade DECOMPILED on `14eada64` and `c11afe60`. This replay supplies original local writers, quiet checker returns and the first complete formatted mismatch report, supporting SPEC_READY at the local diagnostic scope.

| Tag | ID | Primary row | Writer | Checker | Saved location and width | Format |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| `af_light` | `0x4007` | `0x64577788` | `0x63bddcc4` | `0x63bd7918` | `0x644080cc`, word | `0x63f7e953` |
| `af_priority_iris_drive_mode` | `0x4137` | `0x64578558` | `0x63bdb220` | `0x63bdac30` | `0x64407f50`, word | `0x63f82e2f` |
| `focus_cont_drive_dir` | `0x4080` | `0x64577668` | `0x63bde294` | `0x63bd73a0` | `0x644080f4`, word | `0x63f7e1e3` |
| `focus_infinity` | `0x40e9` | `0x645780d8` | `0x63bdc1a8` | `0x63bda040` | `0x644080fc`, byte | `0x63f81de2` |
| `focus_speed` | `0x4027` | `0x64577658` | `0x63bde2d4` | `0x63bd736c` | `0x644080ec`, byte | `0x63f7e1ab` |
| `push_auto_focus_mode` | `0x40e6` | `0x645780a8` | `0x63bdc288` | `0x63bd9fa4` | `0x64408180`, word | `0x63f81d2f` |

Each primary table row has its exact odd Thumb pointers and flag word zero, also checked in the corrected SQLite index. Its separate six-byte policy row at `0x63f8683e + 6*(id-0x4000)` contains the little-endian ID followed by `00 00 01 00`. Each marker-one checker input is supplied directly as a fixture. Upstream dispatch remains outside the replay.

The native quiet writers read request byte +8. The four word stores zero-extend that byte. The continuous-drive writer then clears the separate word at `0x644080f8`. The infinity writer stores byte zero when the request is zero and byte one for every other request. The focus-speed writer stores the raw byte and sets the same separate word to one. It then reads request +9. Selector 1 decrements byte `0x644080ed`, selector 2 increments it, and either update wraps modulo 256. Other selectors preserve that byte. Both the recorded write order and full surrounding private bytes are checked. The stock writers read a flag at `0x6433351a`, whose bit 0 is clear in both stock extractions, then return 1. The optional trace-enabled writer branches remain outside the replay.

Each native checker takes the saved-record base `0x64407c40` from the same original getter. Only full marker 1 reads the saved field at its original width and compares it with raw unsigned request byte +8. Thus infinity can store one for request 2, then report current 1 and requested 2. Equal values and alternate markers return the record base without a report. A mismatch restores the checker frame and tail-branches to `0x6393ff0c` with the exact original format and label addresses and the original caller LR. The formatter prints the saved word as signed decimal, or the saved byte as nonnegative decimal. The requested decimal always reflects the raw unsigned byte. The complete formatted text with its length and NUL is verified before the first consumer executes at `0x6393f794`.

The trials cover all 256 raw bytes in each primary field and all 256 secondary focus-speed selector bytes at six prior counter values. The wide saved-word trials stage seven private values after a native writer return and pair each with its matching low request byte. A separate mismatching alternate-marker control accompanies each wide value. These fixtures establish the checked operand width and display signedness. The local writer still produces only zero-extended bytes for the word fields. The two priority-setup tags are held because the checker can resume after an earlier report. The numerical settings here establish local storage and diagnostics. Physical focus, ring motion, illumination, iris actuation, and downstream effect of the preferences remain outside the evidence.

Both stock ILCE-6400 v2.00 ORIL extractions have size 16,674,456 bytes, base `0x635c6000`, and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each makes 6,672 native writer returns and 6,672 checker trials, with 3,353 formatted first-consumer stops and 3,319 quiet returns. Both receipt files hash to `6136547ea2839ff1e823976eb1f8d01b2418e6bb12e66700e51221631fb38bbe`.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the Python blocks as `verify.py` and `membership.py` in `PACKET`. Run from the repository root and use a corrected index built from this stock image with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/af-r44-index`. The membership script defaults to `14eada64`. A local integration clone can pass both `14eada64 c11afe60` to also verify the integration baseline.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay six local focus preference diagnostics on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x64407f50, 0x64408184
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdb000, 0x63bdc000, 0x63bdd000, 0x63bde000, 0x63bd7000, 0x63bd9000, 0x63bda000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7e000, 0x63f81000, 0x63f82000, 0x63f85000, 0x63f86000,
        0x643aa000, 0x6455e000, 0x64407000, 0x64408000, 0x645a6000, 0x64333000)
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
    row: int


SETTINGS = (
    Setting(0x4007,"af_light","CheckSetAfLight",0x63f85b6d,0x63f7e953,0x63bddcc4,0x63bd7918,0x63bd792c,0x644080cc,4,0x64577788),
    Setting(0x4137,"af_priority_iris_drive_mode","CheckAfPriorityIrisDriveMode",0x63f865ca,0x63f82e2f,0x63bdb220,0x63bdac30,0x63bdac44,0x64407f50,4,0x64578558),
    Setting(0x4080,"focus_cont_drive_dir","CheckSetFocusContDrive",0x63f866f5,0x63f7e1e3,0x63bde294,0x63bd73a0,0x63bd73b4,0x644080f4,4,0x64577668),
    Setting(0x40e9,"focus_infinity","CheckSetFocusInfinity",0x63f85586,0x63f81de2,0x63bdc1a8,0x63bda040,0x63bda054,0x644080fc,1,0x645780d8),
    Setting(0x4027,"focus_speed","CheckSetFocusDrive",0x63f8678f,0x63f7e1ab,0x63bde2d4,0x63bd736c,0x63bd7380,0x644080ec,1,0x64577658),
    Setting(0x40e6,"push_auto_focus_mode","CheckSetPushAutoFocusMode",0x63f856a0,0x63f81d2f,0x63bdc288,0x63bd9fa4,0x63bd9fb8,0x64408180,4,0x645780a8),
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
            if page in (LOCALE & ~4095, INIT & ~4095, SAVED & ~4095, SAVED_END & ~4095):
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
            self.stores.append((addr, size, value & ((1 << (8*size))-1)))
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

    def run(self, field, old, new, marker, staged=None, op=0, counter=0):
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
        counter_addr, mode_addr = 0x644080ed, 0x644080f8
        record[counter_addr-start] = counter
        vm.mem_write(start, bytes(record))
        vm.mem_write(INPUT+8, bytes((old,op)))
        vm.reg_write(REGS[0], INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(field.writer|1, END, count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls
        saved = int(old != 0) if field.tag == "focus_infinity" else old
        stores = [(field.saved,field.width,saved)]
        writer_reads = []
        if field.tag == "focus_cont_drive_dir":
            stores.append((mode_addr,4,0))
        if field.tag == "focus_speed":
            stores.append((mode_addr,4,1))
            if op in (1,2):
                writer_reads.append((counter_addr,1))
                stores.append((counter_addr,1,(counter+(-1 if op == 1 else 1))&255))
        assert self.stores == stores and self.reads == writer_reads, (op,counter,self.stores,stores,self.reads,writer_reads)
        self.reads.clear()
        assert self.gate_reads == [(0x6433351a,1)]
        for address,width,value in stores:
            offset_from_start = address-start
            record[offset_from_start:offset_from_start+width] = value.to_bytes(width,"little")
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
        assert self.gate_reads == [(0x6433351a, 1)]
        assert self.reads == ([(field.saved, field.width)] if marker == 1 else [])
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        lhs = saved if staged is None else staged
        if marker != 1 or lhs == new:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        lhs = signed(lhs, 32)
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
        for wide in (() if field.width == 1 else (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff)):
            for marker in (1,0x101):
                results.append(replay.run(field, wide&255, wide&255, marker, staged=wide))
        if field.tag == "focus_speed":
            for op in range(256):
                for counter in (0,1,127,128,254,255):
                    results.append(replay.run(field,193,193,1,op=op,counter=counter))
        if field.tag == "focus_infinity":
            for value in range(256):
                results.append(replay.run(field,value,int(value!=0),1))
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
from verify import BASE, LOGGER, SETTINGS, SHA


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
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?", (field.tag,)).fetchall() == [(field.format_va,)]
            site, writer = field.compare, field.writer
            delta = field.saved-0x64407c40
            writer_stores = {
                "focus_infinity": ((0x63bdc1b8,"strb.w","r1, [r2, #0x4bc]"),),
                "focus_speed": ((0x63bde2de,"strb.w","r1, [r2, #0x4ac]"),
                                (0x63bde2e4,"str.w","r1, [r2, #0x4b8]"),
                                (0x63bde302,"strb.w","r1, [r2, #0x4ad]")),
                "focus_cont_drive_dir": ((0x63bde2a2,"str.w","r1, [r0, #0x4b4]"),
                                         (0x63bde2a6,"str.w","r2, [r0, #0x4b8]")),
            }.get(field.tag, ((writer+10,"str.w",f"r1, [r2, #{delta:#x}]"),))
            for address, mnemonic, args in writer_stores:
                assert insn(address) == (mnemonic,args)
            if field.tag == "focus_cont_drive_dir":
                assert pointer(0x63bde29a,0x63bde29e,"r0") == 0x64407c40
                assert insn(writer+2) == ("movs","r2, #0")
                assert insn(writer+4) == ("ldrb","r1, [r0, #8]")
            else:
                assert pointer(writer,writer+4,"r2") == 0x64407c40
                assert insn(writer+6) == ("ldrb","r1, [r0, #8]")
            trace_load, trace_add, trace_offset, trace_read, trace_tst, trace_done = {
                "focus_infinity": (0x63bdc1b0,0x63bdc1be,0x63bdc1bc,0x63bdc1c2,0x63bdc1c6,0x63bdc1d4),
                "focus_speed": (0x63bde2dc,0x63bde2e8,0x63bde306,0x63bde30a,0x63bde30e,0x63bde32c),
                "focus_cont_drive_dir": (0x63bde29c,0x63bde2a0,0x63bde2aa,0x63bde2ae,0x63bde2b2,0x63bde2c0),
            }.get(field.tag,(writer+8,writer+14,writer+16,writer+20,writer+24,writer+38))
            offset_register = "r0" if field.tag == "focus_cont_drive_dir" else "r2"
            assert (pointer(trace_load,trace_add,"r3")+literal(trace_offset,offset_register)) & 0xffffffff == 0x645a6be0
            assert insn(trace_read) == ("ldrb.w","r3, [r3, #0x32]")
            assert insn(trace_tst) == ("tst.w","r3, #1")
            assert insn(trace_tst+4) == ("beq",f"#{trace_done:#x}")
            assert insn(trace_done) == ("movs","r0, #1")
            assert insn(trace_done+2) == ("pop","{r3, pc}")
            if field.tag == "focus_infinity":
                assert insn(0x63bdc1b4) == ("it","ne")
                assert insn(0x63bdc1b6)[1] == "r1, #1"
            if field.tag == "focus_speed":
                assert insn(0x63bde2ea) == ("ldrb","r1, [r0, #9]")
                assert insn(0x63bde2ec) == ("cmp","r1, #1")
                assert insn(0x63bde2f8) == ("cmp","r1, #2")
                assert insn(0x63bde2f4) == ("subs","r1, #1")
                assert insn(0x63bde300) == ("adds","r1, #1")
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
    for field in SETTINGS:
        assert unpack_from("<4I", image, field.row-BASE) == (
            field.command_id, field.writer|1, 0, field.checker|1)
        offset = 0x63f8683e + 6*(field.command_id-0x4000)-BASE
        assert image[offset:offset+6] == pack("<HBBBB", field.command_id, 0, 0, 1, 0)
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        selected = [(r["tag"], r["state"], r["strings"]) for r in rows if r["tag"] in {f.tag for f in SETTINGS}]
        assert sorted(selected) == sorted((f.tag, "DECOMPILED", 1) for f in SETTINGS)
    return {"prior_revisions":refs, "tags":[f.tag for f in SETTINGS]}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1], sys.argv[2], sys.argv[3:] or ["14eada64"]), indent=2))
```
