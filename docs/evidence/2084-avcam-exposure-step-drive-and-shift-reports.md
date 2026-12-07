# E2084 — Native exposure preference storage and terminal diagnostics

E0771 separates the saved and requested operands of these six single-format S9R tags. Their canonical rows are DECOMPILED on `14eada64` and `49d459e9`. Original setters and all quiet checker returns, followed by the complete first formatted handoff on mismatch, support SPEC_READY for the local diagnostics.

| Tag | ID | Primary row | Writer | Checker | Saved field | Format |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `EvStep` | `0x4046` | `0x64577798` | `0x63bde978` | `0x63bd794c` | `0x64407e58` u32 | `0x63f7e988` |
| `exp_comp` | `0x4072` | `0x64577a18` | `0x63bdd504` | `0x63bd861c` | `0x64407eb8` u32 | `0x63f7fc8f` |
| `sc_ExposureDrive` | `0x4048` | `0x645777c8` | `0x63bdea7c` | `0x63bd79b4` | `0x64407e3c` s8 | `0x63f7e9ef` |
| `sc_MShiftDrive` | `0x407b` | `0x64577ab8` | `0x63bdd408` | `0x63bd8740` | `0x64407ebc` s8 | `0x63f7fdfd` |
| `sc_ShutDrive` | `0x4023` | `0x64577558` | `0x63bdeac4` | `0x63bd6e18` | `0x64407e71` s8 | `0x63f7da76` |
| `ss_PictureControlEVShiftCont` | `0x40f1` | `0x64578158` | `0x63bdc014` | `0x63bda434` | `0x64407f14` s16 | `0x63f8238d` |

Every primary row has flag word 0 and the listed odd Thumb pointer pair. The separate policy row at `0x63f8683e + 6*(id-0x4000)` holds the little-endian ID followed by `00 00 01 00`. All marker-one replays call the local checker directly with fixture marker one. The replay does not exercise dispatch.

The quiet writers for EvStep and exp_comp zero-extend request byte +8 into the saved word. Their checkers compare this word with an unsigned requested byte. On the report path the saved word prints as signed decimal. The wider saved words used to distinguish the comparison and formatting are staged checker fixtures. They are outside the writer's output range.

All three drive writers read the existing adjacent counter byte, save raw request byte +8, then write the incremented counter modulo 256. Their checkers load and compare the primary saved and requested bytes as signed values. Picture-control EV shift assembles the request bytes +8 and +9 little-endian, stores one halfword and compares the saved halfword with the identically assembled request as signed s16. Both signed operands print as signed decimal. All six writers read the stock flag byte at `0x6433351a` and return 1 on its packaged clear-bit path. Their optional trace paths remain outside the replay.

For marker 1, the original comparisons use the respective widths above. Equal values or any other full marker return the saved base `0x64407c40` quietly. Mismatch restores the frame and tail-branches to `0x6393ff0c` with the original caller LR, exact format, label and numeric operands. The harness verifies the complete text, NUL and length at the first consumer `0x6393f794` and stops before it executes. Stock instruction decoding verifies the exact format and label PC-relative destinations, even for the three drive formats omitted from the generic string-xref pass. The canonical database contains one matching string per tag.

The corpus covers all 256 encodings for each byte input and all 256 old counter values for each drive writer, including wrap. The s16 corpus sweeps the low byte at high byte zero, sweeps the high byte at low byte 0x80, and adds explicit sign and representation endpoints. Each main value has equal, complementary and adjacent request cases. Six alternate marker values exercise quiet mismatch controls. The two word fields each have seven distinctly wider staged values, plus alternate-marker controls. The separately considered `sc_PShiftDrive` reaches its first report by BL and continues to a second comparison, so its grade remains unchanged. The contracts cover private numeric fields and diagnostics. Downstream metering, physical exposure, and shutter behavior remain outside the evidence.

Both stock ILCE-6400 v2.00 ORIL images are 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each receipt records 6,397 original writer returns and 6,397 native checker trials, with 3,604 formatted stops and 2,793 quiet returns. Twin receipt SHA-256 is `74b3500d8adda8d3d64dfe4e6aee9e653e90b2140ad3d333029ca167d4b09243`.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the two Python blocks as `verify.py` and `membership.py` in `PACKET`. Supply a corrected SQLite index from `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/exposure-r45-index`. Run from the repository root. Membership defaults to merged `14eada64`. An integration clone may append `14eada64 49d459e9` to verify both pinned prior grades.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay six local exposure preference diagnostics on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x64407e3c, 0x64407f16
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdc000, 0x63bdd000, 0x63bde000, 0x63bd6000, 0x63bd7000, 0x63bd8000, 0x63bda000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7d000, 0x63f7e000, 0x63f7f000, 0x63f82000, 0x63f85000, 0x63f86000,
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
    sign_bits: int = 0
    increment: bool = False


SETTINGS = (
    Setting(0x4046,"EvStep","CheckSetEvStep",0x63f86697,0x63f7e988,0x63bde978,0x63bd794c,0x63bd7960,0x64407e58,4,0x64577798),
    Setting(0x4072,"exp_comp","CheckSetExpCmp",0x63f85f1f,0x63f7fc8f,0x63bdd504,0x63bd861c,0x63bd8630,0x64407eb8,4,0x64577a18),
    Setting(0x4048,"sc_ExposureDrive","CheckSetManualExposureDrive",0x63f85652,0x63f7e9ef,0x63bdea7c,0x63bd79b4,0x63bd79ca,0x64407e3c,1,0x645777c8,8,True),
    Setting(0x407b,"sc_MShiftDrive","CheckSetSyncMShiftDrive",0x63f861f7,0x63f7fdfd,0x63bdd408,0x63bd8740,0x63bd8756,0x64407ebc,1,0x64577ab8,8,True),
    Setting(0x4023,"sc_ShutDrive","CheckSetShutDrive",0x63f8618b,0x63f7da76,0x63bdeac4,0x63bd6e18,0x63bd6e2e,0x64407e71,1,0x64577558,8,True),
    Setting(0x40f1,"ss_PictureControlEVShiftCont","CheckSetPictureControlEvShift",0x63f855d3,0x63f8238d,0x63bdc014,0x63bda434,0x63bda450,0x64407f14,2,0x64578158,16),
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

    def run(self, field, old, new, marker, staged=None, counter=0):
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
        counter_addr = field.saved+1
        if field.increment:
            record[counter_addr-start] = counter
        vm.mem_write(start, bytes(record))
        vm.mem_write(INPUT+8, old.to_bytes(2,"little"))
        vm.reg_write(REGS[0], INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(field.writer|1, END, count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls
        stores = [(field.saved,field.width,old)]
        writer_reads = []
        if field.increment:
            writer_reads.append((counter_addr,1))
            stores.append((counter_addr,1,(counter+1)&255))
        assert self.stores == stores and self.reads == writer_reads, (counter,self.stores,stores,self.reads,writer_reads)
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
        vm.mem_write(INPUT+8, new.to_bytes(2,"little"))
        vm.reg_write(REGS[0], INPUT)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(field.checker|1, END, count=48000)
        assert vm.mem_read(start, len(record)) == record
        assert self.stores == stores
        assert self.gate_reads == [(0x6433351a, 1)]
        assert self.reads == ([(field.saved, field.width)] if marker == 1 else [])
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        lhs = old if staged is None else staged
        if marker != 1 or lhs == new:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        lhs = signed(lhs, field.sign_bits or 32)
        rhs = signed(new, field.sign_bits) if field.sign_bits else new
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
        mask = 65535 if field.width == 2 else 255
        values = range(256) if field.width != 2 else sorted({
            *range(256), *(0x80 | value<<8 for value in range(256)),
            0x7fff,0x8000,0xffff,0x00ff,0xff00})
        for value in values:
            results.append(replay.run(field, value, value, 1))
            results.append(replay.run(field, value, value^mask, 1))
            results.append(replay.run(field, value, (value+1)&mask, 1))
        for marker in (0,2,255,0x101,0x10001,0xffffffff):
            for value in (0,1,mask//2,mask//2+1,mask-1,mask):
                results.append(replay.run(field, value, value^mask, marker))
        if field.width == 4:
            for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
                for marker in (1,0x101):
                    results.append(replay.run(field, wide&255, wide&255, marker, staged=wide))
        if field.increment:
            for counter in range(256):
                results.append(replay.run(field,193,193,1,counter=counter))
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
            if field.increment:
                assert pointer(writer+4,writer+8,"r0") == 0x64407c40
                assert insn(writer+2) == ("ldrb","r1, [r0, #8]")
                assert insn(writer+12) == ("ldrb.w",f"r2, [r0, #{delta+1:#x}]")
                assert insn(writer+16) == ("strb.w",f"r1, [r0, #{delta:#x}]")
                assert insn(writer+20) == ("adds","r2, #1")
                assert insn(writer+22) == ("uxtb","r2, r2")
                assert insn(writer+24) == ("strb.w",f"r2, [r0, #{delta+1:#x}]")
                trace = (writer+6,writer+10,writer+28,writer+32,writer+36,writer+52)
                offset_register = "r0"
            elif field.width == 2:
                assert pointer(writer+12,writer+16,"r2") == 0x64407c40
                assert insn(writer+2) == ("ldrb","r1, [r0, #9]")
                assert insn(writer+4) == ("ldrb","r2, [r0, #8]")
                assert insn(writer+8) == ("orr.w","r1, r2, r1, lsl #8")
                assert insn(writer+18) == ("strh.w",f"r1, [r2, #{delta:#x}]")
                trace = (writer+6,writer+14,writer+22,writer+26,writer+30,writer+46)
                offset_register = "r2"
            else:
                assert pointer(writer,writer+4,"r2") == 0x64407c40
                assert insn(writer+6) == ("ldrb","r1, [r0, #8]")
                assert insn(writer+10) == ("str.w",f"r1, [r2, #{delta:#x}]")
                trace = (writer+8,writer+14,writer+16,writer+20,writer+24,writer+38)
                offset_register = "r2"
            trace_load, trace_add, trace_offset, trace_read, trace_tst, trace_done = trace
            assert (pointer(trace_load,trace_add,"r3")+literal(trace_offset,offset_register)) & 0xffffffff == 0x645a6be0
            assert insn(trace_read) == ("ldrb.w","r3, [r3, #0x32]")
            assert insn(trace_tst) == ("tst.w","r3, #1")
            assert insn(trace_tst+4) == ("beq",f"#{trace_done:#x}")
            assert insn(trace_done) == ("movs","r0, #1")
            assert insn(trace_done+2) == ("pop","{r3, pc}")
            assert insn(field.checker+6) == ("bl", "#0x63be0c7c")
            assert insn(field.checker+10) == ("cmp", "r5, #1")
            assert insn(field.checker+12) == ("bne", f"#{site+20:#x}")
            load = {1:"ldrsb.w",2:"ldrsh.w",4:"ldr.w"}[field.width]
            assert insn(site-(8 if field.width == 1 else 6)) == (load,f"r2, [r0, #{delta:#x}]")
            if field.width == 2:
                assert insn(site-14) == ("ldrb","r2, [r4, #9]")
                assert insn(site-12) == ("ldrb","r3, [r4, #8]")
                assert insn(site-10) == ("orr.w","r3, r3, r2, lsl #8")
                assert insn(site-2) == ("sxth","r3, r3")
            else:
                assert insn(site-(4 if field.width == 1 else 2)) == (
                    "ldrsb.w" if field.width == 1 else "ldrb","r3, [r4, #8]")
            assert insn(site) == ("cmp", "r2, r3")
            assert insn(site+2) == ("beq", f"#{site+20:#x}")
            assert pointer(site+4, site+8, "r0") == field.format_va
            assert pointer(site+6, site+10, "r1") == field.label_va
            assert insn(site+16) == ("b.w", f"#{LOGGER:#x}")
            refs_in_index = db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?", (field.format_va,)).fetchall()
            assert refs_in_index == ([] if field.increment else [(field.checker,site+8)])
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
