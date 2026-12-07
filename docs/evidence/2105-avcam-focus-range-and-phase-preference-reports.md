# E2105 — Native AF range and phase-detection preference reports

E0780 and E1943 identify the original comparisons for these three single-format S9R tags. The canonical tag grades are DECOMPILED on `14eada64` and `7b676e10`. E1928 already grades the separate scalar writer functions for range and focal-plane phase detection. This evidence grades only the three local first-report diagnostics, with independent native writers, checker returns and formatted handoffs.

| Owner | ID | Primary row | Original writer / checker |
| --- | ---: | ---: | --- |
| `CheckSetFocalPlanePhaseDetection` | `0x40d8` | `0x64577f98` | `0x63bdacac` / `0x63bd9b68` |
| `CheckSetAFRangeLimit` | `0x40d9` | `0x64577fa8` | `0x63bdacc0` / `0x63bd9b9c` |
| `CheckSetAFRangeLimitDrive` | `0x40da` | `0x64577fb8` | `0x63bdacd4` / `0x63bd9bd0` |

| Tag | Request | Saved field | Compare | Format |
| --- | --- | --- | ---: | ---: |
| `set_focal_plane_phase_detection` | +8 u8 | `0x644081b8` u32 | `0x63bd9b7c` | `0x63f817e1` |
| `set_af_range_limit` | +8 u8 | `0x644081bc` u32 | `0x63bd9bb0` | `0x63f8182d` |
| `af_range_limit_drive_near`, first use | +8 s8 | `0x644081c0` s8 | `0x63bd9be8` | `0x63f8186c` |
| `af_range_limit_drive_near`, second use | +9 s8 | `0x644081c1` s8 | `0x63bd9c00` | `0x63f8186c` |

All three primary records contain the original ID, both odd Thumb handler pointers and flag word zero. Each six-byte policy row at `0x63f8683e + 6*(id-0x4000)` contains the little-endian ID and `00 00 01 00`. Marker one is supplied directly to the checker. Dispatch is outside the experiment.

The first two quiet leaf writers zero-extend their input byte into a word. The range-drive writer copies the two original bytes in order, then reads and increments the byte at `0x644081c2` modulo 256. All three return 1 with original SP restored. The harness verifies the order, sizes and values of all stores and the full surrounding private record. The shared format name identifies the diagnostic. It does not establish the physical meaning of either byte.

Full marker one reads the typed saved and requested fields. The range-drive checker compares the +8 lane before +9. The first mismatch calls the logger with Thumb continuation LR `0x63bd9bf9`. Its second comparison can report first only when the +8 values match. That mismatch and the two single-field mismatches restore the checker frame and tail-branch with the original caller LR. Both range-drive sites pass the exact same stock format and owner pointer. The original membership decoding verifies both PIC calculations, although the generic xrefs retain only the first use. The checker returns saved-record base `0x64407c40` quietly with restored SP when all compared values are equal or the marker differs from one.

The original formatter renders the range-drive operands as sign-extended bytes. It prints saved words as signed decimal and the unsigned byte request as nonnegative. The replay checks original pointers and operands at logger entry and the exact 129-byte text buffer, NUL, padding and length at `0x6393f794` before the first consumer executes. Subsequent reports after that consumer returns are outside the experiment.

The corpus covers every byte input, the equality/adjacent/complementary comparisons, four range-drive mismatch masks at marker one and six alternate markers, and all 256 counter starting values. Seven separately staged wide saved values per word lane distinguish the actual checker width and signed formatting from the writer's byte input. The range-drive report counts distinguish 514 first-use and 513 second-use stops despite one canonical string. The other two tags each contribute 520 formatted stops.

Timing rows remain outside the proposals. E2050 already verifies the OU Crank local writer and first reports. E1797 and E2072 describe the remaining movie-rate report boundaries, and E1800 covers the separate FPS telemetry. The new evidence is limited to the three original AF numeric preference records. Operational focusing and downstream effects remain open.

Both ILCE-6400 v2.00 extractions have 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each verifies 3,412 writer returns and 3,412 checker trials, with 2,067 formatted stops and 1,345 quiet returns. Twin SHA-256 is `c17ed712e67c5fdb47346eae60ae6edecfe5db30318ff59fb5b570b8a27a5866`.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the two Python blocks as `verify.py` and `membership.py` in `PACKET`. From the repository root, build a corrected index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/af-range-r48-index`. Membership defaults to merged `14eada64`. Append `14eada64 7b676e10` to verify both pinned baselines when the objects are available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay three local AF range and phase-detection preference diagnostics on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
import json
from itertools import product
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x644081b8, 0x644081c3
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bd9000, 0x63bda000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f81000, 0x63f85000, 0x63f86000,
        0x643aa000, 0x6455e000, 0x64408000)
STACK, INPUT, END = 0x13000000, 0x13002000, 0x13003000
SP = STACK + 0x1f00
REGS = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)


@dataclass(frozen=True)
class Field:
    tag: str
    format_va: int
    compare: int
    saved: int
    state_width: int
    input_offset: int
    input_width: int
    signed_byte: bool = False


@dataclass(frozen=True)
class Setting:
    command_id: int
    label: str
    label_va: int
    writer: int
    checker: int
    row: int
    fields: tuple
    counter: int = 0


SETTINGS = (
    Setting(0x40d8,"CheckSetFocalPlanePhaseDetection",0x63f858a7,0x63bdacac,0x63bd9b68,0x64577f98,(
        Field("set_focal_plane_phase_detection",0x63f817e1,0x63bd9b7c,0x644081b8,4,8,1),)),
    Setting(0x40d9,"CheckSetAFRangeLimit",0x63f86029,0x63bdacc0,0x63bd9b9c,0x64577fa8,(
        Field("set_af_range_limit",0x63f8182d,0x63bd9bb0,0x644081bc,4,8,1),)),
    Setting(0x40da,"CheckSetAFRangeLimitDrive",0x63f85aca,0x63bdacd4,0x63bd9bd0,0x64577fb8,(
        Field("af_range_limit_drive_near",0x63f8186c,0x63bd9be8,0x644081c0,1,8,1,True),
        Field("af_range_limit_drive_near",0x63f8186c,0x63bd9c00,0x644081c1,1,9,1,True)),0x644081c2),
)


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits-1)) else value


class Replay:
    def __init__(self, image):
        assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
        self.image = image
        self.site_counts = {}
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
        for addr in (LOGGER, FORMATTED, CONSUMER):
            vm.hook_add(u.UC_HOOK_CODE, self.stop, begin=addr, end=addr)
        for setting in SETTINGS:
            for field in setting.fields:
                for addr, text in ((setting.label_va, setting.label),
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

    def stop(self, vm, pc, size, _):
        if pc == LOGGER:
            self.calls.append(tuple(vm.reg_read(r) for r in REGS))
            self.call_lr = vm.reg_read(arm.UC_ARM_REG_LR)
        elif pc == FORMATTED:
            self.length = vm.reg_read(REGS[0])
            self.buffer = vm.reg_read(arm.UC_ARM_REG_SP)
            self.text = bytes(vm.mem_read(self.buffer, 129))
        else:
            assert pc == CONSUMER and vm.reg_read(arm.UC_ARM_REG_SP) == self.buffer
            assert tuple(vm.reg_read(r) for r in REGS[:3]) == (1, self.buffer, min(128, self.length))
            assert vm.mem_read(self.buffer, 129) == self.text
            vm.emu_stop()

    def run(self, setting, old, new, marker, staged=None, counter=0):
        vm = self.vm
        fields = setting.fields
        for addr, size in ((LOCALE, 54), (INIT, 8)):
            vm.mem_write(addr, self.original(addr, size))
        vm.mem_write(STACK, b"\xa5"*8192)
        start = SAVED-4
        record = bytearray((0x47 + i*13) & 255 for i in range(SAVED_END-start+4))
        if setting.counter:
            record[setting.counter-start] = counter
        vm.mem_write(start, bytes(record))

        def request(values):
            body = bytearray(b"\x97"*32)
            for f,v in zip(fields,values):
                body[f.input_offset:f.input_offset+f.input_width] = v.to_bytes(f.input_width,"little")
            vm.mem_write(INPUT, bytes(body))
            vm.reg_write(REGS[0], INPUT)

        self.reads, self.stores, self.calls = [], [], []
        self.text = self.buffer = self.length = None
        request(old)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.writer|1, END, count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls
        stores = [(f.saved,f.state_width,value) for f,value in zip(fields,old)]
        if setting.counter:
            stores.append((setting.counter,1,(counter+1)&255))
        assert self.stores == stores
        assert self.reads == ([(setting.counter,1)] if setting.counter else [])
        self.reads.clear()
        for address,width,value in stores:
            at = address-start
            record[at:at+width] = value.to_bytes(width,"little")
        assert vm.mem_read(start, len(record)) == record

        if staged is not None:
            slot, word = staged
            field = fields[slot]
            assert field.state_width == 4 and field.input_width == 1
            vm.mem_write(field.saved, word.to_bytes(4,"little"))
            at = field.saved-start
            record[at:at+4] = word.to_bytes(4,"little")
            old = list(old)
            old[slot] = word
        request(new)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.checker|1, END, count=48000)
        index = next((i for i,(a,b) in enumerate(zip(old,new)) if a != b), None) if marker == 1 else None
        examined = fields if index is None else fields[:index+1]
        assert self.reads == ([(f.saved,f.state_width) for f in examined] if marker == 1 else [])
        assert vm.mem_read(start, len(record)) == record and self.stores == stores
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        if index is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        f = fields[index]
        assert self.call_lr == (END|1 if index == len(fields)-1 else (f.compare+16)|1)
        lhs = signed(old[index],8 if f.signed_byte else 32)
        rhs = signed(new[index],8 if f.signed_byte else 32)
        assert self.calls == [(f.format_va, setting.label_va, lhs&0xffffffff, rhs&0xffffffff)]
        expected = (f"FW: LiroSeq ParamCheckErr@{setting.label}[{f.tag}] "
                    f"cur:{lhs} req:{rhs}")
        assert vm.reg_read(arm.UC_ARM_REG_PC) == CONSUMER
        assert self.length == len(expected) and self.text == expected.encode().ljust(129, b"\0")
        site = hex(f.compare)
        self.site_counts[site] = self.site_counts.get(site,0)+1
        return expected


def verify(image):
    replay = Replay(image)
    counts = {}
    digest = sha256()
    for setting in SETTINGS:
        results = []
        n = len(setting.fields)
        anchors = (0x83,0x31,0xa5)[:n]
        for i in range(n):
            for value in range(256):
                old = list(anchors)
                old[i] = value
                for proposed in (value,value^255,(value+1)&255):
                    new = old.copy()
                    new[i] = proposed
                    results.append(replay.run(setting,old,new,1))
        for marker,mask in product((0,1,2,255,0x101,0x10001,0xffffffff), range(1<<n)):
            new = tuple(value ^ 255 if mask & 1<<i else value for i,value in enumerate(anchors))
            results.append(replay.run(setting,anchors,new,marker))
        words = (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff)
        wide_slots = [i for i,f in enumerate(setting.fields) if f.state_width == 4]
        for i,word,marker in product(wide_slots,words,(1,0x101)):
            old = list(anchors)
            old[i] = word&255
            results.append(replay.run(setting,old,old,marker,staged=(i,word)))
        if setting.counter:
            for counter in range(256):
                results.append(replay.run(setting,anchors,anchors,1,counter=counter))
        digest.update(json.dumps(results).encode())
        counts[hex(setting.command_id)] = [len(results), sum(map(bool,results)), results.count("")]
    return {"image_sha256":SHA, "counts":counts, "cases":sum(v[0] for v in counts.values()),
            "formatted":sum(v[1] for v in counts.values()), "quiet_returns":sum(v[2] for v in counts.values()),
            "report_sites":replay.site_counts,
            "result_sha256":digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Authenticate the stock AF range and phase-detection preference rows and first-report owners."""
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
        off = ((load+4)&~3)+immediate-BASE
        return unpack_from("<I",image,off)[0]

    def pointer(load, add, register):
        assert insn(add) == ("add", f"{register}, pc")
        return (literal(load,register)+add+4)&0xffffffff

    fields = {f.tag for s in SETTINGS for f in s.fields}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert pointer(0x63be0c7c,0x63be0c7e,"r0") == 0x64407c40
        assert insn(0x63be0c80) == ("bx","lr")
        for setting in SETTINGS:
            row = (setting.command_id,setting.writer|1,0,setting.checker|1)
            assert db.execute(
                "SELECT command_id,handler,flag,checker FROM command WHERE command_id=?",
                (setting.command_id,)
            ).fetchall() == [row]
            assert unpack_from("<4I",image,setting.row-BASE) == row
            offset = 0x63f8683e + 6*(setting.command_id-0x4000)-BASE
            assert image[offset:offset+6] == pack("<HBBBB",setting.command_id,0,0,1,0)
            writer = setting.writer
            if setting.counter:
                assert pointer(writer,writer+4,"r3") == 0x64407c40
                for off,mnemonic,args in (
                    (2,"ldrb","r2, [r0, #8]"),(6,"strb.w","r2, [r3, #0x580]"),
                    (10,"ldrb","r2, [r0, #9]"),(12,"movs","r0, #1"),
                    (14,"strb.w","r2, [r3, #0x581]"),(18,"ldrb.w","r2, [r3, #0x582]"),
                    (22,"adds","r2, #1"),(24,"strb.w","r2, [r3, #0x582]"),(28,"bx","lr"),
                ):
                    assert insn(writer+off) == (mnemonic,args)
            else:
                delta = setting.fields[0].saved-0x64407c40
                assert pointer(writer,writer+6,"r3") == 0x64407c40
                assert insn(writer+2) == ("ldrb","r2, [r0, #8]")
                assert insn(writer+4) == ("movs","r0, #1")
                assert insn(writer+8) == ("str.w",f"r2, [r3, #{delta:#x}]")
                assert insn(writer+12) == ("bx","lr")
            assert insn(setting.checker+6) == ("bl","#0x63be0c7c")
            gate_reg = "r6" if len(setting.fields)>1 else "r5"
            assert insn(setting.checker+10) == ("cmp",f"{gate_reg}, #1")
            gate_branch = setting.checker+(14 if gate_reg=="r6" else 12)
            assert insn(gate_branch) == ("bne",f"#{setting.fields[-1].compare+20:#x}")
            for i, f in enumerate(setting.fields):
                site = f.compare
                base_register = "r0" if i == 0 else "r5"
                if f.signed_byte:
                    assert insn(site-8) == ("ldrsb.w",f"r2, [{base_register}, #{f.saved-0x64407c40:#x}]")
                    assert insn(site-4) == ("ldrsb.w",f"r3, [r4, #{f.input_offset}]")
                else:
                    assert insn(site-6) == ("ldr.w",f"r2, [{base_register}, #{f.saved-0x64407c40:#x}]")
                    assert insn(site-2) == ("ldrb",f"r3, [r4, #{f.input_offset}]")
                terminal = i == len(setting.fields)-1
                assert insn(site) == ("cmp","r2, r3")
                assert insn(site+2) == ("beq", f"#{site+(20 if terminal else 16):#x}")
                assert pointer(site+4,site+8,"r0") == f.format_va
                assert pointer(site+6,site+10,"r1") == setting.label_va
                if terminal:
                    assert insn(site+12) == ("pop.w","{r4, r5, r6, lr}")
                assert insn(site+(16 if terminal else 12)) == (
                    "b.w" if terminal else "bl", f"#{LOGGER:#x}")
                assert db.execute(
                    "SELECT string_va FROM string_tag WHERE tag=?",(f.tag,)).fetchall() == [(f.format_va,)]
                generic = db.execute(
                    "SELECT function_va,site_va FROM string_ref WHERE string_va=?",(f.format_va,)
                ).fetchall()
                assert generic == ([(setting.checker, (setting.fields[0].compare if setting.counter else site)+8)])
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        observed = {row["tag"]: (row["state"],row["strings"]) for row in rows if row["tag"] in fields}
        assert observed == dict.fromkeys(fields,("DECOMPILED",1))
    return {"prior_revisions":refs,"tags":sorted(fields),"shared_compare_sites":["0x63bd9be8","0x63bd9c00"]}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
