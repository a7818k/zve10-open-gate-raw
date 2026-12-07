# E2102 — Native zoom, tele macro and stabilization preference reports

E0771 and E0780 identify five single-format S9R tags across three original numeric settings records. All five are DECOMPILED at merged `14eada64` and integration `7b676e10`. The evidence below supports SPEC_READY for their local first-report contracts. E0767, E0774 and E1777 identify adjacent handler or dispatch boundaries, and E1928 already grades the separate SteadyShot writer function.

| Owner | ID | Primary row | Writer / checker | Primary flag | Separate policy byte |
| --- | ---: | ---: | --- | ---: | ---: |
| `CheckSetZoomDrive` | `0x4003` | `0x64577408` | `0x63bdf180` / `0x63bd6854` | 1 | 1 |
| `CheckSetTeleMacro` | `0x4006` | `0x64577838` | `0x63bddc10` / `0x63bd7ae4` | 0 | 1 |
| `CheckSetS1SteadyShotMode` | `0x40fb` | `0x645781d8` | `0x63bdae1c` / `0x63bda5f8` | 0 | 1 |

| Tag | Request byte | Saved field | Original compare | Original format |
| --- | ---: | --- | ---: | ---: |
| `zoom_speed` | +9 | `0x644080d8` u8 | `0x63bd686a` | `0x63f7d32b` |
| `zoom_drive` | +8 | `0x644080dc` u32 | `0x63bd6880` | `0x63f7d362` |
| `zoom_trigger` | +10 | `0x644080e0` u32 | `0x63bd6896` | `0x63f7d399` |
| `tele_macro` | +8 | `0x64408134` u32 | `0x63bd7af8` | `0x63f7eb5f` |
| `en_s1_steady_shot_mode` | +8 | `0x644083a8` u32 | `0x63bda60c` | `0x63f8258c` |

Membership verifies the original ID, odd writer and checker pointers and flag word in each primary record, with the same flags in the corrected index. Each six-byte policy row at `0x63f8683e + 6*(id-0x4000)` has the little-endian ID followed by `00 00 01 00`. All marker-one checks are direct private fixtures. Dispatch stays outside the replay.

The zoom writer stores speed first as a byte, then zero-extends drive and trigger into separate words. The Tele Macro writer zero-extends its one byte into a word. These two writers use the stock clear trace bit at `0x6433351a`. The SteadyShot leaf zero-extends one byte and returns directly. All three return 1 with SP restored. The verifier checks exact store order, width, value and all surrounding bytes in the private record. The optional trace-enabled writer paths remain open.

Full marker one checks the typed saved fields against unsigned request bytes. The zoom checker visits speed, drive and trigger in that order, so each later report requires equality of all earlier fields to occur first. The speed and drive reports call the logger and preserve their original Thumb continuation LR. The trigger report and the two single-field reports restore the checker frame before tail-branching with the caller LR. For each mismatch the verifier checks the exact format and label pointers, numeric arguments, length and entire 129-byte output including NUL and padding at the first consumer, `0x6393f794`, before it executes. Saved words render as signed decimal, and byte operands as nonnegative decimal. Equal values or alternate markers return `0x64407c40` quietly with restored SP. Subsequent reports after the consumer returns are open. All five tags have one canonical format. Original PC-relative instruction decoding also verifies the speed and trigger format references omitted by the generic xref pass.

Every byte encoding is tested against equal, adjacent and complementary requests. All eight zoom mismatch masks are tested at marker one and six alternate full markers, including simultaneous differences. The four byte-to-word lanes each have seven separately staged wider values to distinguish full word comparison and signed rendering from their writers' zero-extended domain. The separate focus/zoom caution tag stays outside this packet because its writer reaches a dependent operation. The evidence covers only local settings and reports. Physical lens movement, stabilization, units and enclosing command grades remain open.

Both original ILCE-6400 v2.00 images are 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each reproduces 3,980 native writer returns and 3,980 checker trials, with 2,597 first formatted stops and 1,383 quiet returns. Twin receipt SHA-256 is `72adbd150debaf4158fa5d74a285f73156983c5b18a49dff8d4f05f79ca8bebf`.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the two Python blocks in `PACKET` and run from the repository root. Build a corrected stock index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/optical-prefs-r48-index`. Membership defaults to merged `14eada64`. If available, append `14eada64 7b676e10` to verify both baselines.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay five local optical preference diagnostics on the identity-checked stock image."""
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
SAVED, SAVED_END = 0x644080d8, 0x644083ac
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bd6000, 0x63bd7000, 0x63bda000, 0x63bdd000, 0x63bdf000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7d000, 0x63f7e000, 0x63f82000,
        0x63f85000, 0x63f86000, 0x643aa000, 0x6455e000, 0x64408000, 0x645a6000, 0x64333000)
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


@dataclass(frozen=True)
class Setting:
    command_id: int
    label: str
    label_va: int
    writer: int
    checker: int
    row: int
    fields: tuple
    flag: int = 0
    trace: bool = True


SETTINGS = (
    Setting(0x4003,"CheckSetZoomDrive",0x63f85b7d,0x63bdf180,0x63bd6854,0x64577408,(
        Field("zoom_speed",0x63f7d32b,0x63bd686a,0x644080d8,1,9,1),
        Field("zoom_drive",0x63f7d362,0x63bd6880,0x644080dc,4,8,1),
        Field("zoom_trigger",0x63f7d399,0x63bd6896,0x644080e0,4,10,1)),1),
    Setting(0x4006,"CheckSetTeleMacro",0x63f86544,0x63bddc10,0x63bd7ae4,0x64577838,(
        Field("tele_macro",0x63f7eb5f,0x63bd7af8,0x64408134,4,8,1),)),
    Setting(0x40fb,"CheckSetS1SteadyShotMode",0x63f85976,0x63bdae1c,0x63bda5f8,0x645781d8,(
        Field("en_s1_steady_shot_mode",0x63f8258c,0x63bda60c,0x644083a8,4,8,1),),trace=False),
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

    def gate_read(self, vm, kind, addr, size, value, _):
        self.gate_reads.append((addr, size))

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

    def run(self, setting, old, new, marker, staged=None):
        vm = self.vm
        fields = setting.fields
        for addr, size in ((LOCALE, 54), (INIT, 8)):
            vm.mem_write(addr, self.original(addr, size))
        vm.mem_write(STACK, b"\xa5"*8192)
        start = SAVED-4
        record = bytearray((0x47 + i*13) & 255 for i in range(SAVED_END-start+4))
        vm.mem_write(start, bytes(record))

        def request(values):
            body = bytearray(b"\x97"*32)
            for f,v in zip(fields,values):
                body[f.input_offset:f.input_offset+f.input_width] = v.to_bytes(f.input_width,"little")
            vm.mem_write(INPUT, bytes(body))
            vm.reg_write(REGS[0], INPUT)

        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        self.text = self.buffer = self.length = None
        request(old)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.writer|1, END, count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls
        stores = [(f.saved,f.state_width,value) for f,value in zip(fields,old)]
        assert self.stores == stores and not self.reads
        expected_gate_reads = [(0x6433351a,1)] if setting.trace else []
        assert self.gate_reads == expected_gate_reads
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
        assert self.gate_reads == expected_gate_reads
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        if index is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        f = fields[index]
        assert self.call_lr == (END|1 if index == len(fields)-1 else (f.compare+16)|1)
        assert self.calls == [(f.format_va, setting.label_va, old[index], new[index])]
        expected = (f"FW: LiroSeq ParamCheckErr@{setting.label}[{f.tag}] "
                    f"cur:{signed(old[index],32)} req:{signed(new[index],32)}")
        assert vm.reg_read(arm.UC_ARM_REG_PC) == CONSUMER
        assert self.length == len(expected) and self.text == expected.encode().ljust(129, b"\0")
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
        digest.update(json.dumps(results).encode())
        counts[hex(setting.command_id)] = [len(results), sum(map(bool,results)), results.count("")]
    return {"image_sha256":SHA, "counts":counts, "cases":sum(v[0] for v in counts.values()),
            "formatted":sum(v[1] for v in counts.values()), "quiet_returns":sum(v[2] for v in counts.values()),
            "result_sha256":digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Authenticate the stock optical preference rows and first-report owners."""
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
            row = (setting.command_id,setting.writer|1,setting.flag,setting.checker|1)
            assert db.execute(
                "SELECT command_id,handler,flag,checker FROM command WHERE command_id=?",
                (setting.command_id,)
            ).fetchall() == [row]
            assert unpack_from("<4I",image,setting.row-BASE) == row
            offset = 0x63f8683e + 6*(setting.command_id-0x4000)-BASE
            assert image[offset:offset+6] == pack("<HBBBB",setting.command_id,0,0,1,0)
            writer = setting.writer
            if len(setting.fields) == 3:
                assert pointer(writer+2,writer+6,"r5") == 0x64407c40
                expected = (
                    (0x63bdf184,"ldrb","r1, [r0, #9]"),
                    (0x63bdf18a,"strb.w","r1, [r5, #0x498]"),
                    (0x63bdf190,"ldrb","r2, [r0, #8]"),
                    (0x63bdf192,"ldrb","r3, [r0, #0xa]"),
                    (0x63bdf196,"str.w","r2, [r5, #0x49c]"),
                    (0x63bdf19a,"str.w","r3, [r5, #0x4a0]"),
                )
                for va,mnemonic,operand in expected:
                    assert insn(va) == (mnemonic,operand)
                gate = (writer+8,writer+14,writer+20,writer+32,writer+36,writer+50,"r0","r4","r0")
            else:
                delta = setting.fields[0].saved-0x64407c40
                if not setting.trace:
                    assert pointer(writer,writer+6,"r3") == 0x64407c40
                    assert insn(writer+2) == ("ldrb","r2, [r0, #8]")
                    assert insn(writer+4) == ("movs","r0, #1")
                    assert insn(writer+8) == ("str.w",f"r2, [r3, #{delta:#x}]")
                    assert insn(writer+12) == ("bx","lr")
                else:
                    assert pointer(writer,writer+4,"r2") == 0x64407c40
                    assert insn(writer+6) == ("ldrb","r1, [r0, #8]")
                    assert insn(writer+10) == ("str.w",f"r1, [r2, #{delta:#x}]")
                    gate = (writer+8,writer+14,writer+16,writer+20,writer+24,writer+38,"r2","r3","r3")
            if setting.trace:
                load,add,offset,read,test,done,offset_register,pic_register,trace_register = gate
                assert (pointer(load,add,pic_register)+literal(offset,offset_register))&0xffffffff == 0x645a6be0
                assert insn(read) == ("ldrb.w",f"{trace_register}, [{trace_register}, #0x32]")
                assert insn(test) == ("tst.w",f"{trace_register}, #1")
                assert insn(test+4) == ("beq",f"#{done:#x}")
                assert insn(done) == ("movs","r0, #1")
            assert insn(setting.checker+6) == ("bl","#0x63be0c7c")
            gate_reg = "r6" if len(setting.fields)>1 else "r5"
            assert insn(setting.checker+10) == ("cmp",f"{gate_reg}, #1")
            gate_branch = setting.checker+(14 if gate_reg=="r6" else 12)
            assert insn(gate_branch) == ("bne",f"#{setting.fields[-1].compare+20:#x}")
            for i, f in enumerate(setting.fields):
                site = f.compare
                base_register = "r0" if i == 0 else "r5"
                assert insn(site-6) == ("ldrb.w" if f.state_width==1 else "ldr.w",f"r2, [{base_register}, #{f.saved-0x64407c40:#x}]")
                assert insn(site-2) == ("ldrb",f"r3, [r4, #{hex(f.input_offset) if f.input_offset >= 10 else f.input_offset}]")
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
                assert generic == ([] if f.tag in {"zoom_speed","zoom_trigger"} else [(setting.checker,site+8)])
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        observed = {row["tag"]: (row["state"],row["strings"]) for row in rows if row["tag"] in fields}
        assert observed == dict.fromkeys(fields,("DECOMPILED",1))
    return {"prior_revisions":refs,"tags":sorted(fields)}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
