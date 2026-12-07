# E2093 — Native focus preferences and first formatted diagnostics

The stock ILCE-6400 v2.00 ORIL contains eight single-format S9R diagnostics across seven ordinary focus preference records. E0771 and E0780 establish the comparison operands. E1928 verifies the complete original hybrid-AF and ring-direction writer functions and assigns function credit only. All eight tags were DECOMPILED on merged `14eada64` and integration `8b4bdc91`. The new proof supports seven SPEC_READY upgrades limited to the local first report, as in E2087. The movie AF lock-on range tag stays DECOMPILED because the stock dispatcher refuses the owning row before either callback in E1904.

| ID | Primary row | Original writer / checker | Primary flag | Separate policy byte |
| --- | ---: | --- | ---: | ---: |
| `0x4073` | `0x64577a28` | `0x63bdd540` / `0x63bd8650` | 0 | 1 |
| `0x40a7` | `0x64577cb8` | `0x63bdcc58` / `0x63bd8e44` | 1 | 1 |
| `0x40a9` | `0x64577cd8` | `0x63bdcc1c` / `0x63bd8eac` | 1 | 1 |
| `0x4121` | `0x64577f38` | `0x63bdc42c` / `0x63bd9934` | 0 | 0 |
| `0x40e4` | `0x64578088` | `0x63bdc300` / `0x63bd9f3c` | 0 | 1 |
| `0x40d7` | `0x64577f88` | `0x63bdac98` / `0x63bd9b34` | 0 | 1 |
| `0x4110` | `0x64578338` | `0x63bdaf8c` / `0x63bdaa24` | 0 | 1 |

| Tag | ID | Request byte | Saved u32 | Compare | Format |
| --- | ---: | ---: | ---: | ---: | ---: |
| `priority_setup` | `0x4073` | +8 | `0x64408140` | `0x63bd8666` | `0x63f7fcc4` |
| `priority_setup_af_c` | `0x4073` | +9 | `0x64408144` | `0x63bd867c` | `0x63f7fcff` |
| `expand_focus_time` | `0x40a7` | +8 | `0x64408360` | `0x63bd8e58` | `0x63f807b0` |
| `expand_focus_spinal` | `0x40a9` | +8 | `0x64408364` | `0x63bd8ec0` | `0x63f807ee` |
| `movie_af_lock_on_range_level` (held) | `0x4121` | +8 | `0x64408200` | `0x63bd9948` | `0x63f815fb` |
| `af_area_point_ctrl` | `0x40e4` | +8 | `0x6440817c` | `0x63bd9f50` | `0x63f81caf` |
| `set_hybrid_af_mode` | `0x40d7` | +8 | `0x644081b4` | `0x63bd9b48` | `0x63f817a2` |
| `ring_focus_direction` | `0x4110` | +8 | `0x644081f4` | `0x63bdaa38` | `0x63f82b2a` |

The primary row includes its exact ID, both odd Thumb pointers and the flag word shown above, also confirmed in the corrected index. Each separate row at `0x63f8683e + 6*(id-0x4000)` has the little-endian ID then `00 00 policy 00`. Full marker one is a direct checker fixture in every case. Dispatch is outside the new run.

The original writers zero-extend the indicated byte into the full saved word. The priority writer stores the +8 lane before the +9 lane. The hybrid and ring leaf writers return 1 directly. The other five writers read the packaged flag byte at `0x6433351a` and return 1 on its clear-bit path. The optional trace-enabled writer branches remain outside the replay. The harness verifies exact ordered stores, state and nearby unchanged bytes.

The original checkers compare these full saved words against unsigned request bytes only when the full marker equals one. The first priority field must match before the second field is compared. The replay verifies all four mismatch masks independently for marker one and six alternate marker values. The first priority report uses BL with Thumb LR `0x63bd8677`, while its second report and the single-field reports restore the frame and tail-branch with the incoming LR. The quiet cases return `0x64407c40` and restore SP. Original mismatch formatting renders the saved word as signed decimal and the requested byte as nonnegative decimal. The replay verifies the stock format and owner pointers, both raw numeric operands, complete text, length, NUL and buffer padding at the first consumer `0x6393f794`, before it executes. Later reports after a consumer return remain open. The canonical index has exactly one format per named tag. The generic xrefs omit the first priority format, whose exact owner is also verified by native PC-relative decoding.

The corpus tests all 256 request encodings for every individual field with equal, adjacent and complementary requests, checks the earlier field before the second priority report and separately stages seven wider saved words per field. The staged values establish full-width comparison and signed rendering. They lie outside the writer's byte-to-word output range. Calls are direct and use private prepared records. The AF-adjustment owner contains a calibration lane and is outside this replay. Other proposed AF mode, hold and tracking writers reach additional dependencies beyond these bounded local storage contracts. No actuation, subject recognition or tracking implementation is inferred.

Both extractions contain 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each produces 6,368 writer returns and 6,368 checker trials (4,161 formatted stops and 2,207 quiet returns), including 796 direct `0x4121` control cases. The seven promoted rows account for 5,572 checker trials, 3,641 formatted stops and 1,931 quiet returns. Both receipts hash to `81a7a128dae1845c5f540e21c5f8bac470ed21518180950007573310deb8e1a7`.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the two blocks as `verify.py` and `membership.py` in `PACKET`. Run from the repository root. Build the corrected stock index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/focus-r46-index`. The membership script defaults to merged `14eada64`. Where locally available, append `14eada64 8b4bdc91` to check both pinned baselines.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay eight local focus preference diagnostics on the identity-checked stock image."""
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
SAVED, SAVED_END = 0x64408140, 0x64408368
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdc000, 0x63bdd000, 0x63bd8000, 0x63bd9000, 0x63bda000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7f000, 0x63f80000, 0x63f81000, 0x63f82000,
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
    Setting(0x4073,"CheckSetPrioritySetupAfRelease",0x63f86156,0x63bdd540,0x63bd8650,0x64577a28,(
        Field("priority_setup",0x63f7fcc4,0x63bd8666,0x64408140,4,8,1),
        Field("priority_setup_af_c",0x63f7fcff,0x63bd867c,0x64408144,4,9,1),
    ),0,True),
    Setting(0x40a7,"CheckSetExpandFocusTime",0x63f8556e,0x63bdcc58,0x63bd8e44,0x64577cb8,(
        Field("expand_focus_time",0x63f807b0,0x63bd8e58,0x64408360,4,8,1),
    ),1,True),
    Setting(0x40a9,"CheckSetExpandFocusSpinal",0x63f860aa,0x63bdcc1c,0x63bd8eac,0x64577cd8,(
        Field("expand_focus_spinal",0x63f807ee,0x63bd8ec0,0x64408364,4,8,1),
    ),1,True),
    Setting(0x4121,"CheckSetMovieAFLockOnRange",0x63f85afb,0x63bdc42c,0x63bd9934,0x64577f38,(
        Field("movie_af_lock_on_range_level",0x63f815fb,0x63bd9948,0x64408200,4,8,1),
    ),0,True),
    Setting(0x40e4,"CheckSetAfAreaPointCtrl",0x63f857ae,0x63bdc300,0x63bd9f3c,0x64578088,(
        Field("af_area_point_ctrl",0x63f81caf,0x63bd9f50,0x6440817c,4,8,1),
    ),0,True),
    Setting(0x40d7,"CheckSetHybridAFMode",0x63f85925,0x63bdac98,0x63bd9b34,0x64577f88,(
        Field("set_hybrid_af_mode",0x63f817a2,0x63bd9b48,0x644081b4,4,8,1),
    ),0,False),
    Setting(0x4110,"CheckSetRingFocusDirection",0x63f85dce,0x63bdaf8c,0x63bdaa24,0x64578338,(
        Field("ring_focus_direction",0x63f82b2a,0x63bdaa38,0x644081f4,4,8,1),
    ),0,False),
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
        anchors = (0x83,0x31)[:n]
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
        for i,word,marker in product(range(n),words,(1,0x101)):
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
"""Authenticate the stock focus preference rows and first-report owners."""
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
            assert image[offset:offset+6] == pack("<HBBBB",setting.command_id,0,0,int(setting.command_id != 0x4121),0)
            writer = setting.writer
            if len(setting.fields) == 2:
                assert pointer(writer+4,writer+12,"r4") == 0x64407c40
                assert insn(writer+6) == ("ldrb","r1, [r0, #8]")
                assert insn(writer+10) == ("ldrb","r2, [r0, #9]")
                assert insn(writer+16) == ("str.w","r1, [r4, #0x500]")
                assert insn(writer+20) == ("str.w","r2, [r4, #0x504]")
                gate = (writer+2,writer+8,writer+14,writer+26,writer+30,writer+44,"r0")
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
                    gate = (writer+8,writer+14,writer+16,writer+20,writer+24,writer+38,"r2")
            if setting.trace:
                load,add,offset,read,test,done,offset_register = gate
                assert (pointer(load,add,"r3")+literal(offset,offset_register))&0xffffffff == 0x645a6be0
                assert insn(read) == ("ldrb.w","r3, [r3, #0x32]")
                assert insn(test) == ("tst.w","r3, #1")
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
                assert generic == ([] if f.tag=="priority_setup" else [(setting.checker,site+8)])
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        observed = {row["tag"]: (row["state"],row["strings"]) for row in rows if row["tag"] in fields}
        assert observed == dict.fromkeys(fields,("DECOMPILED",1))
    return {"prior_revisions":refs,"tags":sorted(fields)}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
