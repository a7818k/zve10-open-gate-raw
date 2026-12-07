# E2089 — Shared drive and capture values, self timer and panorama sweep

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 located the comparisons and identified the reused speed and count formats. E1901 recorded the separate boundaries before the capture-mode stores and after the self-timer store. Here a numeric capture window tests the prepared mode, both readers observe values produced by the other writer, and all nine single-format tags reach a complete first local report.

| Reader and original entry | Fields in comparison order | Saved words |
| --- | --- | --- |
| Drive mode `0x63bd6a1c` | drive mode, drive speed, burst count | `0x64407cc4`, `0x64407cc8`, `0x64407cc0` |
| Capture mode `0x63bd6f3c` | capture mode, drive speed, stop enable, still file format, burst count | `0x64407cd0`, `0x64407cc8`, `0x64407cd4`, `0x64407cb8`, `0x64407cc0` |
| Self timer `0x63bd6aa0` | timer | `0x64407ccc` |
| Panorama sweep `0x63bd7648` | direction, length | `0x64407d70`, `0x64407d74` |

The original drive and panorama writers return 1 with the stock writer trace bit clear. They widen the byte settings into words. Drive assembles the little-endian burst count at request +10. The timer writer stores the byte as a word and reaches the original reload before deciding what to do with the stored timer. The replay stops immediately before the reload instruction executes.

The capture writer has calls earlier in its function that E1901 leaves open. Its numerical window starts at `0x63be0ff4` with R4 addressing a private record containing the mode byte after the preceding preprocessing stage. Its input is the prepared mode value, which can differ from the original request byte. All 256 possible mode bytes were run. Modes 4, 10–17, 22 and 29 branch into a distinct reporting path before a store. That path stops at `0x63be1008`. For the other 245 modes, the original stores speed, capture mode, stop enable, still format and the little-endian count from +12, in that order. The window stops at `0x63be1068` after all five writes. The checker separately exercises staged saved values for the eleven excluded modes.

The speed and count storage overlaps between the two writers. Tests call drive then the capture window and reverse their order on the same private state. Each checker sees the latest speed and count even when set through the other layout. The original reports the first difference with its own checker name and the shared canonical format. Both burst counts preserve their full 32 bits, including signed decimal rendering at the upper end. Byte-input fields also have staged wide-word controls, independently of the ordinary writer-produced domain.

All four primary table flags equal 1. Their separate six-byte policy records end in `01 00` for drive and panorama, `01 01` for timer and capture. Comparison trials call the original checkers directly with a supplied marker. They check every first-difference combination, including simultaneous disagreements, for marker 1 and six alternate full words. A mismatch reaches the first consumer with the original label, exact decimal text and NUL terminator, length and buffer pointer. The verifier distinguishes a logger call that could continue after delivery from a tail call. It stops before consumer execution. Quiet paths return through the original epilogue. The overall setting operations and physical camera behavior remain outside this evidence.

Per extraction, the 13,513 checker trials produced 8,812 first reports and 4,701 quiet returns. Only the nine local tag reports receive a grade. The two repeated reports count once each across both original readers.

## Reproduction

Save the two Python scripts in the same directory. Run the following from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected stock index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 8b4bdc91
```

Both independent stock extractions produced receipt SHA-256 `df17436f6ae13af84aa96b25b06433ba30845e1a986637513b4670a12446e783`.

### verify.py

```python
"""Replay the shared capture and drive fields and local sweep and timer diagnostics on the identity-checked stock image."""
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
SAVED, SAVED_END = 0x64407cb8, 0x64407d78
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdd000, 0x63bde000, 0x63bd6000, 0x63bd7000, 0x63be0000, 0x63be1000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7d000, 0x63f7e000,
        0x63f85000, 0x63f86000, 0x643aa000, 0x6455e000, 0x64407000, 0x645a6000, 0x64333000)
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
    order: tuple


SETTINGS = (
    Setting(0x400e,"CheckSetDriveMode",0x63f85f0d,0x63bdeeb0,0x63bd6a1c,0x64577468,(
        Field("drive_mode",0x63f7d5aa,0x63bd6a32,0x64407cc4,4,8,1),
        Field("drive_speed",0x63f7d5e1,0x63bd6a48,0x64407cc8,4,9,1),
        Field("burst_count_max",0x63f7d619,0x63bd6a70,0x64407cc0,4,10,4)),(0,1,2)),
    Setting(0x401b,"CheckSetCapMode",0x63f863b8,0x63be0f34,0x63bd6f3c,0x645775b8,(
        Field("cap_mode",0x63f7dbd2,0x63bd6f52,0x64407cd0,4,8,1),
        Field("drive_speed",0x63f7d5e1,0x63bd6f68,0x64407cc8,4,9,1),
        Field("cap_stop_enable",0x63f7dc07,0x63bd6f7e,0x64407cd4,4,10,1),
        Field("stl_file_format",0x63f7dc43,0x63bd6f92,0x64407cb8,4,11,1),
        Field("burst_count_max",0x63f7d619,0x63bd6fba,0x64407cc0,4,12,4)),(1,0,2,3,4)),
    Setting(0x400f,"CheckSetSelfTimer",0x63f85bdc,0x63be0b54,0x63bd6aa0,0x64577478,(
        Field("self_timer",0x63f7d655,0x63bd6ab4,0x64407ccc,4,8,1),),(0,)),
    Setting(0x4037,"CheckSetPanoramaSetup",0x63f86302,0x63bddf64,0x63bd7648,0x645776d8,(
        Field("sweep_direction",0x63f7e5d4,0x63bd765e,0x64407d70,4,8,1),
        Field("sweep_length",0x63f7e610,0x63bd7674,0x64407d74,4,9,1)),(0,1)),
)
DRIVE,CAPTURE,TIMER,SWEEP = SETTINGS
MODE_MASK = 0x2043fc10


def excluded(mode):
    return mode <= 29 and bool(MODE_MASK & (1<<mode))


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

    def request(self, setting, values):
        payload = bytearray(32)
        for field,value in zip(setting.fields,values,strict=True):
            start = field.input_offset
            payload[start:start+field.input_width] = value.to_bytes(field.input_width,"little")
        self.vm.mem_write(INPUT,bytes(payload))
        self.vm.reg_write(REGS[0],INPUT)

    def write_fields(self, setting, values):
        vm = self.vm
        self.request(setting,values)
        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        entry,stop = setting.writer,END
        blocked = setting == CAPTURE and excluded(values[0])
        if setting == CAPTURE:
            # This is the local decision after capture-mode preprocessing. R4
            # identifies the prepared record. The function entry has external calls.
            vm.reg_write(arm.UC_ARM_REG_R4,INPUT)
            entry,stop = 0x63be0ff4, 0x63be1008 if blocked else 0x63be1068
        elif setting == TIMER:
            # Stop before branching into either zero or nonzero timer handling.
            stop = 0x63be0b82
        vm.emu_start(entry|1,stop,count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and not self.calls
        assert vm.reg_read(arm.UC_ARM_REG_SP)==(SP-32 if setting==TIMER else SP)
        if stop == END:
            assert vm.reg_read(REGS[0])==1
        stores=[] if blocked else [(setting.fields[i].saved,4,values[i]) for i in setting.order]
        assert self.stores==stores and not self.reads
        assert self.gate_reads==([] if setting==CAPTURE else [(0x6433351a,1)])
        for addr,width,val in stores:
            offset = addr-self.start
            self.record[offset:offset+width] = val.to_bytes(width,"little")
        assert vm.mem_read(self.start,len(self.record))==self.record
        return blocked

    def reset(self):
        self.start=SAVED-4
        self.record=bytearray((0x47+i*13)&255 for i in range(SAVED_END-self.start+4))
        self.vm.mem_write(self.start,bytes(self.record))
        self.vm.mem_write(STACK,b"\xa5"*8192)

    def run(self, setting, old, new, marker, staged=None, second=None):
        vm=self.vm
        fields=setting.fields
        self.reset()
        assert not self.write_fields(setting, old)
        if second:
            assert not self.write_fields(*second)
        old = [int.from_bytes(self.record[f.saved-self.start:f.saved-self.start+4],"little") for f in fields]
        if staged is not None:
            i,word=staged
            assert fields[i].input_width==1
            raw=word.to_bytes(4,"little")
            vm.mem_write(fields[i].saved,raw)
            off=fields[i].saved-self.start
            self.record[off:off+4]=raw
            old[i]=word
        self.request(setting,new)
        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        self.text=self.buffer=self.length=None
        for addr,size in ((LOCALE,54),(INIT,8)):
            vm.mem_write(addr,self.original(addr,size))
        vm.mem_write(STACK,b"\xa5"*8192)
        vm.reg_write(REGS[1],marker)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.emu_start(setting.checker|1,END,count=48000)
        index = next((i for i,(a,b) in enumerate(zip(old,new)) if a != b), None) if marker == 1 else None
        examined = fields if index is None else fields[:index+1]
        assert self.reads == ([(f.saved,f.state_width) for f in examined] if marker == 1 else [])
        assert vm.mem_read(self.start,len(self.record))==self.record and not self.stores
        assert not self.gate_reads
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
    replay.reset()
    rejected = [mode for mode in range(256) if replay.write_fields(CAPTURE,(mode,3,7,11,0x81234567))]
    for setting in SETTINGS:
        results = []
        limits = [(1 << (8*f.input_width))-1 for f in setting.fields]
        anchors = tuple(0x83 if limit==255 else 0x1234ab78 for limit in limits)
        for i,limit in enumerate(limits):
            values = range(256) if limit==255 else sorted({
                0,1,0x7fffffff,0x80000000,0xffffffff,
                *(0x1234ab78 & ~(255 << (8*j)) | value << (8*j)
                  for j,value in product(range(4),range(256))),
            })
            for value in values:
                if setting==CAPTURE and i==0 and excluded(value):
                    continue
                old = list(anchors)
                old[i] = value
                for proposed in (value,value^limit,(value+1)&limit):
                    new = old.copy()
                    new[i] = proposed
                    results.append(replay.run(setting,old,new,1))
        for marker,mask in product((0,1,2,255,0x101,0x10001,0xffffffff), range(1<<len(limits))):
            new = tuple(value ^ limit if mask & 1<<i else value
                        for i,(value,limit) in enumerate(zip(anchors,limits)))
            results.append(replay.run(setting,anchors,new,marker))
        for i,limit in enumerate(limits):
            if limit!=255:
                continue
            for word,marker in product((0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff),(1,0x101)):
                request=list(anchors)
                request[i]=word&255
                results.append(replay.run(setting,anchors,request,marker,staged=(i,word)))
        if setting == CAPTURE:
            for mode in rejected:
                for requested in (mode, mode ^ 255):
                    new=list(anchors)
                    new[0]=requested
                    results.append(replay.run(setting,anchors,new,1,staged=(0,mode)))
        if setting in (DRIVE,CAPTURE):
            other=CAPTURE if setting==DRIVE else DRIVE
            shared_values=(0x41,0xfedc8023)
            other_values=tuple(shared_values[0] if f.tag=="drive_speed" else shared_values[1]
                               if f.tag=="burst_count_max" else 0x63 for f in other.fields)
            for mask in range(4):
                request=list(anchors)
                for j,name in enumerate(("drive_speed","burst_count_max")):
                    slot=next(i for i,f in enumerate(setting.fields) if f.tag==name)
                    request[slot]=anchors[slot] if mask & (1<<j) else shared_values[j]
                results.append(replay.run(setting,anchors,request,1,second=(other,other_values)))
        digest.update(json.dumps(results).encode())
        counts[hex(setting.command_id)] = [len(results), sum(map(bool,results)), results.count("")]
    return {"image_sha256":SHA, "excluded_modes":rejected, "counts":counts, "cases":sum(v[0] for v in counts.values()),
            "formatted":sum(v[1] for v in counts.values()), "quiet_returns":sum(v[2] for v in counts.values()),
            "result_sha256":digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Authenticate the nine capture preference formats and first-report owners."""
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

    stores = (
        ((0x63bdeebc,"str.w","r1, [r5, #0x84]"),(0x63bdeec0,"str.w","r2, [r5, #0x88]"),
         (0x63bdeedc,"str.w","r3, [r5, #0x80]")),
        ((0x63be103e,"str.w","r2, [r3, #0x88]"),(0x63be1044,"str.w","r1, [r3, #0x90]"),
         (0x63be1048,"str.w","r2, [r3, #0x94]"),(0x63be104e,"str","r2, [r3, #0x78]"),
         (0x63be1064,"str.w","r2, [r3, #0x80]")),
        ((0x63be0b62,"str.w","r1, [r2, #0x8c]"),),
        ((0x63bddf74,"str.w","r1, [r4, #0x130]"),(0x63bddf78,"str.w","r2, [r4, #0x134]")),
    )
    fields={f.tag for setting in SETTINGS for f in setting.fields}
    assert len(fields)==9 and literal(0x63be1000,"r3")==0x2043fc10
    assert pointer(0x63be0c7c,0x63be0c7e,"r0")==0x64407c40
    assert insn(0x63be0c80)==("bx","lr")
    for ld,add,reg in ((0x63bdeeb2,0x63bdeeb8,"r5"),(0x63be1034,0x63be103c,"r3"),
                       (0x63be0b54,0x63be0b58,"r2"),(0x63bddf68,0x63bddf70,"r4")):
        assert pointer(ld,add,reg)==0x64407c40
    expected_refs = {
        "drive_speed": [(0x63bd6a1c,0x63bd6a50),(0x63bd6f3c,0x63bd6f70)],
        "burst_count_max": [(0x63bd6a1c,0x63bd6a78)],
        "self_timer": [(0x63bd6aa0,0x63bd6abc)],
        "sweep_length": [(0x63bd7648,0x63bd767c)],
    }
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for setting,store_list,policy_last in zip(SETTINGS,stores,(0,1,1,0),strict=True):
            cid=setting.command_id
            expected=(setting.writer|1,setting.checker|1,1)
            assert db.execute("SELECT handler,checker,flag FROM command WHERE command_id=?",(cid,)).fetchall()==[expected]
            assert unpack_from("<4I",image,setting.row-BASE)==(cid,setting.writer|1,1,setting.checker|1)
            off=0x63f8683e+6*(cid-0x4000)-BASE
            assert image[off:off+6]==pack("<HBBBB",cid,0,0,1,policy_last)
            for site,name,operands in store_list:
                assert insn(site)==(name,operands)
            assert insn(setting.checker+6) == ("bl","#0x63be0c7c")
            gate_reg = "r6" if len(setting.fields)>1 else "r5"
            assert insn(setting.checker+10) == ("cmp",f"{gate_reg}, #1")
            gate_branch = setting.checker+(14 if gate_reg=="r6" else 12)
            assert insn(gate_branch) == ("bne",f"#{setting.fields[-1].compare+20:#x}")
            for i, f in enumerate(setting.fields):
                site = f.compare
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
                assert sorted(generic) == expected_refs.get(f.tag,[])
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        observed = {row["tag"]: (row["state"],row["strings"]) for row in rows if row["tag"] in fields}
        assert observed == dict.fromkeys(fields,("DECOMPILED",1))
    return {"prior_revisions":refs,"tags":sorted(fields)}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
