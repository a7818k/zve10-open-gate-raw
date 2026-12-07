# E2091 — Native picture-look preference storage and first diagnostics

E0771 identifies the gamma, gain and STF comparisons. E0773 and E2020
identify the Picture Effect selector, option, and toy shade paths.
This replay verifies eight single-format S9R reports using the
local first-report criterion of E2028 and E2087. The eight rows are
`DECOMPILED` at upstream `14eada64` and integration `8b4bdc91`.

| ID | Writer / checker | Checker order |
| --- | --- | --- |
| `0x409a` | `0x63bdf7e4` / `0x63bd8b14` | selector, selected option, then toy shade for selector 1 |
| `0x40f0` | `0x63bdc058` / `0x63bda3b0` | gamma on, gamma force-off, then opaque table word |
| `0x40f4` | `0x63bdbf58` / `0x63bda470` | signed sharpness, then color grading switch |
| `0x4106` | `0x63bdbacc` / `0x63bda900` | STF mode, then STF level |

| Proposed tag | Private input | Saved field | Compare | Format |
| --- | --- | --- | --- | --- |
| `picture_effect` | u8 +8 | u32 `0x64407d34` | `0x63bd8b2c` | `0x63f80297` |
| `toy_camera_shd_level` | s8 +0x13 | s8 `0x64407d3c` | `0x63bd8b70` | `0x63f80310` |
| `ExGammaTableOn` | u8 +8 | u32 `0x64407f08` | `0x63bda3c6` | `0x63f822c8` |
| `PictureEffectGammaForceOFF` | u8 +9 | u32 `0x64407f0c` | `0x63bda3dc` | `0x63f82303` |
| `sc_Sharpness_gain` | s8 +8 | s8 `0x6440844d` | `0x63bda488` | `0x63f823d6` |
| `ColorGradingSW` | u8 +9 | u32 `0x64408450` | `0x63bda49e` | `0x63f82414` |
| `STFMode` | u8 +8 | u32 `0x64408524` | `0x63bda916` | `0x63f829c8` |
| `STFLevel` | u8 +9 | u32 `0x64408528` | `0x63bda92c` | `0x63f829fc` |

All four primary records have a zero word at `+8`, with the
original writer/checker pointer pairs. The four separate policy
rows contain the setting ID followed by `00 00 01 00`.
Marker 1 is supplied directly to the native checker. No upstream
dispatch event is inferred.

The writers accept the complete private input record. The native
quiet path reads stock bit 0 at `0x6433351a`, which is clear,
and returns 1. Word fields receive zero-extended bytes, and
signed byte fields retain their raw bytes. The gamma writer
also assembles bytes +0xa through +0xd into the opaque word at
`0x64407f10`. The checker compares that word as a scalar third
field, including pointer-word-only masks. Every supplied value
of that field points outside all mapped pages. The replay never
dereferences it and proposes no grade for `ul_ExGammaTablePointer`.
The optional writer trace paths are outside the replay.

The Picture Effect writer always saves the selector. Ten selector
values also save the option byte, selector 1 saves the shade byte,
and selector 11 stores one at `0x644d0f11` via the native local
helper. The checker reads the full selector word first. On equality,
the stock jump table either compares the selected option or returns
quietly. Only selector 1 with an equal toy option reaches the signed
shade comparison before the first report. All reachable selector,
option and shade mismatch masks were verified with marker 1 and
six alternate full markers. Additional runs vary unselected bytes
and stage wider selector words. Existing option tags are controls
and receive no new credit. `sakuhinka` remains frame-count telemetry
(E1800), outside this setting study.

A mismatch at an ordinary BL reporter keeps the exact Thumb return
address. Terminal reports preserve the original caller LR. The
checker reads only fields through the first mismatch in comparison
order. Each report case verifies the native format and label pointers at
`0x6393ff0c`, exact decimal operands, complete 129-byte output
including NUL, and reported length at the original first consumer
`0x6393f794`, before it executes. The original first report can be a
call with later comparisons after its return. Those continuation
results remain outside the evidence. Quiet cases restore SP, return
the original saved-record base and produce no report.

The compound records exercise every mismatch mask under all seven
markers, every byte encoding with equal, complementary and adjacent
requests, independent byte-lane sweeps for the opaque gamma word,
and representative wider staged current words for the byte-to-word
fields. The two signed byte reports distinguish negative and positive
values natively. Image availability, rendering and any downstream
optical effect remain outside the local report contract.

Both original ILCE-6400 v2.00 extractions have 16,674,456 bytes at
base `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Each matching receipt covers 13,170 original writer returns and
13,170 checker cases, including 6,227 formatted first handoffs and
6,943 quiet returns. Receipt SHA-256 `4a34c3ae0e6cad1b5e888fbf5148beae60fce080981cd22305fc215c207108a7`.

From the repository root, use Capstone 5.0.7 and Unicorn 2.1.4.
Set `PACKET` to the directory with both scripts, `IMAGE_A` and
`IMAGE_B` to independent stock extractions, and `INDEX_DIR` to a
fresh output directory.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" 14eada64 8b4bdc91
python "$PACKET/verify.py" "$IMAGE_A" > "$PACKET/receipt.json"
python "$PACKET/verify.py" "$IMAGE_B" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
shasum -a 256 "$PACKET/receipt.json"
```

### verify.py

```python
"""Replay four original compound picture-look preference checkers on the identity-checked stock image."""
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
SAVED, SAVED_END = 0x64407d34, 0x6440852c
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdc000, 0x63bdb000, 0x63bda000, 0x63bdf000, 0x63bd8000, 0x63bd6000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f82000, 0x63f80000, 0x644d0000,
        0x63f85000, 0x63f86000, 0x643aa000, 0x6455e000, 0x64407000, 0x64408000, 0x645a6000, 0x64333000)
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
    signed_bits: int = 0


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
    Setting(0x40f0,"CheckSetExGammaTableControl",0x63f86556,0x63bdc058,0x63bda3b0,0x64578148,(
        Field("ExGammaTableOn",0x63f822c8,0x63bda3c6,0x64407f08,4,8,1),
        Field("PictureEffectGammaForceOFF",0x63f82303,0x63bda3dc,0x64407f0c,4,9,1),
        Field("ul_ExGammaTablePointer",0x63f8234a,0x63bda404,0x64407f10,4,10,4)),(0,1,2)),
    Setting(0x40f4,"CheckSetSharpnessGain",0x63f8590f,0x63bdbf58,0x63bda470,0x64578168,(
        Field("sc_Sharpness_gain",0x63f823d6,0x63bda488,0x6440844d,1,8,1,8),
        Field("ColorGradingSW",0x63f82414,0x63bda49e,0x64408450,4,9,1)),(0,1)),
    Setting(0x4106,"CheckSetSTFMode",0x63f85e79,0x63bdbacc,0x63bda900,0x64578268,(
        Field("STFMode",0x63f829c8,0x63bda916,0x64408524,4,8,1),
        Field("STFLevel",0x63f829fc,0x63bda92c,0x64408528,4,9,1)),(0,1)),
)
EFFECT_WRITER, EFFECT_CHECKER, EFFECT_LABEL = 0x63bdf7e4, 0x63bd8b14, 0x63f860f7
EFFECT_PARAM, EFFECT_SHADE, EFFECT_FLAG = 0x64407d38, 0x64407d3c, 0x644d0f11
EFFECT_FIELDS = {
    1: ("toy_camera_effect",0x0b,0x63bd8b58,0x63f802d2),
    3: ("posterization_effect",0x0a,0x63bd8b84,0x63f80351),
    5: ("soft_high_key_effect",0x12,0x63bd8c24,0x63f8056b),
    6: ("part_color_effect",0x0c,0x63bd8b98,0x63f80392),
    7: ("rough_monochrome_effect_grainy_level",0x0d,0x63bd8bac,0x63f803d0),
    8: ("soft_focus_effect_level",0x0e,0x63bd8bc0,0x63f80421),
    9: ("hdr_art_effect_level",0x09,0x63bd8bd4,0x63f80465),
    11: ("miniature_focus_area",0x0f,0x63bd8be8,0x63f804a6),
    12: ("watercolor_effect_level",0x10,0x63bd8bfc,0x63f804e7),
    13: ("illust_effect_level",0x11,0x63bd8c10,0x63f8052b),
}
EFFECT_CONTROLS=(("picture_effect",0x08,0x63bd8b2c,0x63f80297),
          ("toy_camera_shd_level",0x13,0x63bd8b70,0x63f80310))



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
            if page in (LOCALE & ~4095, INIT & ~4095, SAVED & ~4095, SAVED_END & ~4095, 0x644d0000):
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
        if SAVED <= addr < addr+size <= SAVED_END or (addr, size) == (EFFECT_FLAG, 1):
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

        if setting.command_id == 0x40f0:
            mapped = set(CODE + DATA + (STACK, STACK+4096, INPUT, END))
            assert all(value&~4095 not in mapped for value in (old[2],new[2]))
        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        self.text = self.buffer = self.length = None
        request(old)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.writer|1, END, count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls
        stores = [(fields[i].saved,fields[i].state_width,old[i]) for i in setting.order]
        assert self.stores == stores
        assert not self.reads
        self.reads.clear()
        assert self.gate_reads == [(0x6433351a,1)]
        for address,width,value in stores:
            at = address-start
            record[at:at+width] = value.to_bytes(width,"little")
        assert vm.mem_read(start, len(record)) == record

        if staged is not None:
            lane, word = staged
            field = fields[lane]
            assert field.state_width == 4 and field.input_width == 1
            vm.mem_write(field.saved, word.to_bytes(4,"little"))
            at = field.saved-start
            record[at:at+4] = word.to_bytes(4,"little")
            old = tuple(word if i == lane else value for i,value in enumerate(old))
        request(new)
        vm.reg_write(REGS[1], marker)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        vm.emu_start(setting.checker|1, END, count=48000)
        index = next((i for i,(a,b) in enumerate(zip(old,new)) if a != b), None) if marker == 1 else None
        examined = fields if index is None else fields[:index+1]
        assert self.reads == ([(f.saved,f.state_width) for f in examined] if marker == 1 else [])
        assert vm.mem_read(start, len(record)) == record and self.stores == stores
        assert self.gate_reads == [(0x6433351a,1)]
        assert all(vm.mem_read(addr, 32) == b"\xa5"*32 for addr in (STACK, SP))
        if index is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        f = fields[index]
        assert self.call_lr == (END|1 if index == len(fields)-1 else (f.compare+16)|1)
        lhs = signed(old[index], f.signed_bits or 32)
        rhs = signed(new[index], f.signed_bits or 32)
        assert self.calls == [(f.format_va, setting.label_va, lhs&0xffffffff, rhs&0xffffffff)]
        expected = (f"FW: LiroSeq ParamCheckErr@{setting.label}[{f.tag}] "
                    f"cur:{lhs} req:{rhs}")
        assert vm.reg_read(arm.UC_ARM_REG_PC) == CONSUMER
        assert self.length == len(expected) and self.text == expected.encode().ljust(129, b"\0")
        return expected

    def effect(self, old, new, marker, staged=None):
        vm = self.vm
        for addr,size in ((LOCALE,54),(INIT,8),(SAVED-4,17),(EFFECT_FLAG-4,9)):
            vm.mem_write(addr,self.original(addr,size))
        vm.mem_write(STACK,b"\xa5"*8192)
        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        self.text = self.buffer = self.length = None
        vm.mem_write(INPUT,bytes(old))
        vm.reg_write(REGS[0],INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.emu_start(EFFECT_WRITER|1,END,count=120)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls
        assert self.gate_reads == [(0x6433351a,1)]
        selector = old[8]
        stores = [(SAVED,4,selector)]
        if selector in EFFECT_FIELDS:
            stores.append((EFFECT_PARAM,4,old[EFFECT_FIELDS[selector][1]]))
        if selector == 1:
            stores.append((EFFECT_SHADE,1,old[0x13]))
        if selector == 11:
            stores.append((EFFECT_FLAG,1,1))
        assert self.stores == stores
        for addr,length in ((SAVED-4,17),(EFFECT_FLAG-4,9)):
            expected = bytearray(self.original(addr,length))
            for dest,width,value in stores:
                if addr <= dest < dest+width <= addr+length:
                    expected[dest-addr:dest-addr+width] = value.to_bytes(width,"little")
            assert vm.mem_read(addr,length) == expected
        old_selector = selector if staged is None else staged
        if staged is not None:
            vm.mem_write(SAVED,staged.to_bytes(4,"little"))
        records = [(addr,bytes(vm.mem_read(addr,length))) for addr,length in
                   ((SAVED-4,17),(EFFECT_FLAG-4,9))]
        vm.mem_write(INPUT,bytes(new))
        vm.reg_write(REGS[0],INPUT)
        vm.reg_write(REGS[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        self.reads.clear()
        vm.emu_start(EFFECT_CHECKER|1,END,count=48000)
        for addr,record in records:
            assert vm.mem_read(addr,len(record)) == record
        assert self.stores == stores and self.gate_reads == [(0x6433351a,1)]
        reads, selected = [], None
        if marker == 1:
            reads.append((SAVED,4))
            if old_selector != new[8]:
                selected = EFFECT_CONTROLS[0]
            elif selector in EFFECT_FIELDS:
                reads.append((EFFECT_PARAM,4))
                option = EFFECT_FIELDS[selector]
                if old[option[1]] != new[option[1]]:
                    selected = option
                elif selector == 1:
                    reads.append((EFFECT_SHADE,1))
                    if old[0x13] != new[0x13]:
                        selected = EFFECT_CONTROLS[1]
        assert self.reads == reads
        if selected is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(REGS[0]) == 0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.calls and self.text is None
            return ""
        tag,offset,compare,fmt = selected
        lhs = signed(old_selector,32) if offset == 8 else signed(old[offset],8) if offset == 0x13 else old[offset]
        rhs = signed(new[offset],8) if offset == 0x13 else new[offset]
        text = f"FW: LiroSeq ParamCheckErr@CheckSetPictureEffect[{tag}] cur:{lhs} req:{rhs}"
        assert self.calls == [(fmt,EFFECT_LABEL,lhs&0xffffffff,rhs&0xffffffff)]
        assert self.call_lr == ((compare+16)|1 if offset == 0x0b else END|1)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == CONSUMER and self.length == len(text)
        assert self.text == text.encode().ljust(129,b"\0")
        return text


def effect_cases(replay, markers):
    results = []
    for selector in range(256):
        old = bytearray(((0x5b+7*i)&255) for i in range(20))
        old[8] = selector
        offsets = [8]
        if selector in EFFECT_FIELDS:
            offsets.append(EFFECT_FIELDS[selector][1])
        if selector == 1:
            offsets.append(0x13)
        for marker,mask in product(markers,range(1<<len(offsets))):
            new = old.copy()
            for i,off in enumerate(offsets):
                if mask & 1<<i:
                    new[off] ^= 255
            results.append(replay.effect(old,new,marker))
        new = old.copy()
        new[8] = (selector+1)&255
        results.append(replay.effect(old,new,1))
        unrelated = bytearray(byte^255 if i not in offsets else byte for i,byte in enumerate(old))
        results.append(replay.effect(old,unrelated,1))
        results.append(replay.effect(unrelated,unrelated,1))
    for value in range(256):
        old = bytearray(((0x85+3*i)&255) for i in range(20))
        old[8], old[0x13] = 1, value
        for next_ in (value,value^255,(value+1)&255):
            new = old.copy()
            new[0x13] = next_
            results.append(replay.effect(old,new,1))
    for word,marker in product((0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff),(1,0x101)):
        data = bytearray(bytes(20))
        data[8] = word&255
        results.append(replay.effect(data,data,marker,staged=word))
    return results


def verify(image):
    replay = Replay(image)
    counts = {}
    digest = sha256()
    for setting in SETTINGS:
        results = []
        limits = [(1 << (8*f.input_width))-1 for f in setting.fields]
        anchors = tuple(0x83 if limit==255 else 0x2404ab78 for limit in limits)
        for i,limit in enumerate(limits):
            values = range(256) if limit==255 else sorted({
                0,1,0x7fffffff,0x80000000,0xffffffff,
                *(0x2404ab78 & ~(255 << (8*j)) | value << (8*j)
                  for j,value in product(range(4),range(256))),
            })
            for value in values:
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
        for lane, field in enumerate(setting.fields):
            if field.state_width == 4 and field.input_width == 1:
                for word,marker in product(
                    (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff),(1,0x101)
                ):
                    old = tuple(word&255 if i==lane else value for i,value in enumerate(anchors))
                    results.append(replay.run(setting,old,old,marker,staged=(lane,word)))
        digest.update(json.dumps(results).encode())
        counts[hex(setting.command_id)] = [len(results), sum(map(bool,results)), results.count("")]
    results = effect_cases(replay,(0,1,2,255,0x101,0x10001,0xffffffff))
    digest.update(json.dumps(results).encode())
    counts["0x409a"] = [len(results),sum(map(bool,results)),results.count("")]
    formats = {tag:sum(f"[{tag}]" in text for text in results) for tag,*_ in EFFECT_CONTROLS}
    return {"image_sha256":SHA,"picture_effect_control_reports":formats, "counts":counts, "cases":sum(v[0] for v in counts.values()),
            "formatted":sum(v[1] for v in counts.values()), "quiet_returns":sum(v[2] for v in counts.values()),
            "result_sha256":digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Authenticate the stock picture-look preference rows and first-report owners."""
from pathlib import Path
from hashlib import sha256
import json
import sqlite3
from struct import unpack_from, pack
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

from verify import (BASE, EFFECT_CHECKER, EFFECT_CONTROLS, EFFECT_FIELDS,
                    EFFECT_LABEL, EFFECT_WRITER, LOGGER, SETTINGS, SHA)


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
        ((0x63bdc064,"str.w","r1, [r5, #0x2c8]"),
         (0x63bdc068,"str.w","r2, [r5, #0x2cc]"),
         (0x63bdc084,"str.w","r3, [r5, #0x2d0]")),
        ((0x63bdbf62,"strb.w","r1, [r4, #0x80d]"),
         (0x63bdbf6c,"str.w","r2, [r4, #0x810]")),
        ((0x63bdbadc,"str.w","r1, [r4, #0x8e4]"),
         (0x63bdbae0,"str.w","r2, [r4, #0x8e8]")),
    )
    trace = (
        (0x63bdc062,0x63bdc06c,0x63bdc082,0x63bdc08a,0x63bdc08e,0x63bdc09c,"r4","r0"),
        (0x63bdbf60,0x63bdbf66,0x63bdbf6a,0x63bdbf72,0x63bdbf76,0x63bdbf86,"r3","r0"),
        (0x63bdbace,0x63bdbad4,0x63bdbada,0x63bdbae6,0x63bdbaea,0x63bdbaf8,"r3","r0"),
    )
    saved_pointer = ((0x63bdc05a,0x63bdc060,"r5"),(0x63bdbf5a,0x63bdbf5e,"r4"),
                     (0x63bdbad0,0x63bdbad8,"r4"))
    fields = {f.tag for s in SETTINGS for f in s.fields}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert pointer(0x63be0c7c,0x63be0c7e,"r0") == 0x64407c40
        assert insn(0x63be0c80) == ("bx","lr")
        for setting, store_list, gate, base_load in zip(SETTINGS,stores,trace,saved_pointer):
            row = (setting.command_id,setting.writer|1,0,setting.checker|1)
            assert db.execute(
                "SELECT command_id,handler,flag,checker FROM command WHERE command_id=?",
                (setting.command_id,)
            ).fetchall() == [row]
            assert unpack_from("<4I",image,setting.row-BASE) == row
            offset = 0x63f8683e + 6*(setting.command_id-0x4000)-BASE
            assert image[offset:offset+6] == pack("<HBBBB",setting.command_id,0,0,1,0)
            assert pointer(*base_load) == 0x64407c40
            for address,mnemonic,args in store_list:
                assert insn(address) == (mnemonic,args)
            load,add,offset,read,test,done,register,offset_register = gate
            assert (pointer(load,add,register)+literal(offset,offset_register))&0xffffffff == 0x645a6be0
            trace_reg = "r0" if register == "r4" else "r3"
            assert insn(read) == ("ldrb.w",f"{trace_reg}, [{trace_reg}, #0x32]")
            assert insn(test) == ("tst.w",f"{trace_reg}, #1")
            assert insn(test+4) == ("beq",f"#{done:#x}")
            assert insn(done) == ("movs","r0, #1")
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
                assert generic == ([(setting.checker,site+8)] if f.tag in {
                    "PictureEffectGammaForceOFF","ul_ExGammaTablePointer","sc_Sharpness_gain","STFLevel"} else [])
                if f.input_width == 1:
                    assert insn(site-(4 if f.signed_bits else 2)) == (
                        "ldrsb.w" if f.signed_bits else "ldrb", f"r3, [r4, #{f.input_offset}]")
        row = (0x409a, EFFECT_WRITER|1, 0, EFFECT_CHECKER|1)
        assert unpack_from("<4I",image,0x64577c28-BASE) == row
        off = 0x63f8683e+6*(0x409a-0x4000)-BASE
        assert image[off:off+6] == pack("<HBBBB",0x409a,0,0,1,0)
        assert db.execute("SELECT command_id,handler,flag,checker FROM command WHERE command_id=0x409a").fetchall() == [row]
        assert insn(0x63bd8b1e) == ("cmp","r6, #1")
        assert insn(0x63bd8b22) == ("bne.w","#0x63bd8c38")
        assert insn(0x63bd8b40) == ("tbb","[pc, r2]")
        assert insn(0x63bd8b64) == ("bl",f"#{LOGGER:#x}")
        assert insn(0x63bd8c34) == ("b.w",f"#{LOGGER:#x}")
        table = 0x63bd8b44
        for selector in range(1,14):
            destination = EFFECT_FIELDS[selector][2]-6 if selector in EFFECT_FIELDS else 0x63bd8c38
            assert table+2*image[table-BASE+selector-1] == destination
        for tag,offset,cmp,fmt in EFFECT_CONTROLS:
            fields.add(tag)
            assert insn(cmp) == ("cmp","r2, r3")
            assert pointer(cmp+4,cmp+8,"r0") == fmt
            assert pointer(cmp+6,cmp+10,"r1") == EFFECT_LABEL
            assert insn(cmp+12) == ("b","#0x63bd8c30")
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall() == [(fmt,)]
            assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall() == [(EFFECT_CHECKER,cmp+8)]
        assert insn(0x63bd8b26) == ("ldr.w","r2, [r0, #0xf4]")
        assert insn(0x63bd8b2a) == ("ldrb","r3, [r4, #8]")
        assert insn(0x63bd8b68) == ("ldrsb.w","r2, [r5, #0xfc]")
        assert insn(0x63bd8b6c) == ("ldrsb.w","r3, [r4, #0x13]")
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        observed = {row["tag"]: (row["state"],row["strings"]) for row in rows if row["tag"] in fields}
        assert observed == dict.fromkeys(fields,("DECOMPILED",1))
    return {"prior_revisions":refs,"tags":sorted(fields)}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64", "8b4bdc91"]),indent=2))
```
