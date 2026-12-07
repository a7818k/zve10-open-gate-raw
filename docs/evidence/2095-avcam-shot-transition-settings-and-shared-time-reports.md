# E2095 — Native shot-transition numeric settings and first diagnostics

E0771 identifies five single-format S9R tags from four original shot-transition records. Each tag is DECOMPILED at merged `14eada64` and integration `d62591af`. This evidence verifies the complete private setting stores and the four original checkers through their first formatted handoff or quiet return. It supports SPEC_READY for the five first-report contracts. As in E2028, credit applies to the observed local writes and resulting reports when the writer stops at a subsequent dependent call.

| Owner | ID | Primary row | Writer / checker | Companion word |
| --- | ---: | ---: | --- | ---: |
| `CheckSetShotTransitionMode` | `0x40bf` | `0x64577e58` | `0x63bdc848` / `0x63bd9334` | `0x64408184` |
| `CheckSetShotTransitionStore` | `0x40c0` | `0x64577e68` | `0x63bdf788` / `0x63bd9368` | `0x6440818c` |
| `CheckSetShotTransitionExec` | `0x40c1` | `0x64577e78` | `0x63bdc770` / `0x63bd939c` | `0x64408194` |
| `CheckSetShotTransitionCheck` | `0x40cf` | `0x64577f08` | `0x63bdc7dc` / `0x63bd9868` | `0x6440819c` |

| Tag | Request | Saved word | Compare site | Sole format |
| --- | --- | ---: | --- | ---: |
| `ShotTransitionMode` | +8 u8 | `0x64408188` | `0x63bd9348` | `0x63f80cf6` |
| `ShotTransitionStore` | +8 u8 | `0x64408190` | `0x63bd937c` | `0x63f80d35` |
| `ShotTransitionExec` | +8 u8 | `0x64408198` | `0x63bd93b2` | `0x63f80d75` |
| `ShotTransitionCheck` | +8 u8 | `0x644081a0` | `0x63bd987e` | `0x63f8153e` |
| `ShotTransitionTime` | +9..+12 little-endian u32 | `0x644081a4` | `0x63bd93da` and `0x63bd98a6` | `0x63f80db4` |

Every primary row contains its ID, odd writer pointer, zero flag word and odd checker pointer. The separate policy row at `0x63f8683e + 6*(id-0x4000)` has the little-endian ID followed by `00 00 01 00`. The verifier supplies full marker one directly to the checkers. Dispatch is outside the experiment.

Each original writer assembles its companion word from private bytes +4 through +7 and stores it first. Each then zero-extends request byte +8 into its independent setting word. Exec and Check append a third store to the same Time word after assembling request bytes +9 through +12. All four writers read the packaged flag at `0x6433351a` with bit 0 clear. Mode, Exec and Check return 1 with SP restored. Store instead reaches the first dependent BL at `0x63bdf7ca` with r0 holding `0x2060` and SP eight bytes below entry. The replay stops before that instruction. Store's subsequent return and the dependent operation remain open. The verifier checks exact ordered stores and all surrounding bytes in private state. Optional writer trace paths are outside the replay.

Only full marker one reads the compared saved fields. Exec and Check compare their independent primary fields before reading shared Time. A first primary mismatch uses BL with the original Thumb continuation LR. Time as first mismatch requires primary equality, and the native tail branch preserves the incoming caller LR. Mode and Store are single-field tail reports. Both Time owners use the same format, with their distinct original owner label arguments. The membership script verifies both original PC-relative references to the sole canonical Time format, even though the generic string-xref pass omits them. Every first mismatch checks original numeric arguments, output length, NUL and complete 129-byte buffer just before the first consumer executes at `0x6393f794`. Each saved word renders as signed s32. Byte requests render nonnegative, and each packed Time request renders as signed s32. Equality and alternate markers return `0x64407c40` with native SP restored. The first consumer never executes, so subsequent reports and delivery remain outside the proof.

The fixture covers all 256 encodings per primary byte, tests every byte lane of both packed Time inputs independently, and checks equality, adjacent and complementary values. Each owner exercises all applicable first-mismatch masks under full marker one and six alternate markers. Seven separately staged wide current words per primary lane distinguish full saved-width checking and signed formatting from the zero-extending writer. The 24 permutations of the four original writers verify independent companions and primary words, and that the last Exec or Check write owns shared Time for both readers. The order suite records five actual checker outcomes per permutation. It includes the displaced writer's Time mismatch and its subsequent quiet check with the latest Time.

Each stock extraction is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Per extraction, 9,464 writer calls give 8,644 native returns and 820 Store-call stops. The 9,488 checker trials give 6,212 formatted stops and 3,276 quiet returns, including 120 observations from the order suite. Twin receipt SHA-256 is `d015a06364b3e0fe7e632b304c2de3aca72aaa1d53e9cbcef1fc03de5ef17201`. No grade changes for the enclosing commands are proposed. Timing units and downstream processing remain open.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save both Python blocks in `PACKET` as `verify.py` and `membership.py`. From the repository root, build the corrected index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/shot-transition-r47-index`. Membership defaults to `14eada64`. Append `14eada64 d62591af` to check both baselines when locally available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay the original shot-transition value writers and their local textual reports."""
from dataclasses import dataclass
from hashlib import sha256
import json
from itertools import permutations, product
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x64408184, 0x644081a8
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdc000, 0x63bdf000, 0x63bd9000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f80000, 0x63f81000,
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
    companion: int


SETTINGS = (
    Setting(0x40bf,"CheckSetShotTransitionMode",0x63f8639d,0x63bdc848,0x63bd9334,0x64577e58,(
        Field("ShotTransitionMode",0x63f80cf6,0x63bd9348,0x64408188,4,8,1),),0x64408184),
    Setting(0x40c0,"CheckSetShotTransitionStore",0x63f85ede,0x63bdf788,0x63bd9368,0x64577e68,(
        Field("ShotTransitionStore",0x63f80d35,0x63bd937c,0x64408190,4,8,1),),0x6440818c),
    Setting(0x40c1,"CheckSetShotTransitionExec",0x63f8576c,0x63bdc770,0x63bd939c,0x64577e78,(
        Field("ShotTransitionExec",0x63f80d75,0x63bd93b2,0x64408198,4,8,1),
        Field("ShotTransitionTime",0x63f80db4,0x63bd93da,0x644081a4,4,9,4)),0x64408194),
    Setting(0x40cf,"CheckSetShotTransitionCheck",0x63f85e2d,0x63bdc7dc,0x63bd9868,0x64577f08,(
        Field("ShotTransitionCheck",0x63f8153e,0x63bd987e,0x644081a0,4,8,1),
        Field("ShotTransitionTime",0x63f80db4,0x63bd98a6,0x644081a4,4,9,4)),0x6440819c),
)
MODE, STORE, EXECUTE, CHECK = SETTINGS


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

    def request(self, setting, values, companion):
        payload = bytearray(32)
        payload[4:8] = companion.to_bytes(4,"little")
        for field,value in zip(setting.fields,values,strict=True):
            start=field.input_offset
            payload[start:start+field.input_width]=value.to_bytes(field.input_width,"little")
        self.vm.mem_write(INPUT,bytes(payload))
        self.vm.reg_write(REGS[0],INPUT)

    def write_fields(self, setting, values, companion):
        vm=self.vm
        self.request(setting,values,companion)
        self.reads, self.stores, self.calls, self.gate_reads = [], [], [], []
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        stop=0x63bdf7ca if setting==STORE else END
        vm.emu_start(setting.writer|1,stop,count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and not self.calls
        assert vm.reg_read(arm.UC_ARM_REG_SP)==(SP-8 if setting==STORE else SP)
        assert vm.reg_read(REGS[0])==(0x2060 if setting==STORE else 1)
        stores=[(setting.companion,4,companion)]
        stores.extend((field.saved,4,value) for field,value in zip(setting.fields,values,strict=True))
        assert self.stores==stores and not self.reads
        assert self.gate_reads==[(0x6433351a,1)]
        for addr,width,val in stores:
            offset=addr-self.start
            self.record[offset:offset+width]=val.to_bytes(width,"little")
        assert vm.mem_read(self.start,len(self.record))==self.record

    def reset(self):
        self.start=SAVED-4
        self.record=bytearray((0x47+i*13)&255 for i in range(SAVED_END-self.start+4))
        self.vm.mem_write(self.start,bytes(self.record))
        self.vm.mem_write(STACK,b"\xa5"*8192)

    def check(self, setting, new, marker, staged=None):
        vm=self.vm
        fields=setting.fields
        old = [int.from_bytes(self.record[f.saved-self.start:f.saved-self.start+4],"little") for f in fields]
        if staged is not None:
            i,word=staged
            assert fields[i].input_width==1
            raw=word.to_bytes(4,"little")
            vm.mem_write(fields[i].saved,raw)
            off=fields[i].saved-self.start
            self.record[off:off+4]=raw
            old[i]=word
        self.request(setting,new,0x89abcde0)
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
    def run(setting,old,new,marker,staged=None):
        replay.reset()
        replay.write_fields(setting,old,0x5713ca86)
        return replay.check(setting,new,marker,staged)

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
                old = list(anchors)
                old[i] = value
                for proposed in (value,value^limit,(value+1)&limit):
                    new = old.copy()
                    new[i] = proposed
                    results.append(run(setting,old,new,1))
        for marker,mask in product((0,1,2,255,0x101,0x10001,0xffffffff), range(1<<len(limits))):
            new = tuple(value ^ limit if mask & 1<<i else value
                        for i,(value,limit) in enumerate(zip(anchors,limits)))
            results.append(run(setting,anchors,new,marker))
        for i,limit in enumerate(limits):
            if limit!=255:
                continue
            for word,marker in product((0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff),(1,0x101)):
                request=list(anchors)
                request[i]=word&255
                results.append(run(setting,anchors,request,marker,staged=(i,word)))
        digest.update(json.dumps(results).encode())
        counts[hex(setting.command_id)] = [len(results), sum(map(bool,results)), results.count("")]
    observations=[]
    order_count = 0
    for order in permutations(SETTINGS):
        order_count += 1
        replay.reset()
        expected={s:[0x10+i]+([0x81000010+i] if len(s.fields)==2 else []) for i,s in enumerate(SETTINGS)}
        for i,writer in enumerate(order):
            values=expected[writer]
            replay.write_fields(writer,values,0x7f040891+i*0x01010101)
        last=next(s for s in reversed(order) if s in (EXECUTE,CHECK))
        for reader in SETTINGS:
            want=expected[reader]
            report=replay.check(reader,want,1)
            if reader in (EXECUTE,CHECK) and reader!=last:
                assert "ShotTransitionTime" in report
                observations.append(report)
                quiet = replay.check(reader,(want[0],expected[last][1]),1)
                assert not quiet
                observations.append(quiet)
            else:
                assert not report
                observations.append(report)
    digest.update(json.dumps(observations).encode())
    assert order_count == 24 and len(observations) == 5 * order_count
    counts["all_writer_orders"]=[len(observations),sum(map(bool,observations)),observations.count("")]
    writer_trials = {hex(s.command_id): counts[hex(s.command_id)][0] + order_count for s in SETTINGS}
    store_stops = writer_trials[hex(STORE.command_id)]
    return {"image_sha256":SHA, "counts":counts, "cases":sum(v[0] for v in counts.values()),
            "writer_calls":sum(writer_trials.values()), "writer_returns":sum(writer_trials.values())-store_stops,
            "store_writer_stops":store_stops, "writer_orders":order_count,
            "formatted":sum(v[1] for v in counts.values()), "quiet_returns":sum(v[2] for v in counts.values()),
            "result_sha256":digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Authenticate the stock shot-transition preference rows and first-report owners."""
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
        ((0x63bdc866,"str.w","r1, [r2, #0x544]"),
         (0x63bdc86c,"str.w","r1, [r2, #0x548]")),
        ((0x63bdf7a6,"str.w","r1, [r2, #0x54c]"),
         (0x63bdf7ac,"str.w","r1, [r2, #0x550]"),
         (0x63bdf7c6,"movw","r0, #0x2060"),
         (0x63bdf7ca,"bl","#0x63bd65ac")),
        ((0x63bdc790,"str.w","r2, [r4, #0x554]"),
         (0x63bdc794,"str.w","r1, [r4, #0x558]"),
         (0x63bdc7ae,"str.w","r2, [r4, #0x564]")),
        ((0x63bdc7fc,"str.w","r2, [r4, #0x55c]"),
         (0x63bdc800,"str.w","r1, [r4, #0x560]"),
         (0x63bdc81a,"str.w","r2, [r4, #0x564]")),
    )
    trace = (
        (0x63bdc858,0x63bdc860,0x63bdc870,0x63bdc874,0x63bdc878,0x63bdc886,"r3","r2"),
        (0x63bdf798,0x63bdf7a0,0x63bdf7b0,0x63bdf7b4,0x63bdf7b8,0x63bdf7c6,"r3","r2"),
        (0x63bdc780,0x63bdc788,0x63bdc7ac,0x63bdc7b4,0x63bdc7b8,0x63bdc7c6,"r3","r0"),
        (0x63bdc7ec,0x63bdc7f4,0x63bdc818,0x63bdc820,0x63bdc824,0x63bdc832,"r3","r0"),
    )
    saved_pointer = ((0x63bdc84e,0x63bdc856,"r2"),(0x63bdf78e,0x63bdf796,"r2"),
                     (0x63bdc776,0x63bdc77e,"r4"),(0x63bdc7e2,0x63bdc7ea,"r4"))
    generic_xrefs = {"ShotTransitionMode","ShotTransitionStore"}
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
            if gate is not None:
                load,add,offset,read,test,done,register,offset_register = gate
                assert (pointer(load,add,register)+literal(offset,offset_register))&0xffffffff == 0x645a6be0
                trace_reg = register
                assert insn(read) == ("ldrb.w",f"{trace_reg}, [{trace_reg}, #0x32]")
                assert insn(test) == ("tst.w",f"{trace_reg}, #1")
                assert insn(test+4) == ("beq",f"#{done:#x}")
                if setting.command_id != 0x40c0:
                    assert insn(done) == ("movs","r0, #1")
            assert insn(setting.checker+6) == ("bl","#0x63be0c7c")
            gate_reg = "r6" if len(setting.fields)>1 else "r5"
            assert insn(setting.checker+10) == ("cmp",f"{gate_reg}, #1")
            gate_branch = setting.checker+(14 if gate_reg=="r6" else 12)
            assert insn(gate_branch) == ("bne",f"#{setting.fields[-1].compare+20:#x}")
            for i, f in enumerate(setting.fields):
                site = f.compare
                delta = f.saved-0x64407c40
                if f.input_width == 1:
                    assert insn(site-6) == ("ldr.w",f"r2, [r0, #{delta:#x}]")
                    assert insn(site-2) == ("ldrb","r3, [r4, #8]")
                else:
                    assert insn(site-20) == ("ldr.w",f"r2, [r5, #{delta:#x}]")
                    for relative,offset in ((24,10),(22,9),(12,11),(6,12)):
                        register = "r3" if offset==9 else "r1"
                        immediate = hex(offset) if offset >= 10 else str(offset)
                        assert insn(site-relative) == ("ldrb",f"{register}, [r4, #{immediate}]")
                    for relative,shift in ((16,8),(10,16),(4,24)):
                        assert insn(site-relative) == ("orr.w",f"r3, r3, r1, lsl #{shift}")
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
                assert generic == ([(setting.checker,site+8)] if f.tag in generic_xrefs else [])
    for ref in refs:
        path = "docs/avcam-map/shards/S9R_residue.json"
        rows = json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        observed = {row["tag"]: (row["state"],row["strings"]) for row in rows if row["tag"] in fields}
        assert observed == dict.fromkeys(fields,("DECOMPILED",1))
    time_owners = [s.checker for s in SETTINGS for f in s.fields if f.tag=="ShotTransitionTime"]
    assert time_owners == [0x63bd939c, 0x63bd9868]
    return {"prior_revisions":refs,"tags":sorted(fields),"time_owners":[hex(va) for va in time_owners]}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
