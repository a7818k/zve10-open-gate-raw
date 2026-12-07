# E2076 — Frame distortion fallback and geometry record copy

Two exact S9R functions on the 16,674,456-byte ILCE-6400 v2.00 ORIL establish the local geometry fallback and a separate record saver. The image base is `0x635c6000` and its SHA-256 is `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E1842 measured the coordinate arithmetic in earlier functions of the same source file.

| Function | Corrected size | Native result |
| --- | ---: | --- |
| `0x63b082d0` | 1,288 bytes | Original entry and disabled geometry fallback, LOCATED |
| `0x63d9ec4a` | 20 bytes | Four halfword transfers and a marker byte, SPEC_READY |

The first entry has a direct incoming call at `0x63b24354`. When flag bit 3 at object +0x126 is set, its first reporter receives source line 0x215, filename `FC/Alg/fc_alg_distortion.cpp`, and the literal `[Astra]CalcObjFrameDistortion`. The replay stops at the original reporter entry. With this flag clear, bit 1 set selects the fallback without reading the enable byte. If bit 1 is clear, a zero byte at +0x123 also selects the fallback. An enabled record passes the selector byte at +0x124 to the geometry provider at `0x63b1dc30`. The provider is the stop on that path.

Each complete fallback calls the same geometry copier seven times. The source and destination record offsets, in order, are 0xf2c→0xf38, 0xf44→0xf50, 0x1ec→0x1f8, 0x264→0x270, 0x228→0x234, 0x288→0x294 and 0x2a0→0x2ac. Each copy transfers four halfwords at offsets +4, +6, +8 and +10. The original frame returns with the address of the final destination record. Enabled coordinate transformation and later reporting remain open.

The second entry is reached from the separate Astra distortion owner at `0x63b08b8a` and from its fallback worker at `0x63d9ee72`. It passes object +0x460 and the supplied source pointer to the same original copier, then stores 1 at object +0x45c. R0 contains the destination record address on exit. The record's leading word and the surrounding bytes retain their previous values except where the marker byte is explicitly written. The copier reads and writes the first two halfwords individually, then reads the final two before either store. The oracle checks this order in private overlapping and separated layouts. The shared copier and the fallback bridge have no exact denominator entry and receive no function credit.

The verifier exercises the low four flag bits, three enable bytes, three selector bytes, two object positions and two initial data patterns. It checks ordered input reads and all ordered object stores against the oracle, the entire 8 KiB private fixture after execution, the exact stop PC or native return, and stack restoration on returns. Per extraction it observed 192 complete object-frame fallback returns, 288 source-report stops, 96 enabled-provider stops and 56 independent saver returns, with 5,656 checked object stores.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Place both scripts below in `PACKET` and run from the repository root.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
PYTHONPATH=. python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" 14eada64 c11afe60
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

Two original extractions reproduced receipt SHA-256 `a54cdd98708cfe419da22b31c1088b1a4249122a2ac6e84190417506e85eaa14`. Membership checks the corrected function denominator, the stock instruction and table identities and the prior evidence on `14eada64` and `c11afe60`.

### verify.py

```python
"""Replay two bounded FC geometry routines on the original ILCE-6400 image."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FRAME, SAVE = 0x63b082d0, 0x63d9ec4a
REPORT, PROVIDER, COPY = 0x63b1d2ec, 0x63b1dc30, 0x63cd3bae
OBJ, STACK, END = 0x12000000, 0x12008000, 0x1200a000
SP = STACK + 0xc00
R = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2)
PAIRS = ((0xf2c,0xf38),(0xf44,0xf50),(0x1ec,0x1f8),(0x264,0x270),
         (0x228,0x234),(0x288,0x294),(0x2a0,0x2ac))


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data) == 16674456 and sha256(data).hexdigest() == IMAGE_SHA
    return data


def field_copy(memory, source, dest):
    """The last two halfwords are loaded before either is written."""
    writes = []
    for offsets in ((4,),(6,),(8,10)):
        fields = [(i, bytes(memory[source+i:source+i+2])) for i in offsets]
        for offset, field in fields:
            memory[dest+offset:dest+offset+2] = field
            writes.append((OBJ+dest+offset, 2, int.from_bytes(field, "little")))
    return writes


class Replay:
    def __init__(self, image):
        vm = self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in (0x63b08000,0x63d9e000,0x63cd3000,0x63b1d000):
            vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(page, image[page-BASE:page-BASE+4096])
        vm.mem_map(OBJ, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, self.store)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.read, begin=OBJ, end=OBJ+8191)
        for pc in (REPORT, PROVIDER, COPY):
            vm.hook_add(u.UC_HOOK_CODE, self.call, begin=pc, end=pc)

    def store(self, vm, kind, addr, size, value, _):
        if OBJ <= addr < addr+size <= OBJ+8192:
            self.writes.append((addr,size,value))
        else:
            assert SP-0x80 <= addr < addr+size <= SP

    def read(self, vm, kind, addr, size, value, _):
        self.reads.append((addr,size))

    def call(self, vm, pc, size, _):
        args = tuple(vm.reg_read(r) for r in R)
        if pc == COPY:
            self.copies.append(args[:2])
        else:
            self.boundary = (pc, args)
            vm.emu_stop()

    def reset(self, init, obj, src):
        vm = self.vm
        vm.mem_write(OBJ, bytes(init))
        vm.mem_write(STACK, b"\xa5"*4096)
        vm.reg_write(R[0], OBJ+obj)
        vm.reg_write(R[1], OBJ+src)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        self.reads, self.writes, self.copies = [], [], []
        self.boundary = None

    def run(self, entry, end, expect, reads, writes, calls):
        vm = self.vm
        vm.emu_start(entry|1, END, count=500)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == end
        assert self.reads == reads and self.writes == writes and self.copies == calls
        assert vm.mem_read(OBJ, 8192) == expect
        if end == END:
            assert self.boundary is None and vm.reg_read(arm.UC_ARM_REG_SP) == SP
        return vm.reg_read(R[0])


def main(path):
    replay = Replay(stock(path))
    dig = sha256()
    counts = dict(disabled_returns=0, report_stops=0, provider_stops=0, save_returns=0, stores=0)
    for obj,seed,flags,enabled,selector in product((0,32),(0,0x81),range(16),(0,1,255),(0,127,255)):
        mem = bytearray((i*31 + (i//128)*17 + seed) & 255 for i in range(8192))
        mem[obj+0x126], mem[obj+0x123], mem[obj+0x124] = flags, enabled, selector
        replay.reset(mem, obj, 0)
        reads = [(OBJ+obj+0x126,1)]
        writes, calls = [], []
        if flags & 8:
            end, mode = REPORT, "report_stops"
        else:
            reads.append((OBJ+obj+0x126,1))
            if not flags & 2:
                reads.append((OBJ+obj+0x123,1))
            if flags & 2 or not enabled:
                end, mode = END, "disabled_returns"
                for source,dest in PAIRS:
                    reads.extend((OBJ+obj+source+i,2) for i in (4,6,8,10))
                    writes.extend(field_copy(mem,obj+source,obj+dest))
                    calls.append((OBJ+obj+dest,OBJ+obj+source))
            else:
                end, mode = PROVIDER, "provider_stops"
                reads.append((OBJ+obj+0x124,1))
        value = replay.run(FRAME,end,mem,reads,writes,calls)
        if end == REPORT:
            assert replay.boundary == (REPORT,(0x215,0x63f6fc48,0x63f6fe61))
        elif end == PROVIDER:
            assert value == selector
        else:
            assert value == OBJ+obj+0x2ac
        counts[mode] += 1
        counts["stores"] += len(writes)
        dig.update(json.dumps((obj,seed,flags,enabled,selector,end,writes)).encode())
    for obj,seed,relative in product((0,32),(0,19,127,255),(0x40,0x45c,0x460,0x462,0x464,0x468,0x1000)):
        mem = bytearray((i*13 + (i//256)*37 + seed) & 255 for i in range(8192))
        src,dest = obj+relative,obj+0x460
        replay.reset(mem,obj,src)
        writes = field_copy(mem,src,dest)
        mem[obj+0x45c] = 1
        writes.append((OBJ+obj+0x45c,1,1))
        reads = [(OBJ+src+i,2) for i in (4,6,8,10)]
        value = replay.run(SAVE,END,mem,reads,writes,[(OBJ+dest,OBJ+src)])
        assert value == OBJ+dest
        counts["save_returns"] += 1
        counts["stores"] += len(writes)
        dig.update(json.dumps((obj,seed,relative,writes)).encode())
    return dict(image_sha256=IMAGE_SHA,counts=counts,case_sha256=dig.hexdigest())


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1]), indent=2))
```

### membership.py

```python
"""Verify two exact S9R entries, stock geometry bindings and prior attribution."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, COPY, FRAME, SAVE, IMAGE_SHA, stock


def check(image, index, refs):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def instruction(address):
        op = next(decoder.disasm(image[address-BASE:address-BASE+4],address))
        return op.mnemonic, op.op_str

    def literal(load, add, reg):
        op, args = instruction(load)
        assert op in ("ldr","ldr.w") and args.startswith(f"{reg}, [pc, #")
        assert instruction(add) == ("add",f"{reg}, pc")
        offset = ((load+4)&~3) + int(args.split("#")[1][:-1],0) - BASE
        return (int.from_bytes(image[offset:offset+4],"little") + add+4) & 0xffffffff

    copy_ops = [
        ("ldrh","r2, [r1, #4]"), ("strh","r2, [r0, #4]"),
        ("ldrh","r2, [r1, #6]"), ("strh","r2, [r0, #6]"),
        ("ldrh","r2, [r1, #8]"), ("ldrh","r1, [r1, #0xa]"),
        ("strh","r2, [r0, #8]"), ("strh","r1, [r0, #0xa]"), ("bx","lr"),
    ]
    assert [instruction(COPY+2*i) for i in range(len(copy_ops))] == copy_ops
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        data = avcam_shards._signals(db)
        owners = avcam_shards._propagate(avcam_shards._own_domains(data),data)
        assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"])==58144
        for entry,size,edges in (
            (FRAME,1288,[(0x63b24354,0x63b242dc)]),
            (SAVE,20,[(0x63b08b8a,0x63b087d8),(0x63d9ee72,0x63d9ee36)]),
        ):
            assert owners.get(entry,"9R") == "9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[(size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? ORDER BY site_va",(entry,)).fetchall()==edges
            for site,_ in edges:
                assert instruction(site) == ("bl",f"#{entry:#x}")
        assert db.execute("SELECT site_va FROM string_ref WHERE function_va=? AND string_va=?",(FRAME,0x63f6fc48)).fetchall()==[(0x63b082ec,)]
        for va,txt,load,add,reg in (
            (0x63f6fc48,"FC/Alg/fc_alg_distortion.cpp",0x63b082e0,0x63b082ec,"r1"),
            (0x63f6fe61,"[Astra]CalcObjFrameDistortion",0x63b082e8,0x63b082ee,"r2"),
        ):
            assert literal(load,add,reg)==va
            raw=txt.encode()+b"\0"
            assert image[va-BASE:va-BASE+len(raw)]==raw
        for site,callee in ((0x63b08726,0x63d9ebe2),(0x63d9ec52,COPY),(0x63b08bba,0x63d9ee36)):
            assert instruction(site)==("bl",f"#{callee:#x}")
        assert db.execute("SELECT va FROM function WHERE va IN (?,?)",(COPY,0x63d9ebe2)).fetchall()==[]
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows = subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va = row["va"]
                address = int(va,16) if isinstance(va,str) else va
                assert address not in (FRAME,SAVE)
        result = subprocess.run(["git","grep","-ilE","63b082d0|63d9ec4a",ref,"--","docs"],capture_output=True,text=True)
        assert result.returncode == 1 and not result.stdout, (ref,result.stdout)
    return {"entries":[hex(FRAME),hex(SAVE)],"refs":refs,"denominator":58144}


if __name__ == "__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
