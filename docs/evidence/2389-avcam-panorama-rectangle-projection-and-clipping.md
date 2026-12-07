# E2389 — Panorama rectangle projection and clipping wrapper

The corrected ILCE-6400 2.00 index assigns the exact 98-byte prologue row `0x63d27d0e` to S9R. Its callable body contains eleven Thumb instructions ending at the POP at `0x63d27d28`. The indexed row extends beyond this body. The sole original incoming BL at `0x63d29e0e` belongs to E1983's geometry owner `0x63d29dee`. That owner obtains a panorama geometry object and invokes this wrapper before subsequent row selection. The replay starts at the callable wrapper and completes the whole native return.

The stock wrapper passes its object +0x64, two unsigned words from its calibration record at +0x0c and +0x10, and a halfword at calibration +0x14 to the original child `0x63d27946`. It passes the object's row-bank address +0x30 as the stack argument. The child reinterprets the two words as binary32 scale factors. The wrapper returns 1 after the original child returns, including on the verified empty, rejected, appended, and clipped routes.

## Verified one-row arithmetic

The private row contains one input rectangle and room for a second rectangle. Edges are inclusive. Let `dx = x1-x0+1`, `dy = y1-y0+1`, and let `A`, `B` be the two prepared scale factors. For the tested small positive coordinates and binary-exact scales, `round_half_up(n)` is `floor(n+0.5)`. The child uses binary32 products before widening to binary64 for the half-unit bias and integer conversion.

| Local layout byte | Unclipped new rectangle |
| --- | --- |
| 0 | Set `w = round_half_up(dx × A)` and `h = round_half_up(dy × B)`. The new left is `x0-trunc((w-dx)/2)` and the new top is `y1+1`. |
| 1 | Set `w = round_half_up(dx × B)` and `h = round_half_up(dy × A)`. The new left is `x1+1` and the new top is `y0-trunc((h-dy)/2)`. |
| 2 | Use the same dimensions and top as layout 1. The new left is `x0-w`. |

For each layout the far edges are `left+w-1` and `top+h-1`. The child computes the clipping limits as the object bound end minus bound start independently on both axes. A wholly outside candidate leaves the row unchanged. A visible candidate receives zero as the minimum local coordinate and the corresponding extent difference as the maximum. It first increments the row's count from one to two, then writes left, top, right, bottom and the incoming marker as five halfwords in that order. Tests include nonzero clipping origins, partial clips on both sides, entire rejection and empty row/segment controls. Object producers, other layout values, multiple rows, insufficient destination capacity and arbitrary floating-point input remain outside this proof.

## Reproduce

Use the executable Python fence as `verify.py`, Capstone 5.0.7 and Unicorn 2.1.4. Both independent stock ORIL inputs are 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Run from the repository root with assertions enabled and the corrected 58,144-row SQLite index.

```sh
PYTHONPATH=. python -B "$VERIFIER" "$INDEX" "$IMAGE_A" > "$RECEIPT_A"
PYTHONPATH=. python -B "$VERIFIER" "$INDEX" "$IMAGE_B" > "$RECEIPT_B"
cmp "$RECEIPT_A" "$RECEIPT_B"
```

Each input yields 182 complete native returns. There are 66 appends requiring no clipping, 43 clipped appends, 71 outside rejections, one empty row-bank return and one empty segment-list return. The verifier observes 11/11 wrapper instructions and 222 distinct PCs across the native chain. It verifies the original BL encodings, exact child operands and ordered fixture writes, unchanged surrounding fixture bytes, final r0, and restored SP, r4–r11 and d8. It maps only original code pages, private records and a return sentinel, and caps each run at 1,200 instructions. No child is replaced.

The retained extraction-specific receipts are byte-identical and have SHA-256 `666cca176e748e21941dffba525f8d231597a301c6c7e2e001e206cc51e31519`. Their rolling fixture/result digest is `dcd09a3fdc8acce810d6de37978c94b29d40732f269bdd7e46891d8ba6225813`.

## Grade and overlap

The exact wrapper is absent from the function ledgers, manual evidence, map sources and shard notes on upstream main `4c855a4330ab3b86da7a35988d92831e57c91373` and local head `17f405a26919f89966227ac523930d09a13f9af4`. Prior panorama studies cite adjacent geometry or the original owner. Nearby leaf `0x63d2afc0` and helper `0x63d283b6` already have manual credit in E2270 and E2037. The checked open upstream patches contain no exact wrapper, child or original callsite address. The audit covered #836 through #847 and #849 through #851.

Propose only `0x63d27d0e`, S9R `UNMAPPED → DECOMPILED`, for its complete wrapper plus bounded original numerical child routes. The child `0x63d27946` and all the panorama tags keep their current grades. This experiment does not close the full child contract or the tagged panorama report/consumer routes.

[E2392](2392-avcam-panorama-multiple-row-clipping.md) extends this one-row result to multi-row traversal and records the subsequent grades for the two distinct entries.

## Executable verifier

```python
"""Replay the stock panorama coordinate wrapper and one-row geometry."""
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a

BASE, SIZE = 0x635C6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, CHILD, CALL = 0x63D27D0E, 0x63D27946, 0x63D29E0E
RANGES = ((ENTRY, 0x63D27D2A), (CHILD, 0x63D27B68), (0x63D277DC, 0x63D277E6),
          (0x63D27856, 0x63D27880), (0x63D27898, 0x63D278A0), (0x63D2793E, CHILD))
FIXTURE, STACK, STOP = 0x23000000, 0x23001F00, 0x24000000
OBJ, CAL, META, RECT, MODE_ROW, MODE_DATA = (FIXTURE + offset for offset in
                                            (0x100, 0x300, 0x400, 0x500, 0x600, 0x700))
REGS = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(12))
CANARY = tuple(0x11340000+i for i in range(8))
D8_CANARY = 0xA1B2C3D4E5F60718
GEOMETRIES = ((5,6,9,10), (0,0,3,3), (4,7,9,14), (13,13,19,18), (38,40,41,48))
SCALES = ((0.5,1.5), (1.0,1.0), (1.5,0.5), (2.0,1.25))
BOUNDS = ((0,0,99,99), (10,20,25,39), (2,3,6,9))


def calculate(mode, rectangle, scales, bounds):
    x, y, right, bottom = rectangle
    dx, dy = right-x+1, bottom-y+1
    if mode in (1, 2):
        w = int(dx * scales[1] + 0.5)
        h = int(dy * scales[0] + 0.5)
        ty = y - int((h-dy)/2)
        tx = right+1 if mode == 1 else x-w
    else:
        w = int(dx * scales[0] + 0.5)
        h = int(dy * scales[1] + 0.5)
        tx = x - int((w-dx)/2)
        ty = bottom+1
    ex, ey = tx+w-1, ty+h-1
    right_limit, bottom_limit = bounds[2]-bounds[0], bounds[3]-bounds[1]
    if ex < 0 or ey < 0 or tx > right_limit or ty > bottom_limit:
        return None
    clipped = (max(tx,0), max(ty,0), min(ex,right_limit), min(ey,bottom_limit))
    return clipped, clipped != (tx,ty,ex,ey)


def check(path):
    image = path.read_bytes()
    assert len(image) == SIZE and hashlib.sha256(image).hexdigest() == SHA
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    all_code = set()
    for lo, hi in RANGES:
        body = list(md.disasm(image[lo-BASE:hi-BASE],lo))
        assert body[-1].address+body[-1].size == hi
        all_code.update(i.address for i in body)
    for site,target in ((CALL,ENTRY),(0x63D27D22,CHILD)):
        i, = md.disasm(image[site-BASE:site-BASE+4],site)
        assert i.mnemonic == "bl" and int(i.op_str[1:],16) == target
    wrapper = {pc for pc in all_code if ENTRY <= pc < 0x63D27D2A}
    assert len(wrapper) == 11
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in sorted({pc & ~4095 for pc in all_code}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(FIXTURE,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.reg_write(a.UC_ARM_REG_C1_C0_2,0xF<<20)
    vm.reg_write(a.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(a.UC_ARM_REG_FPSCR,0)

    pcs, child_args, writes = [], [], []
    def on_code(cpu,pc,_sz,_):
        assert pc in all_code, hex(pc)
        pcs.append(pc)
        if pc == CHILD:
            words = tuple(cpu.reg_read(r) for r in REGS[:4])
            stack_pointer = cpu.reg_read(a.UC_ARM_REG_SP)
            child_args.append((*words,struct.unpack("<I",cpu.mem_read(stack_pointer,4))[0]))
    def on_write(_cpu,_access,addr,size,value,_):
        if STACK-128 <= addr < addr+size <= STACK:
            return
        assert (addr,size) in {(META+4,4),*((RECT+10+i,2) for i in range(0,10,2))}
        writes.append((addr,size,value&((1<<(size*8))-1)))
    vm.hook_add(u.UC_HOOK_CODE,on_code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,on_write)
    initial = vm.context_save()
    outputs = {"accepted":0,"clipped":0,"rejected":0,"empty_rows":0,"empty_segments":0}
    wrapped_pcs, visited = set(), set()
    digest = hashlib.sha256()

    def run(row_count, rect_count, mode, rectangle, scales, bounds, marker):
        vm.context_restore(initial)
        mem = bytearray(b"\xA5"*4096)
        def put(addr,fmt,*vals):
            struct.pack_into(fmt,mem,addr-FIXTURE,*vals)
        put(OBJ+0x30,"<III",row_count,1,META)
        put(OBJ+0x70,"<I",MODE_ROW)
        put(OBJ+0x84,"<4H",bounds[0],bounds[2],bounds[1],bounds[3])
        put(OBJ+0x90,"<I",CAL)
        put(CAL+0x0C,"<ffH",*scales,marker)
        put(META+2,"<HIII",0,rect_count,2,RECT)
        put(RECT,"<5H",*rectangle,0x7777)
        put(MODE_ROW+8,"<I",MODE_DATA)
        put(MODE_DATA,"<I",mode)
        vm.mem_write(FIXTURE,bytes(mem))
        for reg,value in zip(REGS[4:],CANARY):
            vm.reg_write(reg,value)
        for reg,value in ((REGS[0],OBJ),(a.UC_ARM_REG_SP,STACK),(a.UC_ARM_REG_LR,STOP|1),
                          (a.UC_ARM_REG_D8,D8_CANARY)):
            vm.reg_write(reg,value)
        for seq in (pcs,child_args,writes):
            seq.clear()
        vm.emu_start(ENTRY|1,STOP,count=1200)
        assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
        assert vm.reg_read(a.UC_ARM_REG_SP) == STACK
        assert vm.reg_read(a.UC_ARM_REG_D8) == D8_CANARY
        assert vm.reg_read(REGS[0]) == 1 and tuple(vm.reg_read(r) for r in REGS[4:]) == CANARY
        expect_bits = struct.unpack("<2I",struct.pack("<2f",*scales))
        assert child_args == [(OBJ+0x64,*expect_bits,marker,OBJ+0x30)]
        want = calculate(mode,rectangle,scales,bounds) if row_count and rect_count else None
        if want is None:
            assert writes == []
            outcome = "empty_rows" if not row_count else "empty_segments" if not rect_count else "rejected"
        else:
            values, clipped = want
            expect = [(META+4,4,2)] + [(RECT+10+i*2,2,v) for i,v in enumerate((*values,marker))]
            assert writes == expect, (mode,rectangle,scales,bounds,writes,expect)
            put(META+4,"<I",2)
            put(RECT+10,"<5H",*values,marker)
            outcome = "clipped" if clipped else "accepted"
        assert bytes(vm.mem_read(FIXTURE,4096)) == mem
        visited.update(pcs)
        wrapped_pcs.update(wrapper & set(pcs))
        outputs[outcome] += 1
        digest.update(repr((row_count,rect_count,mode,rectangle,scales,bounds,marker,outcome,want)).encode())

    for mode, rectangle, scales, bounds in product(range(3),GEOMETRIES,SCALES,BOUNDS):
        run(1,1,mode,rectangle,scales,bounds,0x9234+mode)
    run(0,0,0,GEOMETRIES[0],SCALES[0],BOUNDS[0],1)
    run(1,0,0,GEOMETRIES[0],SCALES[0],BOUNDS[0],2)
    assert wrapped_pcs == wrapper and min(outputs.values())>0, outputs
    return dict(image_sha256=SHA, capstone=capstone.__version__, unicorn=u.__version__,
                wrapper_pcs=len(wrapped_pcs), visited_pcs=len(visited), outcomes=outputs,
                replay_sha256=digest.hexdigest())


def main():
    index, path = map(Path,sys.argv[1:])
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("select size,origins from function where va=?",(ENTRY,)).fetchone()==(98,"prologue")
        assert db.execute("select site_va,caller_va from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (CALL,0x63D29DEE)]
    print(json.dumps(check(path),indent=2))


if __name__=="__main__":
    main()
```
