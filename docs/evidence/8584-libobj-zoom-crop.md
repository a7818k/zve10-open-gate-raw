# E8584 — Zoom crop size, offset and current position in two image paths

A 641 × 359 source at 300% zoom produces a 212 × 118 crop in one path and a 213 × 119 crop in the other. With the center at (5000, 5000) on the firmware's 10000-unit scale and the source origin at (10, 20), both crops start at (224, 140). At 200% zoom the two paths agree on a centered 320 × 180 crop of a 640 × 360 source, starting at (170, 110).

Eight O9R tags advance from LOCATED to DECOMPILED. E2742 located their diagnostic uses. Each tag has two references, one per caller. The new receipts connect those references to geometry calculations, persistent state or property arguments. The broader ZOOM tag has 34 references across the image and retains its earlier grade. [Eight tag receipts](../libobj-map/O9R-zoom-crop.jsonl) · [Earlier cross-references](2742-libmpr-libobj-tag-string-xrefs.md)

## Calculating the crop

The Thumb calculators begin at 0x0014c4a0 and 0x00176018. Their indexed intervals end at 0x0014c83c and 0x00176348. Both return the result pointer in r0. The mode-zero path takes the result pointer in r0, owner in r1, mode in r2 and unsigned zoom percentage in r3. At entry SP, words +0 and +4 hold the normalized center X and Y. Signed shifts occupy +8 and +12. Halfword pairs at +0x1c and +0x20 hold the source origin and dimensions respectively. Byte +0x24 carries the orientation. The first calculator reads byte +9 of the state reached through owner+0xf8 at 0x0014140e. That byte was zero in these fixtures.

| Operation | First calculator | Second calculator |
| --- | --- | --- |
| Orient the normalized coordinates | 0x0014c4e6–0x0014c51e | 0x0017606a–0x001760a8 |
| Enforce a minimum zoom of 100 and calculate each size as integer source size × 100 / zoom | 0x0014c520, 0x0014c582, 0x0014c596 | 0x001760ae, 0x00176122, 0x00176136 |
| Round crop dimensions | 0x0014c66c and 0x0014c670 clear the low bits before storing the dimensions | 0x0017612e and 0x00176146 store the integer quotients and cap each to the source dimension |
| Apply a signed shift | 0x0014c5a2–0x0014c5cc adds each shift to the normalized center before converting to pixels | 0x0017614e–0x00176188 converts the center and signed shift to pixels separately before adding |
| Constrain the center to the source and fit the crop | 0x0014c5d0–0x0014c620 and 0x0014c680–0x0014c6ca | 0x00176184–0x001761bc and 0x001761f2–0x00176244 |
| Store the origin-adjusted top left and zoom | 0x0014c7b0, 0x0014c7bc, 0x0014c7b4 | 0x001762b6, 0x001762c2, 0x001762ca |
| Return | 0x0014c83a | 0x00176344 |

Orientation 0 uses (X, Y). Orientations 1, 2 and 3 use (Y, 10000 − X), (10000 − X, 10000 − Y) and (10000 − Y, X) respectively. Shifts apply in these oriented axes. The word at result+0 records whether the center required adjustment. Both calculators store the source dimensions at +4 and +6, crop offsets at +8 and +10, crop dimensions at +12 and +14 and the effective zoom in the word at +0x18. Words +0x1c and +0x20 hold the current normalized position in the original axes. The pair at +0x24 and +0x28 accounts for fitting the crop inside the source. Differences smaller than 15 normalized units on X or 20 on Y can preserve the incoming coordinate for this second pair. The first calculator additionally tests its state byte and per-axis clamp status before applying these thresholds (0x0014c744–0x0014c796). The second tests at 0x00176282–0x00176294 and 0x001762c6–0x001762d6. The verifier includes the two integer rounding orders, edge placement, inverse orientation and both output pairs.

## Passing the results to the property receiver

The callers occupy the Thumb intervals [0x0014cdf8, 0x0014d364) and [0x00176348, 0x00176870). They use r0 as their owner at entry. The calls at 0x0014d100 and 0x0017666a put the result at frame pointer +0x58 and +0x4c. In each path the property receiver comes from owner+0xf0. Its virtual slot +0x1c receives the receiver in r0, key in r1 and an unsigned halfword widened to r2.

| Tag | Result offset | Property or persistent state | First and second instruction |
| --- | --- | --- | --- |
| calc_clipOffsetX | +8, 2 bytes | key 0x102b | 0x0014d180 and 0x001766da |
| calc_clipOffsetY | +10, 2 bytes | key 0x102c | 0x0014d190 and 0x001766ea |
| clipSizeX | +12, 2 bytes | key 0x102d | 0x0014d1a0 and 0x001766fa |
| clipSizeY | +14, 2 bytes | key 0x102e | 0x0014d1b0 and 0x0017670a |
| CurClipPosX | +0x1c, 4 bytes | state+0x34 or +0x28 | 0x00141492 and 0x0017352c |
| CurClipPosY | +0x20, 4 bytes | state+0x38 or +0x2c | 0x001414a8 and 0x00173542 |
| shiftX | caller frame +0x24 or +0x18, 4 bytes | first diagnostic value | 0x0014d096 and 0x0017655e |
| shiftY | caller frame +0x28 or +0x1c, 4 bytes | second diagnostic value | 0x0014d09a and 0x00176562 |

The state pointer comes from owner+0xf8. Both callers also persist the second position pair at state+0x3c/+0x40 or +0x30/+0x34. The test supplies distinct full-width values to detect narrowing or a swapped axis. A separate continuation checks each virtual-call instruction before dispatch. For each of the eight tags it also resolves the PC-relative diagnostic pointer and tests imported print levels −1, 0 and 1 as explicit register fixtures. A positive level prepares the measured value for BizPrintf. Zero and negative levels skip the call.

## Reproduction and limits

Upstream base `2ed054042736695f1dce2ded0bd6491611523475`, measured 2026-12-02 with CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4 and SQLite 3.54.1. Both hashes below passed. The fresh index reported 10 ABI items, 1,853 exports, 1,548 tags, 60,213 function entries and 1,919 imports. Indexing produced no tracked map changes.

The verifier uses the selected ELF at relocation base zero, VFP enabled, read-only executable load segments, constructed state and bounded calls. The two calculators produced 720 original mode-zero returns with no stubbed calls. Each returned the output pointer and restored SP. The cases cross two source sizes, five scales, four orientations, three centers and three shift pairs. The first test compared a signed expected coordinate with its observed 32-bit bit pattern. Comparing both as words resolved the mismatch.

The outer entries and the second calculator's mode-two fixture encounter an unresolved load of avbizPrintLevel at 0x00104e58, r3 pointing to the harness's undefined-symbol sentinel. The verifier stops there with no service supplied. The later caller observations begin at independently initialized frames. The first unsupported virtual property writes are 0x0014d180 and 0x001766da, with key 0x102b and the X offset. Other aspect modes, dispatch-provider behavior and the resulting displayed pixels are open. Only tag rows receive new grades.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/zoom-crop.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["tag"] for s in open("docs/libobj-map/O9R-zoom-crop.jsonl")))' > "$OUT/tags"
while read -r tag; do python -m tools.research.knowledge_map query "$tag"; done < "$OUT/tags"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8584-libobj-zoom-crop.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-zoom-crop.jsonl
```

```python
import json
import os
import sqlite3
import struct
from itertools import product
from pathlib import Path

from tools.research.libobj_abi_replay import Emu, Image, REGS, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC, UC_ARM_REG_PC, UC_ARM_REG_SP

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
calc = (0x14c4a0, 0x176018)
caller = (0x14cdf8, 0x176348)
for lo, hi in zip(calc + caller, (0x14c83c, 0x176348, 0x14d364, 0x176870)):
    assert db.execute("select min(vaddr) from functions where vaddr>=?", (lo,)).fetchone() == (lo,)
    assert db.execute("select min(vaddr) from functions where vaddr>?", (lo,)).fetchone() == (hi,)

emu = Emu(image)
emu.uc.mem_protect(0, image.mapped()[0], UC_PROT_READ | UC_PROT_EXEC)
emu.uc.reg_write(UC_ARM_REG_C1_C0_2, 0xf00000)
emu.uc.reg_write(UC_ARM_REG_FPEXC, 1 << 30)
emu.max_insns = 3000
out = emu.alloc(0x40, "crop result")
owner = emu.alloc(0x108, "owner")
state = emu.alloc(0x100, "crop state")
receiver = emu.alloc(4, "property receiver")
vtable = emu.alloc(0x30, "virtual table")
emu.w32(owner+0xf8, state)
emu.w32(owner+0xf0, receiver)
emu.w32(receiver, vtable)
emu.w32(vtable+0x1c, 0x11111111)
sp = STACK + STACK_SIZE - 0x1000

def oriented(x, y, orientation):
    return ((x,y), (y,10000-x), (10000-x,10000-y), (10000-y,x))[orientation]

def original_axes(x, y, orientation):
    return oriented(x, y, (-orientation) % 4)

def trunc_div(n, d):
    return n // d if n >= 0 else -((-n) // d)

def axis(side, size, requested_scale, center, delta, origin, tolerance):
    crop = size * 100 // max(100, requested_scale)
    if side == 0:
        crop &= ~1
        raw = trunc_div((center + delta) * size, 10000)
    else:
        raw = center * size // 10000 + trunc_div(delta * size, 10000)
    pixel = max(0, min(size-1, raw))
    if delta == 0:
        current = center
    elif side == 0 and pixel == raw:
        current = center + delta
    else:
        current = 10000 * pixel // size
    half = crop // 2
    radius = (crop+1) // 2
    left = pixel < half
    right = pixel + half >= size
    position = radius if left else size-radius if right else pixel
    adjusted = raw != pixel or left or right
    if side == 0:
        if right or (raw >= size and not left):
            next_center = 10000 - (size-position) * 10000 // size
        elif adjusted:
            next_center = position * 10000 // size
        else:
            next_center = center + delta
    else:
        next_center = position * 10000 // size
    if (side == 1 or not adjusted) and abs(next_center - center) < tolerance:
        next_center = center
    return origin + position - half, crop, current, next_center, adjusted

returns = [0, 0]
for side, entry in enumerate(calc):
    for (width, height), scale, orientation, (x, y), (dx, dy) in product(
        ((640,360), (641,359)), (75,100,175,200,300), range(4),
        ((5000,5000), (2350,7100), (0,10000)), ((0,0), (15,-20), (-250,375))
    ):
        before_x, before_y = oriented(x,y,orientation)
        a = axis(side,width,scale,before_x,dx,10,15)
        b = axis(side,height,scale,before_y,dy,20,20)
        expected = (int(a[4] or b[4]),width,height,a[0],b[0],a[1],b[1],max(100,scale),
                    *original_axes(a[2],b[2],orientation), *original_axes(a[3],b[3],orientation))
        emu.uc.mem_write(out, bytes([0xa5])*0x40)
        args = [x,y,dx,dy,0,0,0,10 | (20<<16),width | (height<<16),orientation,16 | (9<<16),0,0,0,0]
        stop = emu.call(entry,[out,owner,0,scale],args)
        assert stop == ("return",) and emu.r0 == out and emu.sp_out == sp, (hex(entry),stop)
        assert emu.trace[-1] == (0x14c83a,0x176344)[side]
        fields = struct.unpack("<I6H8x5I",emu.uc.mem_read(out,44))
        assert fields == tuple(v & 0xffffffff for v in expected), (hex(entry),args,fields,expected)
        assert all(out <= addr and addr+n <= out+44 or STACK <= addr and addr+n <= sp+64
                   for _,addr,n,_ in emu.writes)
        returns[side] += 1

tags = ("calc_clipOffsetX","calc_clipOffsetY","clipSizeX","clipSizeY",
        "CurClipPosX","CurClipPosY","shiftX","shiftY")
refs = {r["tag"]:r["code_refs"] for line in Path("docs/libobj-map/tag-xrefs.jsonl").open()
        if (r:=json.loads(line)).get("tag") in tags}
receipts = {tag:[] for tag in tags}
frame = sp + 0x40
geometry = (0x1234,0x3456,641,359)
positions = (0x10020,0xfffeffff,0x22223333,0x44445555)
shifts = (0xffffff06,375)

def insn(pc):
    return next(image.md.disasm(image.read(pc,4),pc,count=1))

def fragment(start, end):
    emu.writes, emu.trace, emu.stop, emu.count = [], [], None, 0
    emu.uc.emu_start(start | 1,end,count=emu.max_insns)
    assert emu.uc.reg_read(UC_ARM_REG_PC)==end and emu.stop is None and emu.count<emu.max_insns

for side, entry in enumerate(caller):
    call = (0x14d100,0x17666a)[side]
    assert (insn(call).mnemonic,insn(call).op_str) == ("bl",f"#{calc[side]:#x}")
    result = frame + (0x58,0x4c)[side]
    emu.uc.mem_write(sp-32,bytes(0x200))
    emu.uc.mem_write(result+8, struct.pack("<4H",*geometry))
    emu.uc.mem_write(result+0x1c, struct.pack("<4I",*positions))
    emu.uc.reg_write(UC_ARM_REG_SP,sp)
    for n,value in ((4,owner),(7,frame),(8,frame+0x84)):
        emu.uc.reg_write(REGS[n],value)
    sink = (0x14d180,0x1766da)[side]
    fragment(call+4,sink)
    start_off = (0x34,0x28)[side]
    for i, value in enumerate(positions):
        addr = state+start_off+4*i
        pc = (0x141492,0x17352c)[side]+0x16*i
        assert emu.r32(addr)==value and (pc,addr,4,value) in emu.writes
    saved = emu.uc.context_save()
    for i,value in enumerate(geometry):
        emu.uc.context_restore(saved)
        boundary = sink + 16*i
        if i:
            fragment(boundary-14,boundary)
        assert insn(boundary).mnemonic=="blx" and emu._regs()[:4]==[receiver,0x102b+i,value,0x11111111]
    for i,tag in enumerate(tags):
        emu.uc.context_restore(saved)
        rec, = [r for r in refs[tag] if int(r[5],16)==entry]
        assert len(refs[tag])==2
        add_pc, load_pc, literal = (int(rec[k],16) for k in (0,2,4))
        load,add = insn(load_pc),insn(add_pc)
        assert load.mnemonic=="ldr" and load.op_str.startswith("r3, [pc, #")
        assert (add.mnemonic,add.op_str)==("add","r3, pc")
        displacement = int(load.op_str.split("#")[1][:-1],0)
        assert (image.word(((load_pc+4)&~3)+displacement)+add_pc+4)&0xffffffff==literal
        if i>=6:
            for j,value in enumerate(shifts):
                emu.w32(frame+(0x24,0x18)[side]+4*j,value)
            gate = (0x14d086,0x17654e)[side]
            site = (0x782,0x33a)[side]
            values = shifts
        else:
            gate = ((0x14d1ee,0x14d20e,0x14d22c,0x14d24a,0x14d268,0x14d286),
                    (0x17677e,0x17679c,0x1767ba,0x1767d8,0x1767f6,0x176814))[side][i]
            site = (0x7a8,0x380)[side]+i
            values = (geometry[i] if i<4 else positions[i-4],)
        branch = insn(gate+2)
        assert branch.mnemonic=="ble"
        skip = int(branch.op_str[1:],16)
        for level in (0,0xffffffff):
            emu.uc.reg_write(REGS[0],level)
            fragment(gate,skip)
            assert not emu.writes
        diag = next(v for v in image.md.disasm(image.read(add_pc,32),add_pc)
                    if v.mnemonic=="blx")
        assert diag.op_str=="#0x104694" and "9BizPrintf" in image.plt[0x104694]["name"]
        emu.uc.reg_write(REGS[0],1)
        fragment(gate,diag.address)
        assert emu._regs()[:4]==[0x35,0,3,site] and emu.r32(sp)==literal
        assert tuple(emu.r32(sp+4+4*j) for j in range(len(values)))==values
        row = dict(caller=hex(entry),calculator=hex(calc[side]),mode_zero_returns=returns[side],
                   gate=hex(gate),reference=hex(add_pc),diagnostic_call=hex(diag.address))
        if i<4:
            row.update(result_offset=hex(8+2*i),width=2,key=hex(0x102b+i),virtual_call=hex(sink+16*i))
        elif i<6:
            row.update(result_offset=hex(0x1c+4*(i-4)),width=4,state_offset=hex(start_off+4*(i-4)))
        else:
            row.update(frame_offset=hex((0x24,0x18)[side]+4*(i-6)),width=4)
        receipts[tag].append(row)

# Exercise the unsupported outer entry and mode-two dependency without servicing it.
for entry in caller + (calc[1],):
    registers = [owner] if entry in caller else [out,owner,2,300]
    stack_words = [5000,5000,0,0,0,0,0,10 | (20<<16),641 | (359<<16),0,16 | (9<<16),0,0,0,0]
    stop = emu.call(entry,registers,stack_words)
    assert stop[0]=="unmapped" and stop[3:]==(0x104e58,"avbizPrintLevel")
    assert emu._regs()[3]==stop[2]

assert returns == [360,360]
for tag,paths in receipts.items():
    print(json.dumps(dict(tag=tag,state="DECOMPILED",evidence=["E8584"],paths=paths),separators=(",",":")))
```
