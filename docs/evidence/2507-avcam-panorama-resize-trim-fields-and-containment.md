# E2507 — Panorama resize and trim fields with widened containment checks

The stock function named `ConvertRcParam_ResizeTrimImageSize` has the same native and fixed Thumb entry, `0x638df4c4`. Its in-body PIC reference at `0x638df4dc` resolves that name at `0x63f1c0a9`. The corrected stock index identifies one nonoverlapping 576-byte prologue row. Its raw indexed-span SHA-256 is `80a8b8de061a845a613af69af7377f9743e9e782aa8857e4719f33e6cd14f454`. The 498-byte executable region ends at `0x638df6b6`.

The index reports fourteen incoming BLs. In panorama, original BL `0x638d3540` belongs to `0x638d34f4`, a 1,648-byte prologue owner with a PIC reference at `0x638d383c` to `Stage_PanoramaCcnrEncode` at `0x63f1bc5c`. [E1899](1899-avcam-still-extent-selector-routes.md) identifies the immediately preceding Still-extent selector call at `0x638d3532` and credits its callee `0x638df920` at DECOMPILED. E1939's two auxiliary geometry owners and E2026's row coordinator use distinct fixed entries. Neither credits this resize/trim entry.

Both pinned trees, `e4c35db9ba0e76ae644774dc6de9837fce05e97e` and `2ed054042736695f1dce2ded0bd6491611523475`, contain the same exact DECOMPILED row at `docs/avcam-map/linked-decompiled-functions-2.jsonl:788`. The row carries the E7020 role, with the batch-2 ledger described under E7024. The fixed-key audit found nine dependency mentions and zero exact SPEC_READY rows in each tree. The byte-copy calls at `0x638df4ec` and `0x638df4f6` interwork with the native ARM byte copier at `0x63ab8098`. The containing 482-byte index span starts at `0x63ab7ee4` and does not provide an exact row for the ARM entry. This copier supplies no separate photographic arithmetic.

## Ordinary numerical contract

The native ABI receives a 32-bit mask in r0, a readable configuration record in r1, a writable 12-byte geometry record in r2, and a writable 16-byte trim record in r3. Fixtures provide disjoint readable/writable regions, nonnull word-aligned output buffers, and configuration addresses at 0 or 2 modulo 4. Every numerical field is an unsigned little-endian halfword. The source span extends through +0x3b, with surrounding readable bytes for the alignment behavior of the original byte copier.

Each axis operates independently. Use the low halfword of the mask for horizontal geometry and the high halfword for vertical geometry. The following offsets are horizontal. Add 2 to each for vertical.

| Field | Default configuration offset | Alternate configuration offsets |
| --- | ---: | --- |
| Canvas | +0x00 | +0x34 when bit 7 is set |
| Valid extent | +0x04 | First set bit among 3, 4, 5 and 6 selects +0x0c, +0x10, +0x14 or +0x24 respectively |
| Destination offset | +0x08 | +0x38 when bit 8 is set |
| Trim target, start, auxiliary halfwords 0 and 1 | (+0x04, zero, zero, zero) | (+0x14, +0x18, +0x1c, +0x20) when bit 5 is set, otherwise (+0x24, +0x28, +0x2c, +0x30) when bit 6 is set |

The checks use widened sums. The admitted geometry satisfies `valid + destination offset <= canvas` and `trim target + trim start <= u16(cfg + 0x04)` on each axis. The first copy publishes the source's first twelve bytes to the geometry record. The second copies four bytes from configuration +4 into the trim record, then six halfword stores clear its tail. Fourteen ordered native halfword stores publish the chosen fields. The final geometry record holds H/V canvas, H/V valid extent and H/V destination offset. The final trim record holds H/V target, H/V start, H/V auxiliary halfword 0 and H/V auxiliary halfword 1. At return, r0 contains the vertical auxiliary halfword 0 included in the trim record. The replay verifies this residual register value. SP and r4–r11 are restored.

The four out-of-domain comparisons are the H destination overflow at `0x638df572`, the V destination overflow at `0x638df5c8`, the H trim overflow at `0x638df618`, and the V trim overflow at `0x638df664`. The other excluded path is the null r2 or r3 branch at `0x638df4d2/0x638df4d4`. The five blocks outside the successful path occupy `[0x638df4d6,0x638df4e8)`, `[0x638df574,0x638df584)`, `[0x638df5ca,0x638df5da)`, `[0x638df61a,0x638df62a)`, and `[0x638df666,0x638df67c)`. All lead to the same diagnostic helper. The verifier excludes those 39 local instruction starts and checks exact set equality between the remaining 155 local starts and the direct observed trace. No remaining non-diagnostic instruction is outside the replay.

## Original panorama argument producer

The native caller window starts at `0x638d3526` with a prepared context in r6 and an otherwise private stack. The original instructions derive the configuration address as r6 + 0x6afa, call Still selector 12 at `0x638d3532`, stage mask `0x00880088`, and place both output records at SP+0x3b4 and SP+0x3a4. The prior selector copies the two requested extents from +0x0c/+0x0e to +0x34/+0x36. Both canvas and valid extent therefore equal the requested extent on each axis. For successful panorama calls, destination offsets +0x08/+0x0a must be zero. The caller output trim target is the H/V pair at +0x04/+0x06. Its other six trim fields and residual r0 are zero.

The producer fixtures use requested pairs (640,480), (641,479), (1920,1080) and (4096,2160). Four independent baseline variants per pair distinguish base canvas and trim-target values from the requested pair. Poisoned initial values at +0x34/+0x36 expose any missing producer store. For example, requested (640,480), trim target (320,240) and zero offsets produce geometry (640,480,640,480,0,0), trim (320,240,0,0,0,0,0,0), and r0 = 0. The return boundary is `0x638d3544`. The earlier context producer and the rest of the panorama stage remain outside this contract.

## Independent width and return checks

With nonnull records and mask `0x00280028`, each geometry extent and trim target is 65,534 and each origin is 1. Both canvas and trim limit are 65,535 on both axes. The native function accepts all four equalities. Its auxiliary halfwords preserve 65,535 and 32,768 and its residual return register contains 32,768. Raising one origin at a time from 1 to 2 takes its corresponding containment-failure edge. Each comparison-only control stops at that edge before the first instruction of the destination block. A wrapped halfword sum would yield zero and take the opposite edge. The native signed branches compare widened, zero-extended halfword sums in the range 0–131,070.

The two stock extractions reproduce 67,600 direct cases and 16 original-caller cases per observed or hook-free profile. The observed direct run checks 1,622,400 ordered output stores. Of the 67,600 fixtures, 33,800 reach equality on all four containment checks. The remaining fixtures include both zero and positive containment slack. Each observed caller run checks the two selector stores and the 24 geometry/trim stores. All 155 ordinary instructions execute, with all 39 remaining starts accounted for by the five diagnostic blocks. The earlier attempts exposed an incorrect host buffer type, staged fields overwritten by the stock copies and an incorrect residual-register expectation. The final caller replay includes the original selector and returns to `0x638d3544`.

This promotes one existing S9R key, `0x638df4c4`, from **DECOMPILED to SPEC_READY** for ordinary, valid, disjoint resize/trim records. The selector, native ARM copier and enclosing photographic stage have separate ownership. Physical production of the input configuration remains open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in resize_trim trim_bounds; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `resize_trim.py` | `0e38ede3635ecaef3bf50cc621e3ee78d75716a10d039b512ab834b6de2157e5` |
| `trim_bounds.py` | `04e47af70f57cc6c6ae93d9f1b045b875f31b9b389913c41c9296a6465600ce4` |

## resize_trim.py

```python
"""Verify the admitted resize/trim geometry against two native record paths."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY = 0x638df4c4
COPY = 0x63ab8098
CALLER, CALL_RETURN = 0x638d3526, 0x638d3544
SELECTOR = ((0x638df920,0x638df932), (0x638dfb44,0x638dfb4e), (0x638dfb92,0x638dfb96))
EXCLUDED = ((0x638df4d6,0x638df4e8),(0x638df574,0x638df584),(0x638df5ca,0x638df5da),
            (0x638df61a,0x638df62a),(0x638df666,0x638df67c))
STACK, CFG, RECORDS, RET = (0x11000000 + i*4096 for i in range(4))
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
PROGRAM = ((ENTRY, 0x638df6b6), (COPY, 0x63ab8300), (CALLER, CALL_RETURN), *SELECTOR)
FILL = b"\xa5" * 4096


def axis(flags, before, sizes, trim_limit, trims, substitute):
    canvas, valid, offset = before
    for bit, candidate in enumerate(sizes, 3):
        if flags & (1 << bit):
            valid = candidate
            break
    if flags & 0x80:
        canvas = substitute[0]
    if flags & 0x100:
        offset = substitute[1]
    bank = 0 if flags & 0x20 else 1 if flags & 0x40 else None
    target, start, margin, step = (trim_limit, 0, 0, 0) if bank is None else trims[bank]
    return (canvas, valid, offset), (target, start, margin, step), (canvas - valid - offset, trim_limit - target - start)


def fixture(flags, dims, bounds, exact):
    x, y = dims
    raw = bytearray(b"\x96"*0x40)

    result = []
    margins = []
    for i, size in enumerate(dims):
        sizes = (size//2+11, size//2+13, size//2+17, size//2+21)
        trims = ((sizes[2], 23+i, 27+i, 31+i), (sizes[3], 37+i, 41+i, 43+i))
        mask = flags >> (16*i)
        bank = 0 if mask & 0x20 else 1 if mask & 0x40 else None
        trim_limit = sum(trims[bank][:2]) if exact and bank is not None else size + bounds*i
        origin = 5+2*i
        offset = (17+i) if mask & 0x100 else origin
        _, valid, _ = axis(mask, (0,trim_limit,origin), sizes, trim_limit, trims, (0,offset))[0]
        if exact:
            canvas = substitute_canvas = valid+offset
        else:
            canvas, substitute_canvas = size+41, size+57
        substitute = (substitute_canvas,17+i)
        expectation = axis(mask, (canvas,trim_limit,origin), sizes, trim_limit, trims, substitute)
        result.append(expectation[:2])
        margins.append(expectation[2])
        for offset, value in zip((0, 4, 8, 12, 16, 20, 36, 24, 28, 32, 40, 44, 48, 52, 56),
                (canvas, trim_limit, origin, *sizes, *trims[0][1:], *trims[1][1:], *substitute)):
            pack_into("<H", raw, offset + 2*i, value)
    geometry, trim = zip(*result)
    transpose = lambda axes: tuple(v for entry in zip(*axes) for v in entry)
    g_out, t_out = map(transpose, (geometry,trim))
    assert min(min(row) for row in margins) >= 0
    return bytes(raw), g_out, t_out, t_out[5], tuple(margins)


def ordinary_caller(dims, variant):
    width, height = dims
    raw = bytearray(b"\x96"*0x40)
    pads = (width//2+variant, height//2+2*variant)
    pack_into("<8H",raw,0,width+variant+41,height+variant+47,*pads,0,0,width,height)
    pack_into("<2H",raw,0x34,0xaaaa,0xbbbb)
    updated = bytearray(raw)
    pack_into("<2H",updated,0x34,width,height)
    records = (width,height,width,height,0,0), (*pads,0,0,0,0,0,0)
    return bytes(raw), bytes(updated), *records, 0, ((0,0),(0,0))


def run(image, hook, caller):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {lo & ~4095 for lo,_ in PROGRAM}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in STACK,CFG,RECORDS:
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_WRITE if page != CFG or caller else 0))
    pcs, hits, writes, config_writes = set(), [], [], []
    if hook:
        def code(vm, pc, width, _):
            assert any(lo <= pc and pc + width <= hi for lo,hi in PROGRAM), hex(pc)
            pcs.add(pc)
            if pc == COPY:
                assert not vm.reg_read(arm.UC_ARM_REG_CPSR) & 0x20
                hits.append(tuple(vm.reg_read(register) for register in REG[:3]))
        def memory(vm, kind, address, width, value, _):
            if caller and kind == u.UC_MEM_READ and address == 0x638df94a and width == 2:
                return
            if caller and kind == u.UC_MEM_WRITE and address in (c+0x34,c+0x36):
                config_writes.append((address,width,value))
                return
            if SP-0x80 <= address < address+width <= SP:
                return
            spans = [(g, g+12), (t,t+16)]
            if kind == u.UC_MEM_READ:
                spans.append((c & ~3, c+len(raw)))
            if kind == u.UC_MEM_WRITE:
                spans.append((c,c+12))
                writes.append((address,width,value & ((1 << (8*width))-1)))
            assert any(lo <= address < address+width <= hi for lo,hi in spans), (hex(address),width)
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE, memory)
    digest = sha256()
    cases, total_writes = 0, 0
    margin_histogram = Counter()
    dimensions = ((640,480), (641,479), (1920,1080), (4096,2160))
    axes = (*range(0,0x200,8), 0x700)
    masks = (0x880088,) if caller else tuple(x | y<<16 for x,y in product(axes, repeat=2))
    for mask,dims,variant,alignment in product(masks, dimensions, range(4) if caller else range(2), (2,) if caller else (0,2)):
        c = CFG+0xafa if caller else CFG+0x100+alignment
        g,t = (SP+0x3b4, SP+0x3a4) if caller else (RECORDS+0x100,RECORDS+0x110)
        if caller:
            raw, updated, g_out, t_out, returned, margins = ordinary_caller(dims,variant)
        else:
            raw, g_out, t_out, returned, margins = fixture(mask,dims,3,bool(variant))
            updated = raw
        vm.mem_write(CFG,FILL)
        vm.mem_write(c,raw)
        vm.mem_write(STACK,FILL)
        vm.mem_write(RECORDS,FILL)
        registers = (mask,c,g,t,*range(0xa4,0xad))
        if caller:
            registers = (0,0,0,0,c,registers[5],c-0x6afa,*registers[7:])
        for register,value in zip(REG,registers):
            vm.reg_write(register,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET | 1)
        hits.clear()
        writes.clear()
        config_writes.clear()
        entry,stop = (CALLER,CALL_RETURN) if caller else (ENTRY,RET)
        vm.emu_start(entry | 1,stop,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REG[0])==returned, (hex(mask),dims,variant,alignment,hex(vm.reg_read(REG[0])),returned,raw.hex(),g_out,t_out)
        assert tuple(vm.reg_read(register) for register in REG[4:12])==registers[4:12]
        page = STACK if caller else RECORDS
        expect = bytearray(FILL)
        pack_into("<6H",expect,g-page,*g_out)
        pack_into("<8H",expect,t-page,*t_out)
        start = SP-STACK if caller else 0
        assert vm.mem_read(page+start,4096-start)==expect[start:]
        assert vm.mem_read(CFG,4096)==FILL[:c-CFG]+updated+FILL[c-CFG+len(raw):]
        if hook:
            assert config_writes==([(c+0x34,2,dims[0]),(c+0x36,2,dims[1])] if caller else [])
            assert hits==[(g,c,12),(t,c+4,4)]
            first = [(g+i,4,int.from_bytes(raw[i:i+4],"little")) for i in (0,4,8)]
            first.append((t,4,int.from_bytes(raw[4:8],"little")))
            first.extend((t+i,2,0) for i in (4,6,8,10,12,14))
            tail = ((g,6,3,g_out),(g,10,5,g_out),(g,0,0,g_out),(g,4,2,g_out),
                    (g,2,1,g_out),(t,6,3,t_out),(g,8,4,g_out),(t,0,0,t_out),
                    (t,2,1,t_out),(t,4,2,t_out),(t,8,4,t_out),(t,10,5,t_out),
                    (t,12,6,t_out),(t,14,7,t_out))
            assert writes==first+[(base+offset,2,values[index]) for base,offset,index,values in tail]
            total_writes += len(writes)
        digest.update(pack("<II14H",mask,returned,*g_out,*t_out))
        margin_histogram[str(sum(margin == 0 for axis in margins for margin in axis))] += 1
        cases += 1
    native_pcs = {pc for pc in pcs if ENTRY <= pc < 0x638df6b6}
    if hook and not caller:
        disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        instructions = disasm.disasm(image[ENTRY-BASE:0x638df6b6-BASE],ENTRY)
        ordinary = {i.address for i in instructions if not any(lo <= i.address < hi for lo,hi in EXCLUDED)}
        assert native_pcs == ordinary, (sorted(map(hex,ordinary-native_pcs)),sorted(map(hex,native_pcs-ordinary)))
    return dict(cases=cases, native_pcs=len(native_pcs), config_writes=2*cases if caller and hook else 0, result_sha256=digest.hexdigest(), observed_pcs=len(pcs),
                ordered_writes=total_writes, zero_margins=dict(margin_histogram))


if __name__ == "__main__":
    if not __debug__ or u.__version__ != '2.1.4':
        raise RuntimeError('Run with assertions enabled and Unicorn 2.1.4')
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    result=dict(sha256=IMAGE_SHA256, unicorn=u.__version__, index=verify_index(sys.argv[2]))
    for caller,name in ((False,"direct"),(True,"caller")):
        result[name+"_observed"]=run(image,True,caller)
        result[name+"_hook_free"]=run(image,False,caller)
        assert result[name+"_observed"]["result_sha256"]==result[name+"_hook_free"]["result_sha256"]
    print(json.dumps(result,indent=2))
```

## trim_bounds.py

```python
"""Measure four halfword containment limits in the stock panorama geometry routine."""
from hashlib import sha256
from pathlib import Path
from struct import pack_into, unpack
import json
import sys
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index
from resize_trim import BASE, CFG, COPY, ENTRY, FILL, RECORDS, REG, RET, SP, STACK

# Configuration offsets for H/V destination and H/V trim starts.
LIMITS = ((0x08, 0x638df574), (0x0a, 0x638df5ca), (0x18, 0x638df61a), (0x1a, 0x638df666))
def trial(image, raised):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for address in (ENTRY, COPY):
        page = address & ~4095
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (CFG,RECORDS,STACK):
        permissions = u.UC_PROT_READ if page==CFG else (u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(page,4096,permissions)
        vm.mem_write(page,FILL)
    c, g, t = CFG+0x100, RECORDS+0x200, RECORDS+0x300
    raw = bytearray(64)
    for offset, pair in ((0,(65535,65535)),(4,(65535,65535)),(8,(1,1)),(12,(65534,65534)),
                         (20,(65534,65534)),(24,(1,1)),(28,(65535,32768)),(32,(32768,65535))):
        pack_into('<2H',raw,offset,*pair)
    stop = RET
    if raised is not None:
        offset, stop = LIMITS[raised]
        pack_into('<H',raw,offset,2)
    vm.mem_write(c,bytes(raw))
    registers = [0x00280028,c,g,t,*range(0xa4,0xad)]
    for register,value in zip(REG,registers):
        vm.reg_write(register,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.emu_start(ENTRY|1,stop,count=300)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    result=dict(stop=hex(stop), selected_sum=65535 if raised is None else 65536)
    assert vm.mem_read(c,len(raw))==raw
    if raised is None:
        geometry=unpack('<6H',vm.mem_read(g,12))
        trim=unpack('<8H',vm.mem_read(t,16))
        assert geometry==(65535,65535,65534,65534,1,1)
        assert trim==(65534,65534,1,1,65535,32768,32768,65535)
        assert vm.reg_read(REG[0])==32768 and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(register) for register in REG[4:12])==tuple(registers[4:12])
        result.update(geometry=geometry, trim=trim)
    return result

if __name__=='__main__':
    if not __debug__ or u.__version__!='2.1.4':
        raise RuntimeError('Run with assertions and Unicorn 2.1.4')
    image = Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    print(json.dumps(dict(image=IMAGE_SHA256, index=verify_index(sys.argv[2]),
                          cases=[trial(image,i) for i in (None,0,1,2,3)]),indent=2))
```
