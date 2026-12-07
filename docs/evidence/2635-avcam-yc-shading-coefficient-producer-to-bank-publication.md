# E2635 — Stock YC shading coefficient production through bank publication

The stock YC shading parent at `0x6398b5a0` produces five signed coefficients and passes that same buffer to the local rescaler. The ordinary unity path starts at `0x6398b5c6` with a prepared frame. The original instructions read the scale and shift, check subtype zero and the four unity ratio bytes, and construct the descriptor from the fixture dimensions. The stock BL at `0x6398b608` runs the shape calculation on the supplied grid or override. The BL at `0x6398b614` rescales the five words at SP+12. Execution ends at its return to `0x6398b618`.

For selector 1, scale 113 and shift 3, the override fixture produces `[50, -89, 136, -183, -53]`. With gate 5, the rescaler publishes `[6, -11, 17, -22, -6]` at `0x6435d370`. [E2630](2630-avcam-yc-shading-rescaling-and-calibration-bank-publication.md) independently records the gate and the offsets for all four destination banks. The traced profile checks the intermediate on entry to the rescaler as well as the ordered buffer and bank stores. A fresh VM without hooks checks the final pages.

Two separate windows start after their admission branches with staged live registers. They cover non-unity factors, both zero-axis bypasses and the fourth argument 3 that suppresses publication. With ratios `(3, 2, 7, 5)`, the same override produces published values `[14, -16, 33, -32, -6]`. The case matrix uses fixture dimensions 6000 × 4000, singleton grids or separate overrides, scales 0, 113 and 255, shifts 0 and 3, selectors 1, 3, 7 and 16, and gate values 0 and 5. Each extraction passed 720 cases per profile, including 288 publications. A host integer model predicts the producer and rescaler outputs separately from guest execution.

The corrected index has one 568-byte key for this parent. Across `3f861ca7`, `72a561c6` and `6f37988d` the prior bookings belong to its children. [E2301](2301-avcam-yc-shading-shape-color-lanes.md) documents the producer callers, E2566 on the parallel photographic branch credits the scale and shape children, and [E2628](2628-avcam-yc-shading-coefficient-rescaling.md) credits the rescaler. This continuous suffix supports one UNMAPPED → DECOMPILED movement for the parent. The companion at `0x6398c468` calls a different rescaler and uses a different destination layout. Earlier scale and shift production, full parent return and subsequent bank consumption remain open. The inputs measure a staged photographic configuration.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in shading_producer; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `shading_producer.py` | `13e78d922a76c06c7620650822753110bcc0762cf4f067d25a580dd41e57267a` |

## shading_producer.py

```python
"""Replay the continuous producer and rescaler suffix in two stock extractions."""
import json
from itertools import product
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm
from index_identity import verify_index
from shape import BASE, CODE, RO, SRC, GRID, MAP1, MAP2, BANK, STACK, SP, CAL
from shape import OVERRIDE, R, bank_index, stock, trunc

PARENT = 0x6398b5a0
RESCALE = 0x63983784
PUBLICATION = 0x6435cc38
GATE = 0x6433bc8f
OFFSETS = {1: 0x738, 3: 0xfb0, 7: 0xb74, 16: 0x2fc}
WINDOWS = ((0x6398b5c6, 0x6398b608, 0x6398b614, 0, (1,1,1,1)),
           (0x6398b65a, 0x6398b662, 0x6398b66e, 0, (3,2,7,5)),
           (0x6398b65a, 0x6398b662, 0x6398b66e, 0, (0,2,7,5)),
           (0x6398b65a, 0x6398b662, 0x6398b66e, 0, (3,2,0,5)),
           (0x6398b67e, 0x6398b686, 0x6398b692, 3, (3,2,7,5)))


def replay(image, trace):
    ranges = (*CODE, (PARENT, PARENT+568), (RESCALE, 0x639838fc))
    pages = {p: 5 for lo, hi in ranges for p in range(lo & -4096, hi, 4096)}
    bank_pages = {((PUBLICATION + off) & -4096) for off in OFFSETS.values()}
    pages.update({0x645a8000: 1, 0x645a6000: 1})
    for p in (*bank_pages, GATE & -4096):
        pages[p] = 3
    for p in (CAL & -4096, OVERRIDE & -4096, *(lo for lo, _ in RO)):
        pages.setdefault(p, 1)
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for p, perm in pages.items():
        vm.mem_map(p, 4096, perm)
        vm.mem_write(p, image[p-BASE:p-BASE+4096])
    for p in (SRC, GRID, MAP1, MAP2, STACK, *(BANK+4096*i for i in range(4))):
        vm.mem_map(p, 4096, 3 if p == STACK else 1)
    context = STACK + 4096
    vm.mem_map(context, 4096, 1)
    local = SP + 12
    entries = []
    writes = []

    def step(cpu, pc, width, _):
        assert any(lo <= pc < pc+width <= hi for lo, hi in ranges), hex(pc)
        if pc in (0x6398a2bc, RESCALE):
            args = tuple(cpu.reg_read(reg) for reg in R[:4])
            payload = bytes(cpu.mem_read(local,20)) if pc == RESCALE else None
            entries.append((pc, args, payload))

    def store(cpu, kind, addr, width, value, _):
        if SP-512 <= addr < SP and addr+width <= SP:
            return
        writes.append((addr,width,value))

    if trace:
        vm.hook_add(u.UC_HOOK_MEM_INVALID, lambda cpu,k,a,n,v,d: print(hex(cpu.reg_read(arm.UC_ARM_REG_PC)),hex(a), file=sys.stderr) or False)
        vm.hook_add(u.UC_HOOK_CODE, step)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, store)
    result = []
    for window, selector, scale, shift, gate, mode in product(
            WINDOWS, OFFSETS, (0,113,255), (0,3), (0,5), ('grid','override','clear')):
        start, producer, consumer, color, ratio = window
        source = bytearray(4096)
        source[8] = source[10] = 7
        pack_into('<I', source, 0, selector)
        source[0xdd:0xe1] = bytes(ratio)
        pack_into('<I', source, 0x130, GRID)
        pack_into('<2I', source, 0x1c, 6000, 4000)
        vm.mem_write(SRC, bytes(source))
        vm.mem_write(GRID, bytes((1,1,1,1))+bytes(8)+pack('<2I',MAP1,MAP2))
        pointers = bytearray(4096)
        samples = [-317, 205, 91, -129]
        for j, key in enumerate((29,28,31,30) if color == 0 else (33,32,35,34)):
            addr = BANK + 4096*j
            vm.mem_write(addr, pack('<h', samples[j]))
            pack_into('<I', pointers, 4*bank_index(key), addr)
        vm.mem_write(MAP2, bytes(pointers))
        vm.mem_write(CAL+0x1d4, bytes([mode == 'clear']))
        vm.mem_write(CAL+0x26a, b'\0')
        override = [113,-201,307,-415,-53]
        vm.mem_write(OVERRIDE+0x140, bytes([mode == 'override']))
        vm.mem_write(OVERRIDE+0x110+10*color, pack('<5h', *override))
        inputs = override if mode == 'override' else (
            [samples[0],0,samples[2],0,0] if mode == 'clear' else samples+[0])
        shaped = [trunc(x*scale,255) for x in inputs[:4]]+[inputs[4]]
        h, hd, v, vd = ratio
        resized = shaped.copy()
        local_writes = [(j,shaped[j]) for j in (3,2,1,4,0)]
        if h and v:
            for j,n,d in ((1,h,hd),(3,v,vd),(0,h*h,hd*hd),(2,v*v,vd*vd)):
                resized[j] = trunc(shaped[j]*n,d)
                local_writes.append((j,resized[j]))
        resized = [trunc(x,1<<shift) for x in resized]
        local_writes.extend((j,resized[j]) for j in (3,2,1,0,4))
        bank = {p: bytearray(b'\xa5'*4096) for p in bank_pages}
        for p,data in bank.items():
            vm.mem_write(p,bytes(data))
        vm.mem_write(GATE, bytes([gate]))
        expected_writes = [(local+4*j,4,x & 0xffffffff) for j,x in local_writes]
        publish = gate == 5 and color == 0
        if publish:
            addr = PUBLICATION + OFFSETS[selector]
            bank[addr & -4096][addr%4096:addr%4096+20] = pack('<5i',*resized)
            expected_writes.extend((addr+4*j,4,x & 0xffffffff) for j,x in enumerate(resized))
        vm.mem_write(STACK,b'\x96'*4096)
        vm.mem_write(context+0x68,pack('<BBH',shift,0,scale))
        prefix = start == 0x6398b5c6
        saved = (context, SRC, shift, scale, local, 0, 0, 0)
        initial = (context,SRC,0xcc,0xcc,0xcc,0,0xcc,0) if prefix else saved
        descriptor = pack('<3I',local,1500,4000) if prefix else b'\x96'*12
        if prefix:
            expected_writes[:0] = [(SP+0x2c,4,local),(SP+0x30,4,1500),(SP+0x34,4,4000)]
        for reg, value in zip(R[4:12],initial,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        entries.clear()
        writes.clear()
        # The color-3 setup takes the stock fall-through into the shared rescale site.
        vm.emu_start(start|1,consumer+4,count=11000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == consumer+4
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(reg) for reg in R[4:12]) == saved, (window,tuple(vm.reg_read(reg) for reg in R[4:12]),saved)
        assert vm.reg_read(R[0]) == resized[4] & 0xffffffff
        assert vm.mem_read(SP,2048) == b'\x96'*12+pack('<5i',*resized)+b'\x96'*12+descriptor+b'\x96'*1992
        assert vm.mem_read(STACK,1536) == b'\x96'*1536
        assert vm.mem_read(SRC,4096) == source
        for p,data in bank.items():
            assert vm.mem_read(p,4096) == data
        if trace:
            assert writes == expected_writes,(writes,expected_writes)
            assert entries == [
                (0x6398a2bc,(local,SRC,scale,color),None),
                (RESCALE,(local,SRC,shift,color),pack('<5i',*shaped))]
        result.append(dict(window=hex(start),selector=selector,scale=scale,shift=shift,
                           gate=gate,mode=mode,ratio=ratio,shaped=shaped,result=resized,
                           published=hex(PUBLICATION+OFFSETS[selector]) if publish else None))
    return result


if not __debug__:
    raise RuntimeError("Enable Python assertions")
image = stock(sys.argv[1])
index = Path(sys.argv[2]).resolve()
digest = verify_index(index)
with sqlite3.connect(index.as_uri()+'?mode=ro', uri=True) as db:
    for addr,size in ((PARENT,568),(0x6398c468,288)):
        assert db.execute('select size from function where va=?',(addr,)).fetchall() == [(size,)]
        assert image.count(image[addr-BASE:addr-BASE+size]) == 1
    for _,producer,consumer,_,_ in WINDOWS:
        for site,target in ((producer,0x6398a2bc),(consumer,RESCALE)):
            assert db.execute("select caller_va,callee_va from call_edge where site_va=? and kind='bl'",
                              (site,)).fetchall() == [(PARENT,target)]
traced = replay(image,True)
assert traced == replay(image,False)
print(json.dumps(dict(index=digest,cases=len(traced),records=traced),indent=2))
```

## shape.py

```python
"""Verify the stock ShapeQsrfShd calculation with original calibration interpolation."""
from hashlib import sha256
from pathlib import Path
from struct import pack

from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
HOST,MIX,CELL,DIV=0x6398a2bc,0x6398970c,0x63983914,0x635d9da0
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,GRID,MAP1,MAP2,BANK=(0x22400000+4096*i for i in range(5))
STACK,OUT,RET=(0x22500000+4096*i for i in range(3))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((HOST,0x6398a2d4),(0x6398a2d8,0x6398a324),(0x6398a32e,0x6398a35e),
      (0x6398a362,0x6398a3ba),(0x6398a3d0,0x6398a404),
      (MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),
      (DIV,0x635da022))
RO=((0x645a9000,0x645aa000),(0x645ac000,0x645ad000))


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16_674_456 and sha256(raw).hexdigest()==SHA
    assert raw[0x6398a2d4-BASE:0x6398a2d8-BASE]==bytes((2,45,45,20))
    assert raw[0x6398a35e-BASE:0x6398a362-BASE]==bytes((2,13,24,35))
    for slot,pointer in ((0x645a99a8,CAL),(0x645acd50,OVERRIDE)):
        assert raw[slot-BASE:slot-BASE+4]==pack("<I",pointer)
    return raw


def trunc(n,d):
    return n//d if n>=0 else -((-n)//d)


def bank_index(selector):
    return selector-27 if selector<32 else selector-16
```
