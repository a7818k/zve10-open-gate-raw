# E1826 — Frame containment, center distance and canvas placement

Four original methods in the packaged ILCE-6400 2.00 image use the unsigned-halfword frame class identified in [E1818](https://github.com/ivica00/bionz-x-research/pull/229). The ORIL image is 16,674,456 bytes, loaded at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Thumb entry | Native vtable offset | Explicit ABI for the tested class | Calls tested |
| --- | ---: | --- | ---: |
| `0x63cd17e4` | +0x14 | r0 frame, r1 point, returns 0 or 1 in r0 for left-half containment | 150 |
| `0x63cd1aa6` | +0x10 | r0 frame, r1 second frame, returns 0 or 1 for containment of the second center | 70 |
| `0x63cd19dc` | +0x28 | r0 and r1 frames, returns their center-to-center Manhattan distance in r0 | 70 |
| `0x63cd1c44` | +0x2c | r0 mutable frame, r1 point, r2 canvas width, r3 canvas height | 40 |

The native vtable starts at `0x644fa520` for the active class. Frame records contain its word pointer at +0 and unsigned 16-bit values x, y, width and height at +4, +6, +8 and +10. Point records supply x and y at +4 and +6. The verifier starts at each method's entry and executes every nested call on the admitted route. The first three use the native point-containment or center methods at slots +0x0c and +0x18. Direct calls in the original image also target the second method at `0x63d9c724`, the distance method at `0x63b04f3e/0x63b04f46`, and the placement method at `0x63b05100`.

## Membership and distance

Within the rectangle, comparisons include the lower and upper edges `x, x+width, y, y+height`. The left-half method additionally accepts x through `x + floor(width/2)`, including that center column. The center method computes `(x + floor(width/2), y + floor(height/2))`. The stated domain requires the centers to fit in u16 before the native halfword stores. The second routine tests the other frame's center using the first frame's bounds. The third computes `abs(cx1-cx2) + abs(cy1-cy2)`. Each of these methods preserves its two input records. The fixtures use positive in-frame extents and representable halfword centers. They cover odd and even sizes, aligned centers, edge equality, and points just outside each side.

## Placement

Use a valid writable frame with positive extents no larger than the positive canvas extents, all representable as u16. The point lies on or within the inclusive canvas limits. Define `start = point − floor(size/2)` for each axis. When start is negative the method sets the position to zero and reduces the extent by the distance beyond the near edge. Otherwise it keeps the extent. If the resulting far edge exceeds the canvas, the method moves the frame toward the origin until the far edge equals the canvas edge. For these inputs the last two optional extent stores are unnecessary. This describes the verified shape, including the asymmetry between clipping and translation.

The primary output is the receiver. The original changes its x and y halfwords and, on near clipping, the affected extents. The fixtures check the order and width of every receiver write as well as its final contents. The method leaves a private stack address in r0 on return. The replay checks its value without treating it as a returned geometry record. Other classes, oversized extents and subsequent target selection are outside this evidence.

## Reproduction

Use Unicorn 2.1.4 for the CPU replay and Capstone 5.0.7 for the membership check. The firmware is a local input. The following commands assume the two scripts below have been extracted and the shell is at the repository root.

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python verify.py "$image" > frame-receipt.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/frame-geometry-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/frame-geometry-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

Each run uses a private eight-byte-aligned stack and aligned, disjoint records. It restricts instruction execution, data reads and writes, requires a normal return within 200 instructions and verifies the restored stack pointer. Two runs of all 330 cases reproduced receipt SHA-256 `d34093098998fe4bda63b1bf84ef34466b217b5a20c54e15708b91e143e57ee8`. The index confirms four separate prologue entries with sizes 86, 66, 86 and 178 bytes in the table order above. The size is the index extent. Each replay stops at the original return.

### verify.py

```python
"""Measure four original FrameBase<unsigned short> geometry methods on normal frame records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
VTABLE = 0x644FA520
STACK, RECEIVER, ARG, RETURN = 0x10000000, 0x10002000, 0x10003000, 0x10004000
SP = STACK + 0x800
LEFT, CENTER_IN, DISTANCE, PLACE = 0x63CD17E4, 0x63CD1AA6, 0x63CD19DC, 0x63CD1C44
CONTAINS, CENTER = (0x63CD17B4, 0x63CD17E4), (0x63CD1806, 0x63CD181C)
CTOR, DTOR = (0x63763C50, 0x63763C64), (0x63763C08, 0x63763C16)
CODE = {
    LEFT: [(LEFT, 0x63CD1806), CONTAINS],
    CENTER_IN: [(CENTER_IN, 0x63CD1AD2), CTOR, CENTER, CONTAINS, DTOR],
    DISTANCE: [(DISTANCE, 0x63CD1A20), CTOR, CENTER, (0x63CD1D56, 0x63CD1D72), DTOR],
    PLACE: [(PLACE, 0x63CD1CE6), (0x63CD1B8C, 0x63CD1B98)],
}
STATIC = [(VTABLE, VTABLE+0x34), (0x63763C18,0x63763C20),
          (0x63763C64,0x63763C6C), (0x645A2AEC,0x645A2AF0)]
READ_ONLY = uc.UC_PROT_READ
EXEC = uc.UC_PROT_READ | uc.UC_PROT_EXEC
RW = uc.UC_PROT_READ | uc.UC_PROT_WRITE
CANARY = bytes.fromhex("91 42 a9 31")

def bounded(address,size,intervals):
    return any(lo <= address and address+size <= hi for lo,hi in intervals)

def frame(vals):
    return pack("<I4H", VTABLE, *vals)

def center(rect):
    x,y,w,h = rect
    return x+w//2, y+h//2

def inside(rect, point):
    x,y,w,h = rect
    return x <= point[0] <= x+w and y <= point[1] <= y+h

def execute(image, entry, receiver, argument, limit=(0,0)):
    code = CODE[entry]
    machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    pages = {}
    for spans,perm in [(code, EXEC), (STATIC, READ_ONLY)]:
        for lo,hi in spans:
            for page in range(lo & ~4095,(hi+4095) & ~4095,4096):
                if page not in pages:
                    machine.mem_map(page,4096,perm)
                    machine.mem_write(page,image[page-BASE:page-BASE+4096])
                    pages[page] = perm
    for page,perm in [(STACK,RW),(RECEIVER,RW),(ARG,READ_ONLY),(RETURN,EXEC)]:
        machine.mem_map(page,4096,perm)
    machine.mem_write(RECEIVER,receiver+CANARY)
    machine.mem_write(ARG,argument)
    for reg,v in ((arm.UC_ARM_REG_R0,RECEIVER),(arm.UC_ARM_REG_R1,ARG),
                  (arm.UC_ARM_REG_R2,limit[0]),(arm.UC_ARM_REG_R3,limit[1]),
                  (arm.UC_ARM_REG_LR,RETURN|1),(arm.UC_ARM_REG_SP,SP)):
        machine.reg_write(reg,v)
    scratch = [(SP-96,SP)]
    reads = [*STATIC, *scratch,(RECEIVER,RECEIVER+12),(ARG,ARG+len(argument))]
    observed, writes, done = [], [], []
    def step(vm,pc,size,_):
        if pc == RETURN:
            done.append(pc)
            vm.emu_stop()
        elif not bounded(pc,size,code):
            raise AssertionError(("unexpected original instruction", hex(pc)))
        elif pc in (CONTAINS[0],CENTER[0],0x63CD1D56):
            observed.append(pc)
    def access(vm,kind,addr,size,value,_):
        if kind == uc.UC_MEM_READ:
            assert bounded(addr,size,reads), (hex(addr),size)
        elif not bounded(addr,size,scratch):
            assert entry == PLACE and bounded(addr,size,[(RECEIVER+4,RECEIVER+12)])
            writes.append((addr-RECEIVER,size,value & ((1 << (8*size))-1)))
    machine.hook_add(uc.UC_HOOK_CODE,step)
    machine.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,access)
    machine.emu_start(entry|1,0,count=200)
    assert done == [RETURN] and machine.reg_read(arm.UC_ARM_REG_SP) == SP
    final = bytes(machine.mem_read(RECEIVER,16))
    assert final[-4:] == CANARY and bytes(machine.mem_read(ARG,len(argument))) == argument
    return machine.reg_read(arm.UC_ARM_REG_R0), final, observed, writes

def placement(rect, point, limit):
    # Clip the near edge first, then translate toward the origin if the far edge exceeds the frame.
    _,_,width,height = rect
    left,top = point[0]-width//2, point[1]-height//2
    w,h = width + min(left,0), height + min(top,0)
    x,y = max(left,0),max(top,0)
    stores = [(4,2,x)]
    if left<0:
        stores.append((8,2,w))
    if top<0:
        stores.append((10,2,h))
    stores.append((6,2,y))
    if x+w>limit[0]:
        x=limit[0]-w
        stores.append((4,2,x))
    if y+h>limit[1]:
        y=limit[1]-h
        stores.append((6,2,y))
    return (x,y,w,h), stores

def measure(image):
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    for slot,va in ((0x10,CENTER_IN),(0x14,LEFT),(0x28,DISTANCE),(0x2c,PLACE),
                    (0xc,CONTAINS[0]),(0x18,CENTER[0])):
        assert unpack_from('<I',image,VTABLE-BASE+slot)[0]==(va|1)
    rects=[(12,20,80,40),(101,79,61,31),(15,15,2,2),(5,10,1,1),(400,300,100,70)]
    counts={k:0 for k in ('left_half','contains_center','center_distance','placement')}
    for rect in rects:
        x,y,w,h=rect
        for px,py in product((x-1,x,x+w//2,x+w//2+1,x+w,x+w+1),(y-1,y,y+h//2,y+h,y+h+1)):
            result,final,calls,writes=execute(image,LEFT,frame(rect),pack('<I2H',0,px,py))
            expected=inside(rect,(px,py)) and px<=center(rect)[0]
            assert result==int(expected) and final==frame(rect)+CANARY and calls==[CONTAINS[0]] and not writes
            counts['left_half']+=1
        cx,cy=center(rect)
        for px,py in ((cx,cy),(x,y),(x+w,y+h),(x+w+1,y),(x,y-1),(x-1,y),(cx,y+h+1)):
            for pw,ph in ((1,1),(6,4)):
                target=(px-pw//2,py-ph//2,pw,ph)
                assert center(target)==(px,py)
                for entry in (CENTER_IN,DISTANCE):
                    result,final,calls,writes=execute(image,entry,frame(rect),frame(target))
                    if entry==CENTER_IN:
                        assert result==int(inside(rect,(px,py))) and calls==[CENTER[0],CONTAINS[0]]
                        counts['contains_center']+=1
                    else:
                        assert result==abs(px-cx)+abs(py-cy) and calls==[CENTER[0],CENTER[0],0x63CD1D56]
                        counts['center_distance']+=1
                    assert final==frame(rect)+CANARY and not writes
    limit=(640,480)
    for wh,pt in product(((1,1),(10,8),(63,35),(160,80),(640,480)),
                         ((0,0),(1,2),(11,15),(320,240),(638,477),(640,480),(3,470),(625,1))):
        rect=(min(22,limit[0]-wh[0]),min(10,limit[1]-wh[1]),*wh)
        expected, stores=placement(rect,pt,limit)
        result,final,calls,writes=execute(image,PLACE,frame(rect),pack('<I2H',0,*pt),limit)
        assert result == (SP-64 + (16 if pt[1]>=wh[1]//2 else 8))
        assert not calls and writes==stores and final==frame(expected)+CANARY
        counts['placement']+=1
    return {'image_sha256':SHA,'cases':counts}

if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Run without -O so all checks execute')
    print(json.dumps(measure(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Verify true entries, direct calls, and deterministic function shard."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
if not __debug__:
    raise RuntimeError("Run without -O so membership assertions remain enabled")
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x63CD17E4: 86, 0x63CD1AA6: 66, 0x63CD19DC: 86, 0x63CD1C44: 178}
calls = {0x63D9C724: 0x63CD1AA6, 0x63B04F3E: 0x63CD19DC,
         0x63B04F46: 0x63CD19DC, 0x63B05100: 0x63CD1C44}
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in calls.items():
    (insn,) = disasm.disasm(image[site - BASE:site - BASE + 4], site)
    assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    assert db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?",
                      (site,)).fetchone() == (target, "bl")
for va, size in entries.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
