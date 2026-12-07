# E1784 — Image rectangle and fill diagnostics

The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin` at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. [E0782](0782-avcam-panorama-and-image-fill-diagnostics.md) identified the JPG and Rcrt diagnostic sites with a supplied post-call value. The present runs execute the original rectangle predicate and result converter. The logged geometry status is always 1 on the observed rejection path.

## Rectangle layout and outcomes

The three original calls at `0x638bbcfe`, `0x638bbdca`, and `0x638bc6fe` all reach `0x63d2aeec`. With the halfwords interpreted as geometry, `+0x14/+0x16` give the outer width and height, `+0x18/+0x1a` a first origin, `+0x1c/+0x1e` the middle extent, `+0x20/+0x22` a second origin and `+0x24/+0x26` the inner extent. The caller's name and image-fill record support this interpretation. The instruction-level relation is exact for all unsigned halfword inputs. Both axes must satisfy `first_origin + middle_extent <= outer_extent` and `second_origin + inner_extent <= middle_extent`. The additions preserve 32-bit sums. Equality is accepted. The helper returns 0 on acceptance and 1 on rejection.

| Caller tag | Accepted continuation | Rejection logger call | Rejection format |
| --- | --- | --- | --- |
| `dda_jpg_fill` | `0x638bbd16` | `0x638bbd98` | `0x63f08f3a` |
| `dda_rc_fill` | `0x638bbde0` | `0x638bbe58` | `0x63f09093` |
| `seq_brcEncode` | `0x638bc714` | `0x638bc732` | `0x63f0911c` |

The BRC sequence supplies its enclosing record plus `0x58` to the predicate. Its quality estimation, retry logic and other formats are open. Only this original diagnostic is credited for that tag, at `LOCATED`.

## Fill return convention

After the respective fill operations, both callers execute `0x63d2b05e`. The original conditional tree translates the supplied 32-bit return code. Raw zero reaches the no-log continuation. For nonzero raw codes the JPG and Rcrt logs receive the **translated** value. The raw results below are tested post-operation fixtures. No rendering operation or logger implementation runs.

| Raw return | Local result |
| --- | --- |
| 0 | 0 |
| 1 | 0x23 |
| 4 or 0x80 | 0x21 |
| 0x10 or 0x20 | 1 |
| 0x100 | 2 |
| 0x400 | 3 |
| 0x4000 | 0x33 |
| 0x80000 | 0x22 |
| 0x200000 | 9 |
| Remaining values | 0x20 |

For each fill tag these paths cover both formats in the pinned Phase 0 string index. The result formats are `0x63f08f76` and `0x63f090ce`. The two fill tags receive `DECOMPILED` at their local diagnostic boundaries. The rectangle entry precedes an interior Phase 0 indexed prologue at `0x63d2aef6`. Neither address earns function credit in this change.

## Reproduce

Save the block as `check_geometry.py` and run `python check_geometry.py /path/to/av-cam.bin` with Unicorn 2.1.4. The verifier uses private read-only records, a scratch stack and bounded original Thumb windows. It executes 721 distinct rectangles for each of the three callers and 271 raw return values for each of the two fill callers, totaling 2,705 runs. It checks the selected continuation, the exact format and all four outgoing logger registers.

```python
"""Replay the ILCE-6400 image-area predicate and two fill result conversions."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RECORD, STACK = 0x10000000, 0x10002000
REGS = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)
AREA = (0x63d2aeec, 0x63d2af28)
CONVERT = (0x63d2b05e, 0x63d2b0cc)
# name, area-call prefix, record register, accepted PC, logger BL, area format, source, line
CASES = (
    ("dda_jpg_fill", 0x638bbcfc, a.UC_ARM_REG_R4, 0x638bbd16, 0x638bbd98, 0x63f08f3a, 0x63f08e70, 0x30b),
    ("dda_rc_fill", 0x638bbdc8, a.UC_ARM_REG_R5, 0x638bbde0, 0x638bbe58, 0x63f09093, 0x63f08fe4, 0xb7),
    ("seq_brcEncode", 0x638bc6e8, a.UC_ARM_REG_R0, 0x638bc714, 0x638bc732, 0x63f0911c, 0x63f0915b, 0x71),
)
RESULTS = {0: 0, 1: 0x23, 4: 0x21, 0x10: 1, 0x20: 1, 0x80: 0x21,
           0x100: 2, 0x400: 3, 0x4000: 0x33, 0x80000: 0x22, 0x200000: 9}


def run(image, windows, stops, start, regs, fields):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {pc & ~4095 for low, high in windows for pc in range(low, high)}
    for page in pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(RECORD, 4096, u.UC_PROT_READ)
    vm.mem_write(RECORD+0x14, pack("<10H", *fields))
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.reg_write(a.UC_ARM_REG_SP, STACK+0x800)
    for reg, value in regs.items():
        vm.reg_write(reg, value)
    path = []

    def observe(machine, pc, size, _):
        path.append(pc)
        if pc in stops:
            machine.emu_stop()
        elif not any(low <= pc < pc+size <= high for low, high in windows):
            raise ValueError(f"Unexpected instruction at {pc:#x}")

    vm.hook_add(u.UC_HOOK_CODE, observe)
    vm.emu_start(start|1, 0, count=96)
    assert path[-1] in stops, path
    return path, tuple(vm.reg_read(r) for r in REGS)


def cstring(image, va):
    i = va-BASE
    assert 0 <= i < len(image)
    return image[i:image.index(b"\0", i)].decode('ascii')


def main():
    if not __debug__:
        raise RuntimeError("This verifier requires assertions.")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    # Outer plane, first origin, middle extent, second origin and inner extent.
    specimens = {(640,480,8,8,320,240,16,16,256,192), (65535,)*10, (0,)*10}
    for x,y,w,h in product((0,1,15,16,17), repeat=4):
        specimens.add((32,32,x,y,16,16,w,h,8,8))
    random = Random(640)
    for _ in range(80):
        specimens.add(tuple(random.randrange(65536) for _ in range(10)))
    # Include exact equality and one-unit misses for each separate axis.
    edge = [640,480,320,240,320,240,160,120,160,120]
    specimens.add(tuple(edge))
    for i in (0,1,4,5,8,9):
        for delta in (-1,1):
            case = edge.copy()
            case[i] += delta
            specimens.add(tuple(case))
    for name,start,reg,accepted,logger,fmt,src,line in CASES:
        for fields in sorted(specimens):
            width,height,x,y,w,h,ix,iy,iw,ih = fields
            valid = x+w<=width and y+h<=height and ix+iw<=w and iy+ih<=h
            record = RECORD-0x58 if name=="seq_brcEncode" else RECORD
            path, args = run(image, ((start,accepted),(start,logger+4),AREA),
                             (accepted,logger), start, {reg:record}, fields)
            assert AREA[0] in path
            assert path[-1] == (accepted if valid else logger)
            if not valid:
                assert args==(fmt,1,src,line), (name, [hex(v) for v in args])
                assert f"[{name}]" in cstring(image,fmt)
                assert "checkImageObjectArea" in cstring(image,fmt)
    statuses = set(range(257)) | set(RESULTS) | {0xffffffff}
    for value in RESULTS:
        statuses.update(x for x in (value-1,value+1) if x>=0)
    for name, start, accepted, logger, fmt, src, line in (
        ("dda_jpg_fill",0x638bbd82,0x638bbd9c,0x638bbd98,0x63f08f76,CASES[0][6],0x319),
        ("dda_rc_fill",0x638bbe44,0x638bbe5c,0x638bbe58,0x63f090ce,CASES[1][6],0xc5),
    ):
        for raw in sorted(statuses):
            path,args = run(image, ((start,accepted+2),CONVERT), (accepted,logger),
                            start,{a.UC_ARM_REG_R0:raw},(0,)*10)
            value=RESULTS.get(raw,0x20)
            assert CONVERT[0] in path and path[-1]==(logger if value else accepted)
            if value:
                assert args==(fmt,value,src,line), (name, [hex(v) for v in args])
                assert f"[{name}]" in cstring(image,fmt)
    print(f"{len(specimens)} rectangles x 3 callers; {len(statuses)} raw results x 2 fill paths")


if __name__ == "__main__":
    main()
```
