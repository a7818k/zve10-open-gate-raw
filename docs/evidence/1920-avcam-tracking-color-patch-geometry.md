# E1920 — Color-patch geometry and feature parameters

Six of the 33 indexed CF formats identify local tracking-image fields. The pinned ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns the six formats to the CF tag. Five have an indexed reference from the 1,910-byte candidate at `0x6376c050`. The sixth, reporting the vertical coordinate and height, resolves directly from the original literal load and PC-relative addition. The verifier checks this calculation for all six.

The window begins at `0x6376c4d0` with a prepared record in r1, image width in r12 and image height in r8. The record holds signed x, y, width and height at +0x50, +0x54, +0x58 and +0x5c. Three unsigned halfwords at +0x62, +0x64 and +0x66 supply the printed lambda, clipHog and responseMaskRadius values. The following observations apply to small signed pixel coordinates and positive, representable dimensions as in the fixtures.

| First failing comparison in execution order | Format VA | Report operands |
| --- | --- | --- |
| x is negative or x + width exceeds image width | `0x63eee8dc` | x, width |
| y is negative or y + height exceeds image height | `0x63eee906` | y, height |
| Either dimension is odd or outside 4 through 60 | `0x63eee930` | width, height |
| lambda is zero | `0x63eee95a` | unsigned halfword |
| clipHog exceeds 14,999 | `0x63eee972` | unsigned halfword |
| responseMaskRadius is outside 820 through 3,275 inclusive | `0x63eee98b` | unsigned halfword |

A patch may end exactly at the image edge. Inputs satisfying all comparisons reach the next original operation at `0x6376c570` with r1 advanced by 0x84. For each reported case the replay stops before the original call at `0x6376c524` or `0x6376c56a`, recording severity 3, the resolved format and its actual register arguments. The 599 cases comprise 131 continuations and 468 report stops. Each case checks its exact record reads and absence of writes. The window begins after the image dimensions have been prepared. Subsequent tracking decisions, report emission and the other 27 CF formats remain open. The evidence supports LOCATED for the tag.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7. Save both blocks to one directory. Run the membership check from the repository root against the corrected stock index.

```sh
python path/to/verify.py "$ORIL_IMAGE" > receipt.json
PYTHONPATH=. python path/to/membership.py "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Two local extractions reproduce the receipt with SHA-256 `cb3d05b603c66427754b4a05903590977c204ccfca20d41a4cc1ba1316a5ceee`.

### verify.py

```python
"""Replay the stock color-patch geometry and three feature-parameter comparisons."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import UC_PROT_READ, UC_PROT_EXEC
from unicorn import arm_const as reg

IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
START, NEXT = 0x6376c4d0, 0x6376c570
PATCH_CALL, PARAM_CALL, REPORT = 0x6376c524, 0x6376c56a, 0x63763eb4
RECORD = 0x10100000
FORMATS = {
    "x": (0x63eee8dc, "colorPatch size : (x:%d,w:%d)"),
    "y": (0x63eee906, "colorPatch size : (y:%d,h:%d)"),
    "size": (0x63eee930, "colorPatch size : (w:%d,h:%d)"),
    "lambda": (0x63eee95a, "lambda : %d"),
    "clip": (0x63eee972, "clipHog : %d"),
    "radius": (0x63eee98b, "responseMaskRadius : %d"),
}


def outcome(x, y, width, height, weight, clip, radius, image_width, image_height):
    if x < 0 or x + width > image_width:
        return "x", (x, width)
    if y < 0 or y + height > image_height:
        return "y", (y, height)
    if not (4 <= width <= 60 and 4 <= height <= 60 and width % 2 == height % 2 == 0):
        return "size", (width, height)
    if weight == 0:
        return "lambda", (weight,)
    if clip > 14999:
        return "clip", (clip,)
    if not (820 <= radius <= 3275):
        return "radius", (radius,)
    return "continue", ()


def inputs():
    image_width, image_height = 96, 80
    nominal = (1, 14999, 820)
    fixtures = set()
    for width, height in product((2, 3, 4, 5, 8, 30, 58, 59, 60, 61, 62), repeat=2):
        for x, y in ((0,0), (1,1), (image_width-width, image_height-height)):
            fixtures.add((x,y,width,height,*nominal,image_width,image_height))
    for width, height in ((4,4), (18,22), (60,60)):
        for x, y in product((-1,0,image_width-width,image_width-width+1),
                            (-1,0,image_height-height,image_height-height+1)):
            fixtures.add((x,y,width,height,*nominal,image_width,image_height))
    for weight, clip, radius in product((0,1,2,65535),(0,1,14998,14999,15000,65535),
                                        (0,819,820,821,3274,3275,3276,65535)):
        fixtures.add((1,2,20,22,weight,clip,radius,image_width,image_height))
    return sorted(fixtures)


def verify(image):
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
    page = START & ~4095
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(page, image[page-BASE:page-BASE+4096])
    uc.mem_map(RECORD, 4096, UC_PROT_READ)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for va, suffix in FORMATS.values():
        text = ("[TRK]: [CF] " + suffix).encode() + bytes(1)
        assert image[va-BASE:va-BASE+len(text)] == text
    for address in (PATCH_CALL, PARAM_CALL):
        insn, = decoder.disasm(image[address-BASE:address-BASE+4], address)
        assert (insn.mnemonic, insn.op_str) == ("bl", f"#{REPORT:#x}")

    accesses, writes = [], []
    def memory(_machine, _kind, address, size, _value, _user):
        if RECORD <= address < RECORD+4096:
            accesses.append((address-RECORD, size))
        else:
            assert page <= address < page+4096

    uc.hook_add(UC_HOOK_MEM_READ, memory)
    uc.hook_add(UC_HOOK_MEM_WRITE, lambda _, k, a, s, v, u: writes.append((a,s,v)))
    initial = uc.context_save()
    totals = {reason:0 for reason in (*FORMATS, "continue")}
    receipts = []
    for fixture in inputs():
        x, y, w, h, weight, clip, radius, image_w, image_h = fixture
        reason, args = outcome(*fixture)
        record = bytearray(0x84)
        pack_into("<4i", record, 0x50, x, y, w, h)
        pack_into("<3H", record, 0x62, weight, clip, radius)
        uc.mem_write(RECORD, bytes(record))
        uc.context_restore(initial)
        uc.reg_write(reg.UC_ARM_REG_R1, RECORD)
        uc.reg_write(reg.UC_ARM_REG_R12, image_w)
        uc.reg_write(reg.UC_ARM_REG_R8, image_h)
        accesses.clear()
        writes.clear()
        patch = reason in ("x","y","size")
        end = PATCH_CALL if patch else (NEXT if reason=="continue" else PARAM_CALL)
        uc.emu_start(START | 1, end, count=80)
        assert uc.reg_read(reg.UC_ARM_REG_PC) == end and not writes
        expected_reads = [(0x50,4),(0x54,4),(0x58,4),(0x5c,4)]
        if not patch:
            expected_reads.append((0x62,2))
            if reason != "lambda":
                expected_reads.append((0x64,2))
                if reason != "clip":
                    expected_reads.append((0x66,2))
        assert accesses == expected_reads
        if reason == "continue":
            assert uc.reg_read(reg.UC_ARM_REG_R1) == RECORD+0x84
        else:
            assert uc.reg_read(reg.UC_ARM_REG_R0) == 3
            assert uc.reg_read(reg.UC_ARM_REG_R1) == FORMATS[reason][0]
            for register, expected in zip((reg.UC_ARM_REG_R2,reg.UC_ARM_REG_R3), args):
                assert uc.reg_read(register) == expected & 0xffffffff
        totals[reason] += 1
        receipts.append((fixture,reason,end,args))
    assert min(totals.values()) > 0
    return {"image_sha256":IMAGE_SHA, "totals":totals, "cases":receipts}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), separators=(",", ":")))
```

### membership.py

```python
"""Verify the CF format membership and each original PC-relative label calculation."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, FORMATS, IMAGE_SHA

OWNER = 0x6376c050
SITES = {
    "x": (0x6376c4e4, 0x6376c4ec),
    "y": (0x6376c4fa, 0x6376c4fe),
    "size": (0x6376c51c, 0x6376c520),
    "lambda": (0x6376c530, 0x6376c534),
    "clip": (0x6376c544, 0x6376c548),
    "radius": (0x6376c564, 0x6376c568),
}


def verify_membership(image, index):
    assert __debug__ and sha256(image).hexdigest() == IMAGE_SHA
    disassembler = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    with avcam_shards._connect(index) as db:
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (OWNER,)).fetchall() == [
            (1910, "code", "prologue")]
        signals = avcam_shards._signals(db)
        assert len(signals["functions"]) == 58144 and signals["meta"]["image_sha256"] == IMAGE_SHA
        tags = {v for v, in db.execute("SELECT DISTINCT string_va FROM string_tag WHERE tag='CF'")}
        assert len(tags) == 33
        indexed = set()
        for key, (load, add) in SITES.items():
            label = FORMATS[key][0]
            assert label in tags
            ins, = disassembler.disasm(image[load-BASE:load-BASE+2], load)
            assert ins.mnemonic == "ldr" and ins.op_str.startswith("r1, [pc, #")
            displacement = int(ins.op_str.split("#")[1].rstrip("]"), 0)
            literal = ((load+4) & ~3) + displacement
            delta, = unpack_from("<I", image, literal-BASE)
            ins, = disassembler.disasm(image[add-BASE:add-BASE+2], add)
            assert (ins.mnemonic, ins.op_str) == ("add", "r1, pc")
            assert ((add+4+delta) & 0xffffffff) == label
            if db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=? AND site_va=?",
                          (OWNER,label,add)).fetchone():
                indexed.add(key)
        assert indexed == set(SITES)-{"y"}


if __name__ == "__main__":
    verify_membership(Path(sys.argv[1]).read_bytes(), Path(sys.argv[2]))
    print("Verified six of 33 CF formats from the original label calculations.")
```
