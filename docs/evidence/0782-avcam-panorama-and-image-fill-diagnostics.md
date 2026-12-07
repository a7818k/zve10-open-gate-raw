# E0782 — Panorama sweep, stitch and image-fill diagnostics

2026-11-28. The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at `0x635c6000`. All addresses below are guest virtual addresses. All input messages, initial settings and stacks used for execution are constructed fixtures.

Two bounded CPU passes produced byte-identical receipts for 28 diagnostic cases and six call-operand cases. Every diagnostic route stops on the original branch boundary or immediately before a logger call. Independently supplied post-call words separate zero and nonzero branches. No logger or called image operation runs. All seven tags are LOCATED.

## Selected original edges

| Tag | Original decision and caller | Original diagnostic edge |
| --- | --- | --- |
| PanoramaSweepStart | BL 0x635CD65A enters 0x638BABC0. In the selected path, record word +0x08 and byte +0x0C are both 2 or 3. The +0x0C fixture value 1 takes a different continuation. | BL 0x638BAC6A with format 0x63F088DA, status 1 and line 0x84. |
| PanoramaSweepEnd | BL 0x63D34678 enters 0x638BAE10. Its signed compare of record word +0x20 with 4 distinguishes fixture values 4 and 5. | Value 5 reaches BL 0x638BAEFC with format 0x63F0899E, status 1 and line 0x2F0. Value 4 bypasses this edge. |
| PanoramaStitch | Inside 0x638BA69C, BL 0x638BA988 calls 0x638BD9D0 with four register arguments and eight stack words. Its returned word controls the following CBZ. | Nonzero reaches BL 0x638BA9A2 with format 0x63F08702 and the original word in r1. Zero reaches the following operation directly. |
| seq_panoramaParallelStitch | BL 0x638BDA7C calls 0x638BCB38. The following CBZ distinguishes a zero result from two independent nonzero specimens. | BL 0x638BDA96 with the exact setStitchImageObjectInfo format 0x63F096EC, returned word and line 0x14C. |
| StitchInterrupt | BL 0x638BE14C calls 0x63D2A9CE. The nonzero branch supplies category 0x4D0000 and the returned word to BL 0x638BE176. | An independent continuation forwards the explicitly supplied conversion output to BL 0x638BE1FC, format 0x63F09A50, source line 0x67D. |
| dda_jpg_fill | BLs 0x638BBCFE and 0x638BBD82 precede independent result tests in 0x638BBCE4. | BL 0x638BBD98 uses exact area/result formats 0x63F08F3A and 0x63F08F76 with the corresponding word. |
| dda_rc_fill | BLs 0x638BBDCA and 0x638BBE44 precede independent result tests in 0x638BBDB4. | BL 0x638BBE58 uses exact area/result formats 0x63F09093 and 0x63F090CE with the corresponding word. |

All nine format addresses resolve to exact original NUL-terminated
strings. The checker validates all four register arguments at each
logger edge, including the embedded source filename address and line
number. All logger call instructions target 0x638BB910.

## Image composition boundary

The JPG caller prepares a stack record before BL 0x638BBD7E to
0x63D2C100. The Rcrt caller independently builds its record before
BL 0x638BBE40 to 0x638BE93C. Two fixtures per format verify copying
one word, ten halfwords, and three byte inputs into each output layout.
The original calls receive the record in r0 at SP+4 for JPG and SP
for Rcrt. These tests use composition records and remain outside
encoded input and parsing paths.

[E0602](0602-av-cam-stage-encode-jpeg-main-yc.md) uses the same firmware identity for the separate main-YCbCr
JPEG encoder path. Its entry and format addresses differ from the
present fill wrappers. Scope and ownership are recorded in
the shard notes. All seven rows were UNMAPPED in the checked shards,
with one tag in S2A and six in S9R.

## Reproduce representative branches

This standalone check uses Unicorn 2.1.4. Save the block as `check_e0782.py` and run `python check_e0782.py /path/to/av-cam.bin`. It checks 19 named boundaries, the full outgoing register arguments at every logger edge, and the original Thumb BL targets. It prints the strings read from the pinned image. The full receipt also covers the composition operand observations above.

```python
from hashlib import sha256
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3

BASE, RECORD, LOGGER = 0x635c6000, 0x10000000, 0x638bb910
image = Path(sys.argv[1]).read_bytes()
assert sha256(image).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
status = 0x81234567

# Each tuple binds an original instruction window, alternate or logger stop,
# the supplied r0, optional synthetic record fields, and original r0-r3.
tests = (
    ("SweepStart", 0x638babc0, 0x638bac6a, RECORD, {8: 2, 12: 3},
     (0x63f088da, 1, 0x63f08903, 0x84)),
    ("SweepStart bypass", 0x638babc0, 0x638bac42, RECORD, {8: 2, 12: 1}, ()),
    ("SweepEnd", 0x638bae10, 0x638baefc, RECORD, {0x20: 5},
     (0x63f0899e, 1, 0x63f08903, 0x2f0)),
    ("SweepEnd bypass", 0x638bae10, 0x638bae36, RECORD, {0x20: 4}, ()),
    ("Stitch", 0x638ba98c, 0x638ba9a2, status, {},
     (0x63f08702, status, 0x63f08687, 0x16d)),
    ("Stitch bypass", 0x638ba98c, 0x638ba9a6, 0, {}, ()),
    ("ParallelStitch", 0x638bda80, 0x638bda96, status, {},
     (0x63f096ec, status, 0x63f0962d, 0x14c)),
    ("ParallelStitch bypass", 0x638bda80, 0x638bdaa4, 0, {}, ()),
    ("Stop stitch conversion", 0x638be150, 0x638be176, 0x81, {}, (0x4d0000, 0x81)),
    ("Stop stitch bypass", 0x638be150, 0x638be18c, 0, {}, ()),
    ("Stop stitch report", 0x638be17a, 0x638be1fc, 0x4d0081, {},
     (0x63f09a50, 0x4d0081, 0x63f0962d, 0x67d)),
    ("JPG area", 0x638bbd02, 0x638bbd98, status, {},
     (0x63f08f3a, status, 0x63f08e70, 0x30b)),
    ("JPG area bypass", 0x638bbd02, 0x638bbd16, 0, {}, ()),
    ("JPG result", 0x638bbd86, 0x638bbd98, status, {},
     (0x63f08f76, status, 0x63f08e70, 0x319)),
    ("JPG result bypass", 0x638bbd86, 0x638bbd9c, 0, {}, ()),
    ("Rcrt area", 0x638bbdce, 0x638bbe58, status, {},
     (0x63f09093, status, 0x63f08fe4, 0xb7)),
    ("Rcrt area bypass", 0x638bbdce, 0x638bbde0, 0, {}, ()),
    ("Rcrt result", 0x638bbe48, 0x638bbe58, status, {},
     (0x63f090ce, status, 0x63f08fe4, 0xc5)),
    ("Rcrt result bypass", 0x638bbe48, 0x638bbe5c, 0, {}, ()),
)
safe_registers = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def run(case):
    name, start, stop, value, fields, expected = case
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    u.mem_map(0x638ba000, 0x5000, 5)
    u.mem_write(0x638ba000, image[0x638ba000 - BASE:0x638bf000 - BASE])
    u.mem_map(RECORD, 0x1000, 3)
    for address, word in fields.items():
        u.mem_write(RECORD + address, struct.pack("<I", word))
    u.reg_write(UC_ARM_REG_SP, RECORD + 0x800)
    u.reg_write(UC_ARM_REG_R0, value)
    reached = []

    def bound(engine, pc, size, _):
        if pc == stop:
            reached.append(pc)
            engine.emu_stop()
        elif not start <= pc < pc + size <= stop:
            raise ValueError(f"{name}: left selected original code window at {pc:#x}")

    u.hook_add(UC_HOOK_CODE, bound)
    u.emu_start(start | 1, 0, count=96)
    assert reached == [stop], name
    assert tuple(u.reg_read(r) for r in safe_registers[:len(expected)]) == expected, name
    if len(expected) == 4:
        h1, h2 = struct.unpack_from("<HH", image, stop - BASE)
        assert h1 >> 11 == 0b11110 and h2 & 0xd000 == 0xd000
        s, j1, j2 = (h1 >> 10) & 1, (h2 >> 13) & 1, (h2 >> 11) & 1
        signed = (s << 24) | ((1 ^ j1 ^ s) << 23) | ((1 ^ j2 ^ s) << 22)
        signed |= (h1 & 0x3ff) << 12 | (h2 & 0x7ff) << 1
        assert stop + 4 + signed - (s << 25) == LOGGER
        print(name, image[expected[0] - BASE:].split(b"\0", 1)[0].decode("ascii"))


for case in tests:
    run(case)
print(f"PASS: {len(tests)} original panorama/image-fill boundary checks")
```
