# E1797 — Movie frame-rate, slow-record quality and frame-lock comparisons

This offline replay uses packaged ILCE-6400 v2.00 `av-cam.bin`,
16,674,456 bytes, at `0x635C6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected E0759-style index has exactly one format address for
each tag below. All three rows are UNMAPPED in S9R before this packet.
The raw setting table links each named checker to an ordinary command.

| Tag | Command and checker name | Original comparison | Logger edge and format |
| --- | --- | --- | --- |
| `image_frame_rate` | `0x40CC`, `CheckSetCrankControlMode` at Thumb `0x63BD9750` | `0x63BD9770` compares saved u32 `0x64407D5C` with request u8 `+0x08` | BL `0x63BD977C`, format `0x63F8140A` |
| `slow_rec_quality` | `0x40CC`, same checker | `0x63BD978A` compares saved u32 `0x64407D68` with request u8 `+0x0B` | BL `0x63BD9796`, format `0x63F81447` |
| `uc_frame_lock_on` | `0x40C2`, `CheckSetFrameLockOnSteadyShot` at Thumb `0x63BD9300` | `0x63BD9314` compares saved u8 `0x644083A5` with request u8 `+0x08` | Tail branch `0x63BD9324`, format `0x63F80CB9` |

All three comparisons require the marker to equal 1. The movie
checker additionally reads the byte at `0x645A21E0` and skips both
comparisons if it is zero. Frame-lock on SteadyShot does not read
that byte. Both checkers use the same original settings-base getter
at `0x63BE0C7C`. All sites pass format, checker name, saved value and
request value in `r0–r3` to `0x6393FF0C`. The replay isolates
the second movie comparison by setting both operands of the earlier rate comparison to zero.

[E1777](1777-avcam-compound-imaging-and-lens-correction.md) leaves the whole `0x40CC` command outside its qualified
direct-dispatch set. This replay starts at the original checker,
follows the named diagnostic path, and stops before the first
logger or at caller return. It does not change command maturity.
The post-log path at `0x638E8BD4` and the following tail call,
setter behavior, physical capture rate and stabilization effects
remain open. The three single-format tags qualify as DECOMPILED
for their local diagnostic comparisons. The separate
`TIMING120p`, `TIMING240p` and `fps` families have multiple
formats outside this setting cohort and receive no credit.

## Reproduction

Run `python verify.py path/to/av-cam.bin` with Unicorn 2.1.4.
The standalone replay checks the image hash, exact raw rows at
`0x64577EC8` and `0x64577E48`, instruction bounds, compare
operand loads, and original logger arguments and strings. Only
guest stack writes are accepted. Twenty-three cases cover nonzero
equality, both mismatch directions, exact-one marker behavior and
the extra movie gate. The additional fixtures exercise enable bytes 128 and 255 and distinguish a saved movie word of 257 from a requested byte of 1. The raw 32-bit table field at offset 8 is zero in both rows. The marker and enable values in this replay are fixture inputs. Two runs produce the same receipt SHA-256
`f3977622ca169947518b0f0dc172199a66214c14b2e2d2c9c2772ef6165edf7f`.

### verify.py

```python
"""Replay three original photo/movie setting diagnostic comparisons."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP

IMAGE_BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER, GETTER = 0x6393FF0C, 0x63BE0C7C
SAVED, ENABLE = 0x64407C40, 0x645A21E0
REQ, STACK, STOP = 0x10000000, 0x10001000, 0x10002000
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
MOVIE = (0x63BD9750, 0x63BD97B0, 0x64577EC8, 0x40CC, 0x63BE0075, 0x63F865E7)
FRAME = (0x63BD9300, 0x63BD932A, 0x64577E48, 0x40C2, 0x63BDF5C5, 0x63F857F1)
FIELDS = (
    ("image_frame_rate", MOVIE, 0x63BD976A, 0x63BD976E, 0x63BD977C, 0x63F8140A, 0x11C, 4, 8),
    ("slow_rec_quality", MOVIE, 0x63BD9784, 0x63BD9788, 0x63BD9796, 0x63F81447, 0x128, 4, 11),
    ("uc_frame_lock_on", FRAME, 0x63BD930E, 0x63BD9312, 0x63BD9324, 0x63F80CB9, 0x765, 1, 8),
)


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual, expected))


def replay(image, field, old, new, marker, enabled):
    tag, method, read_saved, read_req, call, fmt, offset, width, req_offset = field
    entry, end, row, command, handler, name = method
    expect(unpack_from("<4I", image, row-IMAGE_BASE), (command, handler, 0, entry | 1))
    engine = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    spans = [(entry, end), (GETTER, GETTER+6)]
    for page in {a & ~0xFFF for a, _ in spans}:
        engine.mem_map(page, 0x1000)
        engine.mem_write(page, image[page-IMAGE_BASE:page-IMAGE_BASE+0x1000])
    for page in ((SAVED+offset) & ~0xFFF, ENABLE & ~0xFFF, REQ, STACK, STOP, LOGGER & ~0xFFF):
        engine.mem_map(page, 0x1000)
    engine.mem_write(SAVED+offset, old.to_bytes(width, "little"))
    engine.mem_write(REQ+req_offset, bytes([new]))
    engine.mem_write(ENABLE, bytes([enabled]))
    seen, reads = [], []
    def execute(machine, pc, size, _):
        seen.append(pc)
        if pc in (STOP, LOGGER):
            machine.emu_stop()
        elif not any(a <= pc < pc+size <= b for a,b in spans):
            raise AssertionError(f"Unexpected execution at {pc:#x}")
    def load(machine, kind, address, size, value, _):
        if SAVED <= address < SAVED+0x800 or REQ <= address < REQ+0x1000 or address == ENABLE:
            reads.append((machine.reg_read(UC_ARM_REG_PC),address,size))
    def write(machine, kind, address, size, value, _):
        if not STACK <= address < address+size <= STACK+0x1000:
            raise AssertionError(f"Unexpected write at {address:#x}")
    engine.hook_add(UC_HOOK_CODE, execute)
    engine.hook_add(UC_HOOK_MEM_READ, load)
    engine.hook_add(UC_HOOK_MEM_WRITE, write)
    for reg, value in ((ARGS[0], REQ), (ARGS[1], marker), (UC_ARM_REG_LR, STOP|1),
                       (UC_ARM_REG_SP, STACK+0x800)):
        engine.reg_write(reg, value)
    engine.emu_start(entry|1, 0, count=96)
    compared = marker == 1 and (method == FRAME or enabled != 0)
    mismatch = compared and old != new
    expect([item for item in reads if item[1] == ENABLE],
           [(0x63BD9764,ENABLE,1)] if method == MOVIE and marker == 1 else [])
    expect(seen[-1], LOGGER if mismatch else STOP)
    expect([item for item in reads if item[0] in (read_saved, read_req)],
           [(read_saved,SAVED+offset,width), (read_req,REQ+req_offset,1)] if compared else [])
    if mismatch:
        expect(seen[-2], call)
        expect(tuple(engine.reg_read(r) for r in ARGS), (fmt, name, old, new))
        expect(image[fmt-IMAGE_BASE:].split(b"\0",1)[0],
               f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode())
        expect(image[name-IMAGE_BASE:].split(b"\0",1)[0],
               b"CheckSetFrameLockOnSteadyShot" if method == FRAME else b"CheckSetCrankControlMode")
    return {"tag":tag, "command":hex(command), "checker":hex(entry), "old":old, "new":new,
            "marker":marker, "enable":enabled, "compared":compared, "stop":hex(seen[-1]),
            "format":hex(fmt) if mismatch else None, "name":hex(name) if mismatch else None}


if __name__ == "__main__":
    image = Path(sys.argv[1]).read_bytes()
    expect(sha256(image).hexdigest(), DIGEST)
    ordinary_cases = ((1,1,1,1),(1,2,1,1),(2,1,1,1),(1,2,0,1),
                      (1,2,2,1),(1,2,1,0),(2,1,1,128))
    cases = []
    for field in FIELDS:
        for values in ordinary_cases:
            cases.append(replay(image, field, *values))
        if field[1] == MOVIE:
            cases.append(replay(image, field, 0x101, 1, 1, 255))
    print(json.dumps({"image_sha256":DIGEST, "cases":cases}, indent=2))
```
