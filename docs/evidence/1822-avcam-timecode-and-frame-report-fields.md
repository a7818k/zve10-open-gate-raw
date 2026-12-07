# E1822 — Timecode and frame report fields

The replay uses packaged ILCE-6400 2.00 `av-cam.bin`, 16,674,456 bytes
at `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
All three labels are UNMAPPED in S9R in the [integration candidate](https://github.com/ivica00/bionz-x-research/pull/225)
at `e405d054ccd8`. Each has exactly one original bracketed format
in the raw image and the corrected Phase 0 index. The new tests
cover the report operands through their respective logger boundaries.

| Tag | Original format | Call PC |
| --- | --- | --- |
| `is_mode` | `0x63f7d734`, `FW: LiroSeq ParamCheckErr@%s[is_mode] cur:%d req:%d` | Tail branch `0x63bd6b9a` |
| `twin_seq` | `0x63f1d8be`, `TC: [twin_seq] %d %d / %d %d %d / %d %d %d / %d` | BL `0x6393adee` |
| `judge_start` | `0x63eb20e5`, `[INPUT V   ][judge_start] main = 0x%x, sub = 0x%x` | BL `0x6367af74` |

## CheckSetTcMode read-only comparison

[E0769](0769-avcam-local-setting-dispatch.md) establishes the two distinct fields in the original checker.
The bounded replay enters only the original checker at `0x63bd6b70`,
linked by settings row `0x645774b8` to `0x4013`. The helper at
`0x63be0c7c` supplies the settings base. When the marker is exactly
1, the checker compares the full word at `0x64408380` to the unsigned
request byte at `+8`. On mismatch the separate word at
`0x6440837c` supplies the printed current value. The reporter at
`0x6393ff0c` receives the format, `CheckSetTcMode` name pointer
`0x63f865bb`, current and requested in `r0–r3`. Other markers
and equality return to the caller. Fourteen of 72 cases reach the
reporter. A current comparison word `0x00010002` and request byte
2 distinguish a full-word comparison from a byte comparison.
No command dispatcher or setter executes.

## Twin sequence report

The original window starts at `0x6393ada4`. The report requires
bit `0x10` of the byte at the incoming `[r3+5]` and a nonzero
byte at `0x64493910`. Otherwise it stops at `0x6393adf2`.
When enabled, its nine numeric values in displayed order are:

| Outgoing location | Original source |
| --- | --- |
| r1, r2 | Unsigned bytes at `0x64493910`, `0x64493911` |
| r3, SP+0, SP+4 | Unsigned bytes at offsets `0x74c/0x74d/0x74e` of the object addressed by incoming `[r4]` |
| SP+8, SP+0xc, SP+0x10 | Unsigned bytes at incoming `r5+0x74/+0x76/+0x78` |
| SP+0x14 | Sign-extended byte at `0x64493912` |

Twenty-four of 72 cases reach the reporter at `0x6393ff0c`.
The independently varied fixture fields and high-bit final byte
distinguish order and sign. The format groups the nine fields
but supplies no meaning for the individual positions.

## Frame-start report

The original `enc/sfmc_enc_input_yc.cpp` reporter slice begins
at `0x6367af4e`. It passes saved `r5/r6` as the full-width
`main/sub` words in stack slots `+0x14/+0x18` at reporter
entry `0x63d5ad58`. Original instructions earlier at
`0x6367aef0/0x6367aef4` load those registers from the two
stack words at `+0x540/+0x544`. That upstream producer
and the preceding judgement branch are outside the fixture.
All 27 report cases verify both words independently, including
high-bit values, and check the source-file format metadata and
signed logging metadata byte.

## Scope and reproduction

The three single-format tags support DECOMPILED for their local
report contracts. This does not establish a recording operation,
timecode source or frame timestamp meaning. Neither reporter
body nor any recording, storage or transport action executes.

With Python 3.15.2 and Unicorn 2.1.4:

```sh
python verify.py /path/to/av-cam.bin > receipt.json
python verify.py /path/to/av-cam.bin > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

The replay checks widths and order of original reads and stack
writes, exact control-flow stops and raw arguments in all 171
cases. The two receipts are byte-identical, SHA-256
`158b7a97efad8c3d9e7bfe5ba5656399c966dea373da1fc4f748d2d5a40f6fa9`.

### verify.py

```python
"""Replay original frame and timecode report operand paths."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack, unpack_from
from sys import argv

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, A, B, C, D, RET = (0x10000000+i*4096 for i in range(6))
SP = STACK + 0x800
LOGGER, FRAME_LOG = 0x6393ff0c, 0x63d5ad58
R = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]
SETTINGS = 0x64407c40


def run(image, spans, stop, prior, seeds, fields, reads, writes):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {lo & ~4095 for lo, _ in spans} | {stop & ~4095} | {
            addr & ~4095 for addr, _ in reads if BASE <= addr < 0x64300000
    }:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        if page != RET:
            vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    for page in {addr & ~4095 for addr, _ in fields}:
        vm.mem_map(page, 4096, u.UC_PROT_READ)
    for addr, data in fields:
        vm.mem_write(addr, data)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, RET|1)
    for register, value in seeds.items():
        vm.reg_write(R[register], value)
    trace, actual_reads, actual_writes = [], [], []

    def code(cpu, pc, size, _):
        trace.append(pc)
        if pc == stop:
            cpu.emu_stop()
        else:
            assert any(lo <= pc and pc+size <= hi for lo,hi in spans), hex(pc)

    def read(cpu, kind, addr, size, value, _):
        assert (addr, size) in reads, (hex(addr), size)
        actual_reads.append((addr, size))

    def write(cpu, kind, addr, size, value, _):
        assert (addr, size) in writes, (hex(addr), size)
        actual_writes.append((addr, size))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(spans[0][0]|1, 0, count=60)
    assert trace[-2:] == [prior,stop]
    assert actual_reads == reads and actual_writes == writes
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    return dict(stop=stop, edge=prior, regs=[vm.reg_read(reg) for reg in R[:4]],
                reads=actual_reads, writes=actual_writes,
                stack=list(unpack("<7I",vm.mem_read(SP,28))))


def mode_cases(image):
    cases = []
    assert unpack_from("<4I", image, 0x645774b8-BASE)[::3] == (0x4013,0x63bd6b71)
    save_reads = [(SP-16+i,4) for i in range(0,16,4)]
    for old, requested, logged_current, marker in product(
            (0,2,0x10002), (0,2,255), (0x45,0xcafebabe), (0,1,2,255)):
        fields = [(A+8,bytes([requested])), (SETTINGS+0x740,pack("<I",old)),
                  (SETTINGS+0x73c,pack("<I",logged_current))]
        reads = [(0x63be0c84,4)]
        report = marker == 1 and old != requested
        if marker == 1:
            reads += [(A+8,1),(SETTINGS+0x740,4)]
        if report:
            reads += [(0x63bd6ba0,4),(0x63bd6ba4,4),(SETTINGS+0x73c,4)]
        obs = run(image, ((0x63bd6b70,0x63bd6ba0),(0x63be0c7c,0x63be0c82)),
                  LOGGER if report else RET, 0x63bd6b9a if report else 0x63bd6b9e,
                  {0:A,1:marker}, fields, reads+save_reads, save_reads)
        if report:
            assert obs["regs"] == [0x63f7d734,0x63f865bb,logged_current,requested]
        cases.append(dict(old=old,requested=requested,logged_current=logged_current,marker=marker,**obs))
    return cases


def twin_cases(image):
    cases = []
    for flag,gate,seed,last in product((0,8,16,31),(0,1,255),(1,97),(7,128,255)):
        controller = 0x64493910
        secondary = (seed+2,seed+7,seed+13)
        status = (seed+3,seed+11,seed+21)
        fields = [(D+5,bytes([flag])), (controller,bytes([gate,seed,last])), (A,pack("<I",B)),
                  (B+0x74c,bytes(status))]
        fields += [(C+offset,bytes([value])) for offset,value in zip((0x74,0x76,0x78),secondary)]
        reads = [(D+5,1)]
        if flag&16:
            reads += [(0x6393ae20,4),(controller,1)]
        report = bool(flag&16 and gate)
        writes = [(SP+4*i,4) for i in range(6)] if report else []
        if report:
            reads += [(A,4),(0x6393ae24,4),(B+0x74d,1),(controller+1,1),
                      (B+0x74c,1),(B+0x74e,1),(C+0x74,1),(C+0x76,1),(C+0x78,1),
                      (0x6393ae28,4),(controller+2,1),(0x6393ae2c,4)]
        prior = 0x6393adee if report else 0x6393adb4 if flag&16 else 0x6393adac
        obs = run(image, ((0x6393ada4,0x6393adf2),), LOGGER if report else 0x6393adf2, prior,
                  {3:D,4:A,5:C}, fields, reads, writes)
        if report:
            signed = last if last < 128 else (0xffffff00 | last)
            assert obs["regs"] == [0x63f1d8be,gate,seed,status[0]]
            assert obs["stack"][:6] == [status[1],status[2],*secondary,signed]
        cases.append(dict(flag=flag,gate=gate,seed=seed,last=last,**obs))
    return cases


def judge_cases(image):
    cases = []
    for main,sub,level in product((0,1,0x91cda503),(0,2,0x6208c0fa),(2,0x80,0xff)):
        writes = [(SP+4*i,4) for i in (0,5,2,3,6,4,1)]
        obs = run(image, ((0x6367af4e,0x6367af78),), FRAME_LOG, 0x6367af74,
                  {0:level,5:main,6:sub,7:0x1042}, [],
                  [(0x6367b260,4),(0x6367b264,4)],writes)
        assert obs["regs"] == [0x1042,0x57,4,0]
        signed = level if level < 128 else (0xffffff00 | level)
        assert obs["stack"] == [1,signed,0x63eb1ec0,0x195,0x63eb20e5,main,sub]
        cases.append(dict(main=main,sub=sub,level=level,**obs))
    return cases


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image = Path(argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    for tag,address,text in (
        (b"is_mode",0x63f7d734,b"FW: LiroSeq ParamCheckErr@%s[is_mode] cur:%d req:%d"),
        (b"twin_seq",0x63f1d8be,b"TC: [twin_seq] %d %d / %d %d %d / %d %d %d / %d"),
        (b"judge_start",0x63eb20e5,b"[INPUT V   ][judge_start] main = 0x%x, sub = 0x%x"),
    ):
        assert image[address-BASE:address-BASE+len(text)+1] == text+b"\0"
        assert image.count(b"["+tag+b"]") == 1
    for address,text in ((0x63f865bb,b"CheckSetTcMode"),(0x63eb1ec0,b"enc/sfmc_enc_input_yc.cpp")):
        assert image[address-BASE:address-BASE+len(text)+1] == text+b"\0"
    print(json.dumps(dict(image_sha256=SHA,is_mode=mode_cases(image),twin_seq=twin_cases(image),
                          judge_start=judge_cases(image)),separators=(",",":")))
```
