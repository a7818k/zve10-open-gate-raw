# E1829 — Image parameter and preview-preparation reports

This packet uses packaged ILCE-6400 v2.00 `av-cam.bin`,
16,674,456 bytes, at `0x635c6000` with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
All three tags are UNMAPPED in S9R in [the integration candidate](https://github.com/ivica00/bionz-x-research/pull/225) at `746f095528e8`.
The experiments enter normal report preparation windows and stop
before the original logger or continuation. Original field getter
instructions execute without substituted calls.

| Tag | Window start | Original BL to `0x6393ff0c` | Original format |
| --- | --- | --- | --- |
| `SetParam` | `0x6377e634` | `0x6377e65c` | `0x63ef2730`, `IMG:[SetParam]id%d, mode%d repType%d` |
| `SetParam` | `0x6377e68a` | `0x6377e6c6` | `0x63ef2755`, `IMG:[SetParam]id%d, mode%d->%d repType%d` |
| `StartZpdPre` | `0x6377e94c` | `0x6377e96a` | `0x63ef27d9`, `IMG:[StartZpdPre]id%d mode%d` |
| `StartZpdPre` | `0x6377e998` | `0x6377e9c0` | `0x63ef27f6`, `IMG:[StartZpdPre]id%d, mode%d` |
| `SetZpdPreOutParams` | `0x6377eae8` | `0x6377eb00` | `0x63ef2849`, `IMG:[SetZpdPreOutParams]id%d,ptn%d,axiAddr%x` |

The image record's ID, current mode, previous mode and repType
are full-width words at offsets `+0,+8,+0xc,+0x2c`.
The format pointer is in `r0`. The first SetParam format
passes ID, current mode and repType in `r1–r3`, gated by
bit 0 of the byte at `[r4+5]`. The mode-change path first
executes original comparator `0x63cd6820`, which tests the two
full words for inequality. On inequality and bit 0 of `[r4+4]`,
it passes ID, previous mode and current mode in `r1–r3` and
repType at incoming reporter `sp+0`. The compare uses the words
at `+8/+0xc`, so a high-halfword-only difference reports.

Both StartZpdPre reports pass ID and current mode in `r1/r2`.
The initial report tests bit 4 of `[r4+7]`. The other runs
the same mode comparator first, then tests bit 4 of `[r4+6]`
only on inequality. The tested paths use original getters for
both reported settings.

The first SetZpdPreOutParams format tests bit 0 of `[r7+0xb]`.
It uses the same ID getter and passes two original live words
from `sb/r8` as its `ptn/axiAddr` operands. The replay uses an
opaque fixture word for the address-labelled operand. The word is
passed only as a numeric argument. It is never dereferenced. The
other format, at `0x63ef2876` (last frame misfire), remains
unqualified and outside the normal-report slice.

Each site has 128 fixtures independently varying the relevant gates
and record fields, with full-width equality and inequality included.
Across 640 cases the logger boundary is reached 256 times. The replay
checks ordered reads, stack writes, exact format and operand order,
and stops at the original logger or the appropriate skip PC. The
registers preceding a window are explicit private fixtures. The
report snippets do not execute adjacent parameter application,
preview actions, report formatting or camera I/O. Parameter labels
do not establish product modes or an image output result.

The two complete-format tags `SetParam` and `StartZpdPre`
support DECOMPILED for the local reports. `SetZpdPreOutParams`
supports LOCATED based on one of its two indexed formats.
The two covered tags and the partially covered tag retain their
original S9R attribution. No command or function credit is proposed.

## Reproduction

Use Python 3.15.2 and Unicorn 2.1.4 with assertions enabled.

```sh
python verify.py /path/to/av-cam.bin > receipt.json
python verify.py /path/to/av-cam.bin > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

The two receipts are byte-identical with SHA-256
`a0fad08c91d73bd4e5439f265a389d238dae447a40a63bf425ab2c8b39f47911`.

### verify.py

```python
"""Verify five original IMG report paths with read-only record fixtures."""
from dataclasses import dataclass
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
from sys import argv

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, RECORD, FLAGS = 0x10000000, 0x10001000, 0x10002000
SP = STACK + 0x800
LOGGER = 0x6393ff0c
R = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


@dataclass(frozen=True)
class Site:
    start: int
    call: int
    skip: int
    equal_skip: int | None
    literal: int
    fmt: int
    flags_offset: int
    bit: int
    fields: tuple[int, ...]


SITES = (
    Site(0x6377e634,0x6377e65c,0x6377e660,None,0x6377e738,0x63ef2730,5,1,(0,8,0x2c)),
    Site(0x6377e68a,0x6377e6c6,0x6377e6ca,0x6377e702,0x6377e73c,0x63ef2755,4,1,(0,12,8,0x2c)),
    Site(0x6377e94c,0x6377e96a,0x6377e96e,None,0x6377ea00,0x63ef27d9,7,16,(0,8)),
    Site(0x6377e998,0x6377e9c0,0x6377e9c4,0x6377e9f2,0x6377ea04,0x63ef27f6,6,16,(0,8)),
    Site(0x6377eae8,0x6377eb00,0x6377eb04,None,0x6377eb58,0x63ef2849,11,1,(0,)),
)


def replay(image, site, flag, values, pattern, opaque):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {site.start & ~4095,LOGGER & ~4095,0x63cd6000}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,perm in ((STACK,u.UC_PROT_READ|u.UC_PROT_WRITE),(RECORD,u.UC_PROT_READ),(FLAGS,u.UC_PROT_READ)):
        vm.mem_map(page,4096,perm)
    for offset,value in values.items():
        vm.mem_write(RECORD+offset,pack("<I",value))
    vm.mem_write(FLAGS+site.flags_offset,bytes([flag]))
    vm.mem_write(SP,b"\xa5"*8)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    for reg,value in ((1,RECORD),(4,FLAGS),(5,RECORD),(6,RECORD),(7,FLAGS),(8,opaque),(9,pattern)):
        vm.reg_write(R[reg],value)
    reads = []
    stack_ops = [(SP-16+i,4) for i in range(0,16,4)]
    if site.equal_skip is not None:
        reads.extend([(RECORD+8,4),(RECORD+12,4),*stack_ops])
    equal = site.equal_skip is not None and values[8] == values[12]
    report = not equal and flag & site.bit != 0
    stop = site.equal_skip if equal else LOGGER if report else site.skip
    if not equal:
        reads.append((FLAGS+site.flags_offset,1))
    if report:
        reads.extend((RECORD+offset,4) for offset in site.fields)
        reads.append((site.literal,4))
    writes = stack_ops if site.equal_skip is not None else []
    if report and len(site.fields) == 4:
        writes += [(SP,4)]
    trace, actual_reads, actual_writes = [], [], []

    def code(cpu,pc,width,_):
        trace.append(pc)
        if pc == stop:
            cpu.emu_stop()
        else:
            assert any(lo <= pc and pc+width <= hi for lo,hi in (
                (site.start,site.call+4),(0x63cd6814,0x63cd6820),
                (0x63cd6820,0x63cd6838),(0x63cd6460,0x63cd6464),
            )), hex(pc)

    def load(cpu,kind,addr,size,value,_):
        assert (addr,size) in reads,(hex(addr),size)
        actual_reads.append((addr,size))

    def store(cpu,kind,addr,size,value,_):
        assert (addr,size) in writes,(hex(addr),size)
        actual_writes.append((addr,size))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ,load)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    vm.emu_start(site.start|1,0,count=84)
    assert trace[-1] == stop and actual_reads == reads and actual_writes == writes
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    args = None
    if report:
        assert trace[-2] == site.call
        assert vm.reg_read(a.UC_ARM_REG_LR) == (site.call+4)|1
        expected = [site.fmt, *(values[offset] for offset in site.fields)]
        if site.fmt == 0x63ef2849:
            expected += [pattern,opaque]
        args = [vm.reg_read(reg) for reg in R[:min(4,len(expected))]]
        if len(expected) > 4:
            args += list(unpack("<I",vm.mem_read(SP,4)))
        assert args == expected
    assert bytes(vm.mem_read(SP+4,4)) == b"\xa5"*4
    return dict(start=site.start,call=site.call,flag=flag,fields=values,pattern=pattern,
                opaque=opaque,stop=stop,reads=actual_reads,writes=actual_writes,args=args)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image = Path(argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    for address,text in zip((s.fmt for s in SITES),(
        b"IMG:[SetParam]id%d, mode%d repType%d",
        b"IMG:[SetParam]id%d, mode%d->%d repType%d",
        b"IMG:[StartZpdPre]id%d mode%d",
        b"IMG:[StartZpdPre]id%d, mode%d",
        b"IMG:[SetZpdPreOutParams]id%d,ptn%d,axiAddr%x",
    ),strict=True):
        assert image[address-BASE:address-BASE+len(text)+1] == text+b"\0"
    for tag in (b"SetParam",b"StartZpdPre",b"SetZpdPreOutParams"):
        assert image.count(b"["+tag+b"]") == 2
    cases = []
    for site in SITES:
        for flag,ident,mode,prior,rep_type,pattern in product(
                (0,site.bit,0x40,0x40|site.bit),(0,0xa130),(3,0x10003),(3,0x10003),(1,7),(0,3)):
            cases.append(replay(image,site,flag,{0:ident,8:mode,12:prior,0x2c:rep_type},
                                pattern,0x10204000+(ident<<4)))
    print(json.dumps(dict(image_sha256=SHA,cases=cases),separators=(",",":")))
```
