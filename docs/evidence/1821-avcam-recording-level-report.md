# E1821 — Recording-level channel and level operands

The packaged ILCE-6400 2.00 `av-cam.bin` is 16,674,456 bytes at
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
This path uses recording-level fields distinct from the GleeOutput
playback-volume setter in [E1793](1793-avcam-glee-volume-level.md).

| Original Thumb entry | Size | Fixed shard | Proposed state |
| --- | ---: | --- | --- |
| `0x635e66ec` | 192 | 9R | LOCATED |

The original BLs at `0x635e68f0` and `0x635e6b64` both reach
the entry. The original prefix saves the word 1 to `[r0+0x6c]`.
The call at `0x635e6700` to reporter `0x63c154f4` passes
`[ADF]RecLevel ExecAvio ch=%d, vol=%d` in `r0` (original
format at `0x63e840b5`) and loads `r1/r2` as separate
zero-extended bytes from incoming record offsets `+4/+5`.
The report names these bytes channel and level. Their physical
routing and units remain open.

An independently replayed first caller window starts at
`0x635e6880` with the preceding operation's zero result. A
zero object word at `+0x70` permits construction of a local
record at `sp+0x18`. It copies a word from the source record
base, then bytes from source offsets `+0x10/+0x11` to local
offsets `+4/+5`. On the tested object values 0 and 2 at
`+0x6c`, the original BL forwards this staged record and object.
The second caller window starts at `0x635e6b60` with a
completed local record at `sp+0x18` and reaches the same prefix.
It establishes the second argument route without executing that
record's producer.

The 90 cases vary source word, channel and level for three entries
into the report path. Every run checks original branch or call PCs,
read addresses, exact stack/object writes, and reporter arguments.
No reporter or subsequent interaction executes. The first caller's
producer, its other branches and the rest of the recording-level
application remain open. Both enclosing caller functions are indexed
in 1B and receive no credit. The 9R function remains LOCATED
because only its original prefix was reproduced. No command or
tag transitions are proposed.

A prospective lower-case `volume` link was rejected after the original PC-relative load resolved to a different format.

## Reproduction

Use Python 3.15.2 with Unicorn 2.1.4.

```sh
python verify.py /path/to/av-cam.bin > receipt.json
python verify.py /path/to/av-cam.bin > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

The two receipts match SHA-256
`d20724690529cf5391f23974a54d4446191d5c2b32a29292006cd0505d9010b8`.

### verify.py

```python
"""Verify original ADF recording-level arguments up to their reporter."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
from sys import argv

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, OBJECT, SETTINGS = 0x10000000, 0x10001000, 0x10002000
SP = STACK+0x800
REPORT = 0x63c154f4
ADF_FORMAT = 0x63e840b5
ADF_ENTRY, ADF_CALL = 0x635e66ec, 0x635e6700
STARTS = (ADF_ENTRY, 0x635e6880, 0x635e6b60)
R = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def replay(image, stage, channel, level, marker, route):
    entry = STARTS[stage]
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {entry & ~4095, ADF_ENTRY & ~4095, REPORT & ~4095}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096)
    vm.mem_map(OBJECT, 4096, u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(SETTINGS, 4096, u.UC_PROT_READ)
    vm.mem_write(OBJECT+0x6c, pack("<2I",route,0))
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    seen, reads, writes = [], [], []
    settings = SETTINGS if stage == 0 else SP+0x18
    report_reads = [(0x635e6790,4),(settings+4,1),(settings+5,1)]
    saved = []
    if stage == 0:
        vm.mem_write(SETTINGS+4,bytes((channel,level)))
        vm.reg_write(R[0],OBJECT)
        vm.reg_write(R[1],SETTINGS)
        span = ()
        expected_reads = report_reads
    elif stage == 1:
        vm.mem_write(SETTINGS,pack("<I",marker))
        vm.mem_write(SETTINGS+0x10,bytes((channel,level)))
        vm.reg_write(R[4],OBJECT)
        vm.reg_write(R[6],SETTINGS)
        # Earlier original routine returned zero before this window.
        vm.reg_write(R[0],0)
        span = ((0x635e6880,0x635e68a2),(0x635e68ec,0x635e68f4))
        expected_reads = [(OBJECT+0x70,4),(SETTINGS,4),(SETTINGS+0x10,1),
                          (SETTINGS+0x11,1),(OBJECT+0x6c,4)] + report_reads
        saved = [(SP+0x18,4,marker),(SP+0x1c,1,channel),(SP+0x1d,1,level)]
    else:
        vm.mem_write(SP+0x18,pack("<IBB",marker,channel,level))
        vm.reg_write(R[5],OBJECT)
        span = ((0x635e6b60,0x635e6b68),)
        expected_reads = report_reads

    def code(cpu, pc, size, _):
        seen.append(pc)
        if pc == REPORT:
            cpu.emu_stop()
        else:
            assert any(lo <= pc and pc+size <= hi for lo,hi in (*span,(ADF_ENTRY,ADF_CALL+4))),hex(pc)

    def load(cpu, kind, addr, size, value, _):
        assert (addr,size) in expected_reads
        reads.append((addr,size))

    def store(cpu, kind, addr, size, value, _):
        writes.append((addr,size,value))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ,load)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    vm.emu_start(entry|1,0,count=40)
    edge = (None,0x635e68f0,0x635e6b64)[stage]
    if edge is not None:
        assert seen[seen.index(ADF_ENTRY)-1] == edge
    assert seen[-2:] == [ADF_CALL,REPORT]
    assert vm.reg_read(a.UC_ARM_REG_LR) == (ADF_CALL+4)|1
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP-88
    assert reads == expected_reads
    assert writes[:len(saved)] == saved
    assert [(addr,size) for addr,size,_ in writes[len(saved):-1]] == [(SP-16+i,4) for i in range(0,16,4)]
    assert writes[-1:] == [(OBJECT+0x6c,4,1)]
    args = [vm.reg_read(reg) for reg in R[:3]]
    assert args == [ADF_FORMAT,channel,level]
    return dict(entry=entry,caller=edge,call=ADF_CALL,stop=REPORT,reads=reads,writes=writes,args=args)


def main():
    image = Path(argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    text = b"[ADF]RecLevel ExecAvio ch=%d, vol=%d"
    assert image[ADF_FORMAT-BASE:ADF_FORMAT-BASE+len(text)+1] == text+b"\0"
    cases = []
    for stage,channel,level,marker in product(range(3),(0,1,2),(0,1,7,15,31),(0xa52b6817,0x75cb2a25)):
        route = 0 if marker == 0xa52b6817 else 2
        case = replay(image,stage,channel,level,marker,route)
        cases.append(dict(channel=channel,level=level,marker=marker,route=route,**case))
    print(json.dumps(dict(image_sha256=SHA,cases=cases),separators=(",",":")))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    main()
```
