# E1827 — Display field snapshots and nine-byte mode record

The source is the packaged ILCE-6400 v2.00 ORIL,
16,674,456 bytes at `0x635C6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The three exact Thumb entries occur once in the 58,144-function
index and attribute to S9R. Each proposal is LOCATED for the
named partial contract.

| Entry and indexed size | Original incoming BL | Evidence boundary |
| --- | --- | --- |
| `0x63A474AC`, 94 bytes | `0x63A2980C` | two display-record copies followed by tail call to `0x63A470C0` |
| `0x63A478F8`, 92 bytes | `0x63A29C62` | separate display-record copies followed by tail call to `0x63A47508` |
| `0x63A51454`, 350 bytes | `0x63A35548`, `0x63A35668`, `0x63A3574C` | nine-byte local mode record at the call to `0x63D795B8` |

## Two display snapshots

The first entry reads a pointer in r0 and copies its eight bytes
at `+0x10` to original RAM `0x644386FA` using native ARM copy.
It copies the next two u32 words at `+0x18/+0x1C` to
`0x64559374/0x64559378`, then stores the word 1 at
`0x6439D10C`. The second uses input offsets `+0/+8/+0xC`,
RAM targets `0x6443870A/0x64559394/0x64559398`, and the word
at `0x6439D110`. Both restore SP before their distinct tail
calls. Three fixtures per entry check exact bytes, neighbor
canaries and permitted write ranges. The tail-called consumers
and physical meaning of the record fields remain open.

## Nine-byte mode record

The third routine reads the original display-mode word at
`0x6439CFFC` and three consecutive state words at `0x6439EEF0`.
For the tested modes other than 16, the first three output bytes
are these predicates, in order:

- First state equals 1 and the mode is outside 13, 14, 15, 20 and 21.
- Third state equals 1.
- Second state equals 1.

The six remaining bytes are selected as follows:

| Tested case | Six bytes in order |
| --- | --- |
| Mode 4 or 5, first state zero, second state 1, third state at most 1 | `1,0,2,1,0,2` |
| Other combinations for tested modes 4 and 5 | `0,2,2,1,1,0` |
| Other tested modes | `2,2,1,1,0,0` |

The original call at `0x63A51522` passes the local record address
in r0. The record occupies current SP+4 through SP+12. The replay
runs from the prologue and stops before the consumer. It crosses
nine modes with each triple of 0, 1 and 2 for the state words.
Mode 16 uses a separate helper and stays outside the fixture.
The subsequent setup, follow-on size selection and device output
remain open. Numeric state names describe fixture inputs.

These rows are distinct from [E1787 stride](1787-avcam-display-stride-fields.md), [E1807 packed tables](https://github.com/ivica00/bionz-x-research/pull/219),
and the extent and rectangle preparation in [E1815](https://github.com/ivica00/bionz-x-research/pull/226). The exact entry addresses were checked against
`upstream/pr-225-preflight` at `746f095528e8`, PR #229, #230,
#232, and peer E1825 in #231. No page or tag credit is assigned.

## Reproduction

Run `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4.
The script checks the image hash and original code windows.
All 249 CPU fixtures reach their specified original stop.
Two runs match receipt SHA-256
`011228145f3877fd1f6dac27546c80bb3891bf61c1204c076cc665f2ef542257`.

### verify.py

```python
"""Replay original presentation-record and display-mode preparation."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, OBJ = 0x10000000, 0x10001000
SP = STACK + 0x800
MODE = 0x6439CFFC
STATE = 0x6439EEF0
CONSUMER = 0x63D795B8
CASES = (
    (0x63A474AC,0x63A474DC,0x63A470C0,0x10,0x644386FA,0x64559374,0x6439D10C),
    (0x63A478F8,0x63A47926,0x63A47508,0,0x6443870A,0x64559394,0x6439D110),
)


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual,expected))


def replay(image, spans, stop, private, arg):
    vm = Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    pages = {p for a,b in spans for p in range(a & ~4095,(b+4095) & ~4095,4096)}
    for page in pages | {stop & ~4095}:
        vm.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in {a & ~4095 for a,_ in private} | {STACK}:
        vm.mem_map(page,4096,UC_PROT_READ|UC_PROT_WRITE)
    for address,data in private:
        vm.mem_write(address,data)
    vm.reg_write(UC_ARM_REG_SP,SP)
    vm.reg_write(UC_ARM_REG_R0,arg)
    reached, writes = [], []
    def step(cpu, pc, width, _):
        if pc == stop:
            reached.append(pc)
            cpu.emu_stop()
        elif not any(a <= pc < pc+width <= b for a,b in spans):
            raise AssertionError(f"Unexpected original instruction at {pc:#x}")
    def store(cpu, kind, addr, width, value, _):
        writes.append((addr,width,value & ((1 << (8*width))-1)))
    vm.hook_add(UC_HOOK_CODE,step)
    vm.hook_add(UC_HOOK_MEM_WRITE,store)
    vm.emu_start(spans[0][0]|1,0,count=140)
    expect(reached,[stop])
    return vm,writes


def snapshot(image, spec):
    entry, end, stop, offset, first, second, flag = spec
    for seed in (1,37,111):
        source = bytes((seed+3*i)%256 for i in range(32))
        vm,writes = replay(image,[(entry,end),(0x63AB8098,0x63AB829C)],stop,
                           [(OBJ,source),(first-1,b"\xa5"*10),(second-1,b"\x5a"*10),(flag,bytes(4))],OBJ)
        expect(bytes(vm.mem_read(first-1,10)),b"\xa5"+source[offset:offset+8]+b"\xa5")
        expect(bytes(vm.mem_read(second-1,10)),b"\x5a"+source[offset+8:offset+16]+b"\x5a")
        expect(bytes(vm.mem_read(flag,4)),pack("<I",1))
        expect(vm.reg_read(UC_ARM_REG_SP),SP)
        for address,width,_ in writes:
            expect(any(lo<=address<address+width<=hi for lo,hi in
                       ((first,first+8),(second,second+8),(flag,flag+4),(SP-32,SP))),True)
    return 3


def display_mode(image):
    checked=0
    for mode, (one,two,three) in product((4,5,6,12,13,14,15,20,21),
                                          product((0,1,2),repeat=3)):
        leader = int(one == 1 and mode not in (13,14,15,20,21))
        if mode in (4,5):
            tail = (1,0,2,1,0,2) if one==0 and two==1 and three<=1 else (0,2,2,1,1,0)
        else:
            tail = (2,2,1,1,0,0)
        expected = bytes((leader,int(three==1),int(two==1),*tail))
        vm,writes = replay(image,[(0x63A51454,0x63A51526),(0x63A34DC0,0x63A34DC8)],
                           CONSUMER,[(MODE,pack("<I",mode)),(STATE,pack("<3I",one,two,three)),
                                     (SP-40+3,b"\xa5"*11)],0)
        out = SP-40+4
        expect(vm.reg_read(UC_ARM_REG_R0),out)
        expect(vm.reg_read(UC_ARM_REG_SP),SP-40)
        expect(bytes(vm.mem_read(out-1,11)),b"\xa5"+expected+b"\xa5")
        for address,width,_ in writes:
            expect((SP-12 <= address < address+width <= SP or out <= address < address+width <= out+9),True)
        checked+=1
    return checked


if __name__ == "__main__":
    data=Path(sys.argv[1]).read_bytes()
    expect(sha256(data).hexdigest(),DIGEST)
    print(json.dumps({"image_sha256":DIGEST,"snapshot_cases":[snapshot(data,row) for row in CASES],
                      "mode_record_cases":display_mode(data)},indent=2))
```
