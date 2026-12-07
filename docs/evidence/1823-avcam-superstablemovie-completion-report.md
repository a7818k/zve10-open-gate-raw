# E1823 — SuperStableMovie completion report

The packaged ILCE-6400 v2.00 ORIL image at `0x635C6000` is
16,674,456 bytes, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
This verifies one of 25 indexed S2C `CMP` formats, distinct
from the fill and CMR packet. `CMP` is UNMAPPED in the
[integration shard](https://github.com/ivica00/bionz-x-research/pull/225) at `e405d054ccd8`.

The original reporting slice at `0x63A8AE62` lies in the
code region indexed from prologue `0x63A8A88E`.
At `0x63A8AE64`, a byte load from the supplied object
`[r4+0x68]` places the zero-extended value in r1. Original
`LDR` and `ADD pc` at `0x63A8AE62/0x63A8AE68` resolve
the first argument to `0x63F63A91`.

```text
[SFRS][CMP] ***SET_PATH_SUPERSTABLEMOVIE_Initialize_COMP SaAcquiredId:%02d
```

The original BL at `0x63A8AE6A` reaches `0x63C154F4`
with the exact format and byte. The replay stops there.
The field name comes from the format. Producer and allocation
semantics remain outside the slice. The other 24 CMP formats,
setup and movie rendering remain open. This supports LOCATED.

Run `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4.
Three cases of the same original slice with distinct object bytes and
neighbor canaries verify the precise literal and byte loads,
logger branch and outgoing operands. They perform no guest
writes. Two runs produce SHA-256
`d6245af90b8f2e6814df91c0b701cf71a87f3438bbc9971837d9793de988fb2f`.

CCNR's sole format at `0x63ECA1F4` describes a timeout and
whole-module retry, so it stays uncredited here. The separate
uppercase STAPLE leads were also left outside this nominal
reporting slice. FACE and mixed-case Staple already have credit
in the preflight shard.

### verify.py

```python
"""Replay original local SuperStableMovie completion report preparation."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4, UC_ARM_REG_LR, UC_ARM_REG_SP

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OBJ, STACK = 0x10000000, 0x10001000
START, CALL, LOGGER = 0x63A8AE62, 0x63A8AE6A, 0x63C154F4
LOAD, POOL, FORMAT = 0x63A8AE64, 0x63A8AEE4, 0x63F63A91


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual, expected))


def main(image):
    expect(sha256(image).hexdigest(), DIGEST)
    expect(image[FORMAT-BASE:].split(b"\0",1)[0],
           b"[SFRS][CMP] ***SET_PATH_SUPERSTABLEMOVIE_Initialize_COMP SaAcquiredId:%02d")
    rows = []
    for value in (0,1,4):
        vm = Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        for page in {START & ~4095,LOGGER & ~4095}:
            vm.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(OBJ,4096,UC_PROT_READ)
        vm.mem_map(STACK,4096,UC_PROT_READ|UC_PROT_WRITE)
        vm.mem_write(OBJ+0x68,bytes([value,0x5A,0xA5,0x42]))
        vm.reg_write(UC_ARM_REG_R4,OBJ)
        vm.reg_write(UC_ARM_REG_SP,STACK+0x800)
        seen, reads = [], []
        def step(cpu,pc,n,_):
            seen.append(pc)
            if pc == LOGGER:
                cpu.emu_stop()
            elif not START <= pc < pc+n <= CALL+4:
                raise AssertionError(f"Unexpected original instruction at {pc:#x}")
        def read(cpu,kind,a,n,val,_):
            reads.append((a,n))
        def write(cpu,kind,a,n,val,_):
            raise AssertionError(f"Unexpected write at {a:#x}")
        vm.hook_add(UC_HOOK_CODE,step)
        vm.hook_add(UC_HOOK_MEM_READ,read)
        vm.hook_add(UC_HOOK_MEM_WRITE,write)
        vm.emu_start(START|1,0,count=10)
        expect(seen,[START,LOAD,0x63A8AE68,CALL,LOGGER])
        expect(reads,[(POOL,4),(OBJ+0x68,1)])
        expect(vm.reg_read(UC_ARM_REG_LR),(CALL+4)|1)
        expect((vm.reg_read(UC_ARM_REG_R0),vm.reg_read(UC_ARM_REG_R1)),(FORMAT,value))
        rows.append([value,hex(FORMAT),hex(CALL)])
    return {"image_sha256":DIGEST,"CMP":rows}


if __name__ == "__main__":
    print(json.dumps(main(Path(sys.argv[1]).read_bytes()),indent=2))
```
