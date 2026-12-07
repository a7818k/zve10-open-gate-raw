# E1812 — High-frame-rate labels and report fields

The source is packaged ILCE-6400 v2.00 ORIL
`av-cam.bin`, 16,674,456 bytes at `0x635C6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Each S9R tag has four indexed strings. This replay qualifies
only its nominal label. Both proposals are LOCATED.

| Tag and original label VA | Label epilogue | Tail branch forwarding label |
| --- | --- | --- |
| `[TIMING120p]` at `0x63EB859D` | `0x6369B886` | `0x6369B894` |
| `[TIMING240p]` at `0x63EB872A` | `0x6369BD34` | `0x6369BD42` |

Each epilogue restores its saved registers after moving its context,
label and frame-record pointer into r0, r1 and r2. Both tail-branch
to original report helper `0x6369DFE8`, which saves those arguments
in r4, r5 and r6 before reaching two context calls. The report
slice at `0x6369E000` starts after those calls. It passes the label
and the six u32 words at frame-record offsets `+0x24,+0x28,+0x08,
+0x0C,+0x00,+0x04` to the original logger at `0x63D5AD58`.
The call is at `0x6369E03C`. The source string at `0x63EB9223`
is `enc/sfmc_enc_timing_i.cpp`. The format at `0x63EB92B3` is the
shared `%s[STOP]pic main:0x%X,sub:%d,tc main:0x%X,sub:%d, num_of_frames:%d`.
The replay verifies the outgoing stack record and the exact source,
format and label. The sixth raw word follows the five words named
by the format.

The local branch at `0x6369B856` or `0x6369BD04` checks the first
byte of the input timing object in r4. With zero, both reach
`0x6369DF5C` with stack words `1,2,initial_result,frame_record`
for 120p and `1,4,initial_result,frame_record` for 240p. With
a fixture byte of 1, both reach `0x63C577F2` with the u32
from input object `+0x20` as the first stack argument. These
are caller-side operand selection results. The temporal units
and producers, the earlier result computation and subsequent
interpolation are outside this fixture.

Run `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4.
Ten bounded original slices verify the zero and nonzero dispatch
operands, both epilogues and two distinct frame records per label.
The verifier starts at each declared slice and stops before the
called helper or logger. No logger, external service or device
runs. The other three formats per tag and resulting media output
remain outside the claim. The repeated receipt SHA-256 is
`9c0e96f0b7b24ee97d1c52dcc5ea1fdc4c3f48cc795e162e35d8e84b3e835c34`.

### verify.py

```python
"""Replay nominal high-frame-rate dispatch and reporting slices."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_SB,
    UC_ARM_REG_FP, UC_ARM_REG_SP,
)

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, CONTEXT, RECORD = 0x10000000, 0x10001000, 0x10002000
LOG, READER = 0x63D5AD58, 0x6369DFE8
COMPUTE, ALT = 0x6369DF5C, 0x63C577F2
FIELDS = (0x24, 0x28, 8, 12, 0, 4)
RATES = (
    ("TIMING120p",0x6369B856,0x6369B886,0x4C,0x63EB859D,2),
    ("TIMING240p",0x6369BD04,0x6369BD34,0x44,0x63EB872A,4),
)


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual,expected))


def regs(vm, *which):
    return tuple(vm.reg_read(r) for r in which)


def run(image, start, limit, stop, parameters, private):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in {start & ~4095, stop & ~4095, (limit-1) & ~4095}:
        vm.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,UC_PROT_READ|UC_PROT_WRITE)
    for page in {a & ~4095 for a,_ in private} - {STACK}:
        vm.mem_map(page,4096,UC_PROT_READ)
    for a,data in private:
        vm.mem_write(a,data)
    for register,value in ((UC_ARM_REG_SP,STACK+0x800),*parameters):
        vm.reg_write(register,value)
    seen = []

    def execution(cpu,pc,width,_):
        seen.append(pc)
        if pc == stop:
            cpu.emu_stop()
        elif not start <= pc < pc+width <= limit:
            raise AssertionError(f"Unexpected original instruction at {pc:#x}")

    def store(cpu,kind,addr,width,value,_):
        if not STACK <= addr < addr+width <= STACK+4096:
            raise AssertionError(f"Unexpected write at {addr:#x}")

    vm.hook_add(UC_HOOK_CODE,execution)
    vm.hook_add(UC_HOOK_MEM_WRITE,store)
    vm.emu_start(start|1,0,count=64)
    expect(seen[-1],stop)
    return vm


def verify(image):
    expect(sha256(image).hexdigest(),DIGEST)
    results = []
    for tag,branch,epilogue,frame,label,factor in RATES:
        expect(image[label-BASE:].split(b"\0",1)[0],f"[{tag}]".encode())
        modes, reports = [], []
        for flag in (0,1):
            contents = bytes([flag]) + bytes(31) + pack("<I",17)
            stop = ALT if flag else COMPUTE
            vm = run(image,branch,epilogue,stop,
                     ((UC_ARM_REG_R0,8),(UC_ARM_REG_R4,CONTEXT),(UC_ARM_REG_R5,CONTEXT+0x100),
                      (UC_ARM_REG_R8,16),(UC_ARM_REG_SB,1),(UC_ARM_REG_FP,RECORD)),
                     [(CONTEXT,contents)])
            expect(regs(vm,UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3),
                   (CONTEXT+0x100,CONTEXT,16,1))
            sp, = regs(vm,UC_ARM_REG_SP)
            values = (17,) if flag else (1,factor,8,RECORD)
            expect(unpack(f"<{len(values)}I",vm.mem_read(sp,len(values)*4)),values)
            modes.append([flag,hex(stop),list(values)])

        vm = run(image,epilogue,epilogue+0x12,READER,
                 ((UC_ARM_REG_R5,CONTEXT),(UC_ARM_REG_FP,RECORD)),
                 [(STACK+0x800+frame,bytes(36))])
        expect(regs(vm,UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2),(CONTEXT,label,RECORD))

        source, fmt = 0x63EB9223, 0x63EB92B3
        expect(image[source-BASE:].split(b"\0",1)[0],b"enc/sfmc_enc_timing_i.cpp")
        expect(image[fmt-BASE:].split(b"\0",1)[0],
               b"%s[STOP]pic main:0x%X,sub:%d,tc main:0x%X,sub:%d, num_of_frames:%d")
        for seed in (1,99):
            data = bytearray(44)
            words = tuple(seed+3*i for i in range(6))
            for off,value in zip(FIELDS,words):
                data[off:off+4] = pack("<I",value)
            vm = run(image,0x6369E000,0x6369E040,LOG,
                     ((UC_ARM_REG_R0,5),(UC_ARM_REG_R5,label),
                      (UC_ARM_REG_R6,RECORD),(UC_ARM_REG_R7,CONTEXT)),[(RECORD,bytes(data))])
            expect(regs(vm,UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3),(CONTEXT,0x57,2,0))
            expect(unpack("<12I",vm.mem_read(STACK+0x800,48)),
                   (1,5,source,0x170,fmt,label,*words))
            reports.append([seed,*words])
        results.append({"tag":tag,"label":hex(label),"epilogue":hex(epilogue),
                        "branch_operands":modes,"report_words":reports})
    return {"image_sha256":DIGEST,"cases":results}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```
