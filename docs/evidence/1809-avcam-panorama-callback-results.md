# E1809 — Panorama callback results and report arguments

The packaged ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
`0x635C6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Each of the three S2A tags has one indexed format. The original
callback body identifies the result fields and the separate
report site for each format.

| Tag | Original entry and result stores | Local call arguments at `0x635DCF30` | Report branch and original format |
| --- | --- | --- | --- |
| `seqSRotateCallBack` | Entry `0x638BCAA4`; word r0 → `0x6432E5EC` | `0xE, 0x04000000` | BL `0x638BCAC2`; `0x63F09588` |
| `seqStitchCallBack` | Entry `0x638BCAD4`; words r0/r1 → `0x6432E8D8/0x6432E8DC` | `0xE, 0x08000000` | BL `0x638BCAF4`; `0x63F095AA` |
| `seqClippingDecCallback` | Entry `0x638BCB04`; words r0/r1 → `0x6432E5D8/0x6432E5DC` | `0xE, 0x02000000` | Tail branch `0x638BCB28`; `0x63F095CB` |

The first slices execute from the callback entries through the
ordered stores and stop at `0x635DD27C`. Separate original slices
prepare the arguments in the middle column and stop at the call
target. The final slices start after that call returns, with a
supplied return value in r0. Zero takes the bypass. Nonzero reaches
`0x638BB910` with the matching format in r0 and the unmodified
supplied return value in r1. The full string is
`[<tag>] ercd: 0x%08x` for each row. The reported value thus comes
from the latter call's return, which is separate from the incoming
callback result word saved in the first slice.

All three tags are LOCATED. The replay covers every indexed
format for these tags and preserves the original callback result
stores. Callback registration, the two dependencies, logger body,
composition and rendered pixels lie outside the fixture. The tag
names identify rotation, stitch and clipping completion roles.
The replay supplies no result to a running dependency and does
not exercise an external service.

These addresses and tags are distinct from the [E0782](0782-avcam-panorama-and-image-fill-diagnostics.md) panorama
report sites, [E1792](1792-avcam-panorama-weight-and-ratio.md) weight/ratio, [E1798](1798-avcam-panorama-margin-and-direction.md) margin/direction, [E1799](1799-avcam-still-fill-request.md)
still fill, and the S9R subject and numeric evidence in [PR #218](https://github.com/ivica00/bionz-x-research/pull/218).

## Reproduction

Run `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4. The
standalone verifier pins the image hash, restricts each instruction
slice and verifies exact stores, call operands, original format
strings and bypass or report boundaries. The 21 slices cover two
distinct callback inputs, one call-argument setup and four
post-call values per tag. Two runs produced byte-identical receipts
with SHA-256
`a5f9988d188cde64527ea6b976de21a9fea9949de68be9ec59add3a60ce12678`.

### verify.py

```python
"""Verify original panorama callback stores and report preparation."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, RETURN = 0x10000000, 0x10001000
LOGGER, NEXT = 0x638BB910, 0x635DD27C
ROWS = (
    ("seqSRotateCallBack", 0x638BCAA4, 0x638BCAAC, 0x6432E5EC, 1,
     0x638BCABA, 0x638BCAC2, 0x638BCAC6, 0x63F09588, 0x04000000),
    ("seqStitchCallBack", 0x638BCAD4, 0x638BCADE, 0x6432E8D8, 2,
     0x638BCAEC, 0x638BCAF4, 0x638BCAF8, 0x63F095AA, 0x08000000),
    ("seqClippingDecCallback", 0x638BCB04, 0x638BCB0E, 0x6432E5D8, 2,
     0x638BCB1C, 0x638BCB28, 0x638BCB2C, 0x63F095CB, 0x02000000),
)


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual, expected))


def run(image, start, end, permitted, args, output=None):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in {start & ~4095, end & ~4095}:
        vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
    sp = STACK + 0x800
    vm.mem_write(sp, pack("<II", 0x13579BDF, RETURN | 1))
    if output is not None:
        vm.mem_map(output & ~4095, 4096, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_write(output, b"\xa5"*12)
    for reg, value in ((UC_ARM_REG_R0,args[0]),(UC_ARM_REG_R1,args[1]),
                       (UC_ARM_REG_SP,sp),(UC_ARM_REG_LR,RETURN|1)):
        vm.reg_write(reg,value)
    visited, writes = [], []

    def execute(machine, pc, width, _):
        visited.append(pc)
        if pc == end:
            machine.emu_stop()
        elif not start <= pc < pc + width <= permitted:
            raise AssertionError(f"Unexpected execution at {pc:#x}")

    def write(machine, kind, address, width, value, _):
        if not STACK <= address < address+width <= STACK+4096:
            writes.append((address,width,value))

    vm.hook_add(UC_HOOK_CODE,execute)
    vm.hook_add(UC_HOOK_MEM_WRITE,write)
    vm.emu_start(start | 1, 0, count=24)
    expect(visited[-1],end)
    return vm, visited, writes


def verify(image):
    expect(sha256(image).hexdigest(),DIGEST)
    results = []
    for tag,entry,first_call,address,count,post,edge,skip,fmt,mask in ROWS:
        expect(image.count(f"[{tag}]".encode()), 1)
        expect(image[fmt-BASE:].split(b"\0",1)[0],f"[{tag}] ercd: 0x%08x".encode())
        saves = []
        for args in ((0,0x01020304),(0xE0000003,0x12345678)):
            vm, pcs, writes = run(image,entry,NEXT,first_call+4,args,address)
            expect(pcs[-2],first_call)
            expect(writes,[(address+4*i,4,args[i]) for i in range(count)])
            expect(bytes(vm.mem_read(address,12)),pack(f"<{count}I",*args[:count])+b"\xa5"*(12-4*count))
            saves.append([list(args),[hex(a) for a,_,_ in writes]])
        vm, pcs, writes = run(image,first_call+4,0x635DCF30,post,(0,0))
        expect(pcs[-2],post-4)
        expect(writes,[])
        expect((vm.reg_read(UC_ARM_REG_R0),vm.reg_read(UC_ARM_REG_R1)),(0xE,mask))
        reports = []
        for status in (0,1,0x00020000,0x80000001):
            end = LOGGER if status else skip
            vm, pcs, writes = run(image,post,end,skip,(status,0xFFFFFFFF))
            expect(writes,[])
            if status:
                expect(pcs[-2],edge)
                expect((vm.reg_read(UC_ARM_REG_R0),vm.reg_read(UC_ARM_REG_R1)),(fmt,status))
            reports.append([status,hex(end)])
        results.append({"tag":tag,"observed_mask_operand":hex(mask),
                        "saves":saves,"reports":reports})
    return {"image_sha256":DIGEST,"cases":results}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```
