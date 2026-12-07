# E1841 — STOP tag attribution for the high-rate frame report

In upstream/main 75134c4a97a61be5625bf2f356b761d78f5e2d75, S9R indexes five
formats each for STOP and PBX, both UNMAPPED. [E1812](1812-avcam-high-rate-frame-report-fields.md) already attributes
one exact STOP format to original code in enc/sfmc_enc_timing_i.cpp. Both
120p and 240p use the same format at 0x63eb92b3. The original caller
epilogues at 0x6369b886 and 0x6369bd34 forward their respective labels to
the routine containing this report.

The replay starts at 0x6369e000 and stops before executing the logging
callee at 0x63d5ad58, reached via the call at 0x6369e03c. In this local
window r5 is the label, and r6 points to the 44-byte frame metadata record.
After six stack words containing log metadata and the label substitution,
the report consumes five 32-bit words in this order.

| Format field | Record offset |
| --- | --- |
| pic main | 0x24 |
| pic sub | 0x28 |
| tc main | 0x08 |
| tc sub | 0x0c |
| num_of_frames | 0x00 |

The original stages the word at 0x04 next on the stack. The format has no
substitution for that word. The replay tests each offset independently
with a baseline and six single-word changes for each label. The seeded
record demonstrates local operand routing and ordering only. The second
normal STOP literal at 0x63eb7be4 has no demonstrated original consumer
in this study. Three other indexed STOP formats are out of scope.
Recommend LOCATED for STOP with 1/5 format coverage and no new function
or high-rate label credit.

The PBX literals at 0x63f25afc, 0x63f25b1e, 0x63f25b40, 0x63f25b62,
and 0x63f25b84 label PbxMode, uc_byhxl_mode, exposure_id, cap_iso_cont,
and cap_mode. Their substitutions use hexadecimal display. The local
string-reference index reports no original consumer for any of the five.
Two nearby PC-relative instructions at 0x6397eefe and 0x6397ef62 resolve
to other YC literals, and the nearby original CalcPbx reference points to
an ApiIdx report. These do not substantiate PBX operand provenance.
Keep PBX UNMAPPED and hold all five operands.

Reproduce with Python 3.15.2 and Unicorn 2.1.4 using
`python verify.py /path/to/av-cam.bin`. Supply the ILCE-6400 v2.00 stock flat
image with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The verifier has no repository or index dependencies. Two runs produced
byte-identical JSON with SHA-256
`cf0c9a4f2e236ba3d7055189811221bd7f96090787b3b437e0f95fb9034f2069`.

### verify.py

```python
"""Replay the E1812 nominal STOP reporter preparation only."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_SP,
)

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, CONTEXT, RECORD = 0x10000000, 0x10001000, 0x10002000
LOG = 0x63D5AD58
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
    expect(sha256(image).hexdigest(), DIGEST)
    fmt, source = 0x63EB92B3, 0x63EB9223
    def cstring(addr):
        return image[addr-BASE:].split(b"\0", 1)[0]
    expect(cstring(fmt), b"%s[STOP]pic main:0x%X,sub:%d,tc main:0x%X,sub:%d, num_of_frames:%d")
    expect(cstring(source), b"enc/sfmc_enc_timing_i.cpp")
    expect(cstring(0x63EB7BE4),
           b"[AR NORMAL ][STOP]vfc:0x%X,sub:%d,tc:0x%X,sub:%d,num_of_frames:%d")
    pbx = ("PbxMode          ", "uc_byhxl_mode    ", "exposure_id      ",
           "cap_iso_cont     ", "cap_mode         ")
    inventory = {}
    for index, name in enumerate(pbx):
        va = 0x63F25AFC + 0x22 * index
        expect(cstring(va), f"YC: [PBX] {name}= 0x%x".encode())
        inventory[hex(va)] = cstring(va).decode()
    rows = []
    base_words = (0x1234, 3, 0x2589, 4, 91, 0x9876)
    for tag, _, _, _, label, _ in RATES:
        expect(cstring(label), f"[{tag}]".encode())
        for variation in range(-1, len(FIELDS)):
            data = bytearray(44)
            words = tuple(value + 1 if i == variation else value
                          for i, value in enumerate(base_words))
            for off, value in zip(FIELDS, words):
                data[off:off+4] = pack("<I", value)
            vm = run(image, 0x6369E000, 0x6369E040, LOG,
                     ((UC_ARM_REG_R0, 5), (UC_ARM_REG_R5, label),
                      (UC_ARM_REG_R6, RECORD), (UC_ARM_REG_R7, CONTEXT)),
                     [(RECORD, bytes(data))])
            live = regs(vm, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
            expect(live, (CONTEXT, 0x57, 2, 0))
            stack = unpack("<12I", vm.mem_read(STACK+0x800, 48))
            expect(stack, (1, 5, source, 0x170, fmt, label, *words))
            rows.append({"label": tag, "changed_offset": FIELDS[variation] if variation >= 0 else None,
                         "format_words": stack[6:11], "extra_word": stack[11]})
    return {"image_sha256": DIGEST, "stop": hex(LOG), "format": hex(fmt),
            "pbx_literals": inventory, "cases": rows}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```
