# E1819 — Fill-result and CMR timing reports

This replay uses packaged ILCE-6400 v2.00 ORIL `av-cam.bin`,
16,674,456 bytes at `0x635C6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Both tags are UNMAPPED in current tracked S2C and the [integration candidate](https://github.com/ivica00/bionz-x-research/pull/225)
at `e405d054ccd8`. The proposed grade is LOCATED for each.

## Fill result

[E1799](1799-avcam-still-fill-request.md) establishes the original still-image fill caller and bounded
renderer-result handling. The earlier record credits the
`0x63D2B78E` function in 9R. The distinct S2C `cmp_fill` tag
was left untouched. The replay here verifies its only indexed
format at `0x63F085C5`. Original route helper `0x638B9FB0`
merges both renderer branches at `0x638B9FC2`. For a supplied
zero result, the branch at `0x638B9FC4` skips to `0x638B9FD6`.
The nonzero path reaches the original BL at `0x638B9FD2`
with r0–r3 equal to the `Err` format pointer, the unchanged result,
`still_cmp_effect.cpp` at `0x63F085E4`, and source line 47.
The slice ends at the report wrapper. The meaning of individual status codes and whether the wrapper emits the message remain open.

## CMR timing report group

Original function `0x6384706C` contains a local timing-report
group. The gate at `0x6384738A` tests bit 0 of the byte at
`[sb+0x89]`. When clear it skips the group. Within each channel,
identical saved and current words skip the report. A change
first saves the current word, then calls the original subtraction
helper `0x63D1121E` and shifts its result right by one before
reporting. The helper receives r0=current, r1=sample, and
r2=`0xFFFFFFFF`; the guest report forwards
`((sample - current) mod 2^32) >> 1`. Fixtures supply ordered
small values, an odd difference, wraparound of a 32-bit sample and a changed current word with a zero difference.

| Label | Current | Saved | Sample | Call | Format |
| --- | --- | --- | --- | --- | --- |
| PI1 | `0x642FDB28` | `0x642FDB38` | `0x642FDB20` | `0x638473BE` | `0x63F00EA2` |
| PI2 | `0x642FDB30` | `0x642FDB6C` | `0x642FDB34` | `0x638473E8` | `0x63F00EC5` |
| RTG | `0x642FDB68` | `0x642FDB4C` | `0x642FDB44` | `0x63847412` | `0x63F00EE8` |

The three exact strings use `EC: [CMR] Time of Int <label> %ld usec`.
The word label `usec` comes from the firmware. Timing source,
frequency calibration, motor operation, and control logic are
outside the replay. Only these three of 22 indexed formats count
as witnessed CMR reporting.

The original consumers of the neighboring `cmp_fill_validArea`
and `cmp_resizeMirror` strings remain unresolved within the
bounded composition windows checked. Both retain their current
state. There is no function or page credit in this packet.

## Reproduction

Run `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4.
It executes only declared original slices and the pure CMR
subtraction helper, then verifies the exact stores, exits, and
logger arguments. The 22 cases comprise three fill continuations,
four CMR flag tests and fifteen channel reports or bypasses. Two
runs yield identical SHA-256
`be09d947666df9b0c370627548d1d1bdfabd2bf8aa7085cc31d9916d312205a0`.

### verify.py

```python
"""Replay the original local fill and CMR report preparation."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SB, UC_ARM_REG_SP

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, CONTROL = 0x10000000, 0x10001000
SP = STACK+0x800
CMR_LOG, FILL_LOG = 0x6393FF0C, 0x638BB910
CMR = (
    ("PI1",0x63847394,0x638473C2,0x638473BE,0x642FDB28,0x642FDB38,0x642FDB20,0x63F00EA2),
    ("PI2",0x638473C2,0x638473EC,0x638473E8,0x642FDB30,0x642FDB6C,0x642FDB34,0x63F00EC5),
    ("RTG",0x638473EC,0x63847416,0x63847412,0x642FDB68,0x642FDB4C,0x642FDB44,0x63F00EE8),
)
REGS = (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual, expected))


def replay(image, spans, end, fixture=(), registers=(), stores=(), last=None):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in {a & ~4095 for a,_ in spans} | {end & ~4095}:
        vm.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in {a & ~4095 for a,_ in fixture} | {STACK}:
        vm.mem_map(page,4096,UC_PROT_READ|UC_PROT_WRITE)
    for a,data in fixture:
        vm.mem_write(a,data)
    for r,v in ((UC_ARM_REG_SP,SP),*registers):
        vm.reg_write(r,v)
    seen, writes = [], []
    def step(machine,pc,width,_):
        seen.append(pc)
        if pc == end:
            machine.emu_stop()
        elif not any(a <= pc < pc+width <= b for a,b in spans):
            raise AssertionError(f"Outside selected original slice at {pc:#x}")
    def write(machine,kind,a,n,value,_):
        writes.append((a,n,value & ((1<<(8*n))-1)))
    vm.hook_add(UC_HOOK_CODE,step)
    vm.hook_add(UC_HOOK_MEM_WRITE,write)
    vm.emu_start(spans[0][0]|1,0,count=70)
    expect(seen[-1],end)
    if last is not None:
        expect(seen[-2],last)
    expect(writes,list(stores))
    return tuple(vm.reg_read(r) for r in REGS)


def verify(image):
    expect(sha256(image).hexdigest(),DIGEST)
    def cstring(pointer):
        return image[pointer-BASE:].split(b"\0",1)[0]
    expect(cstring(0x63F085C5),b"[cmp_fill] Err: 0x%08x : %s:%d")
    expect(cstring(0x63F085E4),b"still_cmp_effect.cpp")
    for status in (0,1,0x53):
        stop = FILL_LOG if status else 0x638B9FD6
        args = replay(image,[(0x638B9FC2,0x638B9FD6)],stop,
                      registers=((UC_ARM_REG_R0,status),),
                      last=0x638B9FD2 if status else 0x638B9FC4)
        if status:
            expect(args,(0x63F085C5,status,0x63F085E4,47))
    for flag in (0,1,2,3):
        replay(image,[(0x6384738A,0x63847394)],
               0x63847394 if flag&1 else 0x63847416,
               ((CONTROL+0x89,bytes([flag])),),((UC_ARM_REG_SB,CONTROL),))
    rows = []
    for label,start,skip,call,current,previous,sample,fmt in CMR:
        expect(cstring(fmt),f"EC: [CMR] Time of Int {label} %ld usec".encode())
        for current_value,previous_value,sample_value in ((120,120,171),(120,117,171),(325,210,333),
                                                         (0xfffffffb,6,4),(200,199,200)):
            changed = current_value != previous_value
            stop = CMR_LOG if changed else skip
            args = replay(image,[(start,skip),(0x63D1121E,0x63D1122C)],stop,
                          tuple((addr,pack("<I",val)) for addr,val in
                                ((current,current_value),(previous,previous_value),(sample,sample_value))),
                          stores=((previous,4,current_value),) if changed else (),
                          last=call if changed else None)
            result = ((sample_value-current_value) & 0xffffffff) >> 1
            if changed:
                expect(args[:2],(fmt,result))
            rows.append([label,current_value,previous_value,sample_value,hex(stop),result if changed else None])
    return {"image_sha256":DIGEST,"fill_cases":3,"cmr_gate_cases":4,"cmr_channel_cases":rows}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```
