# E1806 — Four photographic setting boundaries

This offline replay uses packaged ILCE-6400 v2.00 ORIL
`av-cam.bin`, 16,674,456 bytes at `0x635C6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
All four commands are LOCATED in upstream `c72af3fd`. [E0781](0781-avcam-photo-setting-boundaries.md) provides
the prior checker evidence. The standalone verifier starts from the
original raw-table setter pointers and checks each complete raw row.

| Command | New or confirmed local behavior | Remaining boundary |
| --- | --- | --- |
| `0x4000` Movie Format | Original handler `0x63BDFD40` takes request byte `+9` and the byte at `0x64493637` through `0x63D3AACA` into selector `0x638F4EC4`. Request 0 through 5 maps to `[0,1,2,3,4,5]` with a zero variant byte and `[6,7,8,3,9,10]` with a nonzero byte. The original table branch has six entries. | The twelve cases stop at `0x63C1339E` with the mapped value in r0 and no setting writes. The range fallback logs before mapping, and the state-dependent acceptance test and setter outcome remain open. |
| `0x401B` Capture Mode | The original handler `0x63BE0F34` chooses r0=0 for request selector `0x19` and r0=1 otherwise. Cases use request bytes 0, 1 and 0x19. | Replay stops at `0x638A2F00`. Original static inspection shows that helper calling `0x638A2CBC` before preparing an object record and then calling `0x63CD3B8A`. This preparation and downstream call remain outside the local selection fixture. |
| `0x402A` AF Mode | Original `0x638614A0` reads u32 at `0x6453964C` via its getter. Origin 0 returns 0. Origin 2 reads the byte at `0x6448C7DF`; 1,2,3 map via the native u32 words at `0x63E18768` to 2,3,4, and tested selector 0 maps to 1. With controller guards clear, origin 0 reaches release only on a changed nonzero requested mode other than 8. Tested bypasses write request +8 to `0x64408170` and `0x644080C4`, request +9 to `0x64408178`, clear byte `0x64407E4A`, and return 1. | Origin 1 delegates at `0x63D10184` and remains outside the fixture. The release branch stops at `0x638EA4CC` before the settings writes. |
| `0x408C` Focus Hold | Original `0x63BDF93C` calls the original byte getter for `0x64487059` when both state words `+0x8C/+0xF0` are clear. If the getter returns nonzero, prior hold is 1, and request +8 is zero, it reaches `0x638EA4CC` before changing hold. Observed bypasses store the request as u32 at `0x64408168` and return 1 with logging disabled. | The release helper builds a stack record and later calls `0x638ECD4C`. Replay stops before release helper execution. Getter-zero, prior-zero, nonzero-request and controller-blocked paths return in the fixture. |

These observations narrow the unresolved calls. They leave all four
commands at LOCATED, with no new function or tag credit. None of the
fixtures assumes a service return, injects a completion or invokes
physical devices. “Variant,” “origin,” and controller guard describe
the local test inputs. Their full production encodings remain open.

## Reproduction

Run `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4. All
28 fixtures check entry provenance, bounded instruction execution,
the precise original boundary and ordered non-stack writes. They
also check the Movie Format mapping and AF local helper return.
Two runs produced receipt SHA-256
`104b161686a8b2b63991be51461e2737e410b564d130718948e80d91ef39ed03`.

### verify.py

```python
"""Verify local portions of four original photographic setting handlers."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
REQ, STACK, RET = 0x10000000, 0x10001000, 0x10002000
STATE, LOG = 0x64407C40, 0x6433351A
AF_ORIGIN, AF_MODE, HOLD = 0x6453964C, 0x6448C7DF, 0x64487059
RELEASE = 0x638EA4CC
ROWS = {
    0x4000: (0x645773C8, 0x63BDFD41, 0, 0x63BD6735),
    0x401B: (0x645775B8, 0x63BE0F35, 1, 0x63BD6F3D),
    0x402A: (0x64577698, 0x63BDF9A5, 0, 0x63BD7571),
    0x408C: (0x64577B68, 0x63BDF93D, 0, 0x63BD89BD),
}


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual, expected))


def run(image, spans, payload, fixture, boundary, writes, value=None, at_af_result=None):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    code = {page for a,b in spans for page in range(a & ~4095, (b+4095) & ~4095, 4096)}
    native = code | {0x645A6000, 0x645A4000, 0x63E18000, 0x63BE1000}
    for page in native | {a & ~4095 for a,_ in fixture} | {REQ, STACK, boundary & ~4095}:
        cpu.mem_map(page, 4096)
        if page in native:
            cpu.mem_write(page, image[page-BASE:page-BASE+4096])
    for address, data in [*fixture, (REQ,payload)]:
        cpu.mem_write(address,data)
    for reg, val in ((UC_ARM_REG_R0,REQ),(UC_ARM_REG_LR,RET|1),(UC_ARM_REG_SP,STACK+0x800)):
        cpu.reg_write(reg,val)
    seen, observed, af_results = [], [], []
    def instruction(machine,pc,width,_):
        seen.append(pc)
        if pc == 0x63BDF9B0:
            af_results.append(machine.reg_read(UC_ARM_REG_R0))
        if pc == boundary:
            machine.emu_stop()
        elif not any(a <= pc < pc+width <= b for a,b in spans):
            raise AssertionError(f"Unexpected instruction at {pc:#x}")
    def write(machine,kind,address,size,value,_):
        if not STACK <= address < address+size <= STACK+0x1000:
            observed.append((address,size,value))
    cpu.hook_add(UC_HOOK_CODE,instruction)
    cpu.hook_add(UC_HOOK_MEM_WRITE,write)
    cpu.emu_start(spans[0][0]|1,0,count=140)
    expect(seen[-1],boundary)
    expect(observed,writes)
    expect(af_results, [] if at_af_result is None else [at_af_result])
    if value is not None:
        expect(cpu.reg_read(UC_ARM_REG_R0),value)


def main(image):
    for cid,(row,handler,flag,checker) in ROWS.items():
        expect(unpack_from("<4I",image,row-BASE),(cid,handler,flag,checker))
    results = {"movie_format":[], "capture_mode":[], "af_mode":[], "focus_hold":[]}
    for variant, fmt in product((0,1), range(6)):
        mapped = ((0,1,2,3,4,5),(6,7,8,3,9,10))[variant][fmt]
        run(image, [(0x63BDFD40,0x63BDFD58),(0x6392C120,0x6392C128),
                    (0x63D3AACA,0x63D3AAD4),(0x638F4EC4,0x638F4F1A)],
            bytes(9)+bytes([fmt]), [(0x64493637,bytes([variant]))], 0x63C1339E, [], mapped)
        results["movie_format"].append([variant,fmt,mapped])
    for mode in (0,1,0x19):
        run(image,[(0x63BE0F34,0x63BE0F5A)],bytes(8)+bytes([mode]),[],0x638A2F00,[],int(mode!=0x19))
        results["capture_mode"].append([mode,int(mode!=0x19)])
    for origin, active, requested, old in [(0,0,0,1),(0,0,8,1),(0,0,1,1),(0,0,1,0),
                                            (2,0,1,0),(2,1,1,0),(2,2,1,0),(2,3,1,0)]:
        selected = 0 if origin == 0 else (active+1 if 1 <= active <= 3 else 1)
        release = origin==0 and requested not in (0,8) and requested!=old
        stops = RELEASE if release else RET
        writes = [] if release else [(STATE+0x530,4,requested),(STATE+0x484,4,requested),
                                      (STATE+0x538,4,2),(STATE+0x20A,1,0)]
        fixture = [(AF_ORIGIN,pack("<I",origin)),(AF_MODE,bytes([active])),(STATE+0x484,pack("<I",old)),
                   (STATE+0x8C,bytes(4)),(STATE+0xF0,bytes(4)),(LOG,b"\0"),(STATE+0x538,bytes(4))]
        run(image,[(0x63BDF9A4,0x63BDFA0C),(0x638614A0,0x638614EA),
                   (0x638604F8,0x63860500),(0x638A5A7C,0x638A5A88)],
            bytes(8)+bytes([requested,2]),fixture,stops,writes,0 if release else 1,at_af_result=selected)
        results["af_mode"].append([origin,active,requested,old,selected,hex(stops)])
    for flag, old, requested, blocked in [(0,1,0,0),(1,1,0,0),(1,0,0,0),(1,1,1,0),(1,1,0,1)]:
        release = flag and old==1 and requested==0 and not blocked
        stops = RELEASE if release else RET
        run(image,[(0x63BDF93C,0x63BDF98E),(0x637B394C,0x637B3954)],
            bytes(8)+bytes([requested]),
            [(HOLD,bytes([flag])),(STATE+0x528,pack("<I",old)),(STATE+0x8C,pack("<I",blocked)),
             (STATE+0xF0,bytes(4)),(LOG,b"\0")],stops,
            [] if release else [(STATE+0x528,4,requested)],0 if release else 1)
        results["focus_hold"].append([flag,old,requested,blocked,hex(stops)])
    return {"image_sha256":DIGEST,"cases":results}


if __name__ == "__main__":
    data = Path(sys.argv[1]).read_bytes()
    expect(sha256(data).hexdigest(),DIGEST)
    print(json.dumps(main(data),indent=2))
```
