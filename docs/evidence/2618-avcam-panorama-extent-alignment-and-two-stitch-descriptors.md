# E2618 — Panorama extent alignment and publication of two stitch descriptors

The stock ILCE-6400 v2.00 parallel-stitch geometry routine (0x638bcb38) publishes two 44-byte descriptors on its ordinary zero-selector route. A bounded replay starts inside that routine at 0x638bcc30 with the post-query frame prepared. The caller reads width and height from configuration +0x1a/+0x1c. The original BL at 0x638bcc54 passes width and 64 to 0x63d2af9e. Its initial ADD falls through to the fixed 18-byte S9R row at 0x63d2afa0. The return is the smallest multiple of 64 that covers the supplied width.

The first descriptor at state +0x28 contains the padded width and original height at +0x14/+0x16 and the original size at +0x1c/+0x1e and +0x24/+0x26. The second descriptor at state +0xd8 inherits that layout and replaces +0x22 with the first coordinate plus the configured offset and +0x26 with the inclusive interval length. The output oracle counts 64-pixel blocks and independently builds the two descriptors and surrounding state. These are geometry fields. Pixel buffers are outside the replay.

The original copies are unrolled. The observer checked that each of the three store-multiple sites for each descriptor executes once and that the native helper and divider execute once. The caller reached continuation 0x638bd438 with both complete descriptors and surrounding canary bytes intact. The direct fixed-row replay supplied width plus 64 and divisor 64, as established by the original caller, and checked the native return, restored SP and preserved r4. Each extract passed 234 cases in each entry and observer profile. The longest observed paths were 74 and 18 instructions under an 80-instruction bound. Independent controls used the same emulation endpoints with zero hooks. All executed code was stock. The initial local model placed the second descriptor's interval length at +0x24. The saved failed assertion records that mismatch. The native store is at +0x26.

## Positive image extents

The original 16-bit return is checked for positive widths and positive quanta from 1 through 256 when the smallest covering multiple fits in an unsigned halfword. This is the ordinary geometry domain. The native entry at 0x63d2af9e adds width and quantum, then the original body subtracts one, divides unsigned, multiplies by the quantum, and keeps the low halfword. Under these input bounds neither the sum nor the rounded result overflows. The independent oracle computes the unused pixels in the final block from the remainder. Each extracted image passed 5,359 direct and 5,359 prepared caller cases per observation profile across 1,049 distinct widths. The stock call window 0x63d2aa54–0x63d2aa5c prepares the operands and returns from BL 0x63d2aa58. Its upstream live registers are fixture inputs. The separate descriptor replay above follows the original 64-pixel result into both output descriptors.

The [E2450](2450-avcam-makernote-parent-field-windows.md) index contains one 18-byte row at 0x63d2afa0 and 28 BLs to the earlier native entry. The initial ADD belongs to the preceding indexed extent. The helper returns at 0x63d2afae. Its index span also contains the first instruction of the neighboring routine at 0x63d2afb0. [E1983](1983-avcam-panorama-alignment-clipping-and-parity.md) credits the extent-packing wrapper and two row helpers, [E2261](2261-avcam-still-image-rectangle-rounding.md) credits the rectangle owner and axis helper, and [E2270](2270-avcam-panorama-rectangle-floor-and-residual-alignment.md) credits the floor helper and locates its parent. All three use a nearby calculation without booking the ceiling helper. On 3f861ca7, 72a561c6 and d55b916f the fixed key starts ungraded. This record promotes it once to SPEC_READY for the positive, representable geometry contract.

[E2347](2347-avcam-panorama-parallel-stitch-status-and-geometry-reports.md) and [E2428](2428-avcam-panorama-query-numeric-normalization.md) trace other parts of the panorama sequence. The production of the post-query frame, stitch loop count, full parent return and pixel output remain open. The exact seq_panoramaParallelStitch tag retains DECOMPILED.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in panorama_alignment panorama_descriptors; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `panorama_alignment.py` | `09eaeb3f08764a35c8a24379e524e338761b239c7db07db192ad6a79604ca7e5` |
| `panorama_descriptors.py` | `b5c4666580e84fccbfe4c009f0b1caf5a18d69361e3e9f0279697b4814da3834` |

## panorama_alignment.py

```python
"""Verify image-extent alignment on the positive, representable panorama domain."""
import json
import sqlite3
import struct
import sys
from hashlib import sha256
from pathlib import Path
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, FIXED, DIV = 0x63d2af9e, 0x63d2afa0, 0x635d9b28
CALLER, CALL, NEXT = 0x63d2aa54, 0x63d2aa58, 0x63d2aa5c
SP, RET = 0x25000800, 0x26000000
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def dimensions(quantum):
    largest = 65535 - 65535 % quantum
    candidates = {1,2,63,64,65,480,640,1080,1440,1920,3840,4000,6000,largest}
    for v in (quantum,7*quantum,largest):
        candidates.update((v-1,v,v+1))
    return sorted(v for v in candidates if 0 < v <= largest)


def exercise(raw, start, observed):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in (DIV & ~4095, ENTRY & ~4095):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,raw[page-BASE:page-BASE+4096])
    vm.mem_map(SP & ~4095,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(SP & ~4095,b"\xb7"*4096)
    regs = [0x26180100+i for i in range(13)]
    calls=0
    tested=0
    widths=set()
    seen=set()
    digest=sha256()

    def trace(cpu,pc,size,_):
        nonlocal calls
        assert ENTRY<=pc<0x63d2afb0 or CALLER<=pc<NEXT or DIV<=pc<0x635da022,hex(pc)
        if ENTRY<=pc<0x63d2afb0:
            seen.add(pc)
        if pc==ENTRY:
            assert cpu.reg_read(REG[0])==width and cpu.reg_read(REG[1])==quantum
            if start==CALLER:
                assert cpu.reg_read(arm.UC_ARM_REG_LR)==NEXT|1
        if pc==DIV:
            assert cpu.reg_read(REG[0])==width+quantum-1 and cpu.reg_read(REG[1])==quantum
            calls+=1
    if observed:
        vm.hook_add(u.UC_HOOK_CODE,trace)
    for quantum in range(1,257):
        for width in dimensions(quantum):
            remainder = width % quantum
            expected = width if remainder==0 else width + quantum - remainder
            assert expected <= 65535
            vm.reg_write(arm.UC_ARM_REG_CPSR,0x30)
            for i,reg in enumerate(REG):
                vm.reg_write(reg,regs[i])
            vm.reg_write(REG[0],width)
            if start==CALLER:
                vm.reg_write(REG[4],quantum)
            else:
                vm.reg_write(REG[1],quantum)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
            stop=NEXT if start==CALLER else RET
            vm.emu_start(start|1,stop,count=180)
            got=vm.reg_read(REG[0])
            assert (got,vm.reg_read(arm.UC_ARM_REG_PC),vm.reg_read(arm.UC_ARM_REG_SP))==(expected,stop,SP)
            assert all(vm.reg_read(REG[i])==(quantum if start==CALLER and i==4 else regs[i]) for i in range(4,12))
            digest.update(struct.pack("<HHH",width,quantum,got))
            tested+=1
            widths.add(width)
    assert vm.mem_read(SP & ~4095,2048-8)==b"\xb7"*(2048-8)
    assert vm.mem_read(SP,2048)==b"\xb7"*2048
    if observed:
        assert seen=={ENTRY,FIXED,0x63d2afa2,0x63d2afa4,0x63d2afa6,0x63d2afaa,0x63d2afac,0x63d2afae}
        assert calls==tested
    return {"runs":tested,"distinct_widths":len(widths),"sha256":digest.hexdigest()}


def main(image,index):
    raw=Path(image).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select va,size,region,origins from function where va in (?,?)",(FIXED,ENTRY)).fetchall()==[(FIXED,18,"code","prologue")]
        assert db.execute("select callee_va,caller_va from call_edge where site_va=?",(CALL,)).fetchall()==[(ENTRY,0x63d2aa2c)]
        assert db.execute("select count(*) from call_edge where callee_va=?",(ENTRY,)).fetchone()==(28,)
    results={}
    for start in (ENTRY,CALLER):
        observed=exercise(raw,start,True)
        assert observed==exercise(raw,start,False)
        results[hex(start)]=observed
    print(json.dumps({"image":IMAGE_SHA256,"index":logical,"unicorn":u.__version__,"results":results},indent=2))


if __name__=="__main__":
    main(*sys.argv[1:])
```

## panorama_descriptors.py

```python
"""Replay stock panorama descriptor publication and its alignment helper."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack, pack_into
import json
import sys
import sqlite3
from index_identity import verify_index
import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START, STOP = 0x638bcc30, 0x638bd438
HELPER, FIXED, DIV = 0x63d2af9e, 0x63d2afa0, 0x635d9b28
SP, CFG, OUT, RET = 0x22000800, 0x23000000, 0x24000000, 0x25000000
CODE = ((START, 0x638bccce), (0x638bd094, 0x638bd0a0),
        (HELPER, 0x63d2afb0), (DIV, 0x635d9b3e), (0x635d9d64, 0x635d9d7a))


def run(image, inputs, entry, observed):
    width, height, first, last, offset = inputs
    padded = len(range(0, width, 64)) * 64
    assert 0 < width <= padded <= 65535 and 0 < height <= 65535
    assert 0 <= first <= last < 65535 and first + offset <= 65535
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {pc & ~4095 for lo, hi in CODE for pc in range(lo, hi)}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(SP & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(CFG, 4096, u.UC_PROT_READ)
    vm.mem_map(OUT, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(CFG + 0x1a, pack("<4H", width, height, 0, offset))
    vm.mem_write(OUT, b"\xa5" * 0x110)
    vm.mem_write(SP + 0x1c, pack("<I", last))
    registers = {
        a.UC_ARM_REG_SP: SP, a.UC_ARM_REG_LR: RET | 1,
        a.UC_ARM_REG_R0: width + (64 if entry == FIXED else 0),
        a.UC_ARM_REG_R1: 64, a.UC_ARM_REG_R4: CFG, a.UC_ARM_REG_R5: 0,
        a.UC_ARM_REG_R6: OUT, a.UC_ARM_REG_R7: first,
        a.UC_ARM_REG_R8: SP + 0x8c, a.UC_ARM_REG_R9: SP + 0xb8,
    }
    for register, value in registers.items():
        vm.reg_write(register, value)
    pcs = []

    def step(cpu, pc, size, _):
        assert any(lo <= pc and pc + size <= hi for lo, hi in CODE), hex(pc)
        pcs.append(pc)
        if pc == HELPER:
            assert cpu.reg_read(a.UC_ARM_REG_R0) == width
            assert cpu.reg_read(a.UC_ARM_REG_R1) == 64
            assert cpu.reg_read(a.UC_ARM_REG_LR) == 0x638bcc59
        if pc == DIV:
            assert cpu.reg_read(a.UC_ARM_REG_R0) == width + 63
        if pc == 0x638bcc58:
            assert cpu.reg_read(a.UC_ARM_REG_R0) == padded

    if observed:
        vm.hook_add(u.UC_HOOK_CODE, step)
    stop = STOP if entry == START else RET
    vm.emu_start(entry | 1, stop, count=80)
    assert vm.reg_read(a.UC_ARM_REG_PC) == stop
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    actual = bytes(vm.mem_read(OUT, 0x110))
    expected = bytearray(b"\xa5" * len(actual))
    if entry == START:
        pack_into("<4H", expected, 0x20, width, height, 0, 0)
        descriptor = bytearray(44)
        for location, size_pair in ((0x14, (padded, height)),
                                    (0x1c, (width, height)), (0x24, (width, height))):
            pack_into("<2H", descriptor, location, *size_pair)
        pack_into("<I", descriptor, 0x28, 1)
        expected[0x28:0x54] = descriptor
        pack_into("<H", descriptor, 0x22, first + offset)
        pack_into("<H", descriptor, 0x26, last - first + 1)
        expected[0xd8:0x104] = descriptor
        for location in (0x80, 0xa8, 0xac, 0xd4):
            pack_into("<I", expected, location, 0)
        if observed:
            for site in (HELPER, FIXED, DIV, 0x638bcc8c, 0x638bcc92,
                         0x638bcc98, 0x638bccc6, 0x638bd094, 0x638bd09a):
                assert pcs.count(site) == 1, hex(site)
    else:
        assert vm.reg_read(a.UC_ARM_REG_R0) == padded
        assert vm.reg_read(a.UC_ARM_REG_R4) == CFG
    assert actual == expected, (actual.hex(), expected.hex())
    return len(pcs), sha256(actual).hexdigest()


def main(path, index):
    verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("select va,size,region,origins from function where va in (?,?)",
                          (FIXED,HELPER)).fetchall() == [(FIXED,18,"code","prologue")]
        assert db.execute("select caller_va,callee_va from call_edge where site_va=?",
                          (0x638bcc54,)).fetchall() == [(0x638bcb38,HELPER)]
    assert __debug__ and u.__version__ == "2.1.4"
    raw = Path(path).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == SHA
    digest = sha256()
    cases, maxima = 0, [0, 0]
    for inputs in product((1, 63, 64, 65, 127, 128, 129, 640, 641, 1440, 4095, 4096, 65472),
                          (1, 480, 960), ((0, 0), (2, 11), (19, 34)), (0, 17)):
        width, height, (first, last), offset = inputs
        for index, entry in enumerate((START, FIXED)):
            case = (width, height, first, last, offset)
            count, output = run(raw, case, entry, True)
            assert run(raw, case, entry, False) == (0, output)
            maxima[index] = max(maxima[index], count)
            digest.update(bytes.fromhex(output))
        cases += 1
    print(json.dumps(dict(image=SHA, cases_per_entry_per_profile=cases, maximum_instructions=maxima,
                          entries=[hex(START), hex(FIXED)], output_digest=digest.hexdigest()), indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
