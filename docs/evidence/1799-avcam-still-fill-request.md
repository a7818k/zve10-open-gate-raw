# E1799 — Still-image fill request and result

The 16,674,456-byte ILCE-6400 2.00 ORIL image has base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. [E1784](1784-avcam-rectangle-and-fill-diagnostics.md) establishes the rectangle predicate and the local result translation inside the JPG and Rcrt fill paths. This experiment follows the caller that supplies the fill bytes and consumes that local result.

Two original Thumb calls, at `0x638bdc6e` and `0x638bddd8`, reach `0x63d2b78e`. It preserves the incoming first argument, writes the three bytes `0,128,128` to its stack, and passes their address in r1. It passes the incoming second argument plus 16 in r2, selector 3 in r3, and zero as the fifth argument. With this selector the call at `0x63d2b7aa` reaches the Rcrt fill entry at `0x638bbdb4`. The original route helper at `0x638b9fb0` instead calls `0x638bbce4` for selector 5, moving its fifth input into r3. The selector-5 cases start independently at the route helper.

With a zero renderer result, the helper returns zero. For a nonzero result it prepares the original `[cmp_fill]` format at `0x63f085c5`, the unmodified result, the `still_cmp_effect.cpp` string at `0x63f085e4`, and line 47. After that call the route returns the same result from its saved r4. The outer caller preserves a nonzero result with any bit already set in bits 16–23. Otherwise it sets the field to `0x53` through the original combiner at `0x63d2af70`. This describes the bit operations. A meaning for the assigned field remains open.

The replay stops before the renderers. It supplies 13 result words, including the local results documented in E1784, across the original outer path and two direct route cases. A nonzero case stops before the logger and resumes a separate continuation with callee-saved state preserved. All 39 cases returned at the original stack depth. The three output bytes are original instruction results. The replay establishes neither a particular display color nor a change to output pixels.

The Phase 0 index contains a 74-byte prologue row at `0x63d2b78e` in 9R. The reachable outer instructions end at `0x63d2b7c2`. The route helper begins two bytes before an indexed push, and its interior push receives no credit. The dashboard counts the one original outer function as DECOMPILED. This 9R change leaves the separate 2C tags untouched.

Save the script below as `replay.py`. Run `python replay.py /path/to/av-cam.bin` with Unicorn 2.1.4 and Capstone 5.0.7. The exact input, six original BL edges, original strings and expected stops are checked. Guest writes are restricted to 32 bytes of private stack. A successful receipt has SHA-256 `20f036414351fea0098938a741d938f3665946beee5998ae53d4211d7a9940e3`.

### replay.py

```python
"""Replay the still-image fill request, ending at the two rendering calls."""
import json
import sys
from hashlib import sha256
from pathlib import Path
from struct import pack

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
    UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
)
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP,
)

if not __debug__:
    raise RuntimeError("Run the verifier with assertions enabled")
BASE = 0x635c6000
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456
assert sha256(image).hexdigest() == '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
OUTER, ROUTE, JPG, RCRT = 0x63d2b78e, 0x638b9fb0, 0x638bbce4, 0x638bbdb4
COMBINE, LOG, FMT, FILE = 0x63d2af70, 0x638bb910, 0x63f085c5, 0x63f085e4
STACK, SP, RETURN = 0x10300000, 0x10300800, 0x10301ffc
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
OBJECT, PARAMETERS, EXTRA = 0x10302104, 0x10302500, 0x321a
ranges = [(OUTER, 0x63d2b7c2), (ROUTE, 0x638b9fda), (COMBINE,0x63d2af9e)]
stops = (LOG, JPG, RCRT, RETURN)
decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in ((0x638bdc6e, OUTER), (0x638bddd8, OUTER), (0x63d2b7aa, ROUTE),
                     (0x638b9fb8, JPG), (0x638b9fbe, RCRT), (0x638b9fd2, LOG)):
    instr, = decoder.disasm(image[site-BASE:site-BASE+4], site)
    assert (instr.mnemonic,instr.op_str) == ("bl",f"#{target:#x}")
for va, expected in ((FMT, b"[cmp_fill] Err: 0x%08x : %s:%d"), (FILE, b"still_cmp_effect.cpp")):
    assert image[va-BASE:va-BASE+len(expected)+1] == expected+b"\0"


def run(selector, status):
    outer = selector is None
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    pages = {start & ~4095 for start,end in ranges}
    pages.update(pc & ~4095 for pc in stops if pc!=RETURN)
    for p in pages:
        vm.mem_map(p,4096, UC_PROT_READ|UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    vm.mem_map(STACK,4096,UC_PROT_READ|UC_PROT_WRITE)
    vm.mem_map(RETURN & ~4095,4096,UC_PROT_READ|UC_PROT_EXEC)
    for reg,value in zip(REGS,(OBJECT,PARAMETERS,PARAMETERS+0x100,selector or 0)):
        vm.reg_write(reg,value)
    vm.reg_write(UC_ARM_REG_SP,SP)
    vm.reg_write(UC_ARM_REG_LR,RETURN|1)
    vm.mem_write(SP,pack('<I',EXTRA))

    def limit(uc,pc,size,_):
        if pc in stops:
            uc.emu_stop()
        else:
            assert any(a<=pc and pc+size<=b for a,b in ranges),hex(pc)

    def write_limit(uc,kind,va,size,value,_):
        assert SP-32<=va and va+size<=SP,hex(va)

    vm.hook_add(UC_HOOK_CODE,limit)
    vm.hook_add(UC_HOOK_MEM_WRITE,write_limit)
    def step(pc,expected):
        vm.emu_start(pc|1,0,count=70)
        assert vm.reg_read(UC_ARM_REG_PC)==expected,(hex(pc),hex(expected))
    def args():
        return tuple(vm.reg_read(reg) for reg in REGS)

    renderer = JPG if selector==5 else RCRT
    step(OUTER if outer else ROUTE,renderer)
    if outer:
        assert args()==(OBJECT,SP-12,PARAMETERS+16,3)
        assert bytes(vm.mem_read(SP-12,3))==bytes((0,128,128))
        assert bytes(vm.mem_read(SP-24,4))==bytes(4)
    else:
        assert args()==(OBJECT,PARAMETERS,PARAMETERS+0x100,EXTRA if selector==5 else selector)
    # The renderer's return value is supplied in a private fixture.
    resume=vm.reg_read(UC_ARM_REG_LR)&~1
    assert resume==(0x638b9fbc if renderer==JPG else 0x638b9fc2)
    vm.reg_write(UC_ARM_REG_R0,status)
    if status:
        step(resume,LOG)
        assert args()==(FMT,status,FILE,47)
        resume=vm.reg_read(UC_ARM_REG_LR)&~1
        assert resume==0x638b9fd6
        # Resume the independent continuation with callee-saved state intact.
        for reg in REGS:
            vm.reg_write(reg,0x12345678)
    step(resume,RETURN)
    expected = status
    if outer and status and not (status & 0x00ff0000):
        expected |= 0x00530000
    assert vm.reg_read(UC_ARM_REG_R0)==expected
    assert vm.reg_read(UC_ARM_REG_SP)==SP
    return [selector,status,renderer,expected]


values = (0,1,2,3,9,0x20,0x21,0x22,0x23,0x33,0x10000,0x00530002,0x01000001)
rows = [run(selector,value) for selector in (None,3,5) for value in values]
print(json.dumps({"cases":rows,"backend_calls_executed":0,"log_calls_executed":0},separators=(',',':')))
```
