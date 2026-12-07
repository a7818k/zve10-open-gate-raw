# E1804 — Subject-result calculator reports

The exact ILCE-6400 2.00 `av-cam.bin` is 16,674,456 bytes at base
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Both original sites supply the string `FC/aed/result_calculator.cpp`
at `0x63f6f2e7` as source metadata. The two formats carry three
distinct S9R tags. `Calc` covers both formats, and
`updateResultByBeta` and `startCalc` each cover one. The raw string
counts match the corrected Phase 0 inventory.

| Original function | Replayed window and call | Exact format |
| --- | --- | --- |
| `0x63b02aa8` | `0x63b02be6` through BL `0x63b02c16` | `0x63f6f304` — `[Calc][updateResultByBeta] beta_scale=%f, gain=%f, lowLimit=%f, HighLimit=%f` |
| `0x63b02d30` | `0x63b02d4e` through BL `0x63b02da6` | `0x63f6f351` — `[Calc][startCalc][A=%d,S=%d] (%3.1f, %3.1f),(%3.1f, %3.1f),(%3.1f, %3.1f)` |

Both windows stop at the original reporter entry `0x63b1d2ec`.
The beta window passes line `0x1ce`, source pointer and format
pointer in `r0–r2`. It converts the binary32 values in
`s16,s17,s18` and the original bits arriving in `r0` to separate
binary64 variadic operands, at `sp+0,+8,+0x10,+0x18` respectively.
The incoming registers are post-call fixtures. The preceding
arithmetic and virtual calls remain outside this contract.

The start window passes line `0x1de`, source pointer, format
pointer and the saved word from `r4` in `r0–r3`. The original
incoming `r0` supplies the second integer in the stack word at
`sp+0`. Bytes `sp+4..+7` are the padding before the first
binary64 stack operand. The six floating values come from
binary32 fields at `r5+0x28,+0x2c,+0x34,+0x38,+0x40,+0x44`.
The original VFP code widens them in that order into aligned
binary64 arguments at `sp+8,+0x10,+0x18,+0x20,+0x28,+0x30`.
The fixture supplies a readable post-call record and the original
call results. The report labels alone do not establish the
meaning of A, S or the three coordinate pairs.

Both windows used eight distinct fixture rotations spanning positive
and negative values, negative zero, and a fractional binary32 value.
The replay checks the source and format, argument registers, exact
read/stack ranges, caller boundary, and each widened binary64
word against independent Python conversion. The three tags support
DECOMPILED for their diagnostic-local contracts. No reporter body,
subject classification, camera output or preceding computation is
credited.

## Reproduction

Run with Python 3.15.2 and Unicorn 2.1.4. The verifier reads only the
supplied image and writes the explicitly named receipt.

```sh
python verify.py --image /path/to/av-cam.bin --out receipt.json
python verify.py --image /path/to/av-cam.bin --out receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

The two receipts were byte-identical with SHA-256
`1891425913d68ca3e7b09572b877ce7e1946a0fe4404f4d8666e5438b607ef86`.

### verify.py

```python
"""Verify the original FC/aed result-calculator report operands."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack, unpack_from

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SOURCE, SINK = 0x63f6f2e7, 0x63b1d2ec
BETA, START = 0x63f6f304, 0x63f6f351
STACK, RECORD = 0x10000000, 0x10001000
SP = STACK+0x800
R = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
RAW_FLOATS = (0x3f800000, 0xc0200000, 0x3dcccccd, 0x46000000,
              0x80000000, 0x40a40000, 0x41640000, 0x3f000000)
OFFSETS = (0x28, 0x2c, 0x34, 0x38, 0x40, 0x44)


def widen(word):
    return unpack("<Q", pack("<d", unpack("<f", pack("<I", word))[0]))[0]


def report(image, entry, call, registers, fields, expected_reads, expected_writes):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {entry & ~4095, SINK & ~4095}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(SP, b"\xa5" * 56)
    if fields:
        vm.mem_map(RECORD, 4096, u.UC_PROT_READ)
        for offset, word in fields:
            vm.mem_write(RECORD+offset, pack("<I", word))
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
    vm.reg_write(arm.UC_ARM_REG_FPSCR, 0)
    for reg, value in registers:
        vm.reg_write(reg, value)
    trace, reads, writes = [], [], []

    def code(cpu, pc, size, _):
        trace.append(pc)
        if pc == SINK:
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == (call+4)|1
            cpu.emu_stop()
        else:
            assert entry <= pc and pc+size <= call+4, hex(pc)

    def read(cpu, kind, addr, size, value, _):
        assert (addr, size) in expected_reads, (hex(addr), size)
        reads.append((addr, size))

    def write(cpu, kind, addr, size, value, _):
        assert any(lo <= addr and addr+size <= hi for lo, hi in expected_writes), (hex(addr), size)
        writes.append((addr, size))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(entry|1, 0, count=48)
    assert trace[-2:] == [call, SINK] and reads == expected_reads
    observed_bytes = [address+index for address, width in writes for index in range(width)]
    expected_bytes = [address for lo, hi in expected_writes for address in range(lo, hi)]
    assert observed_bytes == expected_bytes
    regs = tuple(vm.reg_read(reg) for reg in R[:4])
    return regs, bytes(vm.mem_read(SP, 56)), reads, writes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    image = args.image.read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    forms = {
        SOURCE: b"FC/aed/result_calculator.cpp",
        BETA: b"[Calc][updateResultByBeta] beta_scale=%f, gain=%f, lowLimit=%f, HighLimit=%f",
        START: b"[Calc][startCalc][A=%d,S=%d] (%3.1f, %3.1f),(%3.1f, %3.1f),(%3.1f, %3.1f)",
    }
    for addr, text in forms.items():
        assert image[addr-BASE:addr-BASE+len(text)+1] == text + b"\0"
    for tag, count in ((b"[Calc]", 2), (b"[updateResultByBeta]", 1), (b"[startCalc]", 1)):
        assert image.count(tag) == count

    beta_receipts, start_receipts = [], []
    for i in range(len(RAW_FLOATS)):
        floats = (RAW_FLOATS+RAW_FLOATS)[i:i+4]
        frame = ((arm.UC_ARM_REG_S16, floats[0]), (arm.UC_ARM_REG_S17, floats[1]),
                 (arm.UC_ARM_REG_S18, floats[2]), (R[0], floats[3]))
        regs, stack, reads, writes = report(
            image, 0x63b02be6, 0x63b02c16, frame, (),
            [(0x63b02c94, 4), (0x63b02c98, 4)], [(SP, SP+32)],
        )
        outputs = list(unpack_from("<4Q", stack))
        assert regs[:3] == (0x1ce, SOURCE, BETA) and outputs == list(map(widen, floats))
        assert stack[32:] == b"\xa5" * 24
        beta_receipts.append(dict(inputs=floats, reporter_args=regs[:3], output_bits=outputs,
                                  call=0x63b02c16, stop=SINK, reads=reads, writes=writes))

        floats = (RAW_FLOATS+RAW_FLOATS)[i:i+6]
        field_values = tuple(zip(OFFSETS, floats, strict=True))
        a, s = 0x120001+i, 0x80000200+i
        frame = ((R[4], a), (R[0], s), (R[5], RECORD))
        regs, stack, reads, writes = report(
            image, 0x63b02d4e, 0x63b02da6, frame, field_values,
            [(0x63b02db8, 4), (0x63b02dbc, 4), *((RECORD+o, 4) for o in OFFSETS)],
            [(SP, SP+4), (SP+8, SP+56)],
        )
        outputs = list(unpack_from("<6Q", stack, 8))
        assert regs == (0x1de, SOURCE, START, a) and unpack_from("<I", stack)[0] == s
        assert stack[4:8] == b"\xa5"*4 and outputs == list(map(widen, floats))
        start_receipts.append(dict(fields=field_values, reporter_args=regs, first_stack_word=s,
                                   output_bits=outputs, call=0x63b02da6, stop=SINK, reads=reads, writes=writes))

    args.out.write_text(json.dumps(dict(source_sha256=SHA, updateResultByBeta=beta_receipts,
                                         startCalc=start_receipts), separators=(",", ":"))+"\n")
    print("Verified 16 original report cases across the two formats")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    main()
```
