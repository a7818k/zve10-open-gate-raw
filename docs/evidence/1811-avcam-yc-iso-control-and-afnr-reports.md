# E1811 — YC ISO-control and AFNR reports

The replay uses the packaged 16,674,456-byte ILCE-6400 2.00
`av-cam.bin` at `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The three tags are distinct S9R entries in baseline `ec44286`.
`YC` and `NLAP` share the same five original formats. The replay
qualifies their two ordinary ISO reports and returns LOCATED for
each tag. It counts the reports once. The other three strings
describe Open Error, Param and Close Error and remain unqualified.

## YC and NLAP

The original Thumb helper at `0x639752a2` reads a context pointer
at `[r3+r2]`. For the verified nonzero-override branch, its byte
at offset `0x1e` produces a Boolean equal to `override == 2`.
A separate byte at offset `0x11` gates the report with exact value
8. The gate-clear path returns the Boolean to the private LR
sentinel. For gate 8, the helper reads the unsigned halfword at
the original incoming `r0` and passes it in `r1` as
`iso_cont`. The format in `r0` selects the observed Boolean.

| Original format | VA | PC building format | Call and stop |
| --- | --- | --- | --- |
| `YC: [YC][NLAP]isNLAP:true, iso_cont=0x%04x` | `0x63f24e00` | `0x63975328` | BL `0x63975330` to `0x6393ff0c` |
| `YC: [YC][NLAP]isNLAP:false, iso_cont=0x%04x` | `0x63f24e2b` | `0x6397532e` | same |

The 80 choices independently vary the nonzero override, gate and
ISO-control halfword, including noncanonical overrides and
high-bit halfwords. Sixteen cases reach the original logger and
64 return directly. The zero-override branch, ISO units and
subsequent noise processing are outside the replay.

## AFNR

The two original formats both use reporter `0x63c154f4`.

| Original format | VA | Original window | Call |
| --- | --- | --- | --- |
| `[ADF][AFNR]StartExecAfnr:%x` | `0x63e8627f` | `0x635ecbe8` | BL `0x635ecbf2` |
| `[ADF][AFNR]StopExecAfnr` | `0x63e8629b` | `0x635ecc14` | BL `0x635ecc1a` |

Start forwards the earlier call's full 32-bit result from `r0`
to `r1` and resolves the format in `r0`. Five fixtures vary
that word independently. Stop passes the format in `r0` and
has no substitution operand. Both original format handoffs
support DECOMPILED for the AFNR reporting contract. The start
value's upstream source and the AFNR operation remain outside
this record. The verifier does not enter either reporter or
simulate a return.

## Reproduction

Use Python 3.15.2 and Unicorn 2.1.4.

```sh
python verify.py /path/to/av-cam.bin receipt.json
python verify.py /path/to/av-cam.bin receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

The verifier asserts raw bracket-tag counts, original strings,
exact reads and caller boundaries, output arguments and ordered
stack writes. It permits only the listed original and private
fixture accesses.

The two receipts are byte-identical, SHA-256
`d0863dc098d4b049c490829dfe7fc5497e9c902ac81bf514cad0b839d115b307`.

### verify.py

```python
"""Replay original YC ISO and AFNR diagnostic arguments."""
import argparse
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack

from unicorn import (
    Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
)
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_LR, UC_ARM_REG_SP,
)

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, RECORD, TABLE, CONTEXT, RETURN = (0x10000000 + 4096 * i for i in range(5))
SP = STACK + 0x800
YC_LOG, ADF_LOG = 0x6393ff0c, 0x63c154f4
FORMATS = {
    0x63f24e00: b"YC: [YC][NLAP]isNLAP:true, iso_cont=0x%04x",
    0x63f24e2b: b"YC: [YC][NLAP]isNLAP:false, iso_cont=0x%04x",
    0x63e8627f: b"[ADF][AFNR]StartExecAfnr:%x",
    0x63e8629b: b"[ADF][AFNR]StopExecAfnr",
}


def replay(data, entry, end, stop, previous, registers, fields, reads, stack_access=False):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in {entry & ~4095, stop & ~4095}:
        vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        if page != RETURN:
            vm.mem_write(page, data[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
    for page in {address & ~4095 for address, _ in fields}:
        vm.mem_map(page, 4096, UC_PROT_READ)
    for address, payload in fields:
        vm.mem_write(address, payload)
    vm.reg_write(UC_ARM_REG_SP, SP)
    vm.reg_write(UC_ARM_REG_LR, RETURN | 1)
    for register, value in registers:
        vm.reg_write(register, value)
    pcs, seen_reads, seen_writes = [], [], []

    def code(cpu, pc, size, _):
        pcs.append(pc)
        if pc == stop:
            cpu.emu_stop()
        else:
            assert entry <= pc and pc + size <= end, hex(pc)

    def read(cpu, kind, address, size, value, _):
        if stack_access and SP - 16 <= address < address + size <= SP:
            return
        assert (address, size) in reads, (hex(address), size)
        seen_reads.append((address, size))

    def write(cpu, kind, address, size, value, _):
        assert stack_access and SP - 16 <= address < address + size <= SP
        seen_writes.append((address, size))

    vm.hook_add(UC_HOOK_CODE, code)
    vm.hook_add(UC_HOOK_MEM_READ, read)
    vm.hook_add(UC_HOOK_MEM_WRITE, write)
    vm.emu_start(entry | 1, 0, count=48)
    assert pcs[-2:] == [previous, stop]
    assert seen_reads == reads
    assert seen_writes == ([(SP-16+i, 4) for i in range(0, 16, 4)] if stack_access else [])
    assert vm.reg_read(UC_ARM_REG_SP) == (SP-16 if stop == YC_LOG else SP)
    if stop != RETURN:
        assert vm.reg_read(UC_ARM_REG_LR) == (previous+4) | 1
    return tuple(vm.reg_read(reg) for reg in (UC_ARM_REG_R0, UC_ARM_REG_R1))


def yc_cases(data):
    result = []
    for flag, gate, iso in product((1, 2, 3, 255), (0, 7, 8, 9, 255), (0, 0x507, 0xbeef, 0xffff)):
        enabled = int(flag == 2)
        fields = [(TABLE+4, pack("<I", CONTEXT)), (CONTEXT+0x1e, bytes([flag])),
                  (CONTEXT+0x11, bytes([gate])), (RECORD, pack("<H", iso))]
        reads = [(TABLE+4, 4), (CONTEXT+0x1e, 1), (CONTEXT+0x11, 1)]
        stop, previous = RETURN, 0x63975336
        if gate == 8:
            reads += [(RECORD, 2), (0x63975344 if enabled else 0x63975348, 4)]
            stop, previous = YC_LOG, 0x63975330
        args = replay(data, 0x639752a2, 0x63975338, stop, previous,
                      ((UC_ARM_REG_R0, RECORD), (UC_ARM_REG_R2, 4), (UC_ARM_REG_R3, TABLE)),
                      fields, reads, stack_access=True)
        if gate == 8:
            assert args == (0x63f24e00 if enabled else 0x63f24e2b, iso)
        else:
            assert args[0] == enabled
        result.append(dict(flag=flag, gate=gate, iso=iso, stop=stop, args=args, reads=reads))
    return result


def afnr_cases(data):
    result = []
    for word in (0, 1, 0x81, 0xabc726f0, 0xffffffff):
        reads = [(0x635ecc04, 4), (0x635ecc08, 4)]
        args = replay(data, 0x635ecbe8, 0x635ecbf6, ADF_LOG, 0x635ecbf2,
                      ((UC_ARM_REG_R0, word),), (), reads)
        assert args == (0x63e8627f, word)
        result.append(dict(window=0x635ecbe8, word=word, stop=ADF_LOG, args=args, reads=reads))
    reads = [(0x635ecc30, 4), (0x635ecc34, 4)]
    args = replay(data, 0x635ecc14, 0x635ecc1e, ADF_LOG, 0x635ecc1a, (), (), reads)
    assert args[0] == 0x63e8629b
    result.append(dict(window=0x635ecc14, stop=ADF_LOG, args=args[:1], reads=reads))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    data = args.image.read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == SHA
    for address, label in FORMATS.items():
        assert data[address-BASE:address-BASE+len(label)+1] == label + b"\0"
    for tag, count in ((b"[YC]", 5), (b"[NLAP]", 5), (b"[AFNR]", 2)):
        assert data.count(tag) == count
    yc, afnr = yc_cases(data), afnr_cases(data)
    args.out.write_text(json.dumps(dict(source_sha256=SHA, yc=yc, afnr=afnr), separators=(",", ":"))+"\n")
    print(f"Verified {len(yc)} YC and {len(afnr)} AFNR cases")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    main()
```
