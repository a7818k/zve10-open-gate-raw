# E1854 — THM proxy interlace metadata report

The pinned ILCE-6400 v2.00 stock flat image contains the nominal
format `[AR PROXY  ][THM]mark:%llu,thm:%llu,change_gop_mode:%llu,marker_id:%d`
at 0x63eb93c7. The original reporting block contains the source literal
`enc/sfmc_enc_timing_i_proxy_interlace.cpp` at 0x63eb92f6. The format
address is formed at 0x6369e2f4 and the report call is at 0x6369e31e.
The replay begins at 0x6369e2e2 with r5 pointing to a staged record.
It stops at 0x63d5ad58 before executing any reporter instructions.

| Printed field | Record offset | Source width | Outgoing stack offset |
| --- | --- | --- | --- |
| mark | 0x00 | 64 bits | 0x18 |
| thm | 0x08 | 64 bits | 0x20 |
| change_gop_mode | 0x10 | 64 bits | 0x28 |
| marker_id | 0x18 | 8 bits | 0x30 |

The first three operands are original little-endian ARM word pairs,
stored on eight-byte stack boundaries after the format and an untouched
four-byte alignment slot. The original loads the last operand with
LDRB and stages the resulting zero-extended word. The verifier checks
the allowed reads, ordered writes, alignment slot, exact format pointer,
argument registers, and return address. The three fixtures include all
zeros, independently distinguishable nonzero high and low words, and a
byte with its high bit set.

The names come from the format. This window only forwards the raw
numeric fields and does not establish their units, where the record was
produced, or what the encoder does with the values.

THM is UNMAPPED in S9R on main 2dd26d4. Recommend LOCATED for 1 of 13
indexed formats. The stock normal-path literal at 0x63eb7c54 has the same
substitutions and a different prefix, but its original argument
preparation was not established. The 11 remaining formats are outside
this nominal report analysis. E1800, E1836, and E1841 are distinct
report families and do not contribute coverage here.

Run `python verify.py /path/to/av-cam.bin` with Python 3.15.2 and Unicorn
2.1.4. The 16,674,456-byte image SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The two output receipts match at SHA-256
`1a810f11bacebb771da3f1a16e6032dcf48d032c0a04c5602ac20e0cc4690f14`.

### verify.py

```python
"""Replay only the original proxy THM metadata argument preparation."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, CALL, STOP = 0x6369E2E2, 0x6369E31E, 0x63D5AD58
STACK, RECORD, CONTEXT = 0x10000000, 0x10001000, 0x10002000
SOURCE, FMT = 0x63EB92F6, 0x63EB93C7
FMT_TAIL = b"[THM]mark:%llu,thm:%llu,change_gop_mode:%llu,marker_id:%d\0"


def verify(image):
    if not __debug__:
        raise RuntimeError("Run without -O to retain replay assertions")
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == DIGEST
    for addr, expected in [(FMT, b"[AR PROXY  ]" + FMT_TAIL),
                           (0x63EB7C54, b"[AR NORMAL ]" + FMT_TAIL),
                           (SOURCE, b"enc/sfmc_enc_timing_i_proxy_interlace.cpp\0")]:
        assert image[addr-BASE:addr-BASE+len(expected)] == expected
    fixtures = (
        (0x0000000142345678, 0x0000000256781234, 0x0000000345671234, 9),
        (0, 0, 0, 0),
        (0x0000000482345678, 0x0000000696781234, 0x00000008a5671234, 231),
    )
    cases = []
    for mark, thumb, mode, marker in fixtures:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in {ENTRY & ~4095, STOP & ~4095}:
            vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(page, image[page-BASE:page-BASE+4096])
        vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(STACK, b'\xa5'*4096)
        vm.mem_map(RECORD, 4096, u.UC_PROT_READ)
        vm.mem_write(RECORD, pack("<QQQB", mark, thumb, mode, marker))
        for reg, value in ((arm.UC_ARM_REG_SP, STACK), (arm.UC_ARM_REG_R0, 5),
                           (arm.UC_ARM_REG_R4, CONTEXT), (arm.UC_ARM_REG_R5, RECORD)):
            vm.reg_write(reg, value)
        seen, reads, stores = [], [], []

        def code(cpu, pc, width, _):
            seen.append(pc)
            if pc == STOP:
                cpu.emu_stop()
            else:
                assert ENTRY <= pc < pc+width <= CALL+4

        def read(cpu, kind, addr, width, value, _):
            assert (addr, width) in {(0x6369E330, 4), (0x6369E334, 4), (RECORD+24, 1)} or (
                RECORD <= addr < addr+width <= RECORD+24 and width == 4 and addr % 4 == 0)
            reads.append((addr, width))

        def store(cpu, kind, addr, width, value, _):
            assert STACK <= addr < addr+width <= STACK+52 and width == 4 and addr % 4 == 0
            stores.append((addr-STACK, value & 0xffffffff))

        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ, read)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, store)
        vm.emu_start(ENTRY | 1, 0, count=40)
        assert seen[-2:] == [CALL, STOP]
        assert vm.reg_read(arm.UC_ARM_REG_LR) == (CALL+4) | 1
        assert reads == [(0x6369E330, 4), (0x6369E334, 4)] + [
            (RECORD+n, 4) for n in range(0, 24, 4)] + [(RECORD+24, 1)]
        live = tuple(vm.reg_read(r) for r in (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1,
                                            arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3))
        assert live == (CONTEXT, 0x57, 2, 0)
        words = unpack("<6I", pack("<QQQ", mark, thumb, mode))
        assert stores == list(zip((0,8,12,16,24,28,32,36,40,44,48,4),
                                  (1,SOURCE,0x70,FMT,*words,marker,5)))
        assert unpack("<13I", vm.mem_read(STACK,52)) == (1,5,SOURCE,0x70,FMT,
                                                       0xa5a5a5a5,*words,marker)
        cases.append({"operands": (mark, thumb, mode, marker), "stack_writes": stores})
    return {"image_sha256": DIGEST, "call": hex(CALL), "stop": hex(STOP), "cases": cases}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```
