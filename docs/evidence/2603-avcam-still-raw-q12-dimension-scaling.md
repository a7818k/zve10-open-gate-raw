# E2603 — Still RAW dimensions after Q12 scaling

The original caller window starts at 0x638d5e82 after the preceding successful operation. It reads positive unsigned width and height from state +0x6afe and +0x6b00, packs them into one word and calls the wrapper at 0x638d5e96. The wrapper unpacks both axes and calls the original leaf at 0x63d376c8. The stock pointer at 0x645a64c8 leads to 0x64333df8. A private fixture sets only the unsigned Q12 factor at record +0x44. For each axis independently, the result is floor(dimension times factor / 4096) modulo 65536. The caller passes its record +0xf4 as the destination for the two little-endian halfwords. The wrapper returns the height. The caller sets state +0xb4 to one before stopping at 0x638d5ea0.

Each extraction runs 160 observed and 160 hook-free cases in fresh machines. Ten positive dimension pairs and eight positive factors cross the floor, unity, and 16-bit truncation boundaries with two destination fills. Zero results from truncation and wraparound results are included. The receipt lists the complete sampled domain. The largest product fits unsigned 32 bits. The observed run covers 47 instruction starts and checks the incoming operands, both linked returns and all ordered writes outside the private stack. Both profiles check output records, caller state, stack scratch and guards, SP and preserved registers. No stub or host execution callback supplies a guest result. The preceding success, caller records, and scale factor are staged. Factor production, reachable scale ranges, and subsequent application behavior remain open.

An initial store observer compared the full register value carried by a halfword-write hook. Masking the reported value to the access width corrected the observer. The independent byte model and readback checks were unchanged.

The fixed wrapper at 0x63d376b2 already carries SPEC_READY at 3f861ca7 and 2a64d01d. Its 54-byte index row contains 50 executable bytes. The arithmetic leaf at 0x639353b4 has 46 executable bytes and lacks a separate fixed row. This record adds zero grade credits.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in still_q12_dimensions; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `still_q12_dimensions.py` | `996fe91abe7e27a6ee3df2b23982b283e50cfaead8f41068ac2acf6eef4baaff` |

## still_q12_dimensions.py

```python
"""Measure the original Still RAW Q12 dimension scaling path."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

import capstone
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635C6000
START, STOP = 0x638D5E82, 0x638D5EA0
WRAPPER, LEAF = 0x63D376B2, 0x639353B4
SLOT, FEATURE = 0x645A64C8, 0x64333DF8
STATE, RECORD, STACK = 0x10000000, 0x10010000, 0x10020000
SP = STACK + 0x800
PAIRS = ((1, 1), (1, 65535), (4095, 4096), (6000, 4000), (6000, 3376),
         (4240, 2832), (17, 9), (32767, 32768), (65535, 32769), (65535, 65535))
SCALES = (1, 255, 4095, 4096, 4097, 8192, 32768, 65535)
SAVED = (arm.UC_ARM_REG_R4, arm.UC_ARM_REG_R5, arm.UC_ARM_REG_R6,
         arm.UC_ARM_REG_R7, arm.UC_ARM_REG_R8, arm.UC_ARM_REG_R9,
         arm.UC_ARM_REG_R10, arm.UC_ARM_REG_R11)
REGS = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)


def main(image_path, index_path):
    assert __debug__
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert unpack_from("<I", image, SLOT - BASE) == (FEATURE,)
    digest = verify_index(index_path)
    with sqlite3.connect(Path(index_path).resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("select * from function where va=?", (WRAPPER,)).fetchall() == [
            (WRAPPER, 54, "code", "prologue")]
        assert db.execute("select * from function where va=?", (LEAF,)).fetchall() == []
        for target, edge in ((WRAPPER, (0x638D5E96, 0x638D5A54)),
                             (LEAF, (0x63D376C8, WRAPPER))):
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",
                              (target,)).fetchall() == [(*edge, "bl")]
    coverage = set()
    outcomes = []
    for observed in (True, False):
        count = 0
        for (width, height), scale, fill in product(PAIRS, SCALES, (0xA5, 0x5A)):
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
            vm.mem_map(BASE, (len(image) + 4095) & ~4095)
            vm.mem_write(BASE, image)
            vm.mem_write(FEATURE + 0x44, pack("<H", scale))
            vm.mem_protect(BASE, (len(image) + 4095) & ~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
            state = bytearray([fill]) * 0x7000
            record = bytearray([fill]) * 0x1000
            stack = bytes([fill]) * 0x1000
            pack_into("<HH", state, 0x6AFE, width, height)
            for address, data in ((STATE, state), (RECORD, record), (STACK, stack)):
                vm.mem_map(address, len(data), u.UC_PROT_READ | u.UC_PROT_WRITE)
                vm.mem_write(address, bytes(data))
            saved = (STATE, 0x55, 0x66, RECORD, 0x88, 0x99, 0xAA, 0xBB)
            for r, value in zip(SAVED, saved):
                vm.reg_write(r, value)
            vm.reg_write(arm.UC_ARM_REG_SP, SP)
            result = tuple((dimension * scale // 4096) % 65536 for dimension in (width, height))
            packed = result[0] | result[1] << 16
            steps = []
            writes = []

            def trace(machine, addr, size, _):
                assert (START <= addr < STOP or WRAPPER <= addr < 0x63D376E4
                        or LEAF <= addr < 0x639353E2), hex(addr)
                coverage.add(addr)
                reg = machine.reg_read
                if addr in (WRAPPER, LEAF, 0x63D376CC, 0x638D5E9A):
                    steps.append(addr)
                if addr == WRAPPER:
                    assert (reg(REGS[0]), reg(REGS[1]), reg(arm.UC_ARM_REG_LR)) == (
                        width | height << 16, RECORD + 0xF4, 0x638D5E9B)
                if addr == LEAF:
                    assert (reg(REGS[0]), reg(REGS[1]), reg(arm.UC_ARM_REG_LR)) == (
                        width, height, 0x63D376CD)
                if addr == 0x63D376CC:
                    assert reg(REGS[0]) == packed
                if addr == 0x638D5E9A:
                    assert reg(REGS[0]) == result[1]

            def store(machine, access, addr, size, value, _):
                if not STACK <= addr < STACK + 0x1000:
                    writes.append((addr, size, value & ((1 << (8 * size)) - 1)))

            if observed:
                vm.hook_add(u.UC_HOOK_CODE, trace)
                vm.hook_add(u.UC_HOOK_MEM_WRITE, store)
            vm.emu_start(START | 1, STOP, count=128)
            assert vm.reg_read(arm.UC_ARM_REG_PC) == STOP
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
            assert tuple(vm.reg_read(r) for r in SAVED) == saved
            assert vm.reg_read(REGS[0]) == result[1]
            pack_into("<I", state, 0xB4, 1)
            pack_into("<HH", record, 0xF4, *result)
            assert vm.mem_read(STATE, len(state)) == state
            assert vm.mem_read(RECORD, len(record)) == record
            after = vm.mem_read(STACK, len(stack))
            assert after[:0x7C8] == stack[:0x7C8] and after[0x800:] == stack[0x800:]
            assert after[0x7D8:0x7DC] == pack("<HH", *result)
            if observed:
                assert steps == [WRAPPER, LEAF, 0x63D376CC, 0x638D5E9A]
                assert writes == [(RECORD + 0xF4, 2, result[0]),
                                  (RECORD + 0xF6, 2, result[1]), (STATE + 0xB4, 4, 1)]
            count += 1
        outcomes.append(count)
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    expected = set()
    bodies = {}
    for start, end in ((START, STOP), (WRAPPER, 0x63D376E4), (LEAF, 0x639353E2)):
        body = image[start - BASE:end - BASE]
        assert image.count(body) == 1
        bodies[hex(start)] = sha256(body).hexdigest()
        expected.update(i.address for i in cs.disasm(body, start))
    assert coverage == expected
    print(json.dumps(dict(image=IMAGE_SHA256, index=digest, bodies=bodies,
                          row_digest=sha256(image[WRAPPER - BASE:WRAPPER - BASE + 54]).hexdigest(),
                          observed=outcomes[0], hook_free=outcomes[1], starts=len(coverage),
                          pairs=PAIRS, scales=SCALES, initial_bytes=[165, 90],
                          unicorn=u.__version__, capstone=capstone.__version__), indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
