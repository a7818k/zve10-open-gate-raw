# E1878 — Three panorama report tags

The ILCE-6400 v2.00 updater image has 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns all three tags to S9R. The replay covers eight of eight formats for `UpdateSweepCanvas` and the sole format of each of `Panorama` and `panoramaSRotateLeftStitchImage`. These three tags advance to LOCATED. The bodies of the diagnostic callees and the producers of the incoming status values remain open.

| S9R tag | Original observation | Replay limit |
| --- | --- | --- |
| UpdateSweepCanvas | Eight distinct format strings from `0x63f089e5` through `0x63f08b3a` reach calls to `0x638bb910`. At `0x638bb52c`, the operands are the preceding result, constant `0x40`, and a zero-extended record byte. At `0x638bb586` the status is recorded at word +12 only on a nonzero input and zero prior value. At `0x638bb5fe` the first nonzero of two incoming statuses is forwarded. Both zero bypasses that end report. | Independent original instruction windows; each stops before its logger or at the observed bypass. |
| panoramaSRotateLeftStitchImage | `0x638be39a..0x638be3a0` computes the exact format address `0x63f09b78` using the original pool word and PC, and forwards the full word from r5. Four tested status words remain distinct. | The window begins at the report preparation. The preceding producer and composition output are unverified. |
| Panorama | `0x638c3aba..0x638c3ad0` reaches the call with constant 150 only when a word is 7, a byte is zero and a second word is nonzero. The separate original window after that call computes `0x63f0a888` and supplies the CAPTURE_START label at `0x638c3ad8`. | The two windows are separated by an unexecuted callee. Physical capture state and the callee's effect are unknown. |

The 91 bounded cases check all ten NUL-terminated formats against the pinned image. They check original branch destinations, declared call operands, and the only permitted store. Source-file reports use `still_cnt_panoramaSweep.cpp` at `0x63f08903`. Earlier E0782 covers other panorama stages and E1867 covers rotation-result geometry. There is no added credit for their functions or for the generic DEBUG/Debug tokens.

## Reproduction

Save the verifier below as `verify.py`. Use Python with Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python verify.py --image path/to/av-cam.bin --out receipt.json
```

Two separately extracted copies of the identity-matched updater input yielded byte-identical receipts with SHA-256 `61bb0abab20d8c7861a36237e516720fcc15cb920ab1e2861b231f5c905041f6`.

### verify.py

```python
"""Check the stock panorama report operands in isolated Thumb instruction windows."""
import argparse
import hashlib
import json
from itertools import product
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import (
    UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R8,
)

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DATA, AUX = 0x10000000, 0x10001000
R0, R1, R2, R3, R4, R5, R8 = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                 UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
                                 UC_ARM_REG_R8)
LOG = 0x638BB910
FILE = 0x63F08903
FORMATS = {
    0x63F089E5: "[UpdateSweepCanvas] UnitOpen() Err: 0x%08x : %s:%d",
    0x63F08A18: "[UpdateSweepCanvas] Err: 0x%08x, status: 0x%08x ReqID: 0x%04x",
    0x63F08A56: "[UpdateSweepCanvas] Err! %s:%d",
    0x63F08A75: "[UpdateSweepCanvas] seq_brcEncode() Err! %s:%d",
    0x63F08AA4: "[UpdateSweepCanvas] SWEEP_ERROR Err: 0x%08x, ReqID: 0x%04x",
    0x63F08ADF: "[UpdateSweepCanvas] SWEEP_ERROR! %s:%d",
    0x63F08B06: "[UpdateSweepCanvas] UnitClose() Err: 0x%08x : %s:%d",
    0x63F08B3A: "[UpdateSweepCanvas] End  err: 0x%08x",
    0x63F09B78: "[panoramaSRotateLeftStitchImage][Debug] End  err: 0x%08x",
    0x63F0A888: "FW: [Panorama][DEBUG]CAPTURE_START",
}


def verify(image):
    assert len(image) == 16674456 and hashlib.sha256(image).hexdigest() == SHA
    def string(address):
        off = address - BASE
        return image[off:image.index(b"\0", off)].decode("ascii")
    assert string(FILE) == "still_cnt_panoramaSweep.cpp"
    for address, expected in FORMATS.items():
        assert string(address) == expected
    code = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    chip = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in (0x638BB000, 0x638BE000, 0x638C3000):
        chip.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        chip.mem_write(page, image[page-BASE:page-BASE+4096])
    chip.mem_map(DATA, 8192)
    writes = []
    chip.hook_add(UC_HOOK_MEM_WRITE, lambda uc, kind, address, size, value, user:
                  writes.append((address, size, value)))
    original = chip.context_save()
    receipts = []
    def case(start, stop, registers, arguments=(), call=None, memory=(), stores=()):
        chip.context_restore(original)
        for reg, value in registers.items():
            chip.reg_write(reg, value)
        for address, size, value in memory:
            chip.mem_write(address, value.to_bytes(size, "little"))
        writes.clear()
        chip.emu_start(start | 1, stop, count=24)
        assert chip.reg_read(UC_ARM_REG_PC) == stop, (hex(start), hex(stop))
        actual = tuple(chip.reg_read(r) for r in (R0, R1, R2, R3)[:len(arguments)])
        assert actual == arguments and writes == list(stores), (hex(start), actual, writes)
        if call is not None:
            ins = next(code.disasm(image[stop-BASE:stop-BASE+4], stop))
            assert ins.mnemonic == "bl" and int(ins.op_str.lstrip("#"), 0) == call
        receipts.append([hex(start), hex(stop), list(actual), list(writes)])

    for status in (0, 1, 0x80000011, 0xFFFFFFFF):
        for start, report, bypass, fmt, line in (
            (0x638BB206, 0x638BB258, 0x638BB21E, 0x63F089E5, 0x152),
            (0x638BB5A8, 0x638BB5BA, 0x638BB5C2, 0x63F08B06, 0x298),
        ):
            if status:
                case(start, report, {R0: status}, (fmt, status, FILE, line), LOG)
            else:
                case(start, bypass, {R0: status})
        for identifier in (0, 0x81, 0xFF):
            record = ((DATA, 1, identifier),)
            if status:
                case(0x638BB51E, 0x638BB52C, {R0: status, R5: DATA},
                     (0x63F08A18, status, 0x40, identifier), LOG, record)
            else:
                case(0x638BB51E, 0x638BB540, {R0: 0, R5: DATA}, memory=record)
            for earlier in (0, 0x1001):
                memory = record + ((AUX+12, 4, earlier),)
                regs = {R3: AUX, R4: status, R5: DATA}
                if status and not earlier:
                    case(0x638BB576, 0x638BB586, regs, (0x63F08AA4, status, identifier),
                         LOG, memory, ((AUX+12, 4, status),))
                else:
                    case(0x638BB576, 0x638BB59A, regs, memory=memory)
        for secondary in (0, 2, 0xFEEDBEEF):
            selected = status or secondary
            if selected:
                case(0x638BB5E8, 0x638BB5FE, {R4: status, R5: secondary},
                     (0x63F08B3A, selected), LOG)
            else:
                case(0x638BB5E8, 0x638BB602, {R4: status, R5: secondary})
        case(0x638BE39A, 0x638BE3A0, {R5: status}, (0x63F09B78, status), LOG)

    for start, stop, fmt, line in (
        (0x638BB280, 0x638BB53C, 0x63F08A56, 0x1A0),
        (0x638BB530, 0x638BB53C, 0x63F08A75, 0x270),
        (0x638BB58A, 0x638BB596, 0x63F08ADF, 0x28C),
    ):
        case(start, stop, {}, (fmt, FILE, line), LOG)
    for mode, flag, count in product((6, 7, 8), (0, 1, 0x80), (0, 1, 0xFFFFFFFF)):
        values = ((DATA+0x200, 4, mode), (AUX+0x7E, 1, flag), (DATA+0x1F8, 4, count))
        selected = mode == 7 and flag == 0 and count != 0
        if selected:
            case(0x638C3ABA, 0x638C3AD0, {R4: DATA, R8: AUX}, (0x96,), 0x635DCE50, values)
        else:
            case(0x638C3ABA, 0x638C3ADC, {R4: DATA, R8: AUX}, memory=values)
    case(0x638C3AD4, 0x638C3AD8, {}, (0x63F0A888,), 0x6393FF0C)
    return {"image_sha256": SHA, "cases": len(receipts), "formats": len(FORMATS),
            "native_windows": receipts}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.image.read_bytes())
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(result["cases"], "passed windows across", result["formats"], "formats")
```
