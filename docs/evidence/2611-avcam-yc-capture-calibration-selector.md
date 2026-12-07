# E2611 — YC capture calibration selector and stored result

The stock capture YC caller at 0x63975e44 reaches 0x6397573c at BL 0x63975f2c. The selector reads the packaged calibration pointer at 0x645a8eb8, which resolves to 0x64336658. With signed profile 7 and a zero flag at bank +0x14b0, the selector returns zero. In the remaining admitted profile 3–7 cases it returns 2 for mode 6 or 17, and otherwise returns the input word. The stock tail entry at 0x63d4394a performs the latter selection. The caller stores the returned word at output +0x4c at 0x63975f34.

Each stock extraction produced 525 observed original caller windows and 525 hook-free controls, with a 64-instruction bound. The verifier checks the complete guarded output, SP and the native continuation against the piecewise model. Profile, mode, input and calibration flag are staged. [E2614](2614-avcam-yc-capture-profile-layout-and-selector-field-production.md) connects the capture owner's own loads to this call and tests out-of-domain controls up to their diagnostic calls.

The native entry and the 76-byte fixed S9R key are both 0x6397573c. The fixed bytes hash to ea25cd19d0e49831ca5225733f787d1d12bb98dd066433e52dcd543103913fab. The grade search included both 3f861ca7 and 72a561c6. [E2262](2262-avcam-photographic-iso-selection.md) lists this address in its execution allowlist and credits the separate 0x63d43b58 entry. The associated tail entry lacks a separate fixed row. This record moves the selector from UNMAPPED to DECOMPILED. Runtime production of the input profile and diagnostic continuation remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_capture_selector; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_capture_selector.py` | `fb191192e971d4f6a8acc32ce48dc36153eb52717c69076997025336721dd243` |

## yc_capture_selector.py

```python
"""Replay the ordinary YC calibration selector and original publication."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
SITE, END = 0x63975f2c, 0x63975f36
ENTRY, TAIL = 0x6397573c, 0x63d4394a
SLOT, BANK = 0x645a8eb8, 0x64336658
OUT, INPUT, SP = 0x15000000, 0x15001000, 0x15002800
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def replay(image, observed):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in sorted({address & ~4095 for address in (SITE, ENTRY, TAIL, SLOT, BANK + 0x14b0)}):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page - BASE:page - BASE + 4096])
    vm.mem_map(OUT, 0x3000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    seen = set()

    def trace(_, address, size, data):
        assert (SITE <= address < END or ENTRY <= address < 0x6397576c
                or address == 0x63975778 or TAIL <= address < 0x63d43956), hex(address)
        seen.add(address)

    if observed:
        vm.hook_add(u.UC_HOOK_CODE, trace)
    assert unpack("<I", vm.mem_read(SLOT, 4))[0] == BANK
    transcript = sha256()
    count = 0
    for profile, flag, value, mode in product(
        range(3, 8), (0, 1, 255), (0, 1, 2, 0x80000000, 0xffffffff), (0, 5, 6, 7, 16, 17, 18)
    ):
        vm.mem_write(BANK + 0x14b0, bytes([flag]))
        vm.mem_write(OUT, b"\xa5" * 128)
        vm.mem_write(INPUT + 0x9a4, pack("<I", 0x13572468))
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        for reg, word in ((0, profile), (1, value), (2, mode), (4, OUT), (7, INPUT)):
            vm.reg_write(R[reg], word)
        vm.emu_start(SITE | 1, END, count=64)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert vm.reg_read(R[1]) == 0x13572468
        expected = 0 if profile == 7 and flag == 0 else (2 if mode in (6, 17) else value)
        output = bytes(vm.mem_read(OUT, 128))
        assert output == b"\xa5" * 76 + pack("<I", expected) + b"\xa5" * 48
        transcript.update(pack("<5I", profile, flag, value, mode, expected))
        count += 1
    return count, transcript.hexdigest(), sorted(map(hex, seen))


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    logical = verify_index(sys.argv[2])
    with sqlite3.connect(f"file:{sys.argv[2]}?mode=ro", uri=True) as db:
        row = db.execute("SELECT size,region,origins FROM function WHERE va=?", (ENTRY,)).fetchone()
        assert row == (76, "code", "prologue")
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site, mnemonic, target in ((SITE, "bl", ENTRY), (0x63975768, "b.w", TAIL)):
        insn, = decoder.disasm(image[site - BASE:site - BASE + 4], site)
        assert (insn.mnemonic, insn.op_str) == (mnemonic, f"#{target:#x}")
    observed, control = replay(image, True), replay(image, False)
    assert observed[:2] == control[:2] and not control[2]
    print(json.dumps(dict(image=IMAGE_SHA256, index=logical, observed=observed, hook_free=control,
                          row_sha256=sha256(image[ENTRY-BASE:ENTRY-BASE+76]).hexdigest()), indent=2))


if __name__ == "__main__":
    main()
```
