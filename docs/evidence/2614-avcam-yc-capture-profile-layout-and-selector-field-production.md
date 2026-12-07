# E2614 — Capture YC profile, layout and selector input fields

## Original argument production and publication

The corrected [E2450](2450-avcam-makernote-parent-field-windows.md) index identifies capture owner `0x63975e44` as the caller at BL `0x63975f2c`. [E2576](https://github.com/YoungTeurus/bionz-x-research/blob/72a561c6aebcd8c05982268c3474b8a68eee6d70/docs/evidence/2576-avcam-yc-knot-bracket-selection-and-capture-adjustment.md) independently identifies its photographic path through its stock capture label and later noise-reduction publication. Replay begins at the owner entry before its prologue. The owner preserves its incoming profile in r9 and copies it to r0. It loads the value from input +0x194 and mode from input +0x1e0. It also writes mode to output +4 and profile to output +0x44. The caller publishes the selector result to output +0x4c at `0x63975f34`.

Both stock extracts resolve bank slot `0x645a8eb8` to `0x64336658`. The unmodified bank has zero at both +0x10e9 and +0x14b0. Layout byte +0x10e9 chooses the earlier output +0x0a source. Layout 0 copies input +0x4c3c, layout 1 writes zero, and layout 2 copies input +0x2d50. The other layouts tested reach diagnostic BL `0x63975e9a` before the selector runs. The stock bank and instruction bytes come from the extracts. Input records use synthetic field values at offsets established by native loads. The nonstock bank bytes are private guest fixture overlays.

The selector uses signed comparisons to admit profiles 3 through 7. A profile of 7 with bank byte +0x14b0 equal to zero returns zero. All other admitted cases return 2 for full-word mode 6 or 17 and return the input word otherwise. The mode 0x106 control verifies that matching the low byte of mode 6 is insufficient. Tested out-of-domain profiles include INT32_MIN, −1, 0, 2, 8, 259 and INT32_MAX. They stop at `0x63975772` before dispatch, with the low profile byte in r1 and no selector publication. Profile 259 verifies that low-byte aliasing to profile 3 does not admit it. No diagnostic target is mapped.

Each extraction and profile executes 1,350 normal windows from the original owner entry, 1,890 pre-diagnostic signed-profile stops and 1,080 pre-diagnostic layout stops. The verifier uses a 128-instruction bound, checks the entire 128-byte output and the source buffer, and checks SP and the selector result on normal paths. Each profile includes 540 cases in which both relevant calibration bytes equal their packaged values. The enclosing capture owner remains active at the normal continuation.

[E2611](2611-avcam-yc-capture-calibration-selector.md) accounts for the single 76-byte S9R selector at 0x6397573c. This record adds zero grade credit. The caller-staged record establishes the native field routing. A populated runtime capture record, the computation of the incoming profile, and return from the diagnostic path remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_capture_source; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_capture_source.py` | `4d3d26ece417e44f3c054849d2b61d4c54c74f9d09e7804134bcabd863143550` |

## yc_capture_source.py

```python
"""Verify the stock capture YC prefix, selector and publication."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
START, END, ENTRY, TAIL = 0x63975e44, 0x63975f36, 0x6397573c, 0x63d4394a
BAD_PROFILE, BAD_BANK = 0x63975772, 0x63975e9a
SLOT, BANK = 0x645a8eb8, 0x64336658
OUT, INPUT, SP = 0x15000000, 0x15001000, 0x15008800
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
HALVES = {8: 0x1e3e, 12: 0x4180, 14: 0x4182, 0x34: 0x3c4c, 0x36: 0x1e5a}
WORDS = {4: 0x1e0, 0x10: 0x6384, 0x14: 0x64, 0x18: 0x7a4,
         0x24: 0x4ac8, 0x30: 0x1d8, 0x38: 0x6600}


def replay(image, observed):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {a & ~4095 for a in (START, 0x63976038, ENTRY, TAIL, SLOT, BANK + 0x10e9, BANK + 0x14b0)}
    assert 0x6393ff0c & ~4095 not in pages
    for page in sorted(pages):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page - BASE:page - BASE + 4096])
    vm.mem_map(OUT, 0x9000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    seen = set()
    allowed = set()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for start, stop in ((START, END), (ENTRY, 0x6397577a), (TAIL, 0x63d43956)):
        allowed.update(i.address for i in md.disasm(image[start-BASE:stop-BASE], start))

    def trace(_, pc, size, data):
        assert pc in allowed and pc not in (BAD_PROFILE, BAD_BANK), hex(pc)
        seen.add(pc)

    if observed:
        vm.hook_add(u.UC_HOOK_CODE, trace)
    assert unpack_from("<I", vm.mem_read(SLOT, 4))[0] == BANK
    digest = sha256()
    counts = dict(normal=0, invalid_profile=0, invalid_bank=0, stock_bank=0)
    stock = tuple(image[BANK + offset - BASE] for offset in (0x10e9, 0x14b0))
    cases = product(
        (-2147483648, -1, 0, 2, 3, 4, 5, 6, 7, 8, 259, 2147483647),
        (stock, (0, 1), (1, 0), (1, 1), (2, 0), (2, 255), (3, 0), (255, 0)),
        (0, 5, 6, 7, 16, 17, 18, 0x106, 0xffffffff),
        (0, 1, 2, 0x80000000, 0xffffffff),
    )
    for profile, (layout, flag), mode, value in cases:
        source = bytearray(b"\x73" * 0x7000)
        for offset in {*WORDS.values(), 0x194, 0x9a4}:
            pack_into("<I", source, offset, (offset * 0x1020305) & 0xffffffff)
        for offset in {*HALVES.values(), 0x4c3c, 0x2d50}:
            pack_into("<H", source, offset, offset ^ 0xabcd)
        pack_into("<I", source, 0x194, value)
        pack_into("<I", source, 0x1e0, mode)
        vm.mem_write(INPUT, bytes(source))
        vm.mem_write(OUT, b"\xa5" * 128)
        vm.mem_write(SP - 128, b"\x64" * 256)
        vm.mem_write(BANK + 0x10e9, bytes([layout]))
        vm.mem_write(BANK + 0x14b0, bytes([flag]))
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, 0x14000001)
        for reg, word in enumerate((OUT, profile & 0xffffffff, INPUT, 0x13572468)):
            vm.reg_write(R[reg], word)
        stop = BAD_BANK if layout > 2 else BAD_PROFILE if not 3 <= profile <= 7 else END
        vm.emu_start(START | 1, stop, count=128)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP - 64 - (16 if stop == BAD_PROFILE else 0)
        expected = bytearray(b"\xa5" * 128)
        pack_into("<I", expected, 0, 0x13572468)
        expected[4:8] = source[0x1e0:0x1e4]
        expected[8:10] = source[0x1e3e:0x1e40]
        if stop == BAD_BANK:
            counts["invalid_bank"] += 1
        else:
            expected[10:12] = (source[0x4c3c:0x4c3e], b"\0\0", source[0x2d50:0x2d52])[layout]
            for fields, size in ((HALVES, 2), (WORDS, 4)):
                for dest, offset in fields.items():
                    expected[dest:dest+size] = source[offset:offset+size]
            for dest in (0x1c, 0x20, 0x28, 0x40):
                pack_into("<I", expected, dest, 0)
            expected[0x2c] = 0
            expected[0x3c:0x40] = bytes([source[0x7d7], 0, 0, 0])
            pack_into("<I", expected, 0x44, profile & 0xffffffff)
            if stop == BAD_PROFILE:
                counts["invalid_profile"] += 1
                assert vm.reg_read(R[1]) == profile & 255
            else:
                counts["normal"] += 1
                selected = 0 if profile == 7 and flag == 0 else 2 if mode in (6, 17) else value
                pack_into("<I", expected, 0x4c, selected)
                assert vm.reg_read(R[0]) == selected
                assert vm.reg_read(R[1]) == unpack_from("<I", source, 0x9a4)[0]
        counts["stock_bank"] += (layout, flag) == stock
        output = bytes(vm.mem_read(OUT, 128))
        assert output == expected
        assert vm.mem_read(INPUT, len(source)) == source
        digest.update(repr((profile, layout, flag, mode, value, stop)).encode())
        digest.update(output)
    return dict(counts=counts, digest=digest.hexdigest(), pcs=sorted(map(hex, seen)), stock=stock)


image_path, index_path = sys.argv[1:]
image = Path(image_path).read_bytes()
assert __debug__ and sha256(image).hexdigest() == IMAGE_SHA256
logical = verify_index(index_path)
with sqlite3.connect(Path(index_path).resolve().as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("select size,region,origins from function where va=?", (ENTRY,)).fetchall() == [(76, "code", "prologue")]
    assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?", (0x63975f2c,)).fetchall() == [(START, ENTRY, "bl")]
observed, control = (replay(image, flag) for flag in (True, False))
pcs = observed.pop("pcs")
assert pcs and not control.pop("pcs")
assert observed == control
print(json.dumps(dict(image=IMAGE_SHA256, index=logical, observed=observed, hook_free=control, observed_pcs=pcs), indent=2))
```
