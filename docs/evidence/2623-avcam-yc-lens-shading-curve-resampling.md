# E2623 — In-place resampling of four YC lens-shading curves

The stock YC shading routine applies the same byte scale to four 32-sample calibration curves. Four consecutive BLs in the owner at `0x6398b7d8` target the native resampler entry at `0x639834e4`. The 78-byte fixed row starts at `0x639834ea`. This record advances that row from UNMAPPED to SPEC_READY for its local in-place resampling contract.

## Resampling a curve

The native prefix resolves the pointer slot at `0x645a99a8`. The stock slot contains `0x64335c58`. The routine reads the unsigned scale byte at offset `+0x424` of that calibration record. Scales from 31 through 255 return with every sample intact.

For scales `s` from 0 through 30 the destination index `i` runs from 31 down to 0. With `(q, r) = divmod(i × s, 31)`, the output is the original sample at `q` plus the signed difference to sample `q+1` multiplied by `r`, divided by 31 with truncation toward zero. At each positive index, both input indices are at or below the destination. The descending traversal therefore preserves every operand until the relevant calculation. At index zero the remainder vanishes. The physical read of sample one has no effect on that output. The final curve begins at the original sample zero and ends at the original sample at index `s`.

## Original caller and verification

The caller replay starts at `0x6398ba04` with the remapping gate already loaded as one. Its original instructions compute the bank addresses at offsets `0x104`, `0x124`, `0x144` and `0x164`. All four native calls execute before the window stops at `0x6398ba28`. The upstream gate value, scale and four curve contents are fixtures. [E1946](1946-avcam-yc-shading-curve-interpolation.md) separately traces the preceding interpolation. Physical lens calibration and its image effects remain open.

Each extract ran 1,280 direct calls and 1,280 four-bank windows per observation profile. The cases combine all 256 scale bytes with five curves, including increasing and decreasing sample intervals. A host integer oracle computes every byte from the immutable initial curves. The observer checks bank addresses at native entry and the complete ordered sequence of destination byte writes. The hook-free runs check the final 4 KiB output page, stack guards, restored SP and continuation. The two stock extractions gave byte-identical receipts. A development run stopped in a divider whose declared code range crossed a page boundary. The published verifier maps both code pages and reaches the stock return.

## Fixed ownership

The native body occupies `[0x639834e4, 0x63983530)`. Its six-byte prefix is inside the preceding index span. The fixed row includes eight bytes of trailing literal data. E1946 explicitly withheld separate remapper credit because the native entry had no exact index row. On the parallel photographic branch at `72a561c6`, E2569 credits the enclosing owner. The fixed key, native entry and their Thumb aliases have no earlier separate booking at `3f861ca7`, `72a561c6` or `9e3ebeb6`. This record credits the interior indexed key once.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in shading_resampler; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `shading_resampler.py` | `862aeab835a1344741fc40e3cb83ff1c914244cc730a6180f59aed3cf6fa45a8` |

## shading_resampler.py

```python
"""Replay the stock four-bank YC shading resampler and its local entry."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from index_identity import verify_index, IMAGE_SHA256
import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
ENTRY, KEY = 0x639834e4, 0x639834ea
START, END, OWNER = 0x6398ba04, 0x6398ba28, 0x6398b7d8
SITES = (0x6398ba0c, 0x6398ba14, 0x6398ba1c, 0x6398ba24)
DIV = 0x635d9da0
SLOT, CAL = 0x645a99a8, 0x64335c58
OUT, STACK, RET = 0x10000000, 0x10001000, 0x10002000
SP = STACK + 2048

def replay(image, observed):
    cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    code = ((ENTRY, 0x63983530), (START, END), (DIV, 0x635da034))
    pages = {page: 5 for a, b in code for page in range(a & ~4095, ((b-1) & ~4095)+4096, 4096)}
    pages.update({SLOT & ~4095: 1, (CAL + 0x424) & ~4095: 1, OUT: 3, STACK: 3, RET: 5})
    for addr, perm in pages.items():
        cpu.mem_map(addr, 4096, perm)
        if addr >= BASE:
            cpu.mem_write(addr, image[addr-BASE:addr-BASE+4096])
    regs = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
    calls, writes = [], []
    def step(vm, pc, size, _):
        assert any(a <= pc < pc+size <= b for a,b in code), hex(pc)
        if pc == ENTRY:
            calls.append(vm.reg_read(regs[0]))
    def write(vm, kind, addr, size, value, _):
        if SP-64 <= addr < addr+size <= SP:
            return
        assert size == 1
        writes.append((addr-OUT, value))
    if observed:
        cpu.hook_add(u.UC_HOOK_CODE, step)
        cpu.hook_add(u.UC_HOOK_MEM_WRITE, write)
    digest = sha256()
    count = 0
    for window in (False, True):
        for scale in range(256):
            for fixture in range(5):
                starts = [0x104 + 32*i for i in range(4 if window else 1)]
                before = bytearray(b"\xa5"*4096)
                for bank, offset in enumerate(starts):
                    before[offset:offset+32] = bytes(
                        (i * (fixture*13 + 19) + bank*29 + fixture*73) % 256 for i in range(32))
                expected = before.copy()
                stores = []
                if scale < 31:
                    for offset in starts:
                        for i in reversed(range(32)):
                            q,r = divmod(i*scale,31)
                            first, second = before[offset+q:offset+q+2]
                            product = (second-first)*r
                            delta = (abs(product)//31)*(-1 if product < 0 else 1)
                            expected[offset+i] = first+delta
                            stores.append((offset+i, first+delta))
                cpu.mem_write(OUT, bytes(before))
                cpu.mem_write(STACK, b"\x96"*4096)
                cpu.mem_write(CAL+0x424, bytes([scale]))
                for i,reg in enumerate(regs):
                    cpu.reg_write(reg, 0x12340000+i)
                cpu.reg_write(regs[0], OUT+starts[0])
                cpu.reg_write(regs[3], 1)
                cpu.reg_write(regs[6], OUT)
                cpu.reg_write(arm.UC_ARM_REG_SP, SP)
                cpu.reg_write(arm.UC_ARM_REG_LR, RET|1)
                calls.clear()
                writes.clear()
                stop = END if window else RET
                cpu.emu_start((START if window else ENTRY)|1, stop, count=70000)
                assert cpu.reg_read(arm.UC_ARM_REG_PC) == stop
                assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
                assert cpu.mem_read(OUT,4096) == expected
                assert cpu.mem_read(STACK,2048-64) == b"\x96"*(2048-64)
                assert cpu.mem_read(SP,2048) == b"\x96"*2048
                if observed:
                    assert calls == [OUT+i for i in starts]
                    assert writes == stores
                digest.update(expected)
                count += 1
    return {"cases": count, "output_sha256": digest.hexdigest()}

def main():
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert unpack_from("<I",image,SLOT-BASE)[0] == CAL
    index_digest = verify_index(sys.argv[2])
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select size,region from function where va=?", (KEY,)).fetchall() == [(78,"code")]
        dis = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
        for site in SITES:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall() == [(OWNER,ENTRY,"bl")]
            branch, = dis.disasm(image[site-BASE:site-BASE+4],site)
            assert branch.mnemonic == "bl" and int(branch.op_str[1:],16) == ENTRY
    observed = replay(image, True)
    hook_free = replay(image, False)
    assert observed == hook_free
    print(json.dumps({"index":index_digest,"image":IMAGE_SHA256,"row":hex(KEY),
                      "entry":hex(ENTRY),"sites":[hex(i) for i in SITES],
                      "observed":observed,"hook_free":hook_free}, indent=2))

if __name__ == "__main__":
    main()
```
