# E1824 — Region halfwords and binary32 scaling

The replay uses the packaged ILCE-6400 v2.00 ORIL image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index includes exact Thumb prologue `0x63b02334` at 588 bytes, deterministically assigned to shard 9R. The native BLs at `0x63d99f38`, `0x63d9a038` and `0x63d9a136` target the entry. The first BL prepares two caller-stack arguments and a local geometry record pointer. The address has no overlap with the 46 existing function/proposal ledgers checked.

The ordinary region-scaling slice enters at `0x63b02484` and stops before the next native call at `0x63b024a8`. The fixtures interpret incoming r0 and r3 as width and height. The original copies the low halfword of r0 and scales r3 by the binary32 factor in s16. The upstream producers and coordinate units remain open. Register r7 supplies an opaque region word, and the fixture uses r6 = SP+0x80, matching the ADD at 0x63b02482. The first store pre-decrements this pointer by 0x24. The oracle computes `trunc(binary32(binary32(height) * binary32(scale)))` in the tested range where the result fits u16. The script uses an exact binary64 product of the two binary32 operands before rounding back to binary32. The original performs signed-word to binary32 conversion, binary32 multiply and unsigned conversion toward zero before storing the low halfword.

| Native store PC | Destination | Width | Operand |
| --- | --- | ---: | --- |
| `0x63b02488` | SP+0x5c | 32 bits | Incoming r7 region word |
| `0x63b0249e` | SP+0x64 | 16 bits | Incoming width |
| `0x63b024a4` | SP+0x66 | 16 bits | Rounded binary32 product truncated to u16 |

Six photographic dimension pairs from 640×480 through 6000×4000 are crossed with eight finite scaling factors from 0.25 to 1.5. All 48 cases match the oracle and all 144 ordered stores, including exact PCs and unchanged intermediate and adjacent bytes. Four cases with the binary32 approximation of 0.7 distinguish binary32 rounding before truncation from truncating the unrounded product. For example, height 480 yields 336. The original supplies SP+0x5c as r1 at the next call boundary. The input dimensions, factor and region word are staged live inputs. Their upstream generation and the receiving call are outside the replay.

The containing function is proposed as LOCATED. The bounded interior replay supports the photographic attribution and numerical behavior of this slice.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. The standalone behavior verifier requires only the matching image and Unicorn.

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python verify.py "$image" > receipt.json
python verify.py "$image" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/region-scale-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/region-scale-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

Original code is guest read-only. No data reads are allowed in the slice, and only the declared stack stores are permitted. Execution must reach the exact stop PC within 40 instructions with SP unchanged. The verifier emits no substitute call result. An early fixture set passed the native value checks but had no case distinguishing intermediate binary32 rounding. The final scale set includes that discriminator. Repeat receipts were byte-identical with SHA-256 `f20f159eebf06f4a7af2f0570573e2f2ae57b9a0edd4d28f7cbd0f6b1529a37a`.

### verify.py

```python
"""Verify bounded original photographic region-scale stores."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START, STOP = 0x63b02484, 0x63b024a8
STACK, SP = 0x10000000, 0x10000800
OBJECT = 0x10001000
REGION = 0x0000032c


def f32(value):
    return unpack("<f", pack("<f", value))[0]


def replay(image, width, height, scale):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    page = START & ~4095
    vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)

    initial = b"\x95\xa8\xb1\xcc" * 4
    vm.mem_write(SP+0x5a, initial)
    field_bits = unpack("<I", pack("<f", scale))[0]
    for register, value in (
        (arm.UC_ARM_REG_R0, width), (arm.UC_ARM_REG_R3, height),
        (arm.UC_ARM_REG_R4, OBJECT), (arm.UC_ARM_REG_R6, SP+0x80),
        (arm.UC_ARM_REG_R7, REGION), (arm.UC_ARM_REG_S16, field_bits),
        (arm.UC_ARM_REG_SP, SP), (arm.UC_ARM_REG_FPEXC, 0x40000000),
        (arm.UC_ARM_REG_FPSCR, 0),
    ):
        vm.reg_write(register, value)

    stopped, stores = [], []

    def execute(machine, pc, size, _):
        if pc == STOP:
            stopped.append(pc)
            vm.emu_stop()
        else:
            assert START <= pc and pc+size <= STOP, hex(pc)

    def reject_read(machine, kind, address, size, value, _):
        raise AssertionError((hex(vm.reg_read(arm.UC_ARM_REG_PC)), hex(address), size))

    def write(machine, kind, address, size, value, _):
        assert SP+0x5c <= address < address+size <= SP+0x68
        stores.append((vm.reg_read(arm.UC_ARM_REG_PC), address-SP, size, value))

    vm.hook_add(u.UC_HOOK_CODE, execute)
    vm.hook_add(u.UC_HOOK_MEM_READ, reject_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(START | 1, 0, count=40)
    assert stopped == [STOP] and vm.reg_read(arm.UC_ARM_REG_SP) == SP
    # A binary64 product represents the product of these binary32 operands exactly.
    # Round the product to binary32 once, then truncate the nonnegative result.
    exact_product = f32(height) * f32(scale)
    rounded = f32(exact_product)
    scaled = int(rounded)
    assert 0 < scaled <= 65535
    assert stores == [(0x63b02488,0x5c,4,REGION),
                      (0x63b0249e,0x64,2,width),(0x63b024a4,0x66,2,scaled)]
    expected = bytearray(initial)
    expected[2:6] = pack("<I", REGION)
    expected[10:14] = pack("<HH", width, scaled)
    assert bytes(vm.mem_read(SP+0x5a,16)) == expected
    assert vm.reg_read(arm.UC_ARM_REG_R0) == OBJECT
    assert vm.reg_read(arm.UC_ARM_REG_R1) == SP+0x5c
    return {"width":width,"height":height,"scale_bits":hex(field_bits),
            "height_out":scaled,"rounded_differs_from_unrounded_truncation":scaled != int(exact_product)}


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == DIGEST
    cases = [replay(image, w, h, s) for (w,h),s in product(
        ((640,480),(1280,720),(1920,1080),(2048,1365),(4000,2667),(6000,4000)),
        (0.25,0.3,0.5,0.7,0.8,1.0,1.125,1.5))]
    assert any(c["rounded_differs_from_unrounded_truncation"] for c in cases)
    print(json.dumps({"image_sha256":DIGEST,"case_count":len(cases),"ordered_stores":3*len(cases),
                      "cases":cases}, indent=2))
```

### membership.py

```python
"""Verify true entries, direct calls, and deterministic function shard."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
if not __debug__:
    raise RuntimeError("Run without -O so membership assertions remain enabled")
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x63b02334: 588}
calls = {0x63d99f38: 0x63b02334, 0x63d9a038: 0x63b02334, 0x63d9a136: 0x63b02334}
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in calls.items():
    (insn,) = disasm.disasm(image[site - BASE:site - BASE + 4], site)
    assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    assert db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?",
                      (site,)).fetchone() == (target, "bl")
for va, size in entries.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
