# E2452 — Q30 sine in a photographic color-coordinate path

The fixed S9R key and native Thumb entry are both `0x63ad6860`. The corrected stock index assigns a 92-byte code/prologue row, of which 76 bytes are the function's executable body. The routine divides an unsigned angle by 360, folds the remainder against the quadrant boundaries at 90, 180 and 270, reads one signed word from the stock quarter-wave table at `0x63e3b06c`, and negates the result in the lower half-cycle. All 91 table entries exactly equal `round(2^30 × sin(angle × π / 180))` computed independently for integer degrees from 0 through 90. The original code and oracle agree for the entire unsigned halfword input domain. The executable accepts the full unsigned 32-bit argument. It narrows the remainder after division, when the value is already in 0–359. The replay verifies 65,943 additional u32 arguments with nonzero upper halfwords. These include one deterministic sample for every nonzero upper halfword, neighboring powers of two, both sides of the signed boundary, the maximum u32, and a complete 360-degree period near the upper end of the range. In 64,486 cases the full-argument remainder differs from the low-halfword remainder.

Two executable windows establish original argument and return provenance.

- In the color projection owner at `0x63ae675c`, the window begins at `0x63ae6816`, where the original code copies the angle from r6 and then calls the routine at `0x63ae681c`. The verifier checks the signed Q30 result at `0x63ae6820` and the caller's signed reduction toward zero by 2^24, observed just before the original conditional branch at `0x63ae6832`. This window exercises all 65,536 halfword angles and the additional u32 arithmetic fixtures. It covers all 30 local instructions and both edges of all three local conditional branches. It verifies the unique, exact table access on every invocation.
- A window in the color-coordinate owner at `0x63af49b0` starts with the original packing instruction at `0x63af4b6a`. The original phase selector consumes the upper half of the packed pair and selects 49, 34, 22 or 14 degrees over its four threshold ranges. Both packed halfwords are positive in all 24 cases. The window follows the native angle-plus-90 veneer and its tail call into the sine routine, then the original direct BL at `0x63af4b7e`. It checks the cosine at the original stack save, the sine at the original return, and both ordered table reads. The later projection, the upstream source of the packed coordinates, and their physical units remain outside the replay.

The verifier uses the stock division and phase selection code, enforces an instruction-address allowlist and a 256-instruction budget for each window, and checks restored SP. No external dependencies are substituted. The two local windows verify a color-coordinate method. They establish no conversion to or from Kelvin or named illuminants.

## Grade

`0x63ad6860` advances from UNMAPPED to SPEC_READY for the local integer-degree sine transform. The measured photographic ABI includes exhaustive u16 arguments and the original packed-coordinate phase selector. The additional u32 arguments verify that the routine itself consumes the full word. Photographic provenance of wide arguments remains open. On both `2ed05404` and `65ef8e79`, the exact address appears only as a dependency in four function ledger rows owned by other addresses and as the exclusive bound of an E2287 literal read. Neither the shard ledgers nor the evidence records have a prior grade for this fixed or native key. The neighboring phase-selection and cosine-veneer entries have no exact fixed index rows. The distance routine at `0x63d90a64` reached from the stock `CalAwbAim` path also lacks an exact fixed row. The neighboring square-root routine has its own E7017 grade. Only the sine key receives credit.

## Reproduction

The corrected index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. The historic extraction's SQLite file SHA-256 was `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The shared verifier checks every schema definition and table row, except the value of `meta.image_path`, which records the extraction path.

Save the Python verifier below as `$PACKET/replay2452.py` and save the shared `index_identity.py` from E2450 next to it. Run from the repository root with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock ORIL images. Each image has length 16,674,456 and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `INDEX` to the corrected 58,144-row SQLite index, or build it with the command below.

```sh
PACKET=$(mktemp -d)
# Save replay2452.py and the E2450 index_identity.py in "$PACKET".
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2452.py" "$IMAGE_A" "$INDEX" > "$PACKET/2452-a.json"
python -B "$PACKET/replay2452.py" "$IMAGE_B" "$INDEX" > "$PACKET/2452-b.json"
cmp "$PACKET/2452-a.json" "$PACKET/2452-b.json"
shasum -a 256 "$PACKET/2452-a.json"
for revision in 2ed05404 65ef8e79; do
    git grep -in -o 63ad6860 "$revision" -- docs/avcam-map docs/evidence
done
```

The two byte-identical receipts have SHA-256 `09bcbf95feedc0bad35ca4a45757e37ff1f5316eeed8098e0f494b91860ca0e2`. The executable body has SHA-256 `cc155a3848a4a27a20ab2a37fd0d887ddc572d11333fe84541f1f703217ffbf0`.

## replay2452.py

```python
"""Verify the stock photographic color-coordinate Q30 sine transform."""
from collections import Counter
from hashlib import sha256
import json
from math import radians, sin
from pathlib import Path
import sqlite3
from struct import unpack
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a

from index_identity import verify_index

BASE = 0x635C6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
KEY, END = 0x63AD6860, 0x63AD68AC
CALLER, START, BL, RETURN, STOP = 0x63AE675C, 0x63AE6816, 0x63AE681C, 0x63AE6820, 0x63AE6832
AIM_CALLER, AIM_START, AIM_BL, AIM_STOP = 0x63AF49B0, 0x63AF4B6A, 0x63AF4B7E, 0x63AF4B82
TABLE = 0x63E3B06C
STACK = 0x25000000
REG = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
CODE = (
    (KEY, END), (START, STOP), (AIM_START, AIM_STOP),
    (0x635D9B28, 0x635D9D7A), (0x635D9D84, 0x635D9D9E),
    (0x63D9020C, 0x63D90234), (0x63D90A72, 0x63D90A7A),
)
BRANCHES = {0x63AD686E, 0x63AD6878, 0x63AD688C}


def verify(image_file, index_file):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    assert u.__version__ == "2.1.4" and capstone.__version__ == "5.0.7"
    image = Path(image_file).read_bytes()
    index = Path(index_file)
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA
    index_digest = verify_index(index)

    def stock(va, size):
        assert BASE <= va and va + size <= BASE + len(image)
        return image[va-BASE:va-BASE+size]

    with sqlite3.connect(f"{index.resolve().as_uri()}?mode=ro", uri=True) as db:
        assert db.execute("select count(*) from function").fetchone() == (58144,)
        assert db.execute("select size,region,origins from function where va=?", (KEY,)).fetchall() == [(92, "code", "prologue")]
        for site, caller in ((BL, CALLER), (AIM_BL, AIM_CALLER)):
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?", (site,)).fetchall() == [(caller, KEY, "bl")]

    stock_table = unpack("<91i", stock(TABLE, 364))
    assert stock_table == tuple(round((1 << 30) * sin(radians(angle))) for angle in range(91))
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    local = {ins.address for ins in md.disasm(stock(KEY, END-KEY), KEY)}
    assert len(local) == 30, len(local)
    assert [(ins.mnemonic, ins.op_str) for ins in md.disasm(stock(BL, 4), BL)] == [("bl", f"#{KEY:#x}")]

    emu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {pc & ~0xFFF for lo, hi in CODE for pc in (lo, hi-1)}
    pages.add(TABLE & ~0xFFF)
    for page in sorted(pages):
        emu.mem_map(page, 4096)
        emu.mem_write(page, stock(page, 4096))
        emu.mem_protect(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    emu.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    sp = STACK + 0x800
    count = Counter()
    coverage, edges = set(), set()
    trace, reads, returns = [], [], []

    def step(_, pc, size, __):
        assert any(lo <= pc and pc + size <= hi for lo, hi in CODE), hex(pc)
        trace.append(pc)
        if pc == RETURN:
            value = emu.reg_read(REG[0])
            returns.append(value if value < (1 << 31) else value - (1 << 32))

    def access(_, kind, address, size, value, __):
        if STACK <= address and address + size <= STACK + 4096:
            assert sp-32 <= address and address + size <= sp+4
            return
        assert kind == u.UC_MEM_READ and size == 4, hex(address)
        reads.append(address)

    emu.hook_add(u.UC_HOOK_CODE, step)
    emu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    result_digest = sha256()
    wide_angles = sorted({65536, 65537, 0x7fffffff, 0x80000000, 0xffffffff,
                          *(0xffff0000 + i for i in range(360)),
                          *((1 << bit) + delta for bit in range(17, 32) for delta in (-1, 0, 1)),
                          *((upper << 16) | ((upper * 10583) & 0xffff) for upper in range(1, 65536))})
    wide_digest = sha256()
    for angle in (*range(65536), *wide_angles):
        trace.clear()
        reads.clear()
        returns.clear()
        emu.reg_write(a.UC_ARM_REG_CPSR, 0x30)
        for reg, value in zip(REG, range(1, 14), strict=True):
            emu.reg_write(reg, value)
        emu.reg_write(REG[6], angle)
        emu.reg_write(a.UC_ARM_REG_SP, sp)
        emu.emu_start(START | 1, STOP, count=256)
        assert emu.reg_read(a.UC_ARM_REG_PC) == STOP, (angle, trace[-8:])
        assert emu.reg_read(a.UC_ARM_REG_SP) == sp
        assert trace[:4] == [START, START+2, BL, KEY] and RETURN in trace
        body = trace[:trace.index(RETURN)]
        coverage.update(set(body) & local)
        edges.update((pc, nxt) for pc, nxt in zip(body, body[1:]) if pc in BRANCHES)

        phase = angle % 360
        expected = round((1 << 30) * sin(radians(phase)))
        result = emu.reg_read(REG[0])
        if result >= (1 << 31):
            result -= 1 << 32
        assert returns == [expected]
        assert result == (expected + (0xFFFFFF if expected < 0 else 0))
        assert emu.reg_read(REG[6]) == (int(expected / (1 << 24)) & 0xFFFFFFFF)
        fold = min(phase % 180, 180-phase % 180)
        assert [addr for addr in reads if TABLE <= addr < TABLE + 364] == [TABLE+4*fold]
        assert all(0x63AD68AC <= addr <= 0x63AD68B8 or TABLE <= addr < TABLE+364 for addr in reads), reads
        if angle > 0xffff:
            count["wide_argument_returns"] += 1
            if phase != (angle & 0xffff) % 360:
                count["wide_remainder_differs_from_low_halfword"] += 1
            wide_digest.update(angle.to_bytes(4, "little"))
            wide_digest.update(expected.to_bytes(4, "little", signed=True))
            continue
        count["native_returns"] += 1
        count["positive_results"] += expected > 0
        count["negative_results"] += expected < 0
        count["zero_results"] += expected == 0
        result_digest.update(expected.to_bytes(4, "little", signed=True))

    # The second window derives its own angle from the upper packed lane.
    bands = ((1, 0x4000, 49), (0x4001, 0x5028, 34),
             (0x5029, 0x6428, 22), (0x6429, 0xFFFF, 14))
    for minimum, maximum, angle in bands:
        for upper in (minimum, maximum):
            for lower in (1, 8192, 65535):
                trace.clear()
                reads.clear()
                emu.reg_write(a.UC_ARM_REG_CPSR, 0x30)
                for reg, value in zip(REG, range(1, 14), strict=True):
                    emu.reg_write(reg, value)
                emu.reg_write(REG[9], lower)
                emu.reg_write(REG[10], upper)
                emu.reg_write(a.UC_ARM_REG_SP, sp)
                emu.emu_start(AIM_START | 1, AIM_STOP, count=256)
                assert emu.reg_read(a.UC_ARM_REG_PC) == AIM_STOP
                assert emu.reg_read(a.UC_ARM_REG_SP) == sp
                assert trace.count(KEY) == 2 and AIM_BL in trace
                assert emu.reg_read(REG[11]) == angle
                assert emu.reg_read(REG[0]) == round((1 << 30) * sin(radians(angle)))
                saved = unpack("<I", emu.mem_read(sp, 4))[0]
                assert saved == round((1 << 30) * sin(radians(angle + 90)))
                assert [addr for addr in reads if TABLE <= addr < TABLE + 364] == [TABLE+4*(90-angle), TABLE+4*angle]
                count["packed_color_windows"] += 1

    assert coverage == local, sorted(local - coverage)
    assert len(edges) == 6
    return {
        "image_sha256": IMAGE_SHA,
        "index_logical_sha256": index_digest,
        "native_entry": f"{KEY:#x}",
        "native_body_sha256": sha256(stock(KEY, END-KEY)).hexdigest(),
        "candidate_calls": {f"{CALLER:#x}": f"{BL:#x}", f"{AIM_CALLER:#x}": f"{AIM_BL:#x}"},
        "table_sha256": sha256(stock(TABLE, 364)).hexdigest(),
        "oracle_outputs_sha256": result_digest.hexdigest(),
        "wide_argument_pairs_sha256": wide_digest.hexdigest(),
        "local_instructions": len(coverage),
        "local_branch_edges": len(edges),
        **count,
    }


if __name__ == "__main__":
    print(json.dumps(verify(*sys.argv[1:]), indent=2, sort_keys=True))
```
