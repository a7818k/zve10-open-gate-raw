# E2588 — Metering resolver construction, rectangle selection and extent override

[E1958](1958-avcam-metering-grid-and-region-comparison.md) measured the stock rectangle arithmetic after staging the return from an unresolved virtual getter. This replay constructs the concrete receiver and executes the original getter at each use. The numerical inputs are the two image dimensions and the 14-byte configuration record. The valid grid selector is 0–8. The fixtures use distinct writable output, readable input and private stack storage.

## From initialization to the original resolver

The static initialization window at `0x63b01afc` passes the singleton at `0x64166f50` to its real constructor. It installs the concrete configuration table at `0x64501f48`, clears the record, initializes its embedded object, and returns to `0x63b01b0c`. Destructor registration is outside that window. In the enclosing actor initializer the original getter at `0x63b02152` supplies the configuration pointer stored at actor offset `0x14`. A separate window at `0x63b02166` reads that field and calls the resolver constructor on the actor member at `+0x3374`. Its two words are the original resolver table `0x64502298` and the singleton pointer. The intervening initializer for a different member at actor offset `0x18` was skipped. The actor storage and live-in actor register are fixtures.

The verifier reads the method address from resolver slot `+8`. Its call at `0x63d9afbe` enters the rectangle routine and the optional call at `0x63d9afc6` enters the mode predicate. The real configuration slot `+0x148` returns the singleton's embedded record at `+0x84`. Instrumentation verifies the receiver at the actual getter and the returned pointer at each calling instruction's continuation. Every run returns to its caller with the destination pointer, stack pointer and eight callee-saved registers checked.

## Rectangle and override

The default center is half the unsigned image width and height, rounded down, and the default extent is 1280 × 960. Mode 1 gives 83 × 58. Modes 3 and 5 use the configured center and select extents of 28 × 22, 58 × 42 or 88 × 62 for submodes 0, 1 or 2. Other submodes keep the default extent. Mode 11 selects one of nine centers through the original permutation and the fixed three-by-three grid. Mode 12 uses the configured center and an extent of 66 × 56. For configured or grid centers, the vertical coordinate is multiplied by the binary32 height ratio relative to 480 under ordinary round-to-nearest VFP arithmetic, truncated and narrowed to a halfword.

A nonzero override word replaces the two extent halfwords with 1280 and 960 only in modes 1, 3, 5 and 12. The center survives the override. The independent model checks the complete 28-byte result including padding and both eight-byte guards. For the cases that copy a temporary record, byte 19 comes from the initialized stack. The other cases preserve its original destination value. Six image dimensions include heights 0, 479, 480, 641, 1080 and 65535. The corpus varies nine selectors, 17 mode values, narrow and high-word-only override values, and all three specialized submodes and two default submodes for modes 3 and 5.

Both extractions of the same stock build reproduce 4,050 observed method returns and 4,050 returns in a separate hook-free guest per extraction. The output digest matches on both. The observed executions cover all 89 executable instruction starts in the rectangle routine, all 20 in the predicate and all 15 in the method. The native rectangle body ends at `0x63b03fa4` and includes twelve bytes of jump-table data excluded from the instruction count. The first constructor trial stopped at `0x63ab8828` when its stock 184-byte clear reached the second page of the configuration object. The published verifier supplies both pages for construction and makes them read-only to the guest before method replay.

## Ownership and scope

The [E7036](7036-avcam-linked-scale-engine-v5-and-s9r-sync.md) ledger holds DECOMPILED for each of the three exact keys at upstream `3f861ca7` and topic `ccc22625`. E1958 already records the metering owner at the same grade. Count the 276-byte `0x63b03eb8`, the 48-byte `0x63d9af86` with native entry `0x63d9af84`, and the 46-byte `0x63d9afb6` once each as SPEC_READY for the initialized resolver and valid selector domain. The [E7042](7042-avcam-linked-scale-engine-v8-subobject-lanes.md) child at `0x63d9af36` already has its own credit. The stock configuration starts at reset. Runtime selection of the staged modes, centers and frame dimensions, other resolver slots, and live photographic behavior remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in metering_resolver; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `metering_resolver.py` | `34c1d991c5df654fe7a9bd918423c525aff039e2aa169bb64c270d4cffa86cbf` |

## metering_resolver.py

```python
"""Reproduce the stock metering resolver construction and its photographic rectangle."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack, pack_into
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as uc
from unicorn import arm_const as arm
from index_identity import verify_index, IMAGE_SHA256

BASE = 0x635c6000
CONFIG, CTABLE, RTABLE = 0x64166f50, 0x64501f48, 0x64502298
ACTOR, STACK, OUT, DIM, RET = (0x22000000 + i * 0x10000 for i in range(5))
RESOLVER, SP, DESC = ACTOR + 0x3374, STACK + 0xa00, CONFIG + 0x84
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
SAVED = list(range(0x23540004, 0x2354000c))
MAIN, PRED, METHOD, GET = 0x63b03eb8, 0x63d9af84, 0x63d9afb6, 0x63d98932
SPANS = ((MAIN, 0x63b03f06), (0x63b03f12, 0x63b03fa4),
         (PRED, 0x63d9afb2), (METHOD, 0x63d9afdc))
ORDER = (4, 1, 5, 3, 7, 8, 6, 0, 2)
EXTENTS = ((28, 22), (58, 42), (88, 62))
SCREENS = ((0, 0), (641, 479), (640, 480), (1921, 641), (3840, 1080), (65535, 65535))
CENTERS = ((0, 0), (77, 83), (127, 241), (321, 477), (65311, 65534), (65535, 65535))

def f32(n):
    return unpack("<f", pack("<f", n))[0]

def rectangle(mode, selector, submode, dimensions, center, override):
    width, height = dimensions
    x, y = width // 2, height // 2
    extent = (1280, 960)
    if mode == 1:
        extent = (83, 58)
    if mode in (3, 5, 11, 12):
        if mode == 11:
            point = ORDER[selector]
            x = (219, 320, 421)[point % 3]
            y = (143, 214, 285)[point // 3]
        else:
            x, y = center
        y = int(f32(y * f32(height / 480.0))) & 65535
        if mode == 12:
            extent = (66, 56)
        if mode in (3, 5) and submode < 3:
            extent = EXTENTS[submode]
    if override and mode in (1, 3, 5, 12):
        extent = (1280, 960)
    record = bytearray(b"\xbd" * 28)
    pack_into("<IIHHHHHB", record, 0, 0, 0, x, y, *extent, 0, 0)
    pack_into("<IB", record, 20, 0, 0)
    if mode in (3, 5, 11, 12):
        record[19] = 0x54
    return bytes(record)

class Machine:
    def __init__(self, image, observed):
        self.c = c = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        self.observed = observed
        self.seen = set()
        self.gets = []
        self.predicates = []
        c.mem_map(BASE, (len(image) + 4095) & ~4095, uc.UC_PROT_READ)
        c.mem_write(BASE, image)
        for pc in (0x63b01afc, 0x63b02152, MAIN, METHOD, GET, 0x63ab877c):
            c.mem_protect(pc & ~4095, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        c.mem_protect(CONFIG & ~4095, 8192, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        for region, size in ((ACTOR, 0x4000), (STACK, 4096), (DIM, 4096), (OUT, 4096)):
            c.mem_map(region, size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        c.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
        if observed:
            c.hook_add(uc.UC_HOOK_CODE, self.observe)
        self.run(0x63b01afc, 0x63b01b0c)
        c.mem_protect(CONFIG & ~4095, 8192, uc.UC_PROT_READ)
        assert self.word(CONFIG) == CTABLE
        assert bytes(c.mem_read(DESC, 14)) == bytes(14)
        c.reg_write(REG[4], ACTOR)
        self.run(0x63b02152, 0x63b02162)
        assert self.word(ACTOR + 0x14) == CONFIG
        self.run(0x63b02166, 0x63b02176)
        assert self.word(RESOLVER) == RTABLE and self.word(RESOLVER + 4) == CONFIG
        assert self.word(CTABLE + 0x148) == GET | 1
        self.method = self.word(RTABLE + 8)
        assert self.method == METHOD | 1

    def word(self, address):
        return int.from_bytes(self.c.mem_read(address, 4), "little")

    def observe(self, c, pc, size, _):
        if any(start <= pc < end for start, end in SPANS):
            self.seen.add(pc)
        if pc == GET:
            assert c.reg_read(REG[0]) == CONFIG
            self.gets.append(c.reg_read(arm.UC_ARM_REG_LR) & ~1)
        if pc in (0x63b03ece, 0x63d9af48, 0x63d9af90):
            assert c.reg_read(REG[0]) == DESC
        if pc == 0x63d9afca:
            self.predicates.append(c.reg_read(REG[0]))

    def run(self, start, stop):
        self.c.reg_write(arm.UC_ARM_REG_SP, SP)
        self.c.reg_write(arm.UC_ARM_REG_LR, RET | 1)
        self.c.emu_start(start | 1, stop, count=1500)
        assert self.c.reg_read(arm.UC_ARM_REG_PC) == stop

    def case(self, mode, selector, submode, dimensions, center, override):
        c = self.c
        c.mem_write(STACK, b"\x54" * 4096)
        c.mem_write(OUT, b"\xbd" * 44)
        destination = OUT + 8
        dims = pack("<IHH", 0xa5a5a5a5, *dimensions)
        desc = pack("<IHHIH", mode, *center, submode, selector)
        c.mem_write(DIM, dims)
        c.mem_write(DESC, desc)
        self.gets.clear()
        self.predicates.clear()
        for r, v in zip(REG, [destination, RESOLVER, DIM, override, *SAVED, 0], strict=True):
            c.reg_write(r, v)
        self.run(self.method, RET)
        assert c.reg_read(REG[0]) == destination and c.reg_read(arm.UC_ARM_REG_SP) == SP
        assert [c.reg_read(r) for r in REG[4:12]] == SAVED
        assert self.word(RESOLVER) == RTABLE and self.word(RESOLVER + 4) == CONFIG
        assert bytes(c.mem_read(DIM, 8)) == dims and bytes(c.mem_read(DESC, 14)) == desc
        if self.observed:
            getters = [0x63b03ece]
            if mode in (3, 5):
                getters.append(0x63d9af48)
            if override:
                getters.append(0x63d9af90)
            assert self.gets == getters
            assert self.predicates == ([int(mode in (1, 3, 5, 12))] if override else [])
        expected = rectangle(mode, selector, submode, dimensions, center, override)
        assert bytes(c.mem_read(OUT, 44)) == b"\xbd" * 8 + expected + b"\xbd" * 8
        return expected

def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    logical = verify_index(sys.argv[2])
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT va,size FROM function WHERE va IN (?,?,?,?) ORDER BY va",
                          (MAIN, PRED, PRED + 2, METHOD)).fetchall() == [
                              (MAIN, 276), (PRED + 2, 48), (METHOD, 46)]
    cpu, control = Machine(image, True), Machine(image, False)
    total = 0
    digest = sha256()
    for mode in (*range(14), 255, 0x10001, 0xffffffff):
        for selector in range(9):
            for i, size in enumerate(SCREENS):
                for sub in ((0, 1, 2, 3, 0x10000) if mode in (3, 5) else (0,)):
                    for override in (0, 1, 0x10000):
                        center = CENTERS[(selector + i) % len(CENTERS)]
                        args = (mode, selector, sub, size, center, override)
                        result = cpu.case(*args)
                        assert control.case(*args) == result
                        digest.update(pack("<III4HI", mode, selector, sub, *size, *center, override))
                        digest.update(result)
                        total += 1
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    decoded = {i.address for lo, hi in SPANS
               for i in decoder.disasm(image[lo-BASE:hi-BASE], lo)}
    assert cpu.seen == decoded, sorted(hex(pc) for pc in decoded - cpu.seen)
    print(json.dumps({"image": IMAGE_SHA256, "index": logical, "observed": total,
                      "hook_free": total, "rectangle_digest": digest.hexdigest(),
                      "instruction_starts": [sum(lo <= pc < hi for pc in decoded)
                                             for lo, hi in SPANS]}, sort_keys=True))

if __name__ == "__main__":
    main()
```
