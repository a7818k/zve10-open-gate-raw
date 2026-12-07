# E2469 — Enabled EXIF face rectangle encoding

Both original ILCE-6400 v2.00 EXIF writers produce the little-endian halfword sequence `B, A, C, C` in the enabled geometry suffix on prepared, in-bounds positive rectangles. Each extraction reproduced 126 groups per writer, 252 groups and 2,016 ordered byte stores in total. The four input halfwords are copied, and three original divide calls compute the serialized values.

## Bounded stock execution

| Exact writer | Native height setup | Native width setup | Geometry suffix |
| --- | --- | --- | --- |
| `0x63d9ef0a` (1,186 bytes) | `0x63d9ef14–0x63d9ef42` | `0x63d9ef52–0x63d9ef62` | `0x63d9efba–0x63d9f026` |
| `0x63d9f3e8` (1,180 bytes) | `0x63d9f3f2–0x63d9f41e` | `0x63d9f42e–0x63d9f43e` | `0x63d9f496–0x63d9f502` |

The exclusive stops in the setup omit the intervening output clear and list work. The original setup uses context halfwords at `+0x10` and `+0x12` and substitutes 320 for zero width and 240 for zero height independently. It preserves the target dimensions and stages the two half-divisors. The verifier checks these results before the suffix.

The original FaceBase slot at address point `0x645023a8 + 0x18` supplies Thumb entry `0x63d9c317`. The verifier calls this exact stock getter separately using a private item seeded with the FaceBase address point and four frame halfwords. It checks the returned pointer equals item `+0x10`, then starts each writer at the instruction immediately after its virtual call with that frame pointer already in `r0`. The slot pointer in `r5` is prepared at output `+0x5e + 0x25 × index`. The suffix stop comes after the fourth halfword and before the frame finalizer. There are no call replacements in the executed windows.

The stock copy at `0x63b05890` reads `a,b,c,d` as four unsigned halfwords from the frame at offsets `+4,+6,+8,+0xa`. The verifier checks all four source reads and the exact stack copy. Original signed division at `0x635d9da0` divides the three nonnegative biased products. The admitted serializers at `0x63b08cac` and `0x63b08c3c` use the stock nonnull paths. The actual write order is the two bytes of A at slot `+2`, B at `+0`, C at `+6`, then C again at `+4`. All 390 bytes of the seeded output are compared. The auxiliary memory hook admits only bounded stack accesses, the dimension and frame halfwords, the copy's literal and indirection reads, and single-byte output writes. Execution halts on any instruction outside the listed spans or the admitted stock helper ranges. The longest suffix took 297 instructions against a 512-instruction per-window cap.

## Independent expected values

For positive effective source dimensions W and H and target dimensions w and h, divide the raw products `a×w`, `b×h`, and `c×w` by W, H, and W respectively. The expected model uses integer quotient and remainder. It increments the quotient when twice the remainder reaches or exceeds the denominator, producing A, B and C. This tests the same observable as the stock add-half-divisor and divide sequences. The copied d field changes across paired cases while both stock output groups repeat C.

The cases combine seven dimension sets, three ordinary positive rectangles, two values of d per rectangle, and indices 0, 3 and 7. The source rectangles fit within their effective source dimensions. All biased products in these fixtures fit signed 32-bit arithmetic. The dimension sets cover isotropic and anisotropic resize, exact and nonintegral scale, and width-only, height-only, and paired zero defaults. Per writer, 90 cases contain at least one exact half tie. Asymmetric axes keep A and B distinct, and the independently scaled fourth input would differ from C in every case.

| Source → target | Frame input | B, A, C, C | Slot bytes |
| --- | --- | --- | --- |
| 640×480 → 320×240 | 21, 33, 75, 58 | 17, 11, 38, 38 | `11000b0026002600` |
| 0×0 → 1920×1080 with effective 320×240 source | 21, 33, 75, 58 | 149, 126, 450, 450 | `95007e00c201c201` |

## Stock record provenance and grade

The packaged FaceBase table can supply this getter. The corresponding base HumanPartImpl slot at `0x645023f0 + 0x18` contains zero. E2430 identifies both types from their constructors. The serializers consume existing items from lists at context +0x21c and +0xa8. E2451 observes payload loads at list node +8. The nearby distortion path in E2078 updates an existing item's fields and leaves the producer of these two lists unresolved. The static verifier identifies the table words, decoded writer windows, and exact fixed keys for both writers and four wrappers.

E2449 verified populated trailer returns with the geometry flag clear. E2451 verified the enabled handoff. Here a prepared FaceBase item establishes everything from its getter through publication of the eight bytes. The identity of a populated stock list item and the source of its four frame halfwords remain open. Both writers and all four wrappers retain **DECOMPILED**. No separate credit is assigned to the getter, the copy routine or the numerical suffixes.

## Reproduction

Save the Python fences under their indicated filenames in a temporary directory named by `PACKET`. Place `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in the same directory. From the repository root, use assertion-enabled Python with Unicorn 2.1.4 and Capstone 5.0.7. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. The image base is `0x635c6000`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/exif_sources.py" "$IMAGE_A" "$INDEX" > "$PACKET/exif_sources-a.json"
python -B "$PACKET/exif_sources.py" "$IMAGE_B" "$INDEX" > "$PACKET/exif_sources-b.json"
cmp "$PACKET/exif_sources-a.json" "$PACKET/exif_sources-b.json"
python -B "$PACKET/exif_group.py" "$IMAGE_A" "$INDEX" > "$PACKET/exif_group-a.json"
python -B "$PACKET/exif_group.py" "$IMAGE_B" "$INDEX" > "$PACKET/exif_group-b.json"
cmp "$PACKET/exif_group-a.json" "$PACKET/exif_group-b.json"
```

The paired `exif_sources.py` receipts have SHA-256 `4eedc0309279d45f2a5ba5bf50650014de4cf4a4af39cabceed003d156d1fe08`.

The paired `exif_group.py` receipts have SHA-256 `a76be81157fc09856feb41267a96e4188ab648a859d83147fec1df991f2ae993`.

## exif_sources.py

```python
"""Audit stock EXIF geometry and its candidate type tables offline."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

import capstone
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
WRAPPERS = (0x63b09210, 0x63b09280, 0x63b092f0, 0x63b09360)
WRITERS = (0x63d9ef0a, 0x63d9f3e8)
WINDOWS = {
    "face_construction": (0x63b05224, 0x63b05250),
    "part_construction": (0x63b05264, 0x63b05284),
    "face_getter": (0x63d9c316, 0x63d9c31a),
    "copy": (0x63b05890, 0x63b058b0),
    "width_writer": (0x63b08cce, 0x63b08cda),
    "height_writer": (0x63b08c5e, 0x63b08c6a),
    "first_axis_setup": (0x63d9ef14, 0x63d9ef62),
    "second_axis_setup": (0x63d9f3f2, 0x63d9f438),
    "first_geometry": (0x63d9ef96, 0x63d9f02c),
    "second_geometry": (0x63d9f472, 0x63d9f508),
    "list_21c_other_consumer": (0x63d9cd9c, 0x63d9ce0a),
    "list_a8_cursor": (0x63d9f3ba, 0x63d9f3dc),
    "distortion_update": (0x63d9ee36, 0x63d9eee2),
    "distortion_copy": (0x63d98254, 0x63d9825e),
    "embedded_part_constructor_call": (0x63b054dc, 0x63b054e6),
    "temporary_part_constructor_call": (0x63dae162, 0x63dae16a),
}


def main(image_path, index_path):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert capstone.__version__ == "5.0.7"
    image = Path(image_path).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA256
    logical = verify_index(index_path)
    thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def decode(lo, hi):
        rows = list(thumb.disasm(image[lo-BASE:hi-BASE], lo))
        assert rows and rows[-1].address + rows[-1].size == hi, hex(lo)
        return [[hex(op.address), op.mnemonic, op.op_str] for op in rows]

    windows = {name: decode(*span) for name, span in WINDOWS.items()}
    for key in ("first_geometry", "second_geometry"):
        rows = windows[key]
        assert [row[2] for row in rows if row[1] == "ldrh.w"] == [
            "r0, [sp, #0x1c]", "r0, [sp, #0x1e]", "r0, [sp, #0x20]"
        ]
        targets = [row[2] for row in rows if row[1] == "bl"]
        assert targets.count("#0x635d9da0") == 3
        assert [target for target in targets if target in ("#0x63b08cac", "#0x63b08c3c")] == [
            "#0x63b08cac", "#0x63b08c3c", "#0x63b08cac", "#0x63b08c3c"
        ]
    tables = {}
    for name, address, expected in (
        ("FaceBase", 0x645023a8, 0x63d9c317), ("HumanPartImpl", 0x645023f0, 0),
    ):
        slot = unpack_from("<I", image, address + 0x18 - BASE)[0]
        assert slot == expected
        tables[name] = {"address_point": hex(address), "slot_0x18": hex(slot)}

    with sqlite3.connect(Path(index_path).resolve().as_uri() + "?mode=ro", uri=True) as db:
        keys = {}
        for address in (*WRAPPERS, *WRITERS, 0x63d9ee36, 0x63d9c316, 0x63b05890):
            indexed = db.execute("SELECT size,region,origins FROM function WHERE va=?", (address,)).fetchall()
            incoming = db.execute(
                "SELECT site_va,caller_va FROM call_edge WHERE callee_va=? ORDER BY site_va", (address,)
            )
            keys[hex(address)] = {"indexed": indexed, "incoming": [[hex(x) for x in row] for row in incoming]}
    print(json.dumps({"image_sha256": IMAGE_SHA256, "index_logical_sha256": logical,
                      "tables": tables, "windows": windows, "keys": keys,
                      "window_sha256": {name: sha256(image[lo-BASE:hi-BASE]).hexdigest()
                                        for name, (lo, hi) in WINDOWS.items()},
                      "stock_list_payload_type_proven": False, "new_owner_credit": 0}, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```

## exif_group.py

```python
"""Replay two stock EXIF geometry suffixes on private frame fixtures."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

import unicorn
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_LR
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4
from unicorn.arm_const import UC_ARM_REG_R5, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R10, UC_ARM_REG_R11

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
SP, CTX, OUT, ITEM, RET = 0x20000800, 0x20001000, 0x20002000, 0x20003000, 0x20004000
GETTER, VTABLE = 0x63d9c316, 0x645023a8
COPY, DIVIDE, Y_WRITE, X_WRITE = 0x63b05890, 0x635d9da0, 0x63b08c3c, 0x63b08cac
WRITERS = (
    (0x63d9ef0a, (0x63d9ef14, 0x63d9ef42), (0x63d9ef52, 0x63d9ef62), (0x63d9efba, 0x63d9f026)),
    (0x63d9f3e8, (0x63d9f3f2, 0x63d9f41e), (0x63d9f42e, 0x63d9f43e), (0x63d9f496, 0x63d9f502)),
)
HELPERS = (
    (GETTER, GETTER+4), (COPY, 0x63b058b0), (DIVIDE, 0x635da022),
    (Y_WRITE, 0x63b08c42), (0x63b08c5e, 0x63b08c6a),
    (X_WRITE, 0x63b08cb2), (0x63b08cce, 0x63b08cda),
)
DIMENSIONS = (
    (640, 480, 320, 240),
    (1920, 1080, 1280, 720),
    (4032, 3024, 1920, 1080),
    (6016, 4016, 3008, 2008),
    (0, 240, 640, 360),
    (320, 0, 480, 320),
    (0, 0, 1920, 1080),
)
RECTANGLES = ((21, 33, 75, 58), (61, 43, 107, 36), (93, 85, 101, 109))


def rounded(value, target, source):
    quotient, remainder = divmod(value * target, source)
    return quotient + (2 * remainder >= source)


def verify(image_path, index_path):
    assert unicorn.__version__ == "2.1.4"
    image = Path(image_path).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA256
    logical = verify_index(index_path)

    def stock(addr, size):
        assert BASE <= addr <= addr + size <= BASE + len(image)
        return image[addr-BASE:addr-BASE+size]

    def word(addr):
        return unpack("<I", stock(addr, 4))[0]

    assert word(VTABLE+0x18) == GETTER+1
    copy_got = (word(0x63b058b0) + 0x63b05898 + word(0x63b058b4)) & 0xffffffff
    copy_reads = {(0x63b058b0, 4), (0x63b058b4, 4), (copy_got, 4)}
    with sqlite3.connect(Path(index_path).resolve().as_uri() + '?mode=ro', uri=True) as db:
        rows = [db.execute("select size,region,origins from function where va=?", (writer,)).fetchall()
                for writer, *_ in WRITERS]
    assert rows == [[(1186, 'code', 'prologue')], [(1180, 'code', 'prologue')]], rows

    ranges = HELPERS + tuple(span for _, *spans in WRITERS for span in spans)
    code_pages = {addr & ~4095 for lo, hi in ranges for addr in range(lo, hi)}
    stock_pages = code_pages | {addr & ~4095 for addr, _ in copy_reads}
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in stock_pages:
        vm.mem_map(page, 4096, UC_PROT_READ | (UC_PROT_EXEC if page in code_pages else 0))
        vm.mem_write(page, stock(page, 4096))
    vm.mem_map(SP & ~4095, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
    active, pcs, writes, reads = [], [], [], set()

    def instruction(_, address, size, __):
        assert any(lo <= address and address + size <= hi for lo, hi in active), hex(address)
        pcs.append(address)

    def access(_, kind, address, size, value, __):
        reading = kind == UC_MEM_READ
        if SP-16 <= address < address+size <= SP+0x30:
            return
        if reading and (address, size) in copy_reads | {(CTX+16, 2), (CTX+18, 2)}:
            return
        if reading and (address, size) in {(ITEM+offset, 2) for offset in (20, 22, 24, 26)}:
            reads.add(address-ITEM)
            return
        assert not reading and OUT <= address < address+size <= OUT+390 and size == 1, (kind, hex(address), size)
        writes.append((address-OUT, value & 0xff))

    vm.hook_add(UC_HOOK_CODE, instruction)
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)

    def run(span, entry_ranges):
        start, stop = span
        active[:] = entry_ranges
        pcs.clear()
        vm.emu_start(start | 1, stop, count=512)
        assert vm.reg_read(UC_ARM_REG_PC) == stop, (hex(vm.reg_read(UC_ARM_REG_PC)), hex(stop), len(pcs))
        return len(pcs)

    results = {}
    for (writer, height_span, width_span, suffix), geometry in product(WRITERS, DIMENSIONS):
        source_w, source_h, target_w, target_h = geometry
        width, height = source_w or 320, source_h or 240
        for index, (a, b, c, d), delta in product((0, 3, 7), RECTANGLES, (0, 1)):
            d += delta
            assert 0 < a < a+c < width and 0 < b < b+d < height and c != d
            A, B, C = rounded(a, target_w, width), rounded(b, target_h, height), rounded(c, target_w, width)
            D = rounded(d, target_h, height)
            assert 0 < A < A+C < target_w and 0 < B < B+D < target_h
            assert A != B and D != C
            values = A, B, C
            vm.mem_write(ITEM, pack("<I", VTABLE))
            vm.mem_write(ITEM+20, pack("<4H", a, b, c, d))
            vm.mem_write(CTX+16, pack("<2H", source_w, source_h))
            vm.mem_write(OUT, seed := b"\x95" * 390)
            vm.mem_write(SP-16, bytes(64))

            # Each original setup slice ends before the unrelated list work.
            vm.reg_write(UC_ARM_REG_SP, SP)
            for reg, value in ((UC_ARM_REG_R2, target_w), (UC_ARM_REG_R3, target_h),
                               (UC_ARM_REG_R4, OUT), (UC_ARM_REG_R5, CTX)):
                vm.reg_write(reg, value)
            run(height_span, (height_span,))
            run(width_span, (width_span,))
            assert vm.reg_read(UC_ARM_REG_R7) == width
            assert vm.reg_read(UC_ARM_REG_R11) == height
            assert vm.reg_read(UC_ARM_REG_R10) == width // 2
            assert vm.reg_read(UC_ARM_REG_R8) == target_w
            assert vm.mem_read(SP+8, 8) == pack("<2I", height // 2, target_h)

            # Resolve the packaged slot, then call that genuine getter on a private item.
            vm.reg_write(UC_ARM_REG_R0, ITEM)
            vm.reg_write(UC_ARM_REG_LR, RET | 1)
            run((word(VTABLE+0x18) & ~1, RET), (HELPERS[0],))
            assert vm.reg_read(UC_ARM_REG_R0) == ITEM+16

            # Prepared handoff at the original instruction immediately after BLX.
            offset = 0x5e + 0x25 * index
            vm.reg_write(UC_ARM_REG_R5, OUT+offset)
            writes.clear()
            reads.clear()
            steps = run(suffix, (suffix, *HELPERS[1:]))
            assert vm.reg_read(UC_ARM_REG_SP) == SP
            assert pcs.count(COPY) == 1 and pcs.count(DIVIDE) == 3
            assert pcs.count(X_WRITE) == pcs.count(Y_WRITE) == 2
            assert reads == {20, 22, 24, 26}
            assert bytes(vm.mem_read(SP+0x1c, 8)) == pack("<4H", a, b, c, d)
            expected = [(offset+start+i, byte) for start, value in ((2, A), (0, B), (6, C), (4, C))
                        for i, byte in enumerate(pack("<H", value))]
            assert writes == expected, (hex(writer), geometry, index, (a, b, c, d), writes, expected)
            encoded = pack("<4H", B, A, C, C)
            assert bytes(vm.mem_read(OUT, 390)) == seed[:offset]+encoded+seed[offset+8:]
            results.setdefault(hex(writer), []).append(
                dict(dimensions=geometry, effective_source=(width, height), index=index,
                     rectangle=(a, b, c, d), values=values, slot_hex=encoded.hex(), steps=steps))
    return dict(image_sha256=IMAGE_SHA256, index_logical_sha256=logical,
                new_writer_credit=0, results=results)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    print(json.dumps(verify(*sys.argv[1:]), separators=(",", ":")))
```
