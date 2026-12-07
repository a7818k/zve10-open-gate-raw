# E2628 — Rescaling five signed YC shading coefficients

The stock ILCE-6400 v2.00 YC shading caller rescales five signed 32-bit coefficients in place. At `0x6398b614` it passes a coefficient buffer, a source record, a shift and a zero fourth argument to `0x63983784`. The original call returns to `0x6398b618`. This bounded local contract advances one S9R function from UNMAPPED to DECOMPILED.

## Arithmetic and store order

The caller window starts with four register moves at `0x6398b60c`. Its preceding BL at `0x6398b608` calls the shading coefficient producer documented in [E2301](2301-avcam-yc-shading-shape-color-lanes.md). The replay supplies the five words present after that call. [E2630](2630-avcam-yc-shading-rescaling-and-calibration-bank-publication.md) establishes that the earlier caller branch admits this particular BL only with subtype zero and four unity ratio bytes. The E2628 denominators 7 and 9 were staged after that branch. E2630 verifies the admitted unity case and the four other call sites.

The source record has horizontal and vertical numerator/denominator byte pairs at `+0xdd/+0xde` and `+0xdf/+0xe0`. The fixtures use denominators 7 and 9 respectively, and set both preliminary range-check factors at `+8` and `+10` to one. For nonzero numerators `h` and `v`, the original code performs these stores in order. Each division truncates toward zero.

| Word index | Value stored from initial coefficient `c` |
| --- | --- |
| 1 | `(c × h) / 7` |
| 3 | `(c × v) / 9` |
| 0 | `((c × h²) / 7) / 7` |
| 2 | `((c × v²) / 9) / 9` |

A zero numerator on either axis skips all four stores. The subsequent stage divides all five current words by `2^shift` and stores them in order `3, 2, 1, 0, 4`. The stock pointer slot `0x645a8420` resolves to `0x6433bc70`. Its byte at `+0x1f` is zero in both extractions, so execution takes the return at `0x639838f8` after writing the private buffer.

## Scope and fixed ownership

Per extraction and observation profile, 432 cases cross shifts 0 through 7, six `(h, v)` pairs and nine signed coefficient patterns. Every intermediate product fits a signed word. The traced profile checks the four native entry arguments, executable instruction ranges and every non-stack write against the signed integer oracle. A fresh Unicorn instance runs the same cases without hooks. Both profiles check the original continuation, preserved stack pointer and buffer register, the full 4 KiB coefficient and source pages, and two stack guards. Each case has a 5,000-instruction ceiling. Both stock extractions yield coefficient payload SHA-256 `7cc1a7c24c24facdfbc4c5a80d53c83f16705ba04e727a1da293da43522b5e22`.

The corrected index identifies `0x63983784` as a 400-byte code/prologue row, SHA-256 `463a67eec3db334e70396fae43508f1cef5ffecaa05532ad618626061d5d77a4`. Its 376-byte extent through the final return, `[0x63983784, 0x639838fc)`, has SHA-256 `83c3b64fa2023e92b80923a7ea6f1ea56fa0fe06bda9989007a186a1ed3d7a31`. Each span occurs once in each stock extraction. All five indexed incoming BLs belong to `0x6398b5a0`. The four additional call sites, range-failure paths, zero denominators, out-of-range shift counts, global publication and physical image effects remain open. The replay starts after coefficient generation and ends at the caller continuation.

The credit audit covered upstream `3f861ca7`, the parallel photographic topic `72a561c6` and the receiving topic `b8e7d5a0`. Searching the even and Thumb-odd addresses in hexadecimal and decimal, and both span digests, finds one reference at each pin. [E2112](2112-avcam-yc-shading-grid-level-selection.md) uses `0x63983784` as the exclusive end of the preceding literal span. The S9R classifier resolves this key to the residue domain. The only counter changes are one fewer UNMAPPED function and one more DECOMPILED function.

## Reproduction

Use Python 3.11 or newer with assertions enabled and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to independent extractions of the stock ILCE-6400 v2.00 `av-cam.bin` (16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, base `0x635c6000`). Save the Python fence as `rescale.py` in a temporary directory whose absolute path is `PACKET`. The standalone verifier contains the logical-index check from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run the paired replay.

```sh
set -eu
test ! "$IMAGE_A" -ef "$IMAGE_B"
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/rescale.py" "$IMAGE_A" "$INDEX" > "$PACKET/rescale-a.json"
python -B "$PACKET/rescale.py" "$IMAGE_B" "$INDEX" > "$PACKET/rescale-b.json"
cmp "$PACKET/rescale-a.json" "$PACKET/rescale-b.json"
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `rescale.py` | `1b7bfc6b5d9fa2acc5057e91f11f303b52d61534de18b786f045f7cb079b4d72` |

To reproduce the focused credit search, run the following command with the three pinned Git objects available. The only match at each pin is the exclusive endpoint in E2112.

```sh
set -eu
aliases='63983784|63983785|1670920068|1670920069'
spans='463a67eec3db334e70396fae43508f1cef5ffecaa05532ad618626061d5d77a4|83c3b64fa2023e92b80923a7ea6f1ea56fa0fe06bda9989007a186a1ed3d7a31'
for pin in 3f861ca7 72a561c6 b8e7d5a0; do
    git grep -InioE "($aliases|$spans)([^[:xdigit:]]|$)" "$pin" -- docs/evidence docs/avcam-map docs/map/sources
done
```

## rescale.py

```python
"""Replay the private five-coefficient YC rescaling through a stock BL."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as a

INDEX_SHA256 = "e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1"
IMAGE_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"


def encode(row):
    # Tag blobs so their serialized form cannot collide with SQLite text.
    values = [value if not isinstance(value, bytes) else {"blob": value.hex()} for value in row]
    return json.dumps(values, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def logical_digest(index_file):
    """Hash ordered schema and all rows, with only meta.image_path's value normalized."""
    uri = Path(index_file).resolve().as_uri() + "?mode=ro"
    digest = sha256(b"avcam-sqlite-logical-v1\n")

    def add(row):
        digest.update(row + b"\n")

    with sqlite3.connect(uri, uri=True) as db:
        db.execute("BEGIN")
        schema = db.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema").fetchall()
        add(encode(("schema",)))
        for row in sorted(map(encode, schema)):
            add(row)
        names = sorted(name for kind, name, _, _ in schema if kind == "table")
        for name in names:
            add(encode(("table", name)))
            identifier = '"' + name.replace('"', '""') + '"'
            rows = db.execute(f"SELECT * FROM {identifier}")
            if name == "meta":
                normalized = (
                    (key, "<relocatable>") if key == "image_path" and isinstance(value, str) else (key, value)
                    for key, value in rows
                )
                ordered = sorted(map(encode, normalized))
            else:
                ordered = sorted(map(encode, rows))
            for row in ordered:
                add(row)
        image = db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchall()
        if image != [(IMAGE_SHA256,)] or db.execute("SELECT count(*) FROM function").fetchone() != (58144,):
            raise ValueError("Index does not identify the corrected ILCE-6400 v2.00 stock image")
    return digest.hexdigest()


def verify_index(index_file):
    """Return the pinned logical digest or reject the supplied index."""
    digest = logical_digest(index_file)
    if digest != INDEX_SHA256:
        raise ValueError(f"Corrected stock index logical digest mismatch: {digest}")
    return digest

BASE, ENTRY = 0x635c6000, 0x63983784
START, CALL, STOP = 0x6398b60c, 0x6398b614, 0x6398b618
OUT, SRC, STACK = 0x10000000, 0x10001000, 0x10002000

def replay(image, trace):
    cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    ranges = ((ENTRY, 0x639838fc), (START, STOP), (0x635d9da0, 0x635da034))
    base = 0x6398379c + unpack_from("<I", image, 0x63983900 - BASE)[0]
    slot = base + unpack_from("<I", image, 0x6398390c - BASE)[0]
    gate = unpack_from("<I", image, slot - BASE)[0] + 0x1f
    pages = {slot & ~4095: 1, gate & ~4095: 1}
    for lo, hi in ranges:
        for page in range(lo & ~4095, ((hi - 1) & ~4095) + 1, 4096):
            pages[page] = 5
    for page, perms in pages.items():
        cpu.mem_map(page, 4096, perms)
        cpu.mem_write(page, image[page - BASE:page - BASE + 4096])
    for page in (OUT, SRC, STACK):
        cpu.mem_map(page, 4096, 3)
    assert (slot, gate) == (0x645a8420, 0x6433bc8f)
    assert cpu.mem_read(gate, 1) == b"\x00"
    writes, entries = [], []

    def step(vm, pc, width, _):
        assert any(lo <= pc < pc + width <= hi for lo, hi in ranges), hex(pc)
        if pc == ENTRY:
            entries.append(tuple(vm.reg_read(reg) for reg in
                                 (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1,
                                  a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)))

    def store(vm, kind, addr, width, val, _):
        if STACK <= addr < STACK + 4096:
            return
        assert width == 4 and OUT <= addr < OUT + 20
        writes.append((addr - OUT, val & 0xffffffff))

    if trace:
        cpu.hook_add(u.UC_HOOK_CODE, step)
        cpu.hook_add(u.UC_HOOK_MEM_WRITE, store)
    result = sha256()
    cases = 0

    def trunc(n, d):
        return (abs(n) // d) * (-1 if n < 0 else 1)

    for shift in range(8):
        for h, v in ((0, 0), (0, 3), (3, 0), (1, 1), (3, 5), (11, 7)):
            for seed in range(1, 10):
                values = [(-1)**(seed+i) * (97*seed+i*31) for i in range(5)]
                source = bytearray(4096)
                source[8] = source[10] = 1
                source[0xdd:0xe1] = bytes((h, 7, v, 9))
                before = pack("<5i", *values) + b"\xa5" * (4096-20)
                expected_writes = []

                def put(index, value):
                    values[index] = value
                    expected_writes.append((index*4, value & 0xffffffff))

                if h and v:
                    put(1, trunc(values[1]*h, 7))
                    put(3, trunc(values[3]*v, 9))
                    put(0, trunc(trunc(values[0]*h*h, 7), 7))
                    put(2, trunc(trunc(values[2]*v*v, 9), 9))
                for i in (3, 2, 1, 0, 4):
                    put(i, trunc(values[i], 1 << shift))
                cpu.mem_write(OUT, before)
                cpu.mem_write(SRC, bytes(source))
                cpu.mem_write(STACK, b"\x96"*4096)
                sp = STACK + 2048
                for i in range(13):
                    cpu.reg_write(getattr(a, f"UC_ARM_REG_R{i}"), 0x12340000 + i)
                for reg, value in ((a.UC_ARM_REG_SP, sp), (a.UC_ARM_REG_R8, OUT),
                                   (a.UC_ARM_REG_R5, SRC), (a.UC_ARM_REG_R6, shift),
                                   (a.UC_ARM_REG_R10, 0)):
                    cpu.reg_write(reg, value)
                writes.clear()
                entries.clear()
                cpu.emu_start(START | 1, STOP, count=5000)
                assert cpu.reg_read(a.UC_ARM_REG_PC) == STOP
                assert cpu.reg_read(a.UC_ARM_REG_SP) == sp
                assert cpu.reg_read(a.UC_ARM_REG_R8) == OUT
                expected = pack("<5i", *values) + before[20:]
                actual = cpu.mem_read(OUT, 4096)
                assert actual == expected
                assert cpu.mem_read(SRC, 4096) == source
                assert cpu.mem_read(STACK, 1024) == b"\x96"*1024
                assert cpu.mem_read(sp, 2048) == b"\x96"*2048
                if trace:
                    assert entries == [(OUT, SRC, shift, 0)]
                    assert writes == expected_writes
                result.update(actual[:20])
                cases += 1
    return dict(cases=cases, digest=result.hexdigest(), gate=hex(gate))

if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    for size, digest in (
        (400, "463a67eec3db334e70396fae43508f1cef5ffecaa05532ad618626061d5d77a4"),
        (376, "83c3b64fa2023e92b80923a7ea6f1ea56fa0fe06bda9989007a186a1ed3d7a31"),
    ):
        span = image[ENTRY - BASE:ENTRY - BASE + size]
        assert sha256(span).hexdigest() == digest and image.count(span) == 1
    verify_index(sys.argv[2])
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (ENTRY,)).fetchall() == [
            (400, "code", "prologue")]
        sites = (CALL, 0x6398b66e, 0x6398b692, 0x6398b75e, 0x6398b786)
        incoming = db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? "
                              "AND kind='bl' ORDER BY site_va", (ENTRY,)).fetchall()
        assert incoming == [(site, 0x6398b5a0) for site in sites]
    traced = replay(image, True)
    control = replay(image, False)
    assert traced == control
    print(json.dumps(traced, sort_keys=True))
```
