# E2645 — Binary32 ceiling in panorama coordinate calculation

The stock ILCE-6400 v2.00 ORIL at `0x635c6000` is 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected [E2450](2450-avcam-makernote-parent-field-windows.md) index identifies the 136-byte S9R `code` / `prologue` row and native Thumb entry at `0x63ab41cc`. Its body SHA-256 is `167bd04dee6440d98eea3af1bf9232296b4e6d57b17cabe55cf28e857db3a2df`. The replay takes the stock image and corrected logical index, using the E2450 `index_identity.py` helper.

## Scalar result

The scalar receives and returns a binary32 encoding in r0. Finite values round toward positive infinity, with negative zero for negative magnitudes below one. Both zeros, integral finite values and both infinities preserve their encodings. For a NaN, native addition of the encoding to itself preserves sign and payload and sets the quiet bit. For unbiased exponents 0 through 22, the shifted fraction mask identifies bits below the integer boundary. A nonzero positive fraction adds one unit at that boundary before clearing the mask. A negative fraction clears the mask alone. Ordinary fractional paths call original addition at `0x63ac3b00` with `0x7149f2ca` and compare the result above zero at `0x63ac4088`. The added constant is greater than the magnitude of the values reaching that comparison. Finite encodings with unbiased exponents 23 through 127 return unchanged.

The independent oracle decodes finite binary32 exactly into binary64, takes the mathematical ceiling and encodes the result back to binary32 with explicit signed-zero handling. Special encodings are checked by bit pattern. Per extraction, the direct corpus covers both signs, every exponent field and fraction-boundary witnesses around subnormals, integer steps and special encodings. The observed profile visits all 51 decoded scalar instruction starts. The 4,808 distinct direct cases are samples of the encoding partitions.

## Original caller window

There are 14 indexed incoming BLs. The replay starts with prepared descriptor and stack values at `0x63d2ad38` in the 554-byte caller at `0x63d2aca6` and stops before `0x63d2ad7e`. Both orientations call at `0x63d2ad3a` for descriptor +8. Orientation zero calls at `0x63d2ad4a` for descriptor +12 and takes the halfword from SP+0x34. Orientation one uses `0x63d2ad64` and SP+0x32. Original VFP instructions widen both results into d8 and d6. Six windows cover both orientations, positive and negative fractions, negative zero and an exact integral coordinate. The scope starts after the caller's producers and ends before rectangle publication.

Per extraction, 4,808 scalar returns and six caller windows each run observed and on a separate hook-free machine, for 9,628 executions. The profiles check the result bits, stop PC and SP within a 1,024-instruction bound. The observed runs also check the instruction windows and branch-specific callsites. Both stock extractions yield byte-identical receipts using Unicorn 2.1.4 and the E2450 logical index identity. The caller inputs are constructed ABI fixtures.

## Function credit

Exact-row, alias, overlapping-span, body-digest and S9R manual-note checks at `1145bc31`, `72a561c6` and `3f861ca7` support one UNMAPPED to SPEC_READY transition for `0x63ab41cc`. [E2003](2003-avcam-panorama-row-overlap-and-allowance.md) runs the positive-ceiling path while crediting its two row-overlap helpers. [E2026](2026-avcam-panorama-row-coordinator.md) runs those dependencies while crediting its row coordinator. Those references carry no separate ceiling grade. [E7027](7027-avcam-linked-scale-engine-v3-and-batch-1.md) already credits the indexed rows at `0x63ac3924` and `0x63ac4028`. The two immediate native arithmetic helpers fall within those spans, whose extents exceed the bodies covered by their respective proofs. This record credits the scalar ceiling alone.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in panorama_ceil; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `panorama_ceil.py` | `5bb9bdb4dac2cac754f07f6c3843d59d2b3d6e73b62d02d58bb928a30afe53a3` |

## panorama_ceil.py

```python
"""Replay stock binary32 ceiling and its panorama call windows."""
import hashlib
import itertools
import json
import math
from pathlib import Path
import sqlite3
import struct
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
CEIL = 0x63ab41cc
CALLER = 0x63d2aca6
START, STOP = 0x63d2ad38, 0x63d2ad7e
INCOMING = [
    (0x635c896c, 0x635c8838), (0x635c898e, 0x635c8838),
    (0x635ce578, 0x635ce4c0), (0x637579b0, 0x6375796e),
    (0x637597e6, 0x637597a4), (0x6375a744, 0x6375a3f4),
    (0x6375a77a, 0x6375a3f4), (0x6378e0c4, 0x6378df1c),
    (0x6378e0d8, 0x6378df1c), (0x63ab450e, 0x63ab44f4),
    (0x63ab453a, 0x63ab44f4), (0x63d2ad3a, CALLER),
    (0x63d2ad4a, CALLER), (0x63d2ad64, CALLER),
]
CODE = ((CEIL, CEIL + 136), (0x63ac3b00, 0x63ac3c60),
        (0x63ac3fc0, 0x63ac409a), (START, STOP))
STACK, DATA, RETURN = 0x21000000, 0x21001000, 0x21002000
SP = STACK + 0x800


def word(value):
    return struct.pack("<I", value)


def bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def number(value):
    return struct.unpack("<f", word(value))[0]


def oracle(value):
    x = number(value)
    if math.isnan(x):
        return value | 0x00400000
    if math.isinf(x) or x == 0:
        return value
    rounded = math.ceil(x)
    return bits(rounded) if rounded else value & 0x80000000


def verify(raw):
    reports = []
    for instrumented in (True, False):
        machine = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in sorted({p for lo, hi in CODE for p in range(lo & -4096, hi, 4096)}):
            machine.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            machine.mem_write(page, raw[page-BASE:page-BASE+4096])
        machine.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        trace = []

        def observe(_, pc, size, __):
            assert any(lo <= pc and pc + size <= hi for lo, hi in CODE), hex(pc)
            trace.append(pc)

        if instrumented:
            machine.hook_add(u.UC_HOOK_CODE, observe)
        read, write = machine.reg_read, machine.reg_write

        def run(start, stop, argument):
            trace.clear()
            write(a.UC_ARM_REG_CPSR, 0x33)
            write(a.UC_ARM_REG_SP, SP)
            write(a.UC_ARM_REG_LR, RETURN | 1)
            write(a.UC_ARM_REG_R0, argument)
            machine.emu_start(start | 1, stop, count=1024)
            assert read(a.UC_ARM_REG_PC) == stop and read(a.UC_ARM_REG_SP) == SP
            return read(a.UC_ARM_REG_R0)

        digest = hashlib.sha256()
        samples = set()
        for sign, exponent in itertools.product((0, 1), range(256)):
            mantissas = {0, 1, 2, 0x123456, 0x3fffff, 0x400000, 0x400001, 0x7ffffe, 0x7fffff}
            if 127 <= exponent <= 149:
                unit = 1 << (150-exponent)
                mantissas.update(m for m in (unit-1, unit, unit+1, 2*unit-1, 0x800000-unit)
                                 if 0 <= m < 0x800000)
            samples.update(sign << 31 | exponent << 23 | m for m in mantissas)
        seen = set()
        for value in sorted(samples):
            actual = run(CEIL, RETURN, value)
            assert actual == oracle(value), (hex(value), hex(actual), hex(oracle(value)))
            digest.update(word(value) + word(actual))
            seen.update(trace)
        assert len(samples) == 4808
        if instrumented:
            assert sum(CEIL <= pc < CEIL + 136 for pc in seen) == 51
        windows = []
        for orientation, pair in itertools.product((0, 1), ((12.25, 99.75), (-1.75, -0.5), (-0.0, 128.0))):
            x, y = map(bits, pair)
            write(a.UC_ARM_REG_FPEXC, 1 << 30)
            write(a.UC_ARM_REG_FPSCR, 0)
            write(a.UC_ARM_REG_R4, DATA)
            machine.mem_write(DATA+8, word(x)+word(y)+word(17))
            machine.mem_write(SP+0x32, struct.pack("<HH", 23, 31))
            machine.mem_write(SP+0x37, bytes([orientation]))
            run(START, STOP, 0)
            actual_x = read(a.UC_ARM_REG_D8)
            actual_y = read(a.UC_ARM_REG_D6)
            assert actual_x == struct.unpack("<Q", struct.pack("<d", number(oracle(x))))[0], (orientation, pair, hex(actual_x), hex(oracle(x)), list(map(hex, trace)))
            assert actual_y == struct.unpack("<Q", struct.pack("<d", number(oracle(y))))[0]
            assert read(a.UC_ARM_REG_D5) >> 32 == (23 if orientation else 31)
            sites = [pc for pc in trace if pc in (0x63d2ad3a, 0x63d2ad4a, 0x63d2ad64)]
            if instrumented:
                assert sites == [0x63d2ad3a, 0x63d2ad64 if orientation else 0x63d2ad4a]
            windows.append(dict(orientation=orientation, input_bits=[hex(x), hex(y)],
                                x_f64_bits=hex(actual_x), y_f64_bits=hex(actual_y), sites=list(map(hex, sites))))
        reports.append(dict(hooked=instrumented, cases=len(samples), digest=digest.hexdigest(),
                            windows=windows, scalar_pcs=sorted(hex(pc) for pc in seen if CEIL <= pc < CEIL+136)))
    return reports


def main(image_path, index_path):
    raw = Path(image_path).read_bytes()
    assert len(raw) == 16_674_456 and hashlib.sha256(raw).hexdigest() == IMAGE_SHA256
    assert u.__version__ == "2.1.4"
    index = Path(index_path)
    identity = verify_index(index)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        rows = db.execute("SELECT * FROM function WHERE va IN (?,?) ORDER BY va", (CEIL, CALLER)).fetchall()
        assert rows == [(CEIL, 136, "code", "prologue"), (CALLER, 554, "code", "prologue")]
        calls = db.execute(
            "SELECT site_va, caller_va, kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
            (CEIL,),
        ).fetchall()
        assert calls == [(site, caller, "bl") for site, caller in INCOMING]
        assert db.execute(
            "SELECT site_va, callee_va, kind FROM call_edge WHERE caller_va=? ORDER BY site_va",
            (CEIL,),
        ).fetchall() == [
            (0x63ab41f8, 0x63ac3b00, "bl"),
            (0x63ab41fe, 0x63ac4088, "bl"),
            (0x63ab421e, 0x63ac3b00, "bl"),
            (0x63ab4230, 0x63ac3b00, "bl"),
            (0x63ab4236, 0x63ac4088, "bl"),
        ]
    print(json.dumps(dict(image=IMAGE_SHA256, index=identity, index_row=rows[0],
                          body_sha256=hashlib.sha256(raw[CEIL-BASE:CEIL-BASE+136]).hexdigest(),
                          indexed_calls=[[hex(site), hex(caller)] for site, caller, _ in calls],
                          unicorn=u.__version__, results=verify(raw)), indent=2))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} IMAGE INDEX")
    main(*sys.argv[1:])
```
