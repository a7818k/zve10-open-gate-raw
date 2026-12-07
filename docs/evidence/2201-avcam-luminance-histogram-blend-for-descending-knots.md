# E2201 — Luminance histogram blend for descending knots

The stock ILCE-6400 v2.00 YKNEE blend at `0x63bc87ac` occupies a 240-byte S9R entry. E1858 assigned it DECOMPILED after checking ordered histogram limits and increasing knee coefficients. E1873 credited the accumulator helper separately. This evidence moves only the blend from DECOMPILED to SPEC_READY for the local calculation on prepared, distinct histogram, parameter, sum and accumulator records. Its input layout, both original call sites and the source filename remain attributable to [E1858](1858-avcam-yknee-histogram-blend-and-interpolation.md).

The two bin selectors each cap at 31. The middle sum ranges from the first index up to, but excluding, the second. Reversing the clipped indices makes this sum zero. The tail still begins at the second index and includes bin 31. For total count T, the two capped weights are `a = min(128, 128*g0*middle // T)` and `b = min(128, g1*T // 128)`. When T is zero both weights are zero. The interpolation coordinate is `16384 - a*b`.

The two calibration bytes each cap at 127. Write their initial and final values as p and q. The native interpolator forms the low 32 bits of `65535*(q-p)` and divides that **unsigned** word by 16384. It multiplies the integer quotient by the interpolation coordinate, then interprets the low 32 bits of this second product as **signed** and divides by 65535 with truncation toward zero. The input to smoothing is the low byte of the result plus p, equivalent to `(p + quotient) % 256`. Descending knots make the distinction between the two integer interpretations observable.

Smoothing stores `((256*sample + 63*previous) % 2**32) // 64`. The returned value normally comes from bits 8–15 of this stored word. If the override byte has bit 7 set, its low seven bits supply the return value. This choice preserves the ordered writes of tail, middle and accumulator. The replay compares all three writes, the bytes on both sides of the sums, the accumulator's neighbor, the native nested call arguments and the return. Inputs are synthetic byte histograms and prepared state. Live histogram acquisition and calibration selection remain open.

## Reproduction

Use the 16,674,456-byte packaged image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the two scripts below in one directory and run them from the repository root. The verifier uses the SHA-pinned E1858 replay harness with Unicorn 2.1.4. Membership uses Capstone 5.0.9 and the corrected 58,144-row index.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 75337506 2654002f
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 75337506 2654002f
```

Each extraction returns from all 288 inputs, including 32 reversed clipped bin pairs, 224 descending coefficient cases, 168 negative signed products, 144 accumulator wraps and 88 zero totals. The same 288 inputs return the same words and surrounding bytes with memory callbacks disabled. Both receipts have SHA-256 `3331de39aba3a0031835e4cfb8f1dc23f037fef722bf049bfdc66fe157eb1c2a`.

### verify.py

```python
"""Complete local histogram blend replay using the pinned E1858 execution harness."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack


def previous_harness():
    record = Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    source, = re.findall(r"^### replay.py\n\n```python\n(.*?)^```", record.read_text(), re.M | re.S)
    assert sha256(source.encode()).hexdigest() == "0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    namespace = {"__name__": "e1858_replay"}
    exec(compile(source, str(record), "exec"), namespace)
    return namespace


def model(bins, params, previous, flag):
    first_gain, second_gain, lower_bin, upper_bin, _, _, final_y, initial_y = params
    lower_bin = min(lower_bin, 31)
    upper_bin = min(upper_bin, 31)
    middle = sum(bins[lower_bin:upper_bin])
    tail = sum(bins[upper_bin:])
    total = middle + tail
    a = min(128, 128 * first_gain * middle // total) if total else 0
    b = min(128, second_gain * total // 128)
    point = 16384 - a * b
    start, end = min(initial_y, 127), min(final_y, 127)
    numerator = ((end - start) * 65535) % (1 << 32)
    slope = numerator // 16384
    signed_product = ((point * slope + (1 << 31)) % (1 << 32)) - (1 << 31)
    quotient = abs(signed_product) // 65535
    offset = -quotient if signed_product < 0 else quotient
    sample = (start + offset) % 256
    raw = 256 * sample + 63 * previous
    stored = (raw % (1 << 32)) // 64
    returned = flag % 128 if flag >= 128 else (stored // 256) % 256
    return middle, tail, point, numerator, signed_product, sample, raw, stored, returned


def verify():
    h = previous_harness()
    entry, source, params_base, accumulator, sums, override = (
        h[name] for name in ("HIST", "A", "B", "DEST", "SCORE", "OVER1"))
    code = ((entry, 0x63bc888e), *h["DIVS"], h["LERCODE"], (0x63db48f0, 0x63db490a),
            (0x63dbf2d2, 0x63dbf2ec), (0x63dbfc7e, 0x63dbfca4))
    constants = ((0x63bc8890, 0x63bc889c), (0x645ac434, 0x645ac438), (0x645a29b0, 0x645a29b4))
    tables = ((0,) * 32, tuple(range(1, 33)), tuple(255 if i % 3 == 0 else 1 for i in range(32)),
              tuple(13 if i < 16 else 0 for i in range(32)))
    # Each row gives two gains, two bin selectors, and the initial and final knee coefficients.
    rows = ((1, 2, 4, 18, 2, 100), (1, 16, 0, 25, 95, 20), (2, 8, 0, 20, 95, 20),
            (0, 1, 0, 32, 115, 10), (255, 255, 31, 2, 124, 1), (7, 40, 40, 31, 255, 160),
            (12, 80, 2, 4, 250, 100), (4, 12, 32, 255, 9, 1), (255, 255, 0, 12, 95, 20))
    counts = Counter()
    checks = sha256()
    for bins, row, previous, flag in product(tables, rows, (0, 4096, 0x04104104, 0xffffffff), (0x7f, 0xd4)):
        gain_a, gain_b, low_bin, high_bin, first, last = row
        params = bytes((gain_a, gain_b, low_bin, high_bin, 0x12, 0x34, last, first))
        mid, tail, point, numerator, signed_value, sample, raw, new, result = model(bins, params, previous, flag)
        expected_calls = [(h["SQUOT"], (gain_a * 128 * mid, mid + tail)),
                          (h["LERP"], (point, 0, 16384, min(127, first))),
                          (h["UQUOT"], (numerator, 16384)),
                          (h["SDIV"][0], (signed_value % (1 << 32), 65535)),
                          (0x63dbfc9c, (sample, accumulator))]
        for trace in (True, False):
            ret, writes, calls, _, pages, _ = h["replay"](entry, {0: source, 1: params_base, 2: accumulator},
                code, original=constants, readonly=((source+0x290,source+0x2b0),(params_base,params_base+8),
                (override,override+1)), scratch=((sums+0x606,sums+0x60e),(accumulator,accumulator+8)),
                staged=((source+0x290,bytes(bins)),(params_base,params),(override,bytes([flag])),
                (sums+0x606,b"\xa5"*8),(accumulator,pack("<I",previous)+b"\xa5"*4)),
                calls=tuple(site for site, _ in expected_calls), limit=1900, stack_bytes=160, trace_memory=trace)
            # SQUOT itself invokes the signed divider for nonzero totals.
            expected = expected_calls.copy()
            if mid + tail:
                expected.insert(1, (h["SDIV"][0], (gain_a * 128 * mid, mid + tail)))
            assert len(calls) == len(expected)
            for (site, args), (want_site, want_args) in zip(calls, expected):
                assert site == want_site and args[:len(want_args)] == want_args, (site, args, want_args)
            if trace:
                assert writes == [(sums+0x60a,2,tail),(sums+0x608,2,mid),(accumulator,4,new)]
            assert pages == [b"\xa5"*2+pack("<HH",mid,tail)+b"\xa5"*2,pack("<I",new)+b"\xa5"*4]
            assert ret == result, (row, previous, flag, ret, result)
        counts["full_returns"] += 1
        counts["reversed_clipped_bins"] += min(low_bin,31) > min(high_bin,31)
        counts["descending_clipped_coefficients"] += min(first,127) > min(last,127)
        counts["negative_signed_product"] += signed_value < 0
        counts["accumulator_wrap"] += raw >= 1 << 32
        counts["zero_total"] += mid + tail == 0
        counts["output_override"] += flag >= 128
        checks.update(pack("<2H4I", mid, tail, point, sample, new, result))
    assert all(counts.values())
    print(json.dumps(dict(image_sha256=h["SHA"],counts=dict(counts), output_sha256=checks.hexdigest()),indent=2))


if __name__ == "__main__":
    verify()
```

### membership.py

```python
"""Verify the original luminance function, both callers and its historical grade."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635c6000
ENTRY = 0x63bc87ac
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OLD = "docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md"
RECURRENCE = "docs/evidence/1873-avcam-yc-rounding-and-yknee-recurrence.md"


def verify(file, index, refs):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    image = Path(file).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    edges = [(0x63bc897c, 0x63bc88ec, "bl"), (0x63bc8ce2, 0x63bc89d8, "bl")]
    for pc, target in [(site, ENTRY) for site, _, _ in edges] + [
            (0x63bc8838, 0x63db490a), (0x63bc886c, 0x63dbfc58), (0x63bc8874, 0x63dbfc9c),
            (0x63dbfc6c, 0x63db52da), (0x63dbfc76, 0x635d9da0)]:
        instruction, = decoder.disasm(image[pc-BASE:pc-BASE+4], pc, count=1)
        assert (instruction.mnemonic, instruction.op_str) == ("bl", f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        sig = avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"] == SHA and len(sig["functions"]) == 58144
        assert avcam_shards._propagate(avcam_shards._own_domains(sig), sig).get(ENTRY, "9R") == "9R"
        assert db.execute("select size,region,origins from function where va=?", (ENTRY,)).fetchall() == [
            (240, "code", "prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall() == edges
    for ref in refs:
        def git(*args):
            return subprocess.check_output(["git", *args], text=True)
        earlier = git("grep", "-ilE", r"(^|[^0-9a-f])(0x)?63bc87ac([^0-9a-f]|$)",
                      ref, "--", "docs/evidence", "docs/map/sources", "docs/avcam-map/shards").splitlines()
        assert {line.split(":",1)[1] for line in earlier} == {OLD, RECURRENCE}
        assert "| `0x63bc87ac` | 240 | 9R DECOMPILED" in git("show", f"{ref}:{OLD}")
        assert "0x63dbfc7e | 52 | YKNEE blend 0x63bc87ac" in git("show", f"{ref}:{RECURRENCE}")
        for ledger in ("leaf-functions", "setting-functions"):
            records = git("show", f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0) != ENTRY for line in records)
    print("Original YKNEE callers, 240-byte S9R row and previous DECOMPILED grade confirmed.")


if __name__ == "__main__":
    verify(sys.argv[1], sys.argv[2], sys.argv[3:])
```
