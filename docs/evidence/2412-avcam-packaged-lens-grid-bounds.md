# E2412 — Packaged lens grid dimensions and interpolation bounds

The 45 lens records in the ILCE-6400 2.00 updater all fit the 16-bit indices used by the stock grid routine at `0x63d0e454`. The two bounds checks cannot take their out-of-range branches on these tables. The evidence covers the packaged table values and the two entry modes used in the replay. The full set of lens descriptors constructed at runtime remains open.

## Table bounds

At `0x64532fa8` each 28-byte record supplies pointers to the axis descriptor and the sample grid. Read `nx` and `ny` from the first two descriptor words. All observed X and Y axis arrays are sorted. Across all 45 records, `nx` ranges from 2 to 15 and `ny` from 1 to 129.

| Mode-1 calculation | Result on the packaged tables |
| --- | --- |
| X search returns `ix` in `[0, nx − 1]` | `ix + 2 ≤ nx + 1 ≤ 16` |
| The Y key array starts at word `ybase = nx + ny + 2` | `5 ≤ ybase ≤ 146` |
| Y search returns `iy` in `[0, ny − 1]` | `ybase + iy ≤ ybase + ny − 1 ≤ 274` |

The unsigned halfword conversions preserve these values. A single Y row skips the Y search. Mode 2 returns the first sample. The bracket return bounds follow from the stock search narrowing an inclusive pair of indices. [Bracket evidence](2390-avcam-lens-calibration-bracket-search.md)

The replay uses the 9,504 original numerical controls and adds 708 endpoint and midpoint cases using the packaged axis keys and grid values. It executes both native modes with read-only table fixtures, checking the result, ordered sample reads, search and divide operands, and the original return. All 10,212 cases passed on each extraction. The grid retains its DECOMPILED grade. Camera selection of a particular profile and behavior outside these table domains remain open. [Grid replay](2395-avcam-lens-grid-interpolation.md)

## Reproduction

Save this fence as `verify_e2412.py`. From the repository root, set `IMAGE` to an extracted 16,674,456-byte stock image and `INDEX` to the corrected 58,144-row SQLite index. Run with Python assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4.

```sh
PYTHONPATH=. python -B verify_e2412.py "$IMAGE" "$INDEX" > receipt.json
```

The verifier uses the SHA-256-pinned E2395 executable fence, image `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` and index `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The two receipts matched byte for byte with SHA-256 `404ef5b65f88ba1ce2332b11774854ae72ab1dc9fe72bbbb418e3fed16ea402f`.

```python
"""Replay E2395 with the original 45 optical tables in addition to its controls."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from itertools import product
import json
from pathlib import Path
from struct import unpack_from
import sys


ROOT = Path.cwd()
RECORD = ROOT / "docs/evidence/2395-avcam-lens-grid-interpolation.md"
SOURCE_SHA = "90556d1827af306b2a30eaf15cb21353fc90cf054cb4cd8799aee20b8266be5c"
BANK = 0x64532FA8


def main(image_path, index_path):
    source = RECORD.read_text().split("```python\n", 1)[1].split("\n```", 1)[0] + "\n"
    assert sha256(source.encode()).hexdigest() == SOURCE_SHA
    original = {"__name__": "e2395_reference"}
    exec(compile(source, str(RECORD), "exec"), original)
    controls = original["corpus"]
    image = Path(image_path).read_bytes()
    assert sha256(image).hexdigest() == original["STOCK"]
    base = original["BASE"]
    shapes = []

    def cases():
        yield from controls()
        for row in range(45):
            config, grid = unpack_from("<II", image, BANK + 28 * row + 4 - base)
            nx, ny = unpack_from("<II", image, config - base)
            ybase = nx + ny + 2
            ylimit = ybase + ny - 1
            assert nx >= 1 and ny >= 1 and nx + 1 <= 65535 and ylimit <= 65535
            shapes.append((nx, ny, ybase, ylimit))
            xkeys = unpack_from(f"<{nx}I", image, config + 8 - base)
            ykeys = unpack_from(f"<{ny}I", image, config + 4 * ybase - base)
            cells = unpack_from(f"<{nx * ny}H", image, grid - base)
            assert tuple(sorted(xkeys)) == xkeys and tuple(sorted(ykeys)) == ykeys
            keys = {xkeys[0], (xkeys[0] + xkeys[-1]) // 2, xkeys[-1]}
            phases = {128 * ykeys[0], 64 * (ykeys[0] + ykeys[-1]) + 1, 128 * ykeys[-1]}
            for mode, key, phase in product((1, 2), sorted(keys), sorted(phases)):
                yield "packaged", mode, xkeys, ykeys, cells, key, phase

    original["corpus"] = cases
    output = StringIO()
    with redirect_stdout(output):
        original["verify"](image_path, index_path)
    receipt = json.loads(output.getvalue())
    assert len(shapes) == 45 and receipt["counts"]["packaged"] == 708
    assert receipt["counts"]["mode-1"] + receipt["counts"]["mode-2"] == 10212
    bounds = [[min(column), max(column)] for column in zip(*shapes)]
    assert bounds == [[2, 15], [1, 129], [5, 146], [5, 274]]
    print(json.dumps({"profile_count": len(shapes), "nx_ny_ybase_ylimit": bounds,
                      "replay": receipt}, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
