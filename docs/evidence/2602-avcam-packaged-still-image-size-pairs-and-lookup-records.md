# E2602 — Packaged still-image size pairs and lookup records

The default UC2 preset and the separately packaged CEC preset contain the same 15 four-byte records requested by the still-image initializer. Decoding the two little-endian halfwords in each record gives the following pairs. The 17×9 and 4×3 values are recorded literally. Their physical units remain unverified. [E2594](2594-avcam-still-image-size-parameter-requests-and-three-consumers.md)

| Initializer row | Column 0 | Column 1 | Column 2 |
| --- | --- | --- | --- |
| 0 | 0x502d8 → 4000×4000 | 0x502ce → 2832×2832 | 0x502d3 → 2000×2000 |
| 1 | 0x502d9 → 6000×3376 | 0x502cf → 4240×2400 | 0x502d4 → 3008×1688 |
| 2 | 0x502da → 17×9 | 0x502d0 → 17×9 | 0x502d5 → 17×9 |
| 3 | 0x502db → 6000×4000 | 0x502d1 → 4240×2832 | 0x502d6 → 3008×2000 |
| 4 | 0x502dc → 4×3 | 0x502d2 → 4×3 | 0x502d7 → 4×3 |

The existing extent lookup selects eight other keys when its size selector is zero. Each key names an eight-byte record. With choice zero, the records for aspects 0, 2 and 3 begin with 6000×3376, 6000×4000 and 4000×4000 respectively. A nonzero word follows each of these three pairs. The five other records contain eight zero bytes each. The two sets share three numerical pairs and have distinct IDs. [E2343](2343-avcam-still-extent-lookup-output-and-margin-rounding.md)

The checker reads the two original ORIL tables from the stock image and decodes each selected preset through the repository's BK4 parser. The package manifest selects the UC2 configuration. The CEC configuration has a separate digest. This is static evidence from two extractions of the same official updater. The native provider's transfer width and return, the settings selected during capture, and the meaning of the trailing word remain open. The initializer retains DECOMPILED and the lookup retains LOCATED. The comparison contributes zero dashboard credit.

## Reproduction

Save the Python fence as `still_preset_sizes.py`. Set `ROOT_A` and `ROOT_B` to the `firmware.tar_unpacked` directories from two separately unpacked ILCE-6400 v2.00 updaters. Each directory must contain `0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, `0110_backup/MainDest.txt`, and the two selected preset files. The expected ORIL image has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Preset SHA-256 values are `241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154` (UC2) and `e4b2aef35169d0d5fe0f91f07944a8287796fd2fd3731581c9a1ed60b37ef4b3` (CEC). Run the checker from the repository root with Python 3.10 or later and assertions enabled.

```sh
PYTHONPATH=. python3 -B "$PACKET/still_preset_sizes.py" "$ROOT_A" "$ROOT_B" > "$PACKET/still-preset-sizes.json"
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `still_preset_sizes.py` | `010dc596d1afad3d030101e074d12dd28f4be46fd4644b0d455cc266a4c8fd13` |

## still_preset_sizes.py

```python
"""Check packaged still-image dimensions without executing firmware."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack, unpack_from
import sys

from src.a6400.execution.backup_service import BK4PresetState

BASE = 0x635C6000
IMAGE_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PRESETS = {
    "CX62600_UC2.bin": "241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154",
    "CX62601_CEC.bin": "e4b2aef35169d0d5fe0f91f07944a8287796fd2fd3731581c9a1ed60b37ef4b3",
}
ROWS = (1, 4, 3, 0)
LOOKUP_TABLE = 0x6453F6E4
EXPECTED_INIT = (
    ((4000, 4000), (2832, 2832), (2000, 2000)),
    ((6000, 3376), (4240, 2400), (3008, 1688)),
    ((17, 9), (17, 9), (17, 9)),
    ((6000, 4000), (4240, 2832), (3008, 2000)),
    ((4, 3), (4, 3), (4, 3)),
)


def verify(root):
    image = (root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert unpack_from("<I", image, 0x645A970C - BASE)[0] == LOOKUP_TABLE
    init_keys = tuple(tuple(first + row for first in (0x502D8, 0x502CE, 0x502D3)) for row in range(5))
    init_key_set = {key for row in init_keys for key in row}
    for row, keys in enumerate(init_keys):
        for column, key in enumerate(keys):
            assert unpack_from("<IHH", image, 0x6453F5B4 - BASE + 8 * (3 * row + column)) == (key, 0, 0)

    lookup_keys = tuple(tuple(unpack_from("<I", image, LOOKUP_TABLE - BASE + 4 * (2 * row + bit))[0]
                              for bit in (0, 1)) for row in ROWS)
    assert len({key for pair in lookup_keys for key in pair}) == 8
    assert not init_key_set.intersection(key for pair in lookup_keys for key in pair)
    backup = root / "0110_backup"
    default = (backup / "MainDest.txt").read_text().splitlines()
    assert default == ["SYSASTRA-DSLR", "DX2", "CX62600_UC2.bin"]
    configs = {}
    for name, digest in PRESETS.items():
        state = BK4PresetState((backup.joinpath(*default[:2]) / name).read_bytes(), digest)
        init_data = tuple(tuple(unpack("<HH", state.read_unit(key)) for key in keys) for keys in init_keys)
        assert init_data == EXPECTED_INIT
        lookup = []
        for aspect, keys in enumerate(lookup_keys):
            for bit, key in enumerate(keys):
                payload = state.read_unit(key)
                width, height, extra_word = unpack("<HHI", payload)
                expected_pair = {(0, 0): (6000, 3376), (2, 0): (6000, 4000),
                                 (3, 0): (4000, 4000)}.get((aspect, bit), (0, 0))
                assert (width, height) == expected_pair
                assert bool(extra_word) == (expected_pair != (0, 0))
                lookup.append({"aspect": aspect, "choice": bit, "key": hex(key),
                               "payload_bytes": len(payload), "head_u16_pair": [width, height],
                               "trailing_nonzero": bool(extra_word),
                               "matching_initializer_ids": [
                                   hex(init_key) for row_keys, row_data in zip(init_keys, init_data, strict=True)
                                   for init_key, pair in zip(row_keys, row_data, strict=True)
                                   if pair == (width, height)
                               ]})
        configs[name] = {"sha256": digest, "lookup_size_selector_zero": lookup}
    first, second = configs.values()
    assert first["lookup_size_selector_zero"] == second["lookup_size_selector_zero"]
    return {"avcam_sha256": IMAGE_SHA256, "package_default": default[-1], "presets": configs,
            "initializer_rows": [[{"id": hex(key), "pair": pair} for key, pair in zip(keys, data, strict=True)]
                                 for keys, data in zip(init_keys, EXPECTED_INIT, strict=True)],
            "exact_shared_ids": []}


if __name__ == "__main__":
    assert __debug__ and len(sys.argv) == 3
    a, b = map(Path, sys.argv[1:])
    assert a.resolve() != b.resolve()
    first, second = verify(a), verify(b)
    assert first == second
    print(json.dumps(first, indent=2))
```
