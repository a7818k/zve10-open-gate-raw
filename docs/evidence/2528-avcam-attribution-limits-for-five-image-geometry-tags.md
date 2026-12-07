# E2528 — Attribution limits for five fixed image-geometry tags

Five fixed tag labels name plausible photographic operations. To attach a grade to an exact label, the mapping needs a reference or registration that identifies its consumer. This screen compares both pins `3f861ca7` and `e011a37f` and the corrected stock index.

| Tag | Indexed strings |
| --- | ---: |
| `seq_bigImageClippingDecode` | 4 |
| `seq_bigImageEncode` | 6 |
| `seq_bigImageResizeEncode` | 4 |
| `YuvDecodeWorkInfo` | 2 |
| `dda_rc_resize` | 3 |

All 19 string starts match the stock ORIL bytes. The index records zero string references and zero pointer rows for those starts. The verifier searches for the five literal ASCII names and the 19 little-endian start addresses in the other 787 regular files of the measured package census. It excludes symlinks and the `kmod` and `network` subtrees. None of those companion files contains any of the five names or any of the 19 address words. Both extraction paths reproduce the same 788-file manifest including ORIL, SHA-256 `e4dffea732a17de8be449448409276dfdee9863aa520885fc557c0c7209115bc`.

As positive controls the index returns six references for the separate parallel-stitch tag, and the same package search finds nine occurrences of the ASCII substring `GetPanoramaInfo` in the packaged playback library. [E2499](2499-avcam-panorama-fields-and-fixed-tag-identities.md) covers a disjoint set of tag labels. [E2520](2520-avcam-panorama-aspect-fit-and-native-side-selection.md) verifies pixel arithmetic in a named geometry routine. No measured association connects that routine to any of these five tags. Relative encodings and runtime registration remain open. The five grades stay **UNMAPPED**, and the existing parallel-stitch grade stays **DECOMPILED**.

For reproduction, each `IMAGE` must be the original file under its complete extracted `0700_part_image/dev/nflasha3_unpacked` directory. The relative partition layout and the two Git pins are also inputs to the census.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in tag_attribution; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `tag_attribution.py` | `c39c1577ccf9f13b7b8ea8d499bf382e64f21098f6be08aba5428247b71002b3` |

## tag_attribution.py

```python
"""Verify fixed photographic tag identities and look for packaged attribution."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys

from index_identity import IMAGE_SHA256, verify_index

TARGETS = {
    "seq_bigImageClippingDecode": 4,
    "seq_bigImageEncode": 6,
    "seq_bigImageResizeEncode": 4,
    "YuvDecodeWorkInfo": 2,
    "dda_rc_resize": 3,
}
REFS = ("3f861ca7", "e011a37f")
SHARDS = ("S2A_mode_sequencer", "S9R_residue")
CONTROL = "GetPanoramaInfo"
INDEX_CONTROL = "seq_panoramaParallelStitch"
IMAGE = "nflasha3_unpacked/av-cam.bin"


def inspect_shards():
    snapshots = {}
    for ref in REFS:
        groups = {}
        for shard in SHARDS:
            key = f"{ref}:docs/avcam-map/shards/{shard}.json"
            rows = json.loads(subprocess.check_output(["git", "show", key]))["items"]["tags"]
            groups.update({row["tag"]: row["state"] for row in rows if row["tag"] in TARGETS})
        assert groups == dict.fromkeys(TARGETS, "UNMAPPED")
        snapshots[ref] = groups
    return snapshots


def inspect_index(index, stock):
    rows = {}
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT COUNT(DISTINCT tag) FROM string_tag").fetchone() == (748,)
        meta = dict(db.execute("SELECT * FROM meta"))
        base = int(meta["oril_base"], 0)
        for tag, count in {**TARGETS, INDEX_CONTROL: 12}.items():
            matches = db.execute(
                """SELECT va, text,
                    (SELECT COUNT(*) FROM string_ref WHERE string_va = va),
                    (SELECT COUNT(*) FROM string_pointer WHERE string_va = va)
                    FROM string JOIN string_tag ON va = string_va
                    WHERE tag = ? ORDER BY va""", (tag,)
            ).fetchall()
            assert len(matches) == count
            rows[tag] = []
            for address, term, refs, pointers in matches:
                offset = address - base
                assert stock[offset:offset + len(term) + 1] == term.encode("ascii") + b"\0"
                rows[tag].append([hex(address), refs, pointers])
        assert all(r[1:] == [0, 0] for tag in TARGETS for r in rows[tag])
        assert sum(r[1] for r in rows[INDEX_CONTROL]) == 6
    return rows


def inspect_package(root, rows):
    probes = {tag: tag.encode("ascii") for tag in (*TARGETS, CONTROL)}
    addresses = {address: struct.pack("<I", int(address, 16))
                 for tag in TARGETS for address, *_ in rows[tag]}
    term_hits = {}
    pointer_hits = Counter()
    manifest = sha256()
    tested = 0
    for path in sorted(root.glob("*_unpacked/**/*")):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file() or {"kmod", "network"}.intersection(relative.parts):
            continue
        name = relative.as_posix()
        data = path.read_bytes()
        manifest.update(f"{name} {sha256(data).hexdigest()}\n".encode())
        counts = {tag: data.count(probe) for tag, probe in probes.items() if probe in data}
        if counts:
            term_hits[name] = counts
        if name != IMAGE:
            pointer_hits.update({address: data.count(probe) for address, probe in addresses.items() if probe in data})
        tested += 1
    assert {name for name, hits in term_hits.items() if hits.keys() & TARGETS.keys()} == {IMAGE}
    assert CONTROL in term_hits["nflasha15_unpacked/lib/libmpr.so"]
    assert not pointer_hits
    return {"examined": tested, "manifest": manifest.hexdigest(),
            "name_counts": term_hits, "companion_address_matches": dict(pointer_hits)}


def main():
    image = Path(sys.argv[1]).resolve()
    root = image.parents[1]
    assert root / IMAGE == image
    index = Path(sys.argv[2])
    index_digest = verify_index(index)
    stock = (root / IMAGE).read_bytes()
    assert sha256(stock).hexdigest() == IMAGE_SHA256
    rows = inspect_index(index, stock)
    print(json.dumps({"index": index_digest, "image": IMAGE_SHA256,
                      "tag_states": inspect_shards(), "rows": rows,
                      "packaged_attribution": inspect_package(root, rows)},
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    assert __debug__
    main()
```
