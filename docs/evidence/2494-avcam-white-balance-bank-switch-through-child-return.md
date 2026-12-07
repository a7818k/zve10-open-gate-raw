# E2494 — Switching white-balance banks through the native return

Changing the saved bank alters the later white-balance scores even when the frame samples and calibration are otherwise identical. Seven matched/switched pairs per extract run continuously from the dispatcher suffix at `0x63aee64e` to the child return at `0x63aee6aa`. Each switched case takes the original reset call once. Each same-bank case skips it. The original epilogue restores SP and R4–R11. Fourteen separate hook-free runs per extract reproduce the final bytes of all ten fixture pages.

| Current bank and fixture | Effect of switching the saved bank |
| --- | --- |
| Ordinary, mixed neighborhoods | First and residual scores fall from 40/66 to 24/30. The neighborhood score falls from 56 to 31. |
| Ordinary, matching neighborhoods and expired timer | With frame indicator zero, the matched case holds the snapshot. The switched case produces result kind 3 and takes a snapshot with countdown 7. |
| Alternate, mixed weights | Raw overlap and ratio remain 168/235. Their smoothed outputs fall from 68/114 to 42/59, changing result kind 5 to 0. |
| Zero history coefficients | The paired scores agree for each bank, but clearing and reseeding the timer changes the selected countdown from 2 to 7. |

In each pair only the saved selector byte changes. The register and memory checks distinguish the reset continuation, first smoothed halfword and final return. They cover the two score histories, bank-specific histories, previous data retained through reset, and timer and snapshot decisions. Both the [ordinary-bank](2488-avcam-white-balance-neighborhood-score-and-ordinary-return.md) and [alternate-bank](2489-avcam-white-balance-overlap-ratio-and-alternate-return.md) runners share the reset model verified in [E2491](2491-avcam-bank-change-history-reset.md). The input samples, previous frame, weights, coefficients and initial histories are prepared numerical records. Their physical producers, the complete dispatcher continuation and behavior under other state combinations remain open. The already graded reset helper receives no further credit.

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extractions. Each image contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image base is `0x635c6000`. Set `PACKET` to a temporary directory. Save the Python fence as `awb_switch_return.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Place the white-balance programs from E2486, E2487, E2488, E2489 and E2491 in the same directory.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/awb_switch_return.py" "$IMAGE_A" "$INDEX" > "$PACKET/switch-a.json"
python -B "$PACKET/awb_switch_return.py" "$IMAGE_B" "$INDEX" > "$PACKET/switch-b.json"
cmp "$PACKET/switch-a.json" "$PACKET/switch-b.json"
```

Both receipts have SHA-256 `b2ffec06481ee66b55c829a705404ff5f76cda01f98690015913cb118b7bfc53`.

## awb_switch_return.py

```python
"""Verify continuous stock AWB bank changes and paired same-bank controls."""
import json
from hashlib import sha256
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

import unicorn
import awb_alternate
import awb_neighborhood
from index_identity import IMAGE_SHA256, INDEX_SHA256, verify_index


def main(image_path, index):
    image = Path(image_path).read_bytes()
    base = 0x635c6000
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert verify_index(index) == INDEX_SHA256
    assert unpack_from("<I", image, 0x645a3cb4-base) == (0x643349b8,)
    assert image[0x643349b8-base:0x643349b8-base+0x6a3] == bytes(0x6a3)
    assert image[0x63f6c024-base:0x63f6c026-base] == b"\x01\x00"
    for order in (0x63f6c06a, 0x63f6c072):
        assert image[order-base:order-base+4] == bytes(range(4))
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for owner, size, entry, length, digest in (
            (0x63aef5a6, 272, 0x63aef5a4, 260, "bb7825eb2a5d1bf6f79a7f00e7dfbca5f48428a2ef104839cdf5bcbc03e53124"),
            (0x63aef860, 3436, 0x63aef860, 3436, "14dd7758ef0abc7ff2933cf5c4b0c2597b220ef8d80f6c0196d544425cd52502"),
        ):
            assert sha256(image[entry-base:entry-base+length]).hexdigest() == digest
            assert db.execute("SELECT size,region FROM function WHERE va=?", (owner,)).fetchall() == [(size, "code")]
        for site, caller, callee in ((0x63aee6a6, 0x63aee5fa, 0x63aef858),
                                     (0x63aef8a0, 0x63aef860, 0x63aef5a4)):
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",
                              (site,)).fetchall() == [(caller, callee, "bl")]
    assert all(image[address-base] == 0 for address in awb_alternate.GLOBAL_FLAGS)
    cases = []
    for bank, module in enumerate((awb_neighborhood, awb_alternate)):
        params, tail = module.settings()
        variants = (("mixed", {}, (1, 3, 0, 0)),
                    ("same", dict(countdown=0, score_cutoff=60, valid_cutoff=30), (1, 3, 0, 0)),
                    ("same", dict(countdown=0, score_cutoff=60, valid_cutoff=30, frame_indicator=1), (1, 3, 0, 0)),
                    ("mixed", {}, (0, 0, 0, 0))) if bank == 0 else (
                    ("mixed", {}, (1, 3, 0, 0)),
                    ("latch", dict(history_flag=1), (1, 3, 0, 0)),
                    ("mixed", {}, (0, 0, 0, 0)))
        for variant, changes, weights in variants:
            for previous in (bank, 1-bank):
                args = dict(params, variant=variant, tail_settings=tail | changes, previous=previous)
                observed, control = (
                    module.run(image, True, 0, True, 0, weights, slope=10 if bank == 0 else 15,
                               **args, observe=observe) for observe in (True, False))
                assert observed["page_sha256"] == control["page_sha256"]
                assert observed["pc"] == control["pc"] == "0x63aee6aa"
                observed["hook_free"] = True
                cases.append(observed)
    def results(case, *tail_fields):
        return (case["result"], case["residual"]["smoothed"],
                *(case["tail"][field] for field in tail_fields))

    assert [results(c, "score", "kind", "countdown", "snapshot") for c in cases[:8]] == [
        (40, 66, 56, 0, 0, True), (24, 30, 31, 0, 0, True),
        (40, 66, 90, 1, 0, False), (24, 30, 64, 3, 7, True),
        (40, 66, 90, 1, 0, True), (24, 30, 64, 3, 7, True),
        (96, 119, 122, 4, 2, True), (96, 119, 122, 4, 7, True),
    ]
    assert [results(c, "smoothed_similarity", "smoothed_ratio", "kind", "countdown")
            for c in cases[8:]] == [
        (32, 68, 68, 114, 5, 2), (16, 32, 42, 59, 0, 8),
        (32, 68, 68, 114, 0, 8), (16, 32, 42, 59, 0, 8),
        (64, 128, 168, 235, 5, 2), (64, 128, 168, 235, 5, 7),
    ]
    assert all((c["tail"]["similarity"], c["tail"]["ratio"]) == (168, 235) for c in cases[8:])
    print(json.dumps(dict(image_sha256=IMAGE_SHA256, index_logical_sha256=INDEX_SHA256,
                          cases=cases), indent=2))


if __name__ == "__main__":
    if not __debug__ or unicorn.__version__ != "2.1.4":
        raise RuntimeError("Run with assertions enabled and Unicorn 2.1.4")
    main(*sys.argv[1:])
```
