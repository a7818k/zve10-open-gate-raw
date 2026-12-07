# E2496 — White-balance frame override and halfword ramp boundaries

The same ordinary-bank grid and history produce two different final decisions when one frame byte changes. The stock child copies the current state class from `+0x28` to history `+0x35`. At `0x63af041c` it reads frame byte `+0x2e3`. With that byte zero and the history class exactly one, it sets result kind and flag to 3, loads the countdown byte from calibration `+0x34f`, and takes the snapshot. Otherwise the ordinary result stands. For the mixed-neighborhood fixture the independently predicted score is 56. Guard one gives kind/countdown/flag 0/0/0. Clearing it gives 3/8/3, or 3/193/3 when the reload byte is 193. All 18 combinations of state classes 0, 1, 2, frame bytes 0, 1, 255 and reloads 8, 193 reach the child return. [E2494](2494-avcam-white-balance-bank-switch-through-child-return.md) covers the separate effect of a bank switch.

## Two inverse ramps

The residual and neighborhood scores each call the unsigned ramp examined in [E2497](2497-avcam-white-balance-and-signed-calibration-ramps.md). Both call sites form the lower knot as the low halfword of upper minus span. They pass zero and 256 as the outputs and then subtract the returned value from 256. The helper first compares the query with the lower knot. When the span exceeds the upper knot, narrowing can give a large lower knot, even when the query already equals the upper one.

| Checked quantity | Residual call at `0x63aefe74` | Neighborhood call at `0x63af023c` |
| --- | ---: | ---: |
| Input count and slope | 88 and 24 | 92 and 80 |
| Query and upper knot | 21 and 21 | 73 and 73 |
| Span producing a lower knot of zero | 21 | 73 |
| Span producing a lower knot of 65,535 | 22 | 74 |
| Inserted Q8 when lower is zero / 65,535 | 0 / 256 | 0 / 256 |
| Smoothed output for those cases | 36 / 100 | 26 / 90 |

Twenty-five fixtures cross five spans independently on each ramp, including zero, the two sides of the wrap, and 255. An equal lower and upper knot at query equality selects the upper endpoint and therefore inserts zero after the complement. The verifier checks the original r0–r3 and stack output operand at both BLs, the complemented Q8 before each insertion and all ten fixture pages at return to `0x63aee6aa`. Every one of the 43 observed returns has a fresh hook-free control per extraction. The existing [residual](2487-avcam-white-balance-residual-votes-and-second-history.md), [neighborhood](2488-avcam-white-balance-neighborhood-score-and-ordinary-return.md), and bank-switch programs reproduce their original receipt hashes with the expanded oracle.

The tested spans, frame states and nonzero reloads are prepared inputs. The stock package's calibration bytes are zero. Reachability of these nonzero spans in an identified photographic configuration and full coverage of all state branches remain open. The 3,436-byte fixed owner at `0x63aef860` retains E6012 DECOMPILED. Its Thumb prologue is at `0x63aef858`.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to the av-cam.bin files from two separate extractions. The stock ILCE-6400 v2.00 ORIL image has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Its base is `0x635c6000`. Use Python with assertions and Unicorn 2.1.4. Save the Python fence as `awb_ramp_and_override.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in a temporary directory named by `PACKET`. Place the published programs from [E2486](2486-avcam-white-balance-region-labels-and-first-cutoff.md), [E2487](2487-avcam-white-balance-residual-votes-and-second-history.md), [E2488](2488-avcam-white-balance-neighborhood-score-and-ordinary-return.md), and [E2491](2491-avcam-bank-change-history-reset.md) beside the verifier.

From the repository root, build the index with `python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"`. The expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/awb_ramp_and_override.py" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-a.json"
python -B "$PACKET/awb_ramp_and_override.py" "$IMAGE_B" "$INDEX" > "$PACKET/receipt-b.json"
cmp "$PACKET/receipt-a.json" "$PACKET/receipt-b.json"
```

Both receipts have SHA-256 `6d6a66d44e74b1d4ea5b346c3bfe03a575981fdd112740ca5e69d2e242a0ab91`.

## awb_ramp_and_override.py

```python
"""Verify the two inverse ramps and the final ordinary-bank frame override."""
from hashlib import sha256
from pathlib import Path
import json
import sys

import unicorn
from awb_neighborhood import run, settings
from index_identity import IMAGE_SHA256, INDEX_SHA256, verify_index


def main(image_path, index):
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert verify_index(index) == INDEX_SHA256
    base, tail = settings()
    rows = []

    def pair(name, tail_overrides, **changes):
        args = base | changes
        fixtures = tail | tail_overrides
        observed, control = (
            run(image, True, 0, True, 0, (1, 3, 0, 0), **args,
                variant="mixed", tail_settings=fixtures, observe=hooks)
            for hooks in (True, False))
        assert observed["pc"] == control["pc"] == "0x63aee6aa"
        assert len(observed["page_sha256"]) == 10
        assert observed["page_sha256"] == control["page_sha256"]
        rows.append(dict(name=name, inputs=tail_overrides | changes,
                         result=observed, hook_free_pages=control["page_sha256"]))
        return observed

    for state in (0, 1, 2):
        for guard in (0, 1, 255):
            for seed in (8, 193):
                result = pair("frame override", dict(state_class=state, frame_guard=guard,
                                                      reset_count=seed))
                forced = state == 1 and guard == 0
                t = result["tail"]
                assert t["snapshot"] and t["score"] == 56
                assert (t["kind"], t["countdown"], result["flags"][2]) == (
                    (3, seed, 3) if forced else (0, 0, 0))

    # Each query equals its upper knot. Varying the span changes only the lower
    # endpoint of that ramp. Zero span, adjacent valid spans and wrap are distinct.
    for ordinary_span in (0, 72, 73, 74, 255):
        for residual_span in (0, 20, 21, 22, 255):
            result = pair("joint knot boundary", dict(slope=80, span=ordinary_span),
                          residual_slope=24, residual_span=residual_span)
            t, r = result["tail"], result["residual"]
            assert (t["in_range"], t["mismatch"], r["count"], r["magnitude"]) == (92, 73, 88, 21)
            for info, upper, span in ((t, 73, ordinary_span), (r, 21, residual_span)):
                assert info["knots"] == ((upper - span) & 0xffff, upper)
                assert info["q8"] == (256 if span > upper else 0)

    print(json.dumps(dict(image=IMAGE_SHA256, index=INDEX_SHA256,
                          hook_free_controls=len(rows), cases=rows), indent=2))


if __name__ == "__main__":
    if not __debug__ or unicorn.__version__ != "2.1.4":
        raise RuntimeError("Run with assertions enabled and Unicorn 2.1.4")
    main(*sys.argv[1:])
```
