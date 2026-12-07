# E2655 — Synchronous and asynchronous YC shading call selection

In the 1,752-byte synchronous owner at `0x6398cbe4`, the suffix from `0x6398cc1a` copies the word at SP+0x1f4 to metadata +4, calls the companion at `0x6398cc24`, calls the primary at `0x6398cc2c`, and copies SP+0x1f8 to metadata +8. The two calls use the same request and destination. The companion packs the record beginning at object +0x40, and the primary packs the record at the base. The verifier checks both distinct metadata words and both output regions in all 616 paired windows per profile, including the clear paths. Execution stops before the next BL at `0x6398cc38`.

In the 4,276-byte asynchronous owner at `0x6398d2bc`, the replay starts at the original call to the mode predicate at `0x6398d39a`. With enable equal to one and mode 1, 2, 4 or 5, the predicate returns one. Active mode 3 and disabled fixtures return zero. The asynchronous owner tests that result and two caller registers. With a zero result and a nonzero alternate register (r7), it passes the two frame pointers to the companion and reaches the return at `0x6398d3b2`. With r7 zero, the primary call returns to `0x6398d6de` when r6 is nonzero and is skipped when r6 is zero. With a result of one, r6 nonzero and r7 zero, the primary call returns to `0x6398d7fc`. With r6 zero, execution branches forward to `0x6398d8b4`. When the predicate, r6 and r7 are all nonzero, the observed boundary is `0x6398d7d0`, before a separate writer. The metadata flag's low bit is clear in this matrix.

The asynchronous cases exercise six destinations across 168 windows per extraction and profile. The traced profile checks the predicate result, original return addresses, output pointers and packer arguments. Both profiles compare the whole fixture frame and metadata page, numerical result registers and saved registers at the declared endpoint. Each extraction produces the same digest. The initial paired verifier excluded part of the companion's final middle-lane clearing instructions and stopped during its instruction-range check. Extending the measured range through the native return reproduced all 616 synchronous windows with and without observation hooks.

The two fixed keys had no earlier dashboard booking at a77ed68e, 3f861ca7 or 72a561c6. [E1946](1946-avcam-yc-shading-curve-interpolation.md), [E2115](2115-avcam-yc-shading-gains-and-unity-banks.md), [E2171](2171-avcam-yc-four-channel-bank-conversions.md), [E2302](2302-avcam-yc-shading-eight-pair-writer.md), [E2305](2305-avcam-yc-shading-center-bank-layouts.md), E2566 and E2569 cited these owners as callers or credited their children. [E2635](2635-avcam-yc-shading-coefficient-producer-to-bank-publication.md) and [E2637](2637-avcam-yc-companion-shading-coefficient-writers.md) booked the two coordinator rows separately. The two new entries cover the observed caller instructions and record handoffs. Entry-to-return behavior of either enclosing job, live mode and calibration producers, and subsequent image consumption remain open.

## Reproduction

Save `shape.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory. Save `shading_packer.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory. Save `shading_dual_lane.py` from [E2649](2649-avcam-yc-shading-dual-width-unequal-positive-caller-returns.md) in the same directory. Save `shading_call_records.py` from [E2654](2654-avcam-yc-shading-coordinator-descriptors-and-native-result.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in paired_shading; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `paired_shading.py` | `b2918feaf3e3743768c4a5eb330cace0fcf35381234a03f3451e5b12f7006290` |

## paired_shading.py

```python
"""Verify adjacent photographic shading calls and the two caller metadata fields."""
import json
from pathlib import Path
import sqlite3
import sys

from shading_call_records import PARENT, COMPANION, replay, stock, verify_index, u, sha256

def main():
    if not __debug__:
        raise RuntimeError('Enable Python assertions')
    if u.__version__ != '2.1.4':
        raise RuntimeError('Use Unicorn 2.1.4')
    image = stock(sys.argv[1])
    index = Path(sys.argv[2]).resolve()
    identity = verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size from function where va=?',(0x6398cbe4,)).fetchall()==[(0x6398cbe4,1752)]
        assert db.execute('select va,size from function where va=?',(0x6398d2bc,)).fetchall()==[(0x6398d2bc,4276)]
        for site,callee in ((0x6398cc24,COMPANION),(0x6398cc2c,PARENT)):
            assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(site,)).fetchall()==[(0x6398cbe4,callee,'bl')]
        for site,callee in ((0x6398d39a,0x63957f88),(0x6398d3ae,COMPANION),
                            (0x6398d6da,PARENT),(0x6398d7f8,PARENT)):
            assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(site,)).fetchall()==[(0x6398d2bc,callee,'bl')]
    traced,_ = replay(image,True,True)
    clean,_ = replay(image,False,True)
    assert clean==traced
    print(json.dumps(dict(image=sha256(image).hexdigest(),index=identity,unicorn=u.__version__,profiles=clean),indent=2))

if __name__=='__main__':
    main()
```
