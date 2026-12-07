# E1995 — Five flags in the collected lens record

The packaged ILCE-6400 v2.00 image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns five additional Thumb prologues to S9R. The exact getter and collector contracts use E1993's versioned lens record.

Every getter reads the original version word at `0x642fe7dc`. If that word is greater than 1 in signed arithmetic, it reads one unsigned byte from the lens record at `0x64414bc6` and returns 1 for nonzero or 0 for zero. Otherwise it returns 0 before reading the lens byte. Original collector `0x6380a8ec` issues the five consecutive calls and writes each result as a u32 at its own destination offset.

| Entry | Bytes | Collector BL | Source offset | Collector u32 offset |
| --- | ---: | --- | --- | --- |
| `0x63839c8c` | 32 | `0x6380a9e0` | +0x19 | +0x8c |
| `0x63839cac` | 32 | `0x6380a9e8` | +0x1a | +0x90 |
| `0x63839c6c` | 32 | `0x6380a9f0` | +0x0c | +0x80 |
| `0x63839ccc` | 36 | `0x6380a9f8` | +0x2e | +0x94 |
| `0x63839cf0` | 36 | `0x6380aa00` | +0x2f | +0x98 |

Every fixture runs from the actual getter prologue through its original native return and separately from its collector BL through the immediate store. The verifier checks every source byte at version 2, signed version boundary controls, original read and write widths, return and surrounding canaries. The complete local getter contracts support SPEC_READY. Semantics of the producer and the rest of the collector remain outside the contract.

## Reproduction

Save E1993's `verify.py` as `lens_record.py` and its `membership.py` as `lens_membership.py` alongside this record's `verify.py` and `membership.py` in `PACKET`. Use Python, Unicorn 2.1.4 and Capstone 5.0.7 with assertions enabled. Run membership from the repository root with the corrected SQLite index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Each extraction yields 1,480 native getter returns plus 1,480 collector windows. Twin receipt SHA-256 `724a0afd83ec50ea2183664ba25ceea3649197107d1be2aa8241b5e378d2459c`.

### verify.py

```python
"""Verify the five consecutive photographic lens-record flag publications."""
import sys
from lens_record import Field, reproduce

FIELDS = (
    Field(0x63839c8c,32,0x6380a9e0,0x8c,4,0x19,"nonzero",0),
    Field(0x63839cac,32,0x6380a9e8,0x90,4,0x1a,"nonzero",0),
    Field(0x63839c6c,32,0x6380a9f0,0x80,4,0x0c,"nonzero",0),
    Field(0x63839ccc,36,0x6380a9f8,0x94,4,0x2e,"nonzero",0),
    Field(0x63839cf0,36,0x6380aa00,0x98,4,0x2f,"nonzero",0),
)

if __name__=="__main__":
    reproduce(sys.argv[1],FIELDS)
```

### membership.py

```python
"""Check exact S9R ownership and collector stores for this lens-record cohort."""
from lens_membership import main
from verify import FIELDS


if __name__=="__main__":
    main(FIELDS)
```
