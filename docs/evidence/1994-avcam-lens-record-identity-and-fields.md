# E1994 — Lens record identity and numeric fields

This packet uses the same packaged ILCE-6400 v2.00 image and versioned source record as E1993. The image has 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns all seven exact starts to S9R. The version word at `0x642fe7dc` admits the source record at `0x64414bc6` only when it is greater than 1 as a signed word.

| Entry | Bytes | Collector BL | Active source and result | Inactive result | Collector output |
| --- | ---: | --- | --- | --- | --- |
| `0x638399b8` | 48 | `0x6380a95c` | `u8(+0x0d) << 16 OR u16le(+0x0e)` | 0xffffffff | u32 at +0x48 |
| `0x63839a78` | 28 | `0x6380a962` | Zero-extended byte +0x33 | 255 | u8 at +0x4c |
| `0x63839a94` | 28 | `0x6380a96a` | Zero-extended byte +0x32 | 255 | u8 at +0x4d |
| `0x638399e8` | 44 | `0x6380a98e` | Clear 13 bytes, then set first two from +0x30/+0x31, return version | Clear 13 bytes and return version | 13-byte span at +0x53 |
| `0x63839bac` | 28 | `0x6380a992` | Zero-extended halfword +0x20 | 0 | u16 at +0x60 |
| `0x63839bc8` | 28 | `0x6380a9a2` | Zero-extended byte +0x0d | 0 | u16 at +0x64 |
| `0x63839c50` | 28 | `0x6380a9ba` | Zero-extended halfword +0x26 | 0 | u16 at +0x70 |

For the six scalar paths, standalone calls return the scalar in r0. Collector replay starts at its original BL and stops just after its own width-specific store. For `0x638399e8`, a standalone call supplies r0 as the start of a separate writable 13-byte buffer. The collector instead computes its own pointer from r4+0x53 at `0x6380a98a`. Its window includes that instruction and the BL, and stops at `0x6380a992` before the next getter or store. The actual callee clears the caller's span through its native ARM helper and writes the two bytes when the signed version admits the read. The byte immediately after the span belongs to the next field and is checked as a canary.

The fixtures vary every leading source byte at version 2 and distinguish source widths through one-hot and one-clear bit patterns for multibyte operands. The verifier checks output bytes and canaries, source and version read widths and native return state. The seven local contracts support SPEC_READY. No identity meaning, text presentation or whole collector behavior is inferred from the layouts.

## Reproduction

Save E1993's `verify.py` as `lens_record.py` and its `membership.py` as `lens_membership.py` alongside this record's `verify.py` and `membership.py` in `PACKET`. Use Python, Unicorn 2.1.4 and Capstone 5.0.7 with assertions enabled. Run membership from the repository root with the corrected SQLite index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Each extraction yields 2,224 native getter returns plus 2,224 collector windows. Twin receipt SHA-256 `4015c9405fd6e439dd9ce90b1d0d5b0454d081a9619bbeb136c941ad45dad18b`.

### verify.py

```python
"""Verify the versioned identity and numeric fields adjacent to the focal payload."""
import sys
from lens_record import Field, reproduce

FIELDS = (
    Field(0x638399b8,48,0x6380a95c,0x48,4,0x0d,"packed",0xffffffff),
    Field(0x63839a78,28,0x6380a962,0x4c,1,0x33,"byte",255),
    Field(0x63839a94,28,0x6380a96a,0x4d,1,0x32,"byte",255),
    Field(0x638399e8,44,0x6380a98e,0x53,13,0x30,"pair_bytes",0),
    Field(0x63839bac,28,0x6380a992,0x60,2,0x20,"half",0),
    Field(0x63839bc8,28,0x6380a9a2,0x64,2,0x0d,"byte",0),
    Field(0x63839c50,28,0x6380a9ba,0x70,2,0x26,"half",0),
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
