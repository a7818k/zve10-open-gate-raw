# E8114 — OutSgc start and TrsSgc resource diagnostics, and two type descriptors

2026-12-02. Offline static analysis of ILCE-6400 2.00. The ORIL image base is
`0x635c6000`. The freshly extracted image contains 16,674,456 bytes and has
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The base index and DFE index were rebuilt at upstream commit `2ed05404`.
The rebuild reproduced the tracked shards byte for byte.

## Four O2B records

| String VA | Original producer or reference | Result |
| --- | --- | --- |
| `0x63ef2ad1` | `0x6377ff28` saves the incoming resource ID in r6 and calls lookup `0x6377fbe8`. A null return falls through at `0x6377ff42`. The pool word at `0x63780070` plus PC at `0x6377ff46` forms the format pointer in r0. The logger receives the saved ID in r1 at `0x6377ff48`. The error path sets r0 to 3. | DECOMPILED |
| `0x63ef2d55` | OutSgc slot 2 at `0x63780a94` loads the base from object +4 and calls `0x63cd7968`, which returns bit 0 of the 32-bit word at base +0x10. With that bit set, `0x63780aa6` adds PC to the pool word from `0x63780abc` and passes this zero-argument diagnostic to `0x6393ff0c`. Both paths reach the tail call at `0x63780ab8` with r1 = 1. The constructor selects bases `0xfc0a7c00` and `0xfc0a7d00` for instances 0 and 1. | DECOMPILED |
| `0x63ef44bc` | OutSgc vtable address point `0x644fac90` has the type descriptor pointer `0x6452c344` four bytes before it. The descriptor's +4 word points to the type name. | LOCATED |
| `0x63ef4be3` | Mwrap vtable address point `0x644fafa0` has the type descriptor pointer `0x6452c4ac` four bytes before it. Its +4 word points to the type name. | LOCATED |

## Reproduce

From the repository root, after extracting the updater, run the following with
the repository's Capstone dependency installed. The command displays instruction
operands and pointer values only. Thumb PC for each two-register ADD here is
the instruction address plus four.

```sh
python - <<'PY'
import hashlib, struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
root = Path("firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked")
data = (root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
assert hashlib.sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base = 0x635c6000
def word(va):
    return struct.unpack_from("<I", data, va - base)[0]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for lo, hi in [(0x6377ff28, 0x6377ff50), (0x6377fbe8, 0x6377fc12),
               (0x63780a94, 0x63780abc), (0x63cd7968, 0x63cd7970),
               (0x63780ac0, 0x63780af0), (0x63cd6b64, 0x63cd6b68)]:
    for op in md.disasm(data[lo-base:hi-base], lo):
        print(hex(op.address), op.mnemonic, op.op_str)
for pc, pool in [(0x6377ff46, 0x63780070), (0x63780aa6, 0x63780abc)]:
    print(hex(pc), hex(pool), hex(pc + 4 + word(pool)))
for table in (0x644fac90, 0x644fafa0):
    descriptor = word(table - 4)
    print(hex(table), hex(descriptor), hex(word(descriptor + 4)))
PY
```

The phase-zero string rows list no referring functions for these four addresses.
The two diagnostic references use PC-relative arithmetic. The remaining two
are data references. The string at `0x63ef28ad` remains unmapped. Physical
status semantics and live diagnostic delivery remain open.
