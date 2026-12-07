# E9377 — ILCE-6400 Movie REC layout bindings and HLG diagnostics

Date: 2026-12-03. Static analysis of two files extracted from the public
ILCE-6400 2.00 updater (`0700_part_image/dev/nflasha15_unpacked`).

| Input | SHA-256 |
| --- | --- |
| `lib/viewUnified2.so` | `1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2` |
| `share/app/viewmovierecpatch.uxc` | `49e3f8c94ae13efc2c0787a5a029149de3f188fd103fe61d4e2749009ac516b3` |

The checks use Capstone 5.0.7, the repository's ELF cross-reference scanner
and disassembler, and GNU readelf. In the executable load segment, virtual
addresses equal file offsets. In the writable load segment, subtract
`0x8000` from a virtual address to obtain the file offset.

## Movie REC layouts

The relocated virtual table of `LG_master_camera::MyLayoutGroupConverter`
at `0x8EDB40` contains a Thumb pointer at `0x8EDB54` to `0x3ACF78`. That
wrapper supplies group ID `0x1B906244` and tail-branches to `0x3AA6DC`.
The factory compares the group and layout IDs before allocating a converter
and calling its constructor. For each row below, the constructor installs
the virtual table whose RTTI names the class. A method in that same virtual
table returns the layout ID.

| Class in `LG_master_camera` | Layout ID | Factory case | Constructor |
| --- | --- | --- | --- |
| `LayoutCMN_M_REC_RIGHTFN_CREATIVESTYLE_169` | `0x958ED7E1` | `0x3ACD2C` | `0x3AA244` |
| `LayoutCMN_M_REC_RIGHTFN_WHITEBALANCE_169` | `0x01B71EA5` | `0x3ACD54` | `0x3AA28C` |
| `Layoutlayout_CMN_M_REC_LEFTFN_169` | `0x25F8A9B9` | `0x3ABF24` | `0x3A8A5C` |
| `Layoutlayout_CMN_M_REC_RIGHTFN_CREATIVESTYLE_169` | `0x02E87583` | `0x3AC084` | `0x3A8C9C` |
| `Layoutlayout_CMN_M_REC_RIGHTFN_169` | `0xD4062EFE` | `0x3AC06E` | `0x3A8C78` |
| `LayoutCMN_M_REC_RIGHTFN_169` | `0x3CEAF823` | `0x3ACD18` | `0x3AA220` |
| `LayoutCMN_M_REC_LEFTFN_169` | `0xCC1D9041` | `0x3ACBEC` | `0x3AA004` |
| `Layoutlayout_CMN_M_REC_RIGHTFN_WHITEBALANCE_169` | `0x426CD9EF` | `0x3AC0B0` | `0x3A8CE4` |

`viewmovierecpatch.uxc` contains the group ID followed by byte `0x02` and
the left Fn ID at file offset `0x2095` and the right Fn ID at `0x20D1`.
Both IDs resolve through the factory above. The binding is static. Which
layout ID the camera requests under each panel setting remains open.

## Movie REC widget placement

The `ACT_ManageShootingInfo` virtual-table slots at `0x92BE1C` and
`0x92BE64` resolve to Thumb entries `0x50FCE4` and `0x5116BC`.
The first function references the `[MovieRecView]` format at `0x7D1650`
from `0x50FD42`. The second calls `0x510F34` at `0x511710`.
The latter references the `m_mode` format at `0x7D1681` from `0x510FA8`.

On its widget-update path, `0x510F34` calls `0x510E18` at `0x510FBA`.
That helper calls `0x50FE8E` at `0x510E9E`. Branches at `0x50FED6`
and `0x50FF2E` call the ARM PLT stub `0x1527EC`, which resolves through
`R_ARM_JUMP_SLOT` at `0x945A84` to E9319's `isPanelAspect16_9()`
at `0x2FB768`. The result changes a position argument passed to
`0x50FD7C`. The link from the layout factory to either this flag or
`getPanelDisplayPattern()` remains open.
[E9319](9319-viewunified2-v2a-panel-aspect.md)

## ACT_HLG format consumers

The ELF cross-reference scanner verifies 17 references to four
`[ACT_HLG]` format strings. Representative loads from each consumer lead
to the ARM PLT stub at `0x14FD24`. The `R_ARM_JUMP_SLOT` relocation at
`0x944DEC` resolves that stub to `testmode_debugPrint`.

| Function entry | Verified references | Example format site | Logging call |
| --- | ---: | --- | --- |
| `0x50CC8C` | 11 | `0x50CDC6` → `0x7D1389` | `0x50CDC8` |
| `0x50CEEC` | 1 | `0x50CF08` → `0x7D135D` | `0x50CF0E` |
| `0x50CF68` | 1 | `0x50CF9C` → `0x7D135D` | `0x50CF9E` |
| `0x50CFBC` | 4 | `0x50D018` → `0x7D13CB` | `0x50D01A` |

These references establish the role of the tag as a diagnostic prefix.
HLG display behavior and camera execution remain outside the evidence here.

## Reproduce

Set `image` and `resource` to the files in the input table. Run from the
repository root with the Python dependencies in `requirements.txt`.

```sh
python -m tools.research.verify_viewunified2_v2b_layout "$image" "$resource"
ledger=$(mktemp)
python -m tools.research.elf_tag_xrefs --image "$image" \
  --map-dir docs/viewunified2-map --ledger "$ledger" --evidence E9377
jq 'select(.domain == "V2B" and (.tag == "ACT_HLG" or .tag == "MovieRecView")) |
  {tag, code_ref_count, code_refs}' "$ledger"
readelf -Wr "$image" | awk '$1 ~ /^(008edb54|0092be1c|0092be64|00945a84|00944dec)$/'
python -m tools.research.bl_disasm --file "$image" --base 0 dis 0x510f34 0x90
python -m tools.research.bl_disasm --file "$image" --base 0 dis 0x510e18 0x118
python -m tools.research.bl_disasm --file "$image" --base 0 dis 0x50fe8e 0x108
python -m tools.research.bl_disasm --file "$image" --base 0 --arm dis 0x1527ec 0xc
python -m tools.research.bl_disasm --file "$image" --base 0 --arm dis 0x14fd24 0xc
```

The layout check prints eight constructor bindings and two resource offsets.
The cross-reference counts are 17 for `ACT_HLG` and 2 for `MovieRecView`.
The V2B shard marks both tags and `movie-rec-169-layout-abi` as `LOCATED`.
