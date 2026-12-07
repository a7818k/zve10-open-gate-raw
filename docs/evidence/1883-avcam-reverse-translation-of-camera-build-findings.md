# E1883 — Reverse translation: camera-build findings carried into the av-cam map

- **Date:** 2026-11-29
- **Scope:** Offline only. No camera access.
- **Why:** The Open Gate records studied the camera's own image `dd8f8d0c…`, while the av-cam map
  indexes `90d515cf…` (E1880). Their functions and tables were invisible to shard workers.

## Inputs and tools

| Item | Identity |
| --- | --- |
| Function pairs and anchors | E1881 outputs (`function_pairs.tsv` `fa3533c4…23a0`, `data_anchors.tsv` `747d3df3…2138`) |
| Translator | `tools/research/avcam_xbuild.py` (`c371651f…64ad8f66`) with `translate --reverse` and window fallbacks |
| Harvester | `tools/research/avcam_camera_xrefs.py` (`35d89120…5e7acd3f`) |
| Output (versioned) | `docs/avcam-map/camera-build-xrefs.jsonl` (`9297064b…17645d9d`, 377,860 B): addresses, methods and citations only, no image bytes |
| Checks (not versioned) | `artifacts/analysis/avcam-xbuild/window_validation.txt`, `camera_xrefs_checks.txt` |

Command: `python -m tools.research.avcam_camera_xrefs`.

## Changes to the translator

1. **Reverse direction.** It uses the E1881 pairs and anchors inverted. Pairs are already one-to-one.
   Anchors whose camera address two map addresses share are dropped.
2. **`code-window` fallback.** It applies when code is in an unpaired function, between instruction
   boundaries, or in a changed instruction. The 16 bytes at the address must occur exactly once,
   2-byte aligned, inside the paired function. When the function has no pair, they must occur once
   in the gap between the nearest paired neighbours (at most 64 KiB).
3. **`data-window` fallback.** It applies when data has disagreeing anchor deltas or when the bracketed
   bytes differ. The 32 bytes at the address must occur exactly once within ±16 KiB of the
   bracketed guess.

### Validation of the fallbacks

The checks use pairs whose answer is known. For code: byte-identical function pairs, with the pair
removed, an interior offset and seed 7. For data: E1881 anchors outside any function, with
3,000 samples and seed 7.

| Direction | code-window | data-window (32 B) |
| --- | --- | --- |
| reverse | 1,417 correct, 0 wrong, 83 none | 1,896 correct, 1 wrong, 1,103 none |
| forward | 1,416 correct, 0 wrong, 84 none | 1,927 correct, 2 wrong, 1,071 none |

A 16-byte data window was rejected: anchors inside code gave 20 wrong in 3,000.

## Harvest

The sources are E0720–E0728, E0741, E0752–E0754 and `tools/research/a6400_open_gate.py`. Each one
declares `dd8f8d0c…` as its reference. A line is skipped when it names another image (`90d515cf`,
`nflasha3`, "other/different build", ILCE-6400A `3029a174`, ZV-E10 `bc6cba98`, or E0578). That skipped 8 lines.

| Result | Addresses |
| --- | ---: |
| ORIL addresses cited | 672 |
| usable (validated method; bracketed data only with equal bytes) | **635 (94.5 %)** |
| function-exact / function-aligned / code-window | 327 / 40 / 11 |
| data-anchor / data-bracketed / data-window | 66 / 198 / 1 |
| not translated (mid-instruction / instruction-changed / unmatched / delta-changes) | 6 / 2 / 3 / 18 |

### Independent checks

- **String references:** every usable code translation that can be checked has the same set of
  referenced string texts in the camera function and the map function. That is 186 of 186
  (function-exact 163, function-aligned 23), with no partial overlaps and no disjoint sets. 377 of
  378 code translations keep their offset inside the function.
- **E0722 canvas table:** E0722 records that the canvas table of the camera image is `0x63DF199C`, and
  that E0578's `0x63DDF414` belongs to the other image. The reverse translation gives
  `0x63DF199C → 0x63DDF414` (`data-anchor`), exactly the E0578 address.
- **2F entry point:** the E0728 F3851 dispatcher `0x6375FFAC` lies in the camera function `0x6375e588`,
  which translates to `0x6374f870`. That is one of the measured 2F entry points in
  `AVCAM_RESEARCH_MAP.md`.
- **FE selectors:** main `0x63771D78 → 0x63763060` and aux `0x63771DE4 → 0x637630cc` (both
  `code-window`). They keep the same 0x6c spacing.

Examples for workers: rec-format chain `0x63957ED8 → 0x63949188` and `0x63956E88 → 0x63948138`
(E0753), UIPC log sender `0x6394E4E4 → 0x6393f794` (E0722), T14 runtime table
`0x6420128C → 0x641e4ae8`, avlog state `0x64378A00 → 0x6435c258` (both bracketed, equal bytes).

Some addresses are not translated. `REGLIST_APPLY_FN` `0x6379D618` lies mid-instruction in a
merged catalogue entry (compare E1882). The reglist table `0x6454C484` has different bytes,
because the sensor tables differ between the two firmware builds.

## Assumptions and limits

- A citation's text is the cited record's claim about the camera build. Translation moves the address,
  not the claim. A worker still has to check that the map build behaves the same way.
- `data-bracketed` with equal bytes cannot rule out a moved object with identical bytes. Its error
  rate on held-out strings was 0 % with equal bytes (E1881).
- The harvest reads only the listed sources. Other records that mix builds were left out on purpose.

## Next boundary

Shard owners can use `camera-build-xrefs.jsonl` (`usable: true`) to promote the cited map
functions and pages with their own evidence. This record changes no shard state.
