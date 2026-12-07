# E1881 — Address translation from the indexed av-cam build to the camera build

- **Date:** 2026-11-29
- **Scope:** Offline only. No camera access. The independent check reuses the live header
  receipt from [E1880](1880-avcam-live-service-table-irq-routing-and-build-identity.md).
- **Why:** E1880 showed that the physical `ILCE-6400` runs `dd8f8d0c…` while the av-cam map indexes
  `90d515cf…`. A live read at a map address would land on unrelated data.

## Inputs and tools

| Item | Identity |
| --- | --- |
| Old (indexed) image | `artifacts/qemu-a6400/capture-20261117/run/av-cam.bin`, 16,674,456 B, `90d515cf…125e` |
| Old index | `artifacts/analysis/avcam-map/avcam_map.sqlite` (E0759 plus `avcam_xrefs`), 58,144 functions |
| New (camera) image | `artifacts/hardware/av-cam-camera-original.bin`, 16,803,048 B, `dd8f8d0c…0209` |
| New index | `python -m tools.research.avcam_indexer index artifacts/hardware/av-cam-camera-original.bin --out artifacts/analysis/avcam-map-dd8f8d0c` (57.2 s): 58,626 functions, 285 commands, 759 tags, 1,226 MMIO pages; SQLite `154947d3…f182` |
| Translator | `tools/research/avcam_xbuild.py` (`34503c85…dac4`), Python 3.14.6, Capstone 5.0.7 |
| Outputs (not versioned) | `artifacts/analysis/avcam-xbuild/function_pairs.tsv` `fa3533c4…23a0`, `data_anchors.tsv` `747d3df3…2138`, `report.json`, `validation.json`, `checks.txt` |

The new index is the plain Phase 0 scan. `avcam_xrefs` was not run on it, so its string references
are the literal-pool floor.

## Method

`python -m tools.research.avcam_xbuild build`, then `validate`.

1. Decode each indexed function as Thumb. Mask branch targets, `[pc,#k]` offsets, `adr` and `movw`/`movt`
   immediates. Skip literal-pool words, which an `ldr [pc]` in the same function points to.
   `strict` = SHA-1 of the masked tokens, `loose` = SHA-1 of the mnemonics only.
2. Seed pairs from four sources:
   - command handlers with the same command id
   - functions that are the only reference to a string unique in both images
   - strict hashes unique in both images (≥ 6 instructions)
   - loose hashes unique in both images (≥ 12 instructions)
3. Propagate through ordered direct calls: positional when the counts agree, otherwise aligned on
   callee loose hashes. Align the unmatched functions between consecutive pairs on loose hashes. When
   the gaps on both sides have equal counts (≤ 4 functions) and every instruction count agrees within
   25 %, pair them in order (`sandwich`).
4. Every pair is one-to-one. A pair is vetoed when both functions reference strings but no
   referenced text is shared. Source paths are cut to the file name first, because the two builds
   were compiled in different trees (`…/181H/…` versus `…/git_root/BuildWorkSpace/…`).
5. Data anchors come from three sources: the PIC addresses (`ldr`+`add pc`), in-image literals in
   pairs with identical strict tokens, and unique strings. An address with conflicting votes is dropped.
6. How an address is translated:
   - Code inside a pair with equal strict tokens keeps its offset (`function-exact`).
   - Other matched code is aligned by instruction (`function-aligned`).
   - Data takes the shared delta of the anchors on both sides (`data-bracketed`). It is reported
     with a 16-byte check (`bytes-equal`/`bytes-differ`).
   - Everything else returns no address (fail-closed).

## Results

| Measure | Value |
| --- | ---: |
| Function pairs | **51,387 / 58,144 (88.4 %)** |
| of which strict tokens equal | 46,373 |
| by method: strict-unique / gap / call / sandwich / string / loose-unique / command | 26,867 / 10,985 / 5,713 / 3,545 / 3,377 / 621 / 279 |
| Pairs vetoed by string texts | 26 |
| Data anchors | 34,720 |
| Coverage: command handlers | 281 / 281 |
| Coverage: functions with a string reference | 5,268 / 5,465 (96.4 %) |
| Coverage: functions with an MMIO reference | 2,158 / 2,377 (90.8 %) |

Two repeated builds gave identical output hashes.

## Validation

- **Held-out command table** (`validate`: rebuilt with no command seeds): 285 of 285 handler pairs
  agree with the new command table. None disagree and none are left unmatched.
- **Live camera header (E1880 receipt):** the five ARM stub BLX targets decoded from the live page
  `0x635c6000` equal the translations of the indexed vector implementations. `0x635dc810→0x635dc898`,
  `0x635dc9f4→0x635dca7c`, `0x635dca88→0x635dcb10`, `0x63c01d54→0x63c1162c`, `0x63c01d72→0x63c1164a`.
  These addresses come from physical memory and played no part in the matching.
- **Command table base:** `0x645773c8` translates to `0x6459693c` (`data-anchor`), the offset that the
  new index measures independently.
- **String texts per method:** no pair has disjoint referenced texts. A few pairs overlap partially or
  have references on one side only: call 0/205, gap 1/111, sandwich 8/182, strict-unique 13/1,339,
  string 21/3,377, loose-unique 1/19.
- **Held-out duplicate strings** (excluded from the anchors): 669 translations, 665 correct. All 4 wrong
  ones are in a repeating `p2Adq2Ad` table at `0x6452ec20..0x6452ec50`. All 4 are flagged `bytes-differ`.
  2 correct translations are also flagged, because their string is shorter than the 16-byte window.

Example (E1802 subjects): setter `0x63bdf684→0x63beef5c` and helper `0x63bdf5e8→0x63beeec0` (both
`function-exact`). Word `0x64407cb0→0x6442458c` and table `0x6453f6e4→0x6455e7c4` are
`data-bracketed` with `bytes-equal`. The RW start `0x644d3380` reports `data-delta-changes`
(+0x1dc00 below, +0x1dc80 above), consistent with the live descriptor `0x644f1000` = +0x1dc80. It is
correctly not translated.

## Assumptions and limits

- `gap` pairs (10,985) rest on loose-hash alignment between matched neighbours. Only 111 of them can be
  checked by string texts. They are positionally plausible but less proven than the strict pairs.
- `data-bracketed` assumes that no object was inserted between two agreeing anchors. A `bytes-differ` result
  on in-file data must be treated as unverified. BSS/RW addresses outside the file cannot be byte-checked.
- 6,757 old functions have no pair, either because they changed or because they exist in only one
  build. 632 constructor-table words at `0x63dca700` sit inside an unmatched data-like "function" and do
  not translate.
- Thumb only. The ARM stubs in the header are not fingerprinted.

## Next boundary

Before any live read, translate the map address with
`python -m tools.research.avcam_xbuild translate <va>`. Read only on `function-exact`,
`function-aligned`, `data-anchor`, or `data-bracketed` + `bytes-equal`. For RW/BSS, also require a
matched function that uses the translated address.
