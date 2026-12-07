# E8546 - libObj.so O2B movie trial: `XAVC` and `PARAMID_XAVC_REPAIR` tag consumers read in full

Date: 2026-12-02. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or
network access; no firmware code was executed.

Image: `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` (checked with `sha256sum`), ELF
shared object, load base 0, so every address below is a file address.

This record raises, in shard O2B (`docs/libobj-map/shards/O2B_movie_encoder_mpracsr.json`), two tags only:

- `XAVC` (2 occurrences, sample 0x01004b45) `LOCATED -> DECOMPILED`.
- `PARAMID_XAVC_REPAIR` (3 occurrences, sample 0x00f9e56f) `LOCATED -> DECOMPILED`.

A tag rises to `DECOMPILED` only when every code site that loads it sits in a function read in full. Each
function below was read as its whole body with `libobj.py disasm` (Thumb). The bytes after a function's last
landing pad are literal or jump-table data and are not claimed as code.

`XAVC` (both loading functions are `InfraSalvageStatus` printers, `MonCtrl` slot 0x138 or 0x134):

- 0x0084df0c..0x0084e16a (606 B, last instruction `pop {...,pc}` at 0x0084e166). Loads `[XAVC]` 0x01004b45 at the
  `add r1,pc` site 0x0084e0f6, reached through `cmp r3,#7` at 0x0084e0ec (contentType name of salvage entry
  index 7, loop `sb` over six entries). Other calls: `MonCtrl::GetFlagPtr` 0x000fffc8, `ConPrintfMessage`
  0x001036dc, `ConPutStr` 0x00104268, helper 0x0084de70, error path `PrintCallbackData` 0x0085195c.
- 0x0084e3a8..0x0084e562 (442 B, last instruction `b.w` at 0x0084e55e). Loads `[InfraSalvageStatus]         - [XAVC]                :` 0x01004eea at
  site 0x0084e4f2, reached through `cmp r3,#7` / `beq 0x84e4ec` at 0x0084e4a4-0x0084e4a6. Prints the
  `PrintInfo` banner, `Version::PrintVersion(3)` 0x000fd078, the mp_*Acsr pointers at `this+0x120..0x130`
  and the `FirstMountInfo[]` / `ContentInfo[]` loops.

`PARAMID_XAVC_REPAIR` (three `M_MEDIA` repair tests; the tag occurs once in each as `[PARAMID_XAVC_REPAIR]`):

- `testGetRepairMedia`, 0x005d36c0..0x005d3864 (420 B, including the landing pad at 0x005d385a). Tag site
  0x005d3800 (string 0x00f9e56f, `l_pNumber NULL[PARAMID_XAVC_REPAIR]`); the `:0x%X` form is loaded at
  0x005d37ee (0x00f9e537).
- `testGetRepairStatusByMediaType`, 0x005d4c9c..0x005d50ae (body ends with `b.w` at 0x005d509c; landing pad from
  0x005d50a0). Tag site 0x005d4dd8 (string 0x00fa002e). The `:0x%X` form is loaded at 0x005d4dc6
  (0x00f9ffe1). Between 0x005d4fa0 and 0x005d501b the bytes are a data pool that no body branch reaches
  (forward branches out of the first block, `beq 0x005d501c` at 0x005d4f88 and `b 0x005d5028` at 0x005d4f9e,
  land past it).
- `testGetRepairStatusOfBrowseRepairMedia`, 0x005d50c0..0x005d53d4 (body ends with `b.w` at 0x005d53c6; landing
  pad from 0x005d53ca). Tag site 0x005d51a4 (string 0x00fa0aeb). The `:0x%X` form is loaded at 0x005d518c.

Every consumer calls the same helpers (`testmode_debugPrint` 0x000fe3c4, `ParamList` 0x001022c4/0x101c0c,
parameter getters 0x003490d8/0x003490ee, 0x003490d0/0x003490e6 for the failure path). The tag only feeds
a `testmode_debugPrint` label; no branch on the tag value was found.

Tag occurrence counts are the shard's (`XAVC` 2, `PARAMID_XAVC_REPAIR` 3). For the two tags left alone,
`InfMovieEncoder` has 413 occurrences, 460 verified load sites and 311 distinct loading functions; `MprAcsr`
has 244, 280 and 122.

Site completeness: the scanner rejected 83 `PARAMID_XAVC_REPAIR` and 15 `XAVC` candidates as
`register_redefined`. A second pass audited them as false pairings (mid-string targets, or an `add pc` paired
with the wrong `ldr`) and found no missed consumer.

Not changed by this record:

- Function states. The five consumer functions above are not among the 14 O2B functions, so no
  `docs/libobj-map/*.jsonl` ledger row is written and the O2B function counts (total 14, decompiled 14) are
  unchanged.
- `inf-movie-encoder-abi` stays `DECOMPILED`. Its bridge spans the `InfMovieEncoder` and `MprAcsr` consumers,
  and no original byte was executed in this slice. No `SPEC_READY` is claimed.
- `InfMovieEncoder` and `MprAcsr` stay `LOCATED`: too many loading functions for one trial.
- The other O2B tags (`CallbackPointForMprAcsr`, `MP4`, `MP4AVC`, `PARAMID_HAS_XAVC_ERROR`, `SetMp4CompositeConfig`)
  and the O2B imports are untouched.

Confidence and limitations: static reading of the decoded Thumb bodies. A located string is not a decoded
behaviour, and the consumers' callers are outside this record. Nothing rises above `DECOMPILED`.
