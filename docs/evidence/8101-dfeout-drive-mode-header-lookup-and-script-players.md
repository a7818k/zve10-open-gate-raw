# E8101 — DFE drive-mode header lookup `0x637899bc` and the methods that play its register scripts (ILCE-6400 2.00)

- **Date:** 2026-11-30
- **Status:** Offline original-code Unicorn replays. The lookup runs with no interception. The script players run with RAM-backed MMIO and the logger intercepted where reached. Not `SPEC_READY`.
- **Domain / Shards:** `O1B` ([`O1B_sensor_timing.json`](../dfeout-map/shards/O1B_sensor_timing.json)), `O2B`; Phase 1 object-base resolution in [DFEOUT_RESEARCH_MAP.md](../DFEOUT_RESEARCH_MAP.md)
- **Related:** `E4003`, `E4004`, `E8100`; ZV-E10 header lookup `0x637a6e88` ([RAW-GEOMETRY-FINDINGS.md](../../research/zve10/research/firmware/zve10-session-2026-11/movie-bayer-audit/RAW-GEOMETRY-FINDINGS.md), [DFE-IMAGE-FINDINGS.md](../../research/zve10/research/firmware/zve10-session-2026-11/movie-bayer-audit/DFE-IMAGE-FINDINGS.md))

## 1. Question and prior work

`E8100` found the twelve Mwrap register scripts by a whole-image scan. It could not
tell whether their pointers sit at header `+0x38` (Mwrap sub 0) or `+0x3c` (sub 1),
because nothing in the image points at the header records. The same scan found 51 more
pointer-referenced scripts on dfeout target pages (`0xFC0A1000`, `0xFC099000`) whose
player was unknown.

Prior work used here:

- `E4004` already documents that `Ifmt_LnkSgc` slot `+0x0C` (`0x63783ca4`) runs the
  null-terminated script at `[cfg + 0x08]` (unit 0) / `[cfg + 0x0c]` (unit 1) through
  `0x63789740`, and that `Img_imgSgc` slot `+0x0C` (`0x63784c9c`) touches its table pages.
- The ZV-E10 audit replays a header lookup `0x637a6e88(0, drive, 0)` over drive IDs
  `0..0xb9` and gets 13 distinct header owners. On the ZV-E10 image, the Mwrap script
  sits at `owner+0x38`.

This record identifies the ILCE-6400 2.00 lookup and ties every header slot whose
player can be replayed to that player.

## 2. Inputs and provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 2.00, ORIL base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Replay suite | [`tests/test_dfeout_header_lookup_replay.py`](../../tests/test_dfeout_header_lookup_replay.py) | tracked | Unicorn 2.1.4 `UC_CPU_ARM_CORTEX_A9`, Thumb; harness of `E8100` |

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_dfeout_header_lookup_replay -v
```

Result: 5 tests, OK. The suite skips without `av-cam.bin` and fails on any other SHA-256.

## 3. The lookup `0x637899bc`

`0x637899bc` is a compare-and-branch switch on `r1` (the drive ID). Each arm returns a
PC-relative address. It is not a function start in the avcam index: `0x63789760` calls
it with `bl` (see §5).

Replayed for every drive ID `0..255` (`r0 = 0`): every call returns, the result is
always one of **exactly 13** header records, there is no device access, and no
interception is reached.

| Drive ID(s) | Header |
| --- | --- |
| `0x00` | `0x6452cdec` |
| `0x04`, `0x68` | `0x6452c748` |
| `0x16`, `0x2b` | `0x6452d0d0` |
| `0x17`, `0x18` | `0x6452cb58` |
| `0x1a` | `0x6452c810` |
| `0x1c` | `0x6452cc48` |
| `0x1d` | `0x6452c680` |
| `0x1e` | `0x6452cd10` |
| `0x38` | `0x6452ceb4` |
| `0x3a` | `0x6452c914` |
| `0x3f`, `0x56` | `0x6452d1c0` |
| `0x47`, `0x58` | `0x6452cf7c` |
| all other 239 IDs | `0x6452c9dc` |

No 4-aligned word in the image equals any header address. That is why `E8100`'s
scan could not anchor them.

## 4. Header slots and their players

`[arg + 4]` is the header in each player below; the getter `0x63cd68b2` loads it.

| Slot | Script family (in the 13 headers) | Player | Replay result |
| --- | --- | --- | --- |
| `+0x08` | 12 distinct scripts in 13 headers, 70 or 74 pairs, addresses `0xFC0A1304..0xFC0A1C7C` | `Ifmt_LnkSgc` slot [3] `0x63783ca4`, unit 0 | Writes the header's script in table order for **13/13** headers |
| `+0x0c` | 1 script (header `0x6452d1c0`), 70 pairs on `0xFC0A2304..0xFC0A2C7C` (not a dfeout target page) | same, unit 1 | Writes it in order |
| `+0x18` | 6 distinct scripts in 7 headers, 70 pairs, `0xFC0A1404..0xFC0A1ED0` | `Img_imgSgc` slot [3] `0x63784c9c`, unit 0 | Writes the header's script first for **7/7** headers, then returns |
| `+0x1c` | empty in all 13 | `Img_imgSgc` unit 1 | — |
| `+0x38` | Mwrap scripts (`E8100`), 25 pairs | `Ofmt_Mwrap` slot [3] `0x63cd9906`, id 0 sub 0 | Writes exactly the script for **13/13** headers, no interception |
| `+0x3c`, `+0x44` | empty in all 13 | Mwrap id 0 sub 1, id 1 | — |
| `+0x00` | 35 pairs, `0xFC0A1208..0xFC0A12C0`, all 13 headers | `0x63cd90d0`, the one call site of `0x63789740` that reads `+0x00`/`+0x04` (selected by `[this+0xc]`); other readers were not searched for | **Not verified**: its owning class is unknown, and a bare object faults before any write |
| `+0x54` | 12 pairs on `0xFC099100..0xFC09913C` (3 distinct scripts in 10 headers) | none found | **Not verified** |

The constructors (`E4003`) give `Ifmt_LnkSgc` and `Img_imgSgc` the base `0xFC000000`
(unit 0) or `0xFC001000` (unit 1) at `this+4`. The scripts hold absolute addresses.

**Boundaries in the replays:**

- `Ifmt_LnkSgc` slot [3] continues after its script: it reads header `+0x84`/`+0x8c`
  (unit 0) or `+0x88`/`+0x90` (unit 1), which `E4004` describes as table pointers.
  It then dereferences the sub-object pointer at `this+0x18`, which the constructor
  zeroes, and faults at `0x63783dfc`. The test asserts that fault.
- `Img_imgSgc` slot [3] returns normally. After its script it makes further writes,
  including to `0xFC0A5000` (an `O2A` page) and the table windows in `E4004`. Those
  writes are not counted here.

**`bof`.** The ZV-E10 audit names bit 0 of `0xFC0A13DC` `bof`. The `+0x08` scripts
cover `0xFC0A1304..0xFC0A1C7C` but **none of them writes `0xFC0A13DC`**.

## 5. Callers

Per the avcam call graph, `0x637899bc` is called from `0x6377d57c`, `0x63cd655e`,
`0x63cd80a8` (four sites) and `0x63789760`. Static reading of `0x63789760`: it calls the
lookup, then returns header word `(r2 + 0x2e) * 4` (`+0xb8 + 4*r2`), or a global
default when that word is 0.

## 6. Consequences

- **E8100's open sub-id question is settled for this image.** With the lookup's header
  starts, the Mwrap scripts sit at `+0x38`, which Mwrap slot [3] plays for id 0 / sub 0.
  `+0x3c` is empty in every header. This matches the ZV-E10 `owner+0x38` reading.
- **Cross-body.** The Mwrap scripts selected by drive `4`, by drives `0x17`/`0x18` and
  by drive `0x1c` are the same, value for value, as the ZV-E10 scripts for those drive
  IDs. Drive `0x94` differs: on the a6400 it falls to the default header, and its
  `+0x38` script (`0x63e0d358`) is not the ZV-E10 one for that drive.
- **dfeout map.** `dfeout_objbase` now takes headers from this lookup and emits script
  sites only for the replay-verified slots (`+0x08`, `+0x0c`, `+0x18`, `+0x1c`, `+0x38`,
  `+0x3c`, `+0x44`). That adds the 144 registers written by the `+0x08` and `+0x18`
  scripts on `0xFC0A1000`. That page is an `O1B` page in `dfeout_domains`, so they count
  in `O1B` (24 → 168). Registers 371 → 515. The other 33 pointer-referenced scripts on
  target pages (30 on `0xFC0A1000`, 3 on `0xFC099000`) stay as leads. The 144 registers
  and the player `0x63789740` are `LOCATED` with this record; overall maturity goes
  3.98 % → 5.79 %.

## 7. Not established

- The owner and caller of `0x63cd90d0` (`+0x00`), the reader of `+0x54`, and the
  callers of the three non-wrapper lookup call sites.
- Which drive ID the camera uses in each operating mode. This record maps IDs to
  headers, not modes to IDs.
- Units or meaning of any script value, and the order of these scripts relative to
  Mwrap start and RdcW0 arming (`O2E`).
- `Ifmt_LnkSgc` slot [3] after its script (needs the runtime sub-object).
- Whether the `0xFC0A1000` registers belong to DrvSGC (the page's dfeout label) or to
  the link/image formatter blocks that write them. They are counted by page, as
  `dfeout_domains` defines.

## Addendum (E8108)

[E8108](8108-dfeout-header-slot-players.md) resolves the `+0x00` and `+0x54` players.
`+0x00`/`+0x04` are played by `Ifmt_RcvSgc` slot [3]. The method starts at
`0x63cd90ce`, not `0x63cd90d0`. It selects the slot by the instance byte `this+8`;
`this+0xc` (named in §4) is its state word. `+0x54` is played by `ZpdPre_PreSgc`
slot [3] `0x63cd7c56`. E8108 also covers the `+0x24` `Ofmt_OfSgc` script, which this
record's slot table missed, and the slots that are 0 in every header.
