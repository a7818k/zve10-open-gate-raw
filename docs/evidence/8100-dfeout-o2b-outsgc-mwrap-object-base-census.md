# E8100 — DFE output path O2B: `Ofmt_OutSgc` / `Ofmt_Mwrap` object-base register census, Mwrap start/stop and the twelve Mwrap register scripts (ILCE-6400 2.00)

- **Date:** 2026-11-30
- **Status:** Offline original-code Unicorn replays with disclosed interceptions (logger, `liro.ko` lock/unlock, one Mwrap pre-check). Not `SPEC_READY`.
- **Domain / Shard:** `O2B` ([`docs/dfeout-map/shards/O2B_formatter_output_mwrap.json`](../dfeout-map/shards/O2B_formatter_output_mwrap.json)), Phase 1 object-base resolution in [DFEOUT_RESEARCH_MAP.md](../DFEOUT_RESEARCH_MAP.md)
- **Related:** `E4003`, `E4006`; ZV-E10 movie-bayer audit ([DFE-IMAGE-FINDINGS.md](../../research/zve10/research/firmware/zve10-session-2026-11/movie-bayer-audit/DFE-IMAGE-FINDINGS.md), [REPORT.md](../../research/zve10/research/firmware/zve10-session-2026-11/movie-bayer-audit/REPORT.md), [BAYER_HANDOFF.md](../../research/zve10/research/device/zve10_ram_boot/BAYER_HANDOFF.md))

## 1. Question and prior work

Phase 0 of the dfeout map found **no** literal-resolved register site for `O2B`, because
`Ofmt_OutSgc` and `Ofmt_Mwrap` keep their register base in the object. `E4003`/`E4006`
already identified both classes, their constructors and vtables, and ran their methods
in Unicorn, but neither lists which registers each method touches. (`E4006`'s page
table names `Ofmt_OutSgc` as `0x63785d98` and `Ofmt_Mwrap` as `0x63786248`. Per `E4003`
and the replays below, `0x63785d98` is the `Ofmt_Mwrap` constructor, `0x63780ac0` is
`Ofmt_OutSgc`'s, and `0x63786248` is `Ofmt_OfSgc`'s. `E4006` is not edited here.)

The ZV-E10 audit (a different body and image) already recovered, on ZV-E10 code
addresses: the Mwrap header scripts at `owner+0x38` (25 writes each), the
`0xFC0A0200`/`0xFC0A0204` DfeTop set/clear aliases with Mwrap start setting bit 4/5,
the transfer-counter, state and status registers (`+0x44/+0x54`, `+0x40/+0x50`,
`+0x4c/+0x5c`), and the OutSgc shared map. **This record does not rediscover those
results.** It establishes the ILCE-6400 2.00 counterparts at their a6400 addresses,
adds the complete a6400 method census, and ties them to the dfeout `O2B` contracts.

## 2. Inputs and provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 2.00, ORIL base `0x635c6000`), from updater 00016147 via `tools.research.unpack_firmware` and fwtool `cdba742` | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Replay suite | [`tests/test_dfeout_o2b_outsgc_mwrap_replay.py`](../../tests/test_dfeout_o2b_outsgc_mwrap_replay.py) | tracked | Unicorn 2.1.4 `UC_CPU_ARM_CORTEX_A9`, Thumb |

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_dfeout_o2b_outsgc_mwrap_replay -v
.\venv\Scripts\python.exe -m tools.research.dfeout_dashboard --check --out docs/dfeout-map
```

Result: 10 tests, OK. The suite skips when `av-cam.bin` is absent and
fails on any other SHA-256.

**Harness.** The image is mapped at `0x635c6000`, the DFE window
`0xFC000000..0xFC0FFFFF` is RAM with a read/write hook, and objects live in scratch RAM.
Reads return a fixture fill (all zeros or all ones), not hardware values. Intercepted
calls, each recorded and asserted per test: logger `0x6393ff0c`, `liro.ko` lock/unlock
import stubs `0x635dcfa4`/`0x635dcfc0`, and, for Mwrap slot [0] only, the pre-check
`0x637856c8` (synthesized return 0 or 1; see §4.1).

## 3. `Ofmt_OutSgc` (constructor `0x63780ac0`, vtable `0x644fac90`)

The constructor stores `0xFC0A7C00` (id 0) or `0xFC0A7D00` (id 1) at `this+4`. Every
method fetches it with `0x63cd6b64` and calls one-instruction register helpers in
`0x63cd7952..0x63cd7a1c`. Replayed register contract (offsets from the base):

| Slot | VA | Observed accesses |
| --- | --- | --- |
| [0] | `0x63cd7956` | `W +0x00 = 1` |
| [1] | `0x63cd79d4` | `W +0x1c = 0`; read-modify-write `+0x10` bit 0 `= 0`; `W +0x00 = 0`; then calls slot [6] until it returns 0. With bit 16 of `+0x10` held at 1 it keeps polling (bounded run: more than 50 identical reads, no exit). |
| [2] | `0x63780a94` | `R +0x10`; logs if bit 0 is already set (static reading; the replay starts with it clear); read-modify-write `+0x10` bit 0 `= 1` |
| [3] | `0x63cd7926` | Plays the register script at settings `+0x30` (id 0) or `+0x34` (id 1) through `0x63789740` (§5). Both slots are 0 in all 13 settings structures found (§5.2), so it only logs. |
| [4] | `0x63cd79b6` | `W +0x1c =` the id byte at `+8` of the object passed in `r1` (tested with ids 0, 1, 2) |
| [5] | `0x63cd7970` | returns `+0x10` bit 0 |
| [6] | `0x63cd7996` | returns `+0x10` bit 16 |
| [7] | `0x63780b00` | dump: `R +0x20` twice (helpers extract bits 29:16 and 13:0), then `W +0x14 = 1; R +0x18` twice, then `R +0x10` for slots [6] and [5], then the logger |
| [8]/[9] | `0x63780a64`/`0x63cd7914` | destructors (not replayed) |

## 4. `Ofmt_Mwrap` (constructor `0x63785d98`, vtable `0x644fafa0`)

The constructor reads the id byte at `+8`, stores `0xFC0A7000` (id 0) or `0xFC0A7400`
(id 1) at `this+4`, and stores its third argument (the sub-id) at `+9`.

### 4.1 Start: slot [0] `0x63785c64` and slot [10] `0x63785d28`

Slot [0] runs under `liro.ko` lock `0x28`. It first calls `0x637856c8`, which reads a
runtime manager object that the static image does not populate. On both return values
the code reaches the same writes; the value only decides whether the logger is called.
The replay therefore replaces that one call with a synthesized return of 0 and of 1,
and asserts identical register traffic. Replayed for ids 0/1, sub-ids 0/1 and read
fills 0 and all-ones:

1. `W 0xFC0A0200 = 1 << (4 + id)` (DfeTop set alias: `0x10` for id 0, `0x20` for id 1)
2. per-instance start counter byte (`0x64483b4e` id 0, `0x64483b4f` id 1) incremented
3. sub-id 0: `W +0x00 = 1`. Sub-id 1: `R +0x04`; if bit 0 is clear, `W +0x04 = 1`.

Slot [10] (no lock) writes `0xFC0A0200 = 1 << (4 + id)`, sets the counter byte to 1
(not incremented: a preset of 5 becomes 1), then `W +0x00 = 1` and `W +0x04 = 1`
regardless of the sub-id. No interception is hit.

### 4.2 Stop: `0x63785ddc` (non-virtual, sole caller `0x6377f11c` per the avcam call graph)

Under lock `0x28`:

1. sub-id 0: `W +0x00 = 0`. Sub-id 1 writes nothing here (`+0x04` is not cleared).
2. Calls slot [6] until it reads 0, at most 1,001 times (bound `0x3e9`), then logs
   string `0x63ef40bf` and continues.
3. Decrements the start counter byte. Only when it goes from 1 to 0 does it write
   `0xFC0A0204 = 1 << (4 + id)` (DfeTop clear alias). With the counter already at 0 it
   logs string `0x63ef40f3` and writes nothing. Static reading: the clear is also skipped
   when bit 0 of byte `+0x1a` of a global object (GOT offset `0x9870`) is set. That byte
   is 0 in the static image, so the replay always takes the clearing branch.

The replay sets the counter to 0/1/2 and confirms all three outcomes. Two starts
followed by two stops write the clear alias only on the second stop.

### 4.3 Status, dump and the other slots

| Slot | VA | Observed accesses |
| --- | --- | --- |
| [3] | `0x63cd9906` | Plays the script at settings `+0x38` (id 0 sub 0), `+0x3c` (id 0 sub 1) or `+0x44` (id 1) through `0x63789740` |
| [4] | `0x63785bb0` | Writes `+0x3c` with halfword `+0x1c` of the GOT-`0x9870` global, only if non-zero. It is 0 in the static image, so no write was observed (boundary). |
| [6] | `0x63cd9988` | returns `+0x4c` bit 0 (sub 0) or `+0x5c` bit 0 (sub 1) |
| [7] | `0x63785bd8` | dump: `R +0x14, +0x40, +0x50, +0x44, +0x54, +0x4c, +0x5c` in that order, then the logger with format string `0x63ef4061` |
| [1], [2], [5] | `0x63cd98e6`, `0x63cd98e8`, `0x63cd98ea` | empty (`bx lr` / return 0) |
| [8]/[9] | `0x63785b98`/`0x63cd98ee` | destructors (not replayed) |

The a6400 format string at `0x63ef4061` is byte-identical to the Mwrap diagnostic format
that the ZV-E10 audit executed, and slot [7] reads registers in the order of that
format's arguments. On that basis, ZV-E10's naming carries over: `+0x14` is the transfer
mode, `+0x40/+0x50` are states, `+0x44/+0x54` are transfer counts, and `+0x4c/+0x5c` are
status bits. That is a cross-image identification by identical code and string, not an
a6400 hardware observation.

## 5. Register scripts

### 5.1 Player `0x63789740`

`0x63789740(r0 = script)` walks 8-byte `(address, value)` pairs and stores each value to
its address until an address word of 0. With `r0 == 0` it logs and returns. Replayed
directly on every script below: exactly 25 stores in table order, no reads, no
interception.

### 5.2 The twelve a6400 Mwrap scripts

A whole-image scan for 4-aligned `(address, value)` pair runs that touch page
`0xFC0A7000` finds 16 hits. Four are the constructors' own literal pools
(`0x63780ae8`, `0x63780af4`, `0x63785dcc`, `0x63785dd0`). The other **12** are
terminated 25-pair scripts, each referenced by one pointer word in `.data` (13 pointer
words; `0x63e0baa4` is referenced twice):

- All 12 write the same 25 addresses in the same order: `0xFC0A7008, 700C, 7014, 7018,
  701C, 7020, 7024, 702C, 7060, 7064, 7068, 706C, 7070, 7074, 70C0, 70C4, 70C8`, then
  `0xFC0AD0D0..0xFC0AD0DC`, then `0xFC0A70E0..0xFC0A70EC`.
- `+0x14 = 3` in all; every other fixed entry is 0. The varying entries are:

| Script | Pointer word | `+0x18` | `+0x1c` | `+0x2c` | `+0x64` | `+0x68` | `+0x6c` | `+0x70` | Identical tuple in the ZV-E10 audit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `0x63e09128` | `0x6452ce24` | `0x20cba0` | `0x2f8` | 0 | `0x31` | `0x17c0` | 1 | 0 | sensor `0xb5` / drive `0x94` |
| `0x63e09a50` | `0x6452ceec` | `0xab000` | `0x200` | 1 | `0x2c` | `0x800` | 0 | 1 | — |
| `0x63e0baa4` | `0x6452c6b8`, `0x6452d108` | `0x5ede80` | `0x5e8` | 0 | `0x2d` | `0x17a0` | 0 | 0 | — |
| `0x63e0bdac` | `0x6452cc80` | `0x11ac50` | `0x5f8` | 1 | `0x2c` | `0x17e0` | 0 | 1 | sensor `0xf` / drive `0x1c` |
| `0x63e0c88c` | `0x6452c780` | `0x27f060` | `0x2f8` | 0 | `0x31` | `0x17c0` | 1 | 0 | sensor `0x1f` / drive `4` |
| `0x63e0d288` | `0x6452cb90` | `0x909c8` | `0x1fc` | 0 | `0x2c` | `0x7f0` | 0 | 1 | sensors `5`/`7`, drives `0x17`/`0x18` |
| `0x63e0d358` | `0x6452ca14` | `0x4aa98` | `0x1fc` | 0 | `0x2c` | `0x7f0` | 0 | 1 | — |
| `0x63e0e988` | `0x6452d1f8` | `0x3ae00` | `0x200` | 1 | `0x2c` | `0x800` | 0 | 1 | — |
| `0x63e0f40c` | `0x6452cfb4` | `0x2f6f40` | `0x2f4` | 0 | `0x31` | `0x17a0` | 1 | 0 | — |
| `0x63e10a8c` | `0x6452cd48` | `0x678f4` | `0x1fc` | 0 | `0x2c` | `0x7f0` | 0 | 1 | — |
| `0x63e11244` | `0x6452c94c` | `0x7e418` | `0x1fc` | 0 | `0x2c` | `0x7f0` | 0 | 1 | — |
| `0x63e117cc` | `0x6452c848` | `0x3ae00` | `0x200` | 1 | `0x2c` | `0x800` | 0 | 1 | — |

The ZV-E10 column compares the seven varying values with the ten cases in
`movie-mwrap-script-results.json`; the address list is identical to ZV-E10's as well.
Units of these values are not established (the ZV-E10 audit makes the same caveat).

**Which Mwrap instance plays them.** Mwrap slot [3] plays every script fully (25
writes, no interception) when its pointer word is at settings `+0x38` with id 0 / sub 0,
and also when it is at `+0x3c` with id 0 / sub 1. It plays nothing for id 1 or for the
other sub-id. Static data alone does not fix the settings structure's start, so both
readings are kept. The ZV-E10 audit's original header application reads `owner+0x38`,
which favours sub 0, but that is a different image. Under either reading, the OutSgc
script slots (`+0x30`/`+0x34`) and the Mwrap id-1 slot (`+0x44`) are 0 in all 13
structures, and OutSgc slot [3] only logs.

## 6. Mapping to dfeout `O2B` contracts

| Contract | New state | Basis | Still open |
| --- | --- | --- | --- |
| `mwrap-enable-sequence` | `LOCATED` | §4.1/§4.2 ordered start and stop writes, §5 per-mode script | Order relative to RdcW0 arming; the caller chain that selects the settings structure and calls slot [3], start and stop (`O2E`) |
| `mwrap-counter-semantics` | `LOCATED` | §4.3 registers and read order, ZV-E10 identification by identical format string | What advances the counts and states; meaning of each state value |
| `outsgc-routing` | `LOCATED` | §3 slot [4] writes `+0x1c` with the destination object's id byte; slot [1] writes 0 | Which object types and ids reach slot [4], and the destination each id selects |

Also promoted with this record: page `0xfc0a7000` and the constructors `0x63780ac0` and
`0x63785d98` to `DECOMPILED`, and the Mwrap strings `0x63ef4061`, `0x63ef40bf` and
`0x63ef40f3` (consumers replayed, string VAs asserted as the logger's `r0`) to
`LOCATED`. The index lists no referencing function for `0x63ef40f3`. Overall dfeout
maturity goes from `0.00 %` to `1.64 %` on `dd191c7`, the head of the #956 branch this
work is stacked on.

## 7. Assumptions, boundaries and what is not established

- **Interceptions:** logger, `liro.ko` lock/unlock, and the Mwrap slot [0] pre-check
  `0x637856c8`. Because of these, nothing here is graded `SPEC_READY`.
- **MMIO** is RAM. Read fills are fixtures. No register's hardware reset value or
  side effect is observed.
- **Not established:** the RdcW0-relative order, which settings structure is selected
  per drive mode on the a6400, the callers of slot [3]/[4] and of start/stop, the units
  of the script values, the meaning of `0xFC0AD0D0..DC` (written as 0 by every script),
  and Mwrap slot [4]'s runtime value.
- **Registers are not added to the dfeout denominators.** The indexer only emits
  literal-resolved sites; adding object-held sites needs an indexer change (next step).

## 8. Next boundary

1. Add an object-base origin to `dfeout_indexer` so these `O2B` sites become register
   denominators.
2. Trace `0x6377f11c` (stop caller) and the slot [3]/[10] callers to settle the
   settings-structure layout and the RdcW0-relative order (`O2E`).
3. Repeat for `O2C` (`Aif` vtable `0x644fac30`, RdcW0) with the same harness.

## Addendum (2026-11-30): object-base origin in the indexer

§7 and §8.1 above describe the state when this record was written. A follow-up change
adds [`tools/research/dfeout_objbase.py`](../../tools/research/dfeout_objbase.py), which
`dfeout_indexer` now runs on every build, so the sites in §3 to §5 are dfeout register
denominators. The rebuild on this image gives:

- Registers 319 → 371: 50 on `0xFC0A7000` (`O2B`) and `0xFC0A0200`/`0xFC0A0204` (`O1A`).
  Accessor functions 43 → 56: 12 replayed methods and the player `0x63789740`.
- The 12 Mwrap scripts give 252 script sites. Another 51 referenced scripts touch
  other target pages (48 on `0xFC0A1000`, 3 on `0xFC099000`). They are reported as
  leads only, because which code plays them is not established.
- The only calls that do not return are OutSgc slot [1] with the all-ones fill (its
  bit-16 poll has no bound), as in §3.

The new registers and functions are `LOCATED` with this record as evidence. Tests:
[`tests/test_dfeout_objbase.py`](../../tests/test_dfeout_objbase.py).

**Second addendum.** [E8101](8101-dfeout-drive-mode-header-lookup-and-script-players.md)
identifies the header lookup `0x637899bc`. With its header starts, the Mwrap scripts are
at `+0x38`, so the §5.2 question resolves to id 0 / sub 0. The script origin is now
header-driven, as E8101 describes.
