# E8108 — Every DFE drive-mode header slot is played by vtable slot [3] of one DFECore class (ILCE-6400 2.00)

- **Date:** 2026-12-01
- **Status:** Offline original-code Unicorn replays against all 13 headers of the lookup `0x637899bc` (`E8101`), with RAM-backed MMIO and the logger intercepted where reached. Not `SPEC_READY`.
- **Domain / Shards:** `O1B` ([`O1B_sensor_timing.json`](../dfeout-map/shards/O1B_sensor_timing.json)); Phase 1 object-base resolution in [DFEOUT_RESEARCH_MAP.md](../DFEOUT_RESEARCH_MAP.md)
- **Related:** `E4003`, `E4004`, `E8100`, `E8101`, `E8102`, `E8103`

## 1. Question

`E8101` tied header slots `+0x08`/`+0x0c`, `+0x18` and `+0x38` to replay-verified
players. It left two slots that hold register scripts open:

- `+0x00`, whose only known reader, `0x63cd90d0`, had no known caller or class.
- `+0x54`, the 12-pair script on `0xFC099100..0xFC09913C`, with no reader found.

That left 33 pointer-referenced scripts on dfeout target pages as leads (30 on
`0xFC0A1000`, 3 on `0xFC099000`).

## 2. Inputs and provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 2.00, ORIL base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Replay suite | [`tests/test_dfeout_header_slot_players_replay.py`](../../tests/test_dfeout_header_slot_players_replay.py) | tracked | Unicorn 2.1.4 `UC_CPU_ARM_CORTEX_A9`, Thumb; harness of `E8100`, headers of `E8101` |

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_dfeout_header_slot_players_replay -v
```

Result: 6 tests, OK. The suite skips without `av-cam.bin` and fails on any other SHA-256.

## 3. Method

Every header word is read by exactly one short method. Each method selects a slot by
the instance byte `this+8`, loads the header through the getter `0x63cd68b2`
(`[arg+4]`), and passes the slot word to the script player `0x63789740`. The
`avcam` call graph has no direct caller for any of these methods. Each one is found
instead as a Thumb pointer (`VA | 1`) in a vtable. That vtable's RTTI word names the
class, and the class's constructor (located by its GOT load of the vtable) installs
it. The suite runs each constructor and checks that the installed vptr's slot [3]
(method `+0x0C`) is the player:

| Class | Constructor | vptr | Slot [3] player | Header slot(s) by `this+8` |
| --- | --- | --- | --- | --- |
| `Ifmt_RcvSgc` | `0x637847ec` | `0x644fae38` | `0x63cd90ce` | `+0x00` (0), `+0x04` (1) |
| `Ifmt_LnkSgc` | `0x63783b84` | `0x644fad60` | `0x63783ca4` | `+0x08` (0), `+0x0c` (1) — `E8101` |
| `Ifmt_LnkSgcSub` | `0x6378417c` | `0x644fada8` | `0x63cd8886` | `+0x10` (0), `+0x14` (1) |
| `Img_imgSgc` | `0x63784b9c` | `0x644fae98` | `0x63784c9c` | `+0x18` (0), `+0x1c` (1) — `E8101` |
| `Nr_nrSgc` | `0x63785804` | `0x644faf30` | `0x63cd95b6` | `+0x20` (0) |
| `Ofmt_OfSgc` | `0x63786248` | `0x644fb008` | `0x63cd9ae2` | `+0x24` (0), `+0x28` (1), `+0x2c` (2) |
| `Ofmt_OutSgc` | `0x63780ac0` | `0x644fac90` | `0x63cd7926` | `+0x30` (0), `+0x34` (1) |
| `Ofmt_Mwrap` | `0x63785d98` | `0x644fafa0` | `0x63cd9906` | `+0x38`/`+0x3c` (id 0 sub 0/1), `+0x44` (id 1) — `E8100`, `E8101` |
| `TrsSgc` | `0x63787264` | `0x644fb180` | `0x63cda8fe` | `+0x48` (0), `+0x4c` (1) — `E8102` notes it |
| `ZpdPre_PreSgc` | `0x63780ca4` | `0x644facf0` | `0x63cd7c56` | `+0x54` (no instance selection) |

`E8101` called the `+0x00` reader `0x63cd90d0`. The vtable entry is `0x63cd90cf`,
so the method starts at `0x63cd90ce`. Its first instruction loads the state word
`this+0xc` that the branch at `0x63cd90d2` tests. `E8101` also wrote that the slot
was "selected by `[this+0xc]`". The selector is the byte `this+8` (`0x63cd9156`).
`this+0xc` is the state.

The `ZpdPre_PreSgc` constructor takes no instance id. It always stores the base
`0xFC000000` at `this+4`.

## 4. Replay results (all 13 headers)

| Slot | Player | Script | Result |
| --- | --- | --- | --- |
| `+0x00` | `Ifmt_RcvSgc` [3], unit 0 | 12 distinct scripts in 13 headers, 35 pairs each, `0xFC0A1208..0xFC0A12C0` | Writes exactly the script, in table order, for **13/13**; no interception |
| `+0x04` | same, unit 1 | 1 script (header `0x6452d1c0`) | Writes exactly the script; the other 12 headers hold 0 and the player only logs |
| `+0x24` | `Ofmt_OfSgc` [3], id 0 | 13 distinct scripts, 19 pairs each, `0xFC0AD000..0xFC0AD654` | Writes exactly the script for **13/13**; no interception |
| `+0x54` | `ZpdPre_PreSgc` [3] | 3 distinct scripts in 10 headers, 12 pairs each, `0xFC099100..0xFC09913C` | Writes exactly the script for **10/10**; headers `0x6452c680`, `0x6452c810` and `0x6452cc48` hold 0, and the player only logs |
| `+0x10`, `+0x14`, `+0x20`, `+0x28`, `+0x2c`, `+0x30`, `+0x34`, `+0x48`, `+0x4c` | the players above | 0 in all 13 headers | No writes; the logger is the only interception |

**Boundary (`Ifmt_RcvSgc` [3]).** Before the script, the method reads a runtime
sub-configuration at `[arg+8]`. When its `+0x10` entry points at a word equal to 1,
the method stores that word in `this+0xc`, writes unit 0 of the `0xFC016000` helper
`0x63784764` (`E4006`; `0xFC016FD0 + 8*unit`) with values from `0x63cd8f58`, and
calls `0x63cd90c0`. The replay zeroes the sub-configuration, so this branch is not
taken, and the method makes no `0xFC016000` write here. The script does not depend
on the branch: both paths reach the player call at `0x63cd9172` with the same
header word. If `this+0xc` is already 1, the method first calls `0x63cd8fea`,
`0x63cd90c0` and `0x63784764(unit, 0, 0)` for units 4, 3, 2 and 0. The replay does
not cover that either.

## 5. dfeout map

`dfeout_objbase.HEADER_SLOTS` now declares every slot in §3, so each header word that
a slot [3] method reads is declared. After the rebuild:

- Scripts in declared slots: 31 → 60. Script sites: 1,536 → 1,992.
- Registers: 545 → **592**. All 47 new registers are in `O1B` (168 → 215): the 35
  `Ifmt_RcvSgc` registers on `0xFC0A1000` and the 12 `ZpdPre_PreSgc` registers on
  `0xFC099000`. They are `LOCATED` with this record. Overall maturity: 24.71 % →
  24.81 % (the rebuild alone gives 24.21 %).
- The `+0x24` sites are not counted, because `0xFC0AD000` is not a dfeout target
  page. That matches the `+0x0c` script on `0xFC0A2000` in `E8101`. Adding the page
  is a domain decision, so it is left to the maintainer.
- Accessor functions are unchanged at 66: every script site has
  `function_va = 0x63789740`.
- Leads: `0xFC099000` 3 → 0 and `0xFC0A1000` 30 → **18**. All 18 remaining leads
  are 4-pair scripts on `0xFC0A1350..0xFC0A135C`, each pointed to once from the
  header-record area `0x6452c660..0x6452d290`. Eleven of these pointers sit at
  `+0xd0` or `+0xe4` of a lookup header. That is inside the `+0xb8 + 4*r2` table the
  wrapper `0x63789760` returns (`E8101` §5). Which code plays them is not established.

## 6. Side observation (not re-examined)

The `ZpdPre_PreSgc` vtable `0x644facf0` holds `0x63780c51` (slot [2]), `0x63780c11`
([4]), `0x63780cd5` ([7]) and `0x63780bf9` ([8]). Its GOT entry is loaded in the
`0x63780bd8` function span. `E8103` describes `0x63780cd4` as an `Aif` channel
diagnostic logger, and `0x63780bf8` as a vtable setter next to the `Aif-1` channel
wrapper `0x63780bd8`. The register traffic `E8103` replays is not in question here.
This record only notes that slot [7] of `ZpdPre_PreSgc` points at `0x63780cd4`.

## 7. Not established

- Which drive ID the camera uses in each mode (`E8101` §7), and so which of these
  scripts runs at a given time.
- The order of the slot [3] calls relative to each other, to Mwrap start and to
  RdcW0 arming (`O2E`).
- What `ZpdPre_PreSgc` does beyond its header script. Its other methods were not
  replayed.
- The player of the 18 `0xFC0A1350..0xFC0A135C` scripts.
- Units or meaning of any script value.
