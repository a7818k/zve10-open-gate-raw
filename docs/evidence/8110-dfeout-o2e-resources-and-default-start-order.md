# E8110 — DFE resources, the default drive-mode → resource lookup, and the stock start order per drive mode (ILCE-6400 2.00)

- **Date:** 2026-12-01
- **Status:** Offline original-code Unicorn replays. No interception in the resource constructor, the lookup or the getters. Not `SPEC_READY`.
- **Domain / Shards:** `O2E` ([`O2E_preview_arming_sequence.json`](../dfeout-map/shards/O2E_preview_arming_sequence.json)); Phase 4 (arming order) in [DFEOUT_RESEARCH_MAP.md](../DFEOUT_RESEARCH_MAP.md)
- **Related:** `E8109` (channel start routine), `E8100`, `E8101`; ZV-E10 [`verify_default_resources.py`](../../research/zve10/research/firmware/zve10-session-2026-11/movie-bayer-audit/verify_default_resources.py), [REPORT.md](../../research/zve10/research/firmware/zve10-session-2026-11/movie-bayer-audit/REPORT.md), [SENSOR_PIPELINE.md](../../research/zve10/docs/hardware/SENSOR_PIPELINE.md) §2.17

## 1. Question and prior work

`E8109` showed that `Start` arms the DFE units in a fixed order, gated by a channel
unit mask at `ch+0x28`. Its test set that mask by hand. This record finds where the
mask comes from and which mask each drive mode uses.

The ZV-E10 movie audit already did this on the ZV-E10 image. There the channels are
called **resources**:

- the resource constructor is `0x6379bf60`
- the drive-mode → default-resource lookup is `0x637a6d78`, with 23 nonzero modes
  over resources `0x36`/`0x37`/`0x38`/`0x39`/`0x48`
- no default resource enables "logical Aif5 or 6" (bits 21/22)
- resource `0x2f` (flags `0x00200001`) is constructed, but no default entry selects it

This record identifies the a6400 counterparts, compares them value by value, and
combines them with the `E8109` start routine.

## 2. Inputs and provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 2.00, ORIL base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Replay suite | [`tests/test_dfeout_o2e_resources_replay.py`](../../tests/test_dfeout_o2e_resources_replay.py) | tracked | Unicorn 2.1.4, the `E8109` object-graph harness |

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_dfeout_o2e_resources_replay -v
```

Result: 5 tests, OK. The suite skips without `av-cam.bin` and fails on any other SHA-256.

## 3. Resources (`0x6377fce8`)

`0x6377fce8` constructs the 26 entries of the static channel table `0x6452c244`. The
avcam index starts this function at `0x6377fcec`, two instructions late. Each entry is
built by `0x63cd6b08(res, type, mask, b)`. That call stores:

- `type` at `+4`
- `0xaf` at `+8` and `+0xc`
- the mask at both `+0x20` and `+0x28`
- `b` at `+0x24`
- 1 at `+0x2c`
- the id `0x00ffffff` ("unassigned") at `+0`

This is the same layout the ZV-E10 report gives for its constructor `0x63d22efe`. The
replay makes no device access and reaches no interception.

| Type | Mask | b | Type | Mask | b |
| --- | --- | ---: | --- | --- | ---: |
| `0x25` | `0x00100002` | 0 | `0x3e` | `0x02722103` | 1 |
| `0x28` | `0x18500022` | 1 | `0x3f` | `0x1c044220` | 1 |
| `0x2f` | `0x00200001` | 5 | `0x40` | `0x1c044260` | 1 |
| `0x32` | `0x00400002` | 9 | `0x41` | `0x18102122` | 0 |
| `0x34` | `0x00600003` | 13 | `0x42` | `0x03822114` | 3 |
| `0x36` | `0x00002101` | 0 | `0x43` | `0x01d02113` | 9 |
| `0x37` | `0x00102101` | 0 | `0x44` | `0x1c044228` | 1 |
| `0x38` | `0x01802111` | 0 | `0x45` | `0x18502122` | 1 |
| `0x39` | `0x01902111` | 0 | `0x46` | `0x04044200` | 1 |
| `0x3a` | `0x01802151` | 0 | `0x47` | `0x01902151` | 0 |
| `0x3b` | `0x03b22111` | 3 | `0x48` | `0x00102103` | 0 |
| `0x3c` | `0x03b22151` | 3 | `0x49` | `0x03a22111` | 3 |
| `0x3d` | `0x1bf22133` | 3 | `0x4a` | `0x1990a333` | 0 |

**Cross-body:** the masks of `0x2f`, `0x32`, `0x34` and of the five default resources
are the same values the ZV-E10 audit reports.

## 4. What each mask bit means

The static table `0x6452c134..0x6452c214` holds 28 `(bit, unit object)` pairs; each
object's class comes from its vptr after the object graph is built. Separately, every
mask getter the DFE code calls was emulated against all 32 single-bit masks. Each
getter reads exactly the bit the table pairs with its unit.

| Bits | Unit | Getter `(ch, n)` |
| --- | --- | --- |
| 0, 1 | `Ifmt` 0/1 | `0x63cd63fe` |
| 2, 3 | `IfmtSub` 0/1 | `0x63cd68d0` |
| 4, 5 | `Img` 0/1 | `0x63cd641a` |
| 6 | `Nr` | `0x63cd68ec` |
| 8, 9, 10 | `Ofmt` 0/1/2 | `0x63cd6436` |
| 11, 12 | `Ofmt_Swrap` 0/1 | `0x63cd68fa` |
| 13, 14, 15, 16 | `Ofmt_Mwrap` (0,0), (0,1), (1,0), (1,1) | `0x63cd6916` reads 13 (n=0) and 15 (n=1) |
| 17, 18, 19 | `TrsSgc` 0/1/2 | `0x63cd695a` |
| 20 | `ZpdPre` | `0x63cd6980` |
| 21, 22 | `CamAif` over `Aif` type 3 channels 0/1 (RdcW0 AIF, `0xFC0A9200`/`9280`) | `0x63cd67b6` |
| 23..28 | `CamAif` over `Aif` type 4 channels 0..5 | `0x63cd67d2` |

Bit 7 is in no entry. The Mwrap getter `0x63cd6916` is used by the channel stop routine
`0x6377f3d4` (through the Mwrap stop caller `0x6377f11c`), by `0x6377f56c`, and by
`0x6377ff28`, which the driver API `0x63d1fc84` reaches.

## 5. Default resource per drive mode (`0x637898ac`)

`0x637898ac(drive)` returns `table[drive]` for `drive <= 0x68`, and 0 otherwise.
Replayed for 0..255, with no device access and no interception:

| Resource | Drive IDs |
| --- | --- |
| `0x36` | `0x1a`, `0x1d` |
| `0x37` | `0x15`, `0x1b`, `0x1e`, `0x38` |
| `0x38` | `0x1c` |
| `0x39` | `0x00`, `0x04`, `0x16`, `0x17`, `0x18`, `0x2b`, `0x3a`, `0x47`, `0x58`, `0x68` |
| `0x48` | `0x3f`, `0x56` |

**Cross-body:** every one of these 19 drive IDs maps to the same resource as in the
ZV-E10 results. The ZV-E10 table is longer (149 entries), and its 4 extra nonzero IDs
`0x91..0x94` (→ `0x39`) are outside the a6400 range. As on the ZV-E10, **no default
resource sets bits 21/22**, so no default drive mode starts the RdcW0 AIF channel.
Resource `0x2f` is constructed but not selected by the default lookup. Runtime
overrides of the selection, as the ZV-E10 report notes for `0x6379be94`, are not
examined here.

## 6. Stock start order per drive mode (start leg)

The suite assigns id 0 to one resource and runs the driver API `Start` (`E8109`) with
that resource's own mask:

| Resource (drive IDs) | Start writes in order (each sets bit 0) | Set in the mask but not started by `0x6377f1d0` |
| --- | --- | --- |
| `0x36` | OfSgc0 `0xFC0AD610` → LnkSgc0 `0xFC0A1310` → RcvSgc0 `0xFC0A1210` | Mwrap (0,0) |
| `0x37` | same as `0x36` | Mwrap (0,0), ZpdPre |
| `0x38` | OfSgc0 → Img0 `0xFC0A1410` → LnkSgc0 → RcvSgc0 | Mwrap (0,0), Aif4 ch 0/1 |
| `0x39` | same as `0x38` | Mwrap (0,0), ZpdPre, Aif4 ch 0/1 |
| `0x48` | OfSgc0 → LnkSgc0 → RcvSgc0 → LnkSgc1 `0xFC0A2310` → RcvSgc1 `0xFC0A2210` | Mwrap (0,0), ZpdPre |
| `0x2f` (not a default) | RdcW0 AIF `0xFC0A9200` → LnkSgc0 → RcvSgc0 | — |

**For the bring-up question:**

- **The stock default modes do not use RdcW0.** Every default resource starts the
  `Ofmt` output (OfSgc0) before the input formatter, and also enables `Ofmt_Mwrap`
  (0,0). None starts the RdcW0 AIF channel.
- **The RdcW0 path has no stock reference.** Only resource `0x2f` arms RdcW0, and the
  default lookup never selects it. So a standalone bring-up that arms RdcW0 is not
  following any stock default path.
- **This matches ZV-E10.** It agrees with the ZV-E10 finding (SENSOR_PIPELINE.md
  §2.17) that native resource `0x37` enables `Ofmt0` and the memory-wrapper output,
  and that the standalone runner omits the `Ofmt0`/`Ofmt_Mwrap0` starts.

## 7. dfeout map

The `O2E` contract `per-mode-arm-order` is `LOCATED` with this record. The start leg
is now established per default drive mode. The parts outside `0x6377f1d0` are not.
Registers and functions are unchanged. Overall maturity: 25.05 % → 25.29 %.

## 8. Not established

- **Where Mwrap, ZpdPre and Aif type 4 channels 0/1 start.** Their bits are set in the
  default masks, but `0x6377f1d0` does not start them. The units the stop routine
  `0x6377f3d4` stops include Mwrap.
- Bits 14 and 16 (Mwrap sub 1) have no getter in this census.
- Runtime overrides of the default resource, and which drive ID each camera mode uses
  (`E8101` §7).
- When the header scripts (`E8108`) are played relative to `Start`.
