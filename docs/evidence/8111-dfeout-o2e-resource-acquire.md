# E8111 — DFE resource acquire `0x6377f56c`: routing, per-unit acquire, the Mwrap start and the `bof` store (ILCE-6400 2.00)

- **Date:** 2026-12-01
- **Status:** Offline original-code Unicorn replays. The liro.ko lock/unlock imports, the logger and `atexit` are intercepted. Not `SPEC_READY`.
- **Domain / Shards:** `O2E` ([`O2E_preview_arming_sequence.json`](../dfeout-map/shards/O2E_preview_arming_sequence.json)); Phase 4 (arming order) in [DFEOUT_RESEARCH_MAP.md](../DFEOUT_RESEARCH_MAP.md)
- **Related:** `E8100`, `E8103`, `E8104`, `E8109`, `E8110`; ZV-E10 [SENSOR_PIPELINE.md](../../research/zve10/docs/hardware/SENSOR_PIPELINE.md) (§2.17 and the live crossbar values), [BAYER_HANDOFF.md](../../research/zve10/research/device/zve10_ram_boot/BAYER_HANDOFF.md)

## 1. Question

`E8110` left three units open: `Ofmt_Mwrap` (0, 0), `ZpdPre` and the `Aif` type 4
channels 0/1. Every default resource sets their bits, but the channel start routine
`0x6377f1d0` does not start them. This record finds where they are started.

The ZV-E10 report (SENSOR_PIPELINE.md §2.17) already says that the "native acquire"
for resource `0x37` enables `Ofmt0` and the memory-wrapper output at `0xfc0a7000`.
This record identifies the a6400 acquire and replays it.

## 2. Inputs and provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 2.00, ORIL base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Replay suite | [`tests/test_dfeout_o2e_acquire_replay.py`](../../tests/test_dfeout_o2e_acquire_replay.py) | tracked | Unicorn 2.1.4, the `E8109`/`E8110` harness |

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_dfeout_o2e_acquire_replay -v
```

Result: 5 tests, OK. The suite skips without `av-cam.bin` and fails on any other SHA-256.

## 3. Acquire

`0x63cd64b6(type, &id)` looks up the resource of `type` (`0x6377fbb4`) and calls
`0x6377f56c(res, &id)`. The driver API `0x63d1ff94` reaches it through `0x63cd64ce`.
In order, `0x6377f56c`:

1. Takes liro lock `0x23`. If any unit in the resource's mask is already marked in
   use (a global word), it logs and returns 2. Otherwise it hands out the next id
   (writing it to `*id` and to `res+0`), marks the units in use, and releases the lock.
2. Sets `res+8 = 0xaf`. Then it calls `0x6377f94c` and `0x6377fad0`, each behind a
   mask check, and, for the Mwrap bits, `0x63cd6a36`.
3. **Routing:** `0x63781af0(obj, type)` writes the DfeTop crossbar words
   `0xFC0A0150..0xFC0A018C` and, for some resources, `0xFC0A3008`/`0xFC0A301C`.
4. **Per-unit acquire:** it walks the bit table `0x6452c134` (`E8110` §4) and calls
   `vptr[0]` of every unit whose bit is in the resource mask (call site `0x6377f62c`).
5. Calls `0x6377d354` and `0x6377e740`, which make no device access.

## 4. Replay results

All default resources, and `0x2f`, are acquired with id 1. A second acquire of a
resource whose units overlap (`0x37` after `0x39`) returns 2 and makes no device access.

**Units acquired (mask bits, in table order):**

| Resource | Units |
| --- | --- |
| `0x36` | Ifmt0, Ofmt0, Mwrap (0,0) |
| `0x37` | Ifmt0, ZpdPre, Ofmt0, Mwrap (0,0) |
| `0x38` | Aif4 ch0, Aif4 ch1, Ifmt0, Img0, Ofmt0, Mwrap (0,0) |
| `0x39` | Aif4 ch0, Aif4 ch1, Ifmt0, ZpdPre, Img0, Ofmt0, Mwrap (0,0) |
| `0x48` | Ifmt0, Ifmt1, ZpdPre, Ofmt0, Mwrap (0,0) |
| `0x2f` | Ifmt0, RdcW0 AIF ch0 |

**What each unit acquire writes (resource `0x39`, in order):**

| Unit | Writes |
| --- | --- |
| Aif4 ch0 / ch1 | DfeTop `0xFC0A0000` (`0x80`, then `0x1000` / `0x2000`), `0xFC0AC000` (`0x4`,`0x2` / `0x40`,`0x20`) |
| **Ifmt0** | DfeTop `0xFC0A0000 = 0x2`, `0xFC0A1300 = 1`, **`0xFC0A13DC = 0`**, `0xFC0A1210 = 0` (read-modify-write), `0xFC0A1200 = 1` |
| **ZpdPre** | `0xFC098808` (`0x20000`, `1`), `0xFC098000` (`0x40`, `0x20`), **`0xFC099100 = 1`, `0xFC098908 = 0x20000`, `0xFC098008 = 0x10`**, DfeTop `0xFC0A0000 = 0x10` |
| Img0 | DfeTop `0xFC0A0000 = 0x8`, `0xFC0A1400 = 1`, `0xFC0A146C = 0` |
| Ofmt0 | `0xFC0A0200 = 1`, `0xFC0AD600 = 1`, `0xFC0AD64C = 0` |
| **Mwrap (0,0)** | `0xFC0A0200 = 0x10`, `0xFC0A7000 = 1`. This is `Ofmt_Mwrap` `vptr[0]` `0x63785c64`, the start method `E8100` replayed. |

Resource `0x2f` acquires Ifmt0 (the same five writes) and RdcW0 AIF channel 0: DfeTop
`0x80`/`0x8000`, `0xFC0A9000` `4` then `2` (the `E8104` init), and `0xFC0A8700 = 0x100`.

**Fill dependence.** The order and the addresses are the same with an all-zero and
an all-ones read fill. Only the read-modify-write registers change value: the crossbar
words, `0xFC0A3008`, the RcvSgc `+0x210` words and ZpdPre `0xFC098008`/`908`. The
values in this record are those written over a zero register state. The `bof` store,
the DfeTop writes and the Mwrap start do not depend on the fill.

**Crossbar (from a zero state):**

| Resource | `0xFC0A0150` | `0xFC0A0154` | `0xFC0A0178` | `0xFC0A0180` |
| --- | --- | --- | --- | --- |
| `0x36`, `0x37`, `0x48` | `0x02000000` | 0 | `0x00020000` | 0 |
| `0x38`, `0x39` | `0x00040000` | 0 | `0x00100000` | 0 |
| `0x2f` | 0 | `0x40000000` | 0 | `0x00010000` |

**Cross-body.** These are the values SENSOR_PIPELINE.md records on a ZV-E10:

- **Stock LiveView preview** crossbar: `0xfc0a0150 = 0x02000000` and `0xfc0a0178 =
  0x00020000`. This matches resources `0x36`/`0x37`/`0x48`.
- **Native Mode-1 RAW (`res=0x2f`):** `0xfc0a0154 = 0x40000000`, `0xfc0a0180 =
  0x00010000` and `0xfc0a8700 = 0x00000100`. This matches this replay's `0x2f`.

## 5. The whole stock start sequence (start leg)

Acquire, then `Start` (`E8109`) on the returned id:

```text
acquire(0x39):  route (0xFC0A3008/301C, 0xFC0A0150..018C)
                -> Aif4 ch0/ch1 [0] -> Ifmt0 [0] (0xFC0A1300=1, 0xFC0A13DC=0, 0xFC0A1200=1)
                -> ZpdPre [0] (0xFC099100=1, 0xFC098908, 0xFC098008) -> Img0 [0]
                -> Ofmt0 [0] (0xFC0AD600=1) -> Mwrap(0,0) [0] (0xFC0A0200=0x10, 0xFC0A7000=1)
Start(id, flags):
  flags[0] != 0 -> ZpdPre start: 0xFC098280=1, 0xFC099110=1   (0x6377eb90, 0x6377ef40)
  -> OfSgc0 0xFC0AD610=1 -> Img0 0xFC0A1410=1 -> LnkSgc0 0xFC0A1310=1 -> RcvSgc0 0xFC0A1210=1
```

So in the stock order:

- **Mwrap is running before any unit Start.** The Mwrap output (`0xFC0A7000`) is
  started at acquire time, before `SetSyncParam` and `Start`.
- **The `bof` register is set before the formatter starts.** Ifmt0 acquire stores 0
  to `0xFC0A13DC` (the register the ZV-E10 audit calls `bof`) before
  `0xFC0A1310`/`0xFC0A1210` are started.
- **ZpdPre has a fixed place in the sequence.** Its acquire writes
  `0xFC099100 = 1`, `0xFC098908 = 0x20000` and `0xFC098008 = 0x10` after the Ifmt0
  acquire. These are the three writes behind the ZV-E10 `senser-bayer-test-32` hang
  (BAYER_HANDOFF.md). `0xFC098280` and `0xFC099110`, which `Start` writes when
  `flags[0]` is set, are on that file's list of stock vs test-47 differences. This
  record only gives the stock position of those writes. It does not explain the hang.

## 6. dfeout map

No contract changes state. `E8111` is added as evidence of `preview-call-chain`,
which is still `LOCATED`. This record supplies the stock side of
`standalone-diff-checklist`; that contract stays `UNMAPPED` until the standalone
runner's sequence is compared with it. Registers and functions are unchanged. The
acquire writes go through object methods, which the scan does not index yet.

## 7. Not established

- Where in this sequence the header scripts (`E8108`) and `SetSyncParam` come.
- The callers of the acquire API and of `Start` in each camera mode, and the
  `flags[0]` value they pass.
- What `0x6377f94c`, `0x6377fad0` and `0x63cd6a36` do. They make no device access
  in these replays.
- Any meaning of the crossbar values beyond matching the ZV-E10 observations.
